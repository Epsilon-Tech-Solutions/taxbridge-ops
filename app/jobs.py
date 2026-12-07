"""Background job queue processor and worker health monitoring."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import timedelta
from typing import Any, Dict, List

from app.config import Settings
from app.crypto import CipherBox
from app.db import db_session, iso_from_dt, utc_now, utc_now_iso
from app.ingestion import process_webhook_event, run_controlled_poll

logger = logging.getLogger("taxbridge.jobs")


def process_pending_jobs(settings: Settings, cipher: CipherBox, max_jobs: int = 25) -> int:
    """Drain queued background jobs whose run_after <= now."""
    processed = 0
    for _ in range(max_jobs):
        now_iso = utc_now_iso()
        with db_session(settings.db_path) as conn:
            job = conn.execute(
                """
                SELECT * FROM background_jobs
                WHERE status = 'queued' AND run_after <= ?
                ORDER BY id ASC
                LIMIT 1
                """,
                (now_iso,),
            ).fetchone()
            if not job:
                break

            job_id = int(job["id"])
            tenant_id = int(job["tenant_id"])
            attempts = int(job["attempts"]) + 1
            conn.execute(
                "UPDATE background_jobs SET status = 'running', attempts = ? WHERE id = ?",
                (attempts, job_id),
            )
            try:
                payload = json.loads(job["payload_json"] or "{}")
                if job["job_type"] == "webhook_process":
                    wh_id = int(payload.get("webhook_event_id") or job["reference_id"])
                    process_webhook_event(conn, cipher, wh_id)
                elif job["job_type"] == "provider_poll":
                    run_controlled_poll(conn, tenant_id=tenant_id, cipher=cipher, actor_email="background_worker")

                conn.execute(
                    "UPDATE background_jobs SET status = 'completed', completed_at = ? WHERE id = ?",
                    (utc_now_iso(), job_id),
                )
                processed += 1
            except Exception as exc:
                logger.warning("Background job %s failed (attempt %s): %s", job_id, attempts, exc)
                if attempts >= int(job["max_attempts"]):
                    conn.execute(
                        """
                        UPDATE background_jobs
                        SET status = 'dead_letter', last_error = ?, completed_at = ?
                        WHERE id = ?
                        """,
                        (str(exc), utc_now_iso(), job_id),
                    )
                else:
                    delay = min(300, 5 * (2 ** (attempts - 1)))
                    run_after = iso_from_dt(utc_now() + timedelta(seconds=delay))
                    conn.execute(
                        """
                        UPDATE background_jobs
                        SET status = 'queued', run_after = ?, last_error = ?
                        WHERE id = ?
                        """,
                        (run_after, str(exc), job_id),
                    )
    return processed


class BackgroundWorker:
    """In-process daemon worker draining async webhook/poll jobs without blocking HTTP handlers."""

    def __init__(self, settings: Settings, cipher: CipherBox, poll_interval: float = 1.0):
        self.settings = settings
        self.cipher = cipher
        self.poll_interval = poll_interval
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="taxbridge-worker", daemon=True)
        self._thread.start()

    def notify(self) -> None:
        self._wake_event.set()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                process_pending_jobs(self.settings, self.cipher)
            except Exception as exc:
                logger.warning("Worker loop error: %s", exc)
            self._wake_event.wait(timeout=self.poll_interval)
            self._wake_event.clear()


def list_jobs(conn: sqlite3.Connection, tenant_id: int, limit: int = 50) -> Dict[str, Any]:
    rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, tenant_id, job_type, status, reference_id, attempts, max_attempts,
                   run_after, last_error, created_at, completed_at
            FROM background_jobs
            WHERE tenant_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (tenant_id, limit),
        ).fetchall()
    ]
    summary_rows = conn.execute(
        """
        SELECT status, COUNT(*) AS count
        FROM background_jobs
        WHERE tenant_id = ?
        GROUP BY status
        """,
        (tenant_id,),
    ).fetchall()
    counts = {r["status"]: r["count"] for r in summary_rows}
    return {"items": rows, "counts": counts}
