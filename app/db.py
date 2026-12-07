"""SQLite connection management, schema migrations, and backup/restore helpers."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator, List, Tuple

from app.config import Settings


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_from_dt(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str) -> datetime:
    if not value:
        return utc_now()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_connection(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


@contextmanager
def db_session(db_path: Path) -> Iterator[sqlite3.Connection]:
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _migration_v2_retention_index(conn: sqlite3.Connection) -> None:
    """Example forward migration adding index for retention & job lookups."""
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_webhook_tenant_received ON webhook_events(tenant_id, received_at);"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_retry_tx ON retry_attempts(tenant_id, integration_transaction_id);"
    )


MIGRATIONS: List[Tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (2, "add_webhook_and_retry_indexes", _migration_v2_retention_index),
]


def initialize_database(settings: Settings) -> None:
    schema_sql = settings.schema_path.read_text(encoding="utf-8")
    with db_session(settings.db_path) as conn:
        conn.executescript(schema_sql)
        applied = {
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        now = utc_now_iso()
        if 1 not in applied:
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (1, "initial_v1_schema", now),
            )
            applied.add(1)
        for version, name, fn in MIGRATIONS:
            if version not in applied:
                fn(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (version, name, now),
                )


def backup_database(source_db: Path, backup_path: Path) -> Path:
    """Perform a consistent online SQLite backup using sqlite3.Connection.backup."""
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    src = get_connection(source_db)
    dst = sqlite3.connect(str(backup_path))
    try:
        src.backup(dst)
        dst.commit()
    finally:
        dst.close()
        src.close()
    return backup_path


def restore_database(backup_path: Path, target_db: Path) -> Path:
    """Restore a SQLite database cleanly from a verified backup file."""
    if not backup_path.exists():
        raise FileNotFoundError(f"Backup file not found: {backup_path}")
    target_db.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(str(backup_path))
    dst = sqlite3.connect(str(target_db))
    try:
        src.backup(dst)
        dst.commit()
    finally:
        dst.close()
        src.close()
    return target_db
