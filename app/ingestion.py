"""Signed webhook intake, replay/dedup protection, out-of-order handling, and controlled polling."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.alerts import evaluate_and_dispatch_alerts
from app.audit import record_audit_event
from app.auth import AuthContext, AuthError, require_permission
from app.config import Settings
from app.crypto import (
    CipherBox,
    compute_webhook_signature,
    redact_sensitive_dict,
    sha256_hex,
    verify_webhook_signature,
)
from app.db import utc_now_iso
from app.ledger import append_transaction_event
from app.provider_adapter import DEFAULT_ADAPTER, UpstreamProviderAdapter, map_provider_error


def normalize_provider_status(raw_status: str, business_outcome: str = "") -> Tuple[str, str, bool]:
    """Map business-level provider status to (normalized_status, error_category, is_retryable).

    Never infers success from HTTP transport 200 alone.
    """
    code = (business_outcome or raw_status or "").strip().upper()
    if code in ("ACCEPTED", "ETIMS_000_ACCEPTED", "KRA_ACK_OK", "ACK_SUCCESS"):
        return ("accepted", "", False)
    if code in ("QUEUED", "VSCU_BATCH_QUEUED"):
        return ("queued", "", False)
    if code in ("SUBMITTED", "PENDING_ASYNC", "PROCESSING"):
        return ("submitted", "", False)
    if "TIMEOUT" in code or "CONN_RESET" in code or code == "UNKNOWN_TIMEOUT":
        return ("unknown_timeout", "ambiguous_timeout", False)
    cat, retryable = map_provider_error(raw_status, code)
    return ("rejected", cat, retryable)


def receive_signed_webhook(
    conn: sqlite3.Connection,
    *,
    settings: Settings,
    cipher: CipherBox,
    tenant_slug: str,
    raw_body: bytes,
    headers: Dict[str, str],
    ip_address: str = "",
    now_epoch: Optional[int] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Verify webhook signature + replay window + uniqueness, archive encrypted payload, enqueue job."""
    tenant = conn.execute(
        "SELECT id, slug, status FROM tenants WHERE slug = ?", (tenant_slug.strip(),)
    ).fetchone()
    if not tenant:
        return (404, {"error": "tenant_not_found", "message": "Unknown tenant webhook endpoint."})

    tenant_id = int(tenant["id"])
    if tenant["status"] == "suspended":
        return (403, {"error": "tenant_suspended", "message": "Workspace is suspended."})

    pc = conn.execute(
        "SELECT webhook_secret_enc FROM provider_connections WHERE tenant_id = ?", (tenant_id,)
    ).fetchone()
    if not pc or not pc["webhook_secret_enc"]:
        return (400, {"error": "provider_not_configured", "message": "Webhook secret not configured."})

    webhook_secret = cipher.decrypt_text(pc["webhook_secret_enc"], aad=f"tenant:{tenant_id}:webhook_secret")

    norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}
    ts_raw = norm_headers.get("x-provider-timestamp", "").strip()
    sig_raw = norm_headers.get("x-provider-signature", "").strip()
    hdr_event_id = norm_headers.get("x-provider-event-id", "").strip()
    redacted_headers = redact_sensitive_dict(norm_headers, redact_pii=False)

    try:
        payload_obj = json.loads(raw_body.decode("utf-8"))
        if not isinstance(payload_obj, dict):
            raise ValueError("JSON object required")
    except Exception:
        return (400, {"error": "invalid_json", "message": "Malformed JSON webhook body."})

    provider_event_id = str(hdr_event_id or payload_obj.get("event_id") or "").strip()
    if not provider_event_id:
        return (400, {"error": "missing_event_id", "message": "provider_event_id / event_id is required."})

    try:
        event_ts = int(ts_raw)
    except ValueError:
        event_ts = 0

    event_seq = int(payload_obj.get("event_seq") or event_ts or 0)
    correlation_id = str(payload_obj.get("correlation_id") or "")
    now_iso = utc_now_iso()
    current_epoch = int(now_epoch if now_epoch is not None else time.time())
    redacted_payload = redact_sensitive_dict(payload_obj, redact_pii=True)
    summary_text = json.dumps(
        {
            "event_id": provider_event_id,
            "source_invoice_id": redacted_payload.get("source_invoice_id", ""),
            "raw_provider_status": redacted_payload.get("raw_provider_status", ""),
            "event_seq": event_seq,
        },
        sort_keys=True,
    )
    enc_payload = cipher.encrypt_json(redacted_payload, aad=f"tenant:{tenant_id}:webhook_payload")
    sig_hash = sha256_hex(sig_raw) if sig_raw else ""

    # 1. Replay / Stale timestamp check
    if (
        event_ts <= 0
        or (current_epoch - event_ts) > settings.max_webhook_age_seconds
        or (event_ts - current_epoch) > settings.max_webhook_future_skew_seconds
    ):
        conn.execute(
            """
            INSERT INTO webhook_events (
                tenant_id, provider_event_id, event_timestamp, event_seq, signature_hash,
                signature_valid, replay_rejected, processing_state, raw_headers_redacted,
                payload_enc, payload_redacted_summary, correlation_id, received_at, processed_at
            ) VALUES (?, ?, ?, ?, ?, 0, 1, 'rejected_stale', ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                provider_event_id,
                event_ts,
                event_seq,
                sig_hash,
                json.dumps(redacted_headers),
                enc_payload,
                summary_text,
                correlation_id,
                now_iso,
                now_iso,
            ),
        )
        record_audit_event(
            conn,
            tenant_id=tenant_id,
            action="webhook.rejected_stale",
            resource_type="webhook_event",
            resource_id=provider_event_id,
            correlation_id=correlation_id,
            details={"event_timestamp": event_ts, "current_epoch": current_epoch},
            ip_address=ip_address,
        )
        return (
            401,
            {
                "error": "stale_timestamp",
                "replay_rejected": True,
                "message": "Webhook timestamp is expired or outside replay tolerance window.",
            },
        )

    # 2. HMAC signature verification
    if not verify_webhook_signature(webhook_secret, event_ts, raw_body, sig_raw):
        conn.execute(
            """
            INSERT INTO webhook_events (
                tenant_id, provider_event_id, event_timestamp, event_seq, signature_hash,
                signature_valid, replay_rejected, processing_state, raw_headers_redacted,
                payload_enc, payload_redacted_summary, correlation_id, received_at, processed_at
            ) VALUES (?, ?, ?, ?, ?, 0, 0, 'rejected_signature', ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                provider_event_id,
                event_ts,
                event_seq,
                sig_hash,
                json.dumps(redacted_headers),
                enc_payload,
                summary_text,
                correlation_id,
                now_iso,
                now_iso,
            ),
        )
        record_audit_event(
            conn,
            tenant_id=tenant_id,
            action="webhook.rejected_signature",
            resource_type="webhook_event",
            resource_id=provider_event_id,
            correlation_id=correlation_id,
            details={"reason": "hmac_mismatch"},
            ip_address=ip_address,
        )
        return (
            401,
            {
                "error": "invalid_signature",
                "message": "Webhook HMAC signature verification failed.",
            },
        )

    # 3. Exact captured signature replay check
    prior_sig = conn.execute(
        """
        SELECT id FROM webhook_events
        WHERE tenant_id = ? AND signature_hash = ? AND signature_valid = 1
        LIMIT 1
        """,
        (tenant_id, sig_hash),
    ).fetchone()
    if prior_sig:
        conn.execute(
            """
            INSERT INTO webhook_events (
                tenant_id, provider_event_id, event_timestamp, event_seq, signature_hash,
                signature_valid, replay_rejected, processing_state, raw_headers_redacted,
                payload_enc, payload_redacted_summary, correlation_id, received_at, processed_at
            ) VALUES (?, ?, ?, ?, ?, 1, 1, 'duplicate_ignored', ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                provider_event_id,
                event_ts,
                event_seq,
                sig_hash,
                json.dumps(redacted_headers),
                enc_payload,
                summary_text,
                correlation_id,
                now_iso,
                now_iso,
            ),
        )
        record_audit_event(
            conn,
            tenant_id=tenant_id,
            action="webhook.replayed_signature_blocked",
            resource_type="webhook_event",
            resource_id=provider_event_id,
            correlation_id=correlation_id,
            details={"prior_webhook_id": prior_sig["id"]},
            ip_address=ip_address,
        )
        return (
            409,
            {
                "error": "replayed_signature",
                "replay_rejected": True,
                "deduplicated": True,
                "message": "Replayed webhook signature detected and rejected.",
            },
        )

    # 4. Unique provider_event_id idempotent deduplication
    existing_evt = conn.execute(
        """
        SELECT id, processing_state FROM webhook_events
        WHERE tenant_id = ? AND provider_event_id = ? AND signature_valid = 1 AND replay_rejected = 0
        LIMIT 1
        """,
        (tenant_id, provider_event_id),
    ).fetchone()
    if existing_evt:
        conn.execute(
            """
            INSERT INTO webhook_events (
                tenant_id, provider_event_id, event_timestamp, event_seq, signature_hash,
                signature_valid, replay_rejected, processing_state, raw_headers_redacted,
                payload_enc, payload_redacted_summary, correlation_id, received_at, processed_at
            ) VALUES (?, ?, ?, ?, ?, 1, 0, 'duplicate_ignored', ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                provider_event_id,
                event_ts,
                event_seq,
                sig_hash,
                json.dumps(redacted_headers),
                enc_payload,
                summary_text,
                correlation_id,
                now_iso,
                now_iso,
            ),
        )
        return (
            200,
            {
                "accepted": True,
                "deduplicated": True,
                "processing_state": "duplicate_ignored",
                "provider_event_id": provider_event_id,
            },
        )

    # 5. Persist verified event durably and enqueue background processing job
    try:
        cur_w = conn.execute(
            """
            INSERT INTO webhook_events (
                tenant_id, provider_event_id, event_timestamp, event_seq, signature_hash,
                signature_valid, replay_rejected, processing_state, raw_headers_redacted,
                payload_enc, payload_redacted_summary, correlation_id, received_at
            ) VALUES (?, ?, ?, ?, ?, 1, 0, 'received', ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                provider_event_id,
                event_ts,
                event_seq,
                sig_hash,
                json.dumps(redacted_headers),
                enc_payload,
                summary_text,
                correlation_id,
                now_iso,
            ),
        )
    except sqlite3.IntegrityError:
        return (
            200,
            {
                "accepted": True,
                "deduplicated": True,
                "processing_state": "duplicate_ignored",
                "provider_event_id": provider_event_id,
            },
        )

    webhook_id = int(cur_w.lastrowid)
    cur_job = conn.execute(
        """
        INSERT INTO background_jobs (
            tenant_id, job_type, status, reference_id, payload_json,
            attempts, max_attempts, run_after, created_at
        ) VALUES (?, 'webhook_process', 'queued', ?, ?, 0, 3, ?, ?)
        """,
        (tenant_id, str(webhook_id), json.dumps({"webhook_event_id": webhook_id}), now_iso, now_iso),
    )

    return (
        202,
        {
            "accepted": True,
            "deduplicated": False,
            "webhook_event_id": webhook_id,
            "provider_event_id": provider_event_id,
            "processing_state": "received",
            "job_id": int(cur_job.lastrowid),
        },
    )


def process_webhook_event(
    conn: sqlite3.Connection, cipher: CipherBox, webhook_event_id: int
) -> Dict[str, Any]:
    """Process a verified stored webhook event idempotently with out-of-order protection."""
    we = conn.execute("SELECT * FROM webhook_events WHERE id = ?", (webhook_event_id,)).fetchone()
    if not we:
        return {"status": "not_found"}
    if we["processing_state"] != "received":
        return {"status": we["processing_state"], "skipped": True}

    tenant_id = int(we["tenant_id"])
    payload = cipher.decrypt_json(we["payload_enc"], aad=f"tenant:{tenant_id}:webhook_payload")
    source_invoice_id = str(payload.get("source_invoice_id", "")).strip()
    raw_status = str(payload.get("raw_provider_status") or payload.get("status") or "").strip()
    business_outcome = str(payload.get("business_outcome") or raw_status).strip()
    provider_tx_id = str(payload.get("provider_tx_id") or "").strip()
    provider_receipt_no = str(payload.get("provider_receipt_no") or "").strip()
    error_code = str(payload.get("error_code") or "").strip()
    message = str(payload.get("message") or "").strip()
    incoming_seq = int(payload.get("event_seq") or we["event_seq"] or we["event_timestamp"] or 0)

    norm_status, err_category, is_retryable = normalize_provider_status(raw_status, business_outcome)
    now = utc_now_iso()

    tx = conn.execute(
        """
        SELECT it.*, st.total_amount, br.branch_code, d.serial_number
        FROM integration_transactions it
        JOIN source_transactions st ON st.id = it.source_transaction_id
        JOIN branches br ON br.id = it.branch_id
        JOIN devices d ON d.id = it.device_id
        WHERE it.tenant_id = ? AND st.source_invoice_id = ?
        """,
        (tenant_id, source_invoice_id),
    ).fetchone()

    if not tx:
        conn.execute(
            "UPDATE webhook_events SET processing_state = 'processed', processed_at = ? WHERE id = ?",
            (now, webhook_event_id),
        )
        return {"status": "processed", "matched_transaction": False}

    it_id = int(tx["id"])
    current_seq = int(tx["last_event_seq"] or 0)

    # Out-of-order event detection: preserve newer state and append immutable trace
    if incoming_seq < current_seq:
        conn.execute(
            "UPDATE webhook_events SET processing_state = 'out_of_order_ignored', processed_at = ? WHERE id = ?",
            (now, webhook_event_id),
        )
        append_transaction_event(
            conn,
            tenant_id=tenant_id,
            integration_transaction_id=it_id,
            source_transaction_id=int(tx["source_transaction_id"]),
            correlation_id=tx["correlation_id"],
            event_type="out_of_order_ignored",
            normalized_status=tx["normalized_status"],
            raw_provider_status=raw_status,
            actor_type="provider_webhook",
            actor_id=we["provider_event_id"],
            summary=(
                f"Ignored out-of-order webhook '{we['provider_event_id']}' (seq {incoming_seq} < current seq {current_seq}); "
                f"preserved status '{tx['normalized_status']}'."
            ),
            details={"incoming_seq": incoming_seq, "current_seq": current_seq, "incoming_status": norm_status},
            cipher=cipher,
        )
        return {"status": "out_of_order_ignored", "preserved_status": tx["normalized_status"]}

    ack_at = now if norm_status == "accepted" else tx["acknowledged_at"]
    conn.execute(
        """
        UPDATE integration_transactions
        SET normalized_status = ?, raw_provider_status = ?,
            provider_tx_id = CASE WHEN ? != '' THEN ? ELSE provider_tx_id END,
            provider_receipt_no = CASE WHEN ? != '' THEN ? ELSE provider_receipt_no END,
            provider_error_code = ?, provider_error_category = ?, provider_message = ?,
            is_retryable = ?, last_event_seq = ?, last_event_at = ?,
            acknowledged_at = ?, updated_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (
            norm_status,
            raw_status,
            provider_tx_id,
            provider_tx_id,
            provider_receipt_no,
            provider_receipt_no,
            error_code,
            err_category,
            message,
            1 if is_retryable else 0,
            incoming_seq,
            now,
            ack_at,
            now,
            it_id,
            tenant_id,
        ),
    )

    # Keep simulated upstream ledger consistent with processed webhook outcome
    up_status = (
        "accepted"
        if norm_status == "accepted"
        else ("queued" if norm_status in ("queued", "submitted") else ("not_found" if norm_status == "unknown_timeout" else ("rejected_retryable" if is_retryable else "rejected_terminal")))
    )
    conn.execute(
        """
        INSERT INTO simulated_upstream_records (
            tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
            upstream_status, raw_provider_status, error_code, error_category,
            message, total_amount, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(tenant_id, source_invoice_id) DO UPDATE SET
            provider_tx_id = CASE WHEN excluded.provider_tx_id != '' THEN excluded.provider_tx_id ELSE provider_tx_id END,
            provider_receipt_no = CASE WHEN excluded.provider_receipt_no != '' THEN excluded.provider_receipt_no ELSE provider_receipt_no END,
            upstream_status = excluded.upstream_status,
            raw_provider_status = excluded.raw_provider_status,
            error_code = excluded.error_code,
            error_category = excluded.error_category,
            message = excluded.message,
            updated_at = excluded.updated_at
        """,
        (
            tenant_id,
            source_invoice_id,
            provider_tx_id or tx["provider_tx_id"] or f"PRV-{uuid.uuid4().hex[:8].upper()}",
            provider_receipt_no or tx["provider_receipt_no"],
            up_status,
            raw_status,
            error_code,
            err_category,
            message,
            float(tx["total_amount"]),
            now,
        ),
    )

    append_transaction_event(
        conn,
        tenant_id=tenant_id,
        integration_transaction_id=it_id,
        source_transaction_id=int(tx["source_transaction_id"]),
        correlation_id=tx["correlation_id"],
        event_type="webhook_received",
        normalized_status=norm_status,
        raw_provider_status=raw_status,
        actor_type="provider_webhook",
        actor_id=we["provider_event_id"],
        summary=message or f"Webhook event {we['provider_event_id']} updated status to {norm_status}.",
        details={
            "provider_event_id": we["provider_event_id"],
            "event_seq": incoming_seq,
            "error_code": error_code,
            "is_retryable": is_retryable,
        },
        cipher=cipher,
    )

    if norm_status == "unknown_timeout":
        evaluate_and_dispatch_alerts(
            conn,
            tenant_id=tenant_id,
            event_trigger="unknown_timeout",
            source_invoice_id=source_invoice_id,
            correlation_id=tx["correlation_id"],
            error_category=err_category,
            branch_code=tx["branch_code"],
            device_serial=tx["serial_number"],
        )
    elif norm_status == "rejected":
        evaluate_and_dispatch_alerts(
            conn,
            tenant_id=tenant_id,
            event_trigger="repeated_rejection",
            source_invoice_id=source_invoice_id,
            correlation_id=tx["correlation_id"],
            error_category=err_category,
            branch_code=tx["branch_code"],
            device_serial=tx["serial_number"],
        )

    conn.execute(
        "UPDATE webhook_events SET processing_state = 'processed', processed_at = ? WHERE id = ?",
        (now, webhook_event_id),
    )
    return {"status": "processed", "normalized_status": norm_status}


def run_controlled_poll(
    conn: sqlite3.Connection,
    *,
    tenant_id: int,
    cipher: CipherBox,
    adapter: UpstreamProviderAdapter = DEFAULT_ADAPTER,
    actor_email: str = "system",
) -> Dict[str, Any]:
    updates = adapter.poll_status_updates(conn, tenant_id)
    now = utc_now_iso()
    applied = 0
    for upd in updates:
        it_id = int(upd["integration_transaction_id"])
        tx = conn.execute(
            "SELECT * FROM integration_transactions WHERE id = ? AND tenant_id = ?",
            (it_id, tenant_id),
        ).fetchone()
        if not tx:
            continue
        norm_status, err_cat, retryable = normalize_provider_status(upd["raw_provider_status"], upd["error_code"])
        new_seq = int(tx["last_event_seq"] or 0) + 1
        conn.execute(
            """
            UPDATE integration_transactions
            SET normalized_status = ?, raw_provider_status = ?, provider_tx_id = ?,
                provider_receipt_no = ?, provider_error_code = ?, provider_error_category = ?,
                provider_message = ?, is_retryable = ?, last_event_seq = ?,
                last_event_at = ?, acknowledged_at = CASE WHEN ? = 'accepted' THEN ? ELSE acknowledged_at END,
                updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (
                norm_status,
                upd["raw_provider_status"],
                upd["provider_tx_id"],
                upd["provider_receipt_no"],
                upd["error_code"],
                err_cat,
                upd["message"],
                1 if retryable else 0,
                new_seq,
                now,
                norm_status,
                now,
                now,
                it_id,
                tenant_id,
            ),
        )
        append_transaction_event(
            conn,
            tenant_id=tenant_id,
            integration_transaction_id=it_id,
            source_transaction_id=int(tx["source_transaction_id"]),
            correlation_id=tx["correlation_id"],
            event_type="polled_status",
            normalized_status=norm_status,
            raw_provider_status=upd["raw_provider_status"],
            actor_type="provider_poll",
            actor_id=actor_email,
            summary=f"Controlled polling updated status to {norm_status} ({upd['raw_provider_status']}).",
            details={"provider_tx_id": upd["provider_tx_id"], "error_code": upd["error_code"]},
            cipher=cipher,
        )
        applied += 1

    conn.execute(
        "UPDATE provider_connections SET last_polled_at = ?, updated_at = ? WHERE tenant_id = ?",
        (now, now, tenant_id),
    )
    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_email=actor_email,
        actor_role="system" if actor_email == "system" else "operator",
        action="provider.poll_completed",
        resource_type="provider_connection",
        resource_id=str(tenant_id),
        details={"updates_applied": applied},
    )
    return {"polled_at": now, "updates_applied": applied}


def list_webhook_events(conn: sqlite3.Connection, tenant_id: int, limit: int = 50) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, tenant_id, provider_event_id, event_timestamp, event_seq,
               signature_valid, replay_rejected, processing_state,
               payload_redacted_summary, correlation_id, received_at, processed_at
        FROM webhook_events
        WHERE tenant_id = ?
        ORDER BY id DESC
        LIMIT ?
        """,
        (tenant_id, limit),
    ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        try:
            item["summary"] = json.loads(item["payload_redacted_summary"] or "{}")
        except Exception:
            item["summary"] = {}
        out.append(item)
    return out


def simulate_webhook_from_ui(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    settings: Settings,
    cipher: CipherBox,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    """Server-side simulator helper so operators can test signed webhooks without exposing secrets to browser."""
    require_permission(ctx, "simulator.run")
    scenario = str(payload.get("scenario", "accepted")).strip()
    source_invoice_id = str(payload.get("source_invoice_id", "")).strip()
    if not source_invoice_id:
        raise ValueError("source_invoice_id is required")

    tx = conn.execute(
        """
        SELECT it.correlation_id, it.last_event_seq, st.source_invoice_id
        FROM integration_transactions it
        JOIN source_transactions st ON st.id = it.source_transaction_id
        WHERE it.tenant_id = ? AND st.source_invoice_id = ?
        """,
        (ctx.tenant_id, source_invoice_id),
    ).fetchone()
    if not tx:
        raise LookupError(f"Transaction '{source_invoice_id}' not found in your workspace.")

    pc = conn.execute(
        "SELECT webhook_secret_enc FROM provider_connections WHERE tenant_id = ?", (ctx.tenant_id,)
    ).fetchone()
    if not pc:
        raise ValueError("Provider connection not configured.")
    secret = cipher.decrypt_text(pc["webhook_secret_enc"], aad=f"tenant:{ctx.tenant_id}:webhook_secret")

    now_epoch = int(time.time())
    current_seq = int(tx["last_event_seq"] or 0)

    # Determine event_id, timestamp, sequence, and body based on scenario
    event_id = f"evt_sim_{uuid.uuid4().hex[:10]}"
    ts_to_sign = now_epoch
    seq_to_send = current_seq + 1
    body_dict: Dict[str, Any] = {
        "event_id": event_id,
        "source_invoice_id": source_invoice_id,
        "correlation_id": tx["correlation_id"],
        "event_seq": seq_to_send,
        "buyer_pin": "A009998887Z",  # Intentionally passed to demonstrate PII redaction on storage!
    }

    if scenario == "accepted":
        body_dict.update(
            {
                "raw_provider_status": "ETIMS_000_ACCEPTED",
                "business_outcome": "ETIMS_000_ACCEPTED",
                "provider_tx_id": f"PRV-{uuid.uuid4().hex[:8].upper()}",
                "provider_receipt_no": f"KRA-{uuid.uuid4().hex[:8].upper()}",
                "message": "Simulated callback: KRA eTIMS accepted invoice.",
            }
        )
    elif scenario == "rejected_retryable":
        body_dict.update(
            {
                "raw_provider_status": "ETIMS_ERR_RATE_LIMIT_429",
                "business_outcome": "ETIMS_ERR_RATE_LIMIT_429",
                "error_code": "ETIMS_ERR_RATE_LIMIT_429",
                "message": "Simulated callback: Partner rate limit 429; safe for idempotent retry.",
            }
        )
    elif scenario == "rejected_terminal":
        body_dict.update(
            {
                "raw_provider_status": "ETIMS_ERR_INVALID_TAX_CODE",
                "business_outcome": "ETIMS_ERR_INVALID_TAX_CODE",
                "error_code": "ETIMS_ERR_INVALID_TAX_CODE",
                "message": "Simulated callback: Terminal tax classification rejection.",
            }
        )
    elif scenario == "timeout":
        body_dict.update(
            {
                "raw_provider_status": "HTTP_504_GATEWAY_TIMEOUT",
                "business_outcome": "HTTP_504_GATEWAY_TIMEOUT",
                "error_code": "HTTP_504_GATEWAY_TIMEOUT",
                "message": "Simulated callback: Upstream timeout reported; outcome ambiguous.",
            }
        )
    elif scenario == "duplicate":
        last_valid = conn.execute(
            """
            SELECT provider_event_id FROM webhook_events
            WHERE tenant_id = ? AND signature_valid = 1 AND replay_rejected = 0
            ORDER BY id DESC LIMIT 1
            """,
            (ctx.tenant_id,),
        ).fetchone()
        if not last_valid:
            raise ValueError("No prior verified webhook event found to duplicate. Run an Accepted or Rejected callback first.")
        event_id = last_valid["provider_event_id"]
        body_dict["event_id"] = event_id
        body_dict.update(
            {
                "raw_provider_status": "ETIMS_000_ACCEPTED",
                "business_outcome": "ETIMS_000_ACCEPTED",
                "message": "Duplicate provider redelivery of existing event ID.",
            }
        )
    elif scenario == "out_of_order":
        seq_to_send = max(0, current_seq - 1)
        body_dict["event_seq"] = seq_to_send
        body_dict.update(
            {
                "raw_provider_status": "PENDING_ASYNC",
                "business_outcome": "PENDING_ASYNC",
                "message": "Delayed earlier callback arriving out-of-order.",
            }
        )
    elif scenario == "stale_timestamp":
        ts_to_sign = now_epoch - (settings.max_webhook_age_seconds + 120)
        body_dict.update(
            {
                "raw_provider_status": "ETIMS_000_ACCEPTED",
                "business_outcome": "ETIMS_000_ACCEPTED",
                "message": "Stale replay test outside allowed window.",
            }
        )
    elif scenario == "invalid_signature":
        body_dict.update(
            {
                "raw_provider_status": "ETIMS_000_ACCEPTED",
                "business_outcome": "ETIMS_000_ACCEPTED",
                "message": "Tampered/untrusted webhook signature test.",
            }
        )
    else:
        raise ValueError(f"Unsupported simulator scenario: {scenario}")

    raw_bytes = json.dumps(body_dict, separators=(",", ":")).encode("utf-8")
    sig = (
        "v1=0000000000000000000000000000000000000000000000000000000000000000"
        if scenario == "invalid_signature"
        else compute_webhook_signature(secret, ts_to_sign, raw_bytes)
    )

    http_status, intake_res = receive_signed_webhook(
        conn,
        settings=settings,
        cipher=cipher,
        tenant_slug=ctx.tenant_slug,
        raw_body=raw_bytes,
        headers={
            "X-Provider-Timestamp": str(ts_to_sign),
            "X-Provider-Signature": sig,
            "X-Provider-Event-Id": event_id,
        },
        ip_address=ip_address,
        now_epoch=now_epoch,
    )

    proc_res: Optional[Dict[str, Any]] = None
    if http_status == 202 and intake_res.get("webhook_event_id"):
        proc_res = process_webhook_event(conn, cipher, int(intake_res["webhook_event_id"]))
        conn.execute(
            "UPDATE background_jobs SET status = 'completed', completed_at = ? WHERE id = ?",
            (utc_now_iso(), intake_res.get("job_id")),
        )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="simulator.webhook_dispatched",
        resource_type="webhook_event",
        resource_id=event_id,
        correlation_id=tx["correlation_id"],
        details={"scenario": scenario, "http_status": http_status, "intake_result": intake_res},
        ip_address=ip_address,
    )
    return {
        "http_status": http_status,
        "intake": intake_res,
        "processing": proc_res,
        "scenario": scenario,
        "provider_event_id": event_id,
    }
