"""Transaction ledger, append-only lifecycle timeline, next-action classifier, and submission."""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.alerts import evaluate_and_dispatch_alerts
from app.audit import record_audit_event
from app.auth import AuthContext, AuthError, require_permission
from app.crypto import CipherBox, redact_sensitive_dict
from app.db import utc_now_iso
from app.provider_adapter import DEFAULT_ADAPTER, UpstreamProviderAdapter


def compute_next_action(row: Dict[str, Any]) -> Tuple[str, str]:
    """Compute canonical next_action and support guidance from normalized state."""
    status = row.get("normalized_status", "")
    is_retryable = bool(row.get("is_retryable"))
    retry_count = int(row.get("retry_count") or 0)
    max_retries = int(row.get("max_retries") or 3)

    if status in ("accepted", "reconciled_accepted"):
        return ("no_action", "Invoice acknowledged by certified upstream integration. No operator action needed.")
    if status in ("unknown_timeout", "pending_reconciliation"):
        return (
            "reconcile",
            "Upstream outcome is ambiguous due to timeout/pending state. Blind resubmission is blocked; run provider reconciliation first.",
        )
    if status == "queued":
        return (
            "reconcile",
            "Queued for asynchronous VSCU/partner processing. Wait for callback or run reconciliation/poll.",
        )
    if status == "submitted":
        return (
            "reconcile",
            "Submitted to upstream partner awaiting acknowledgement. Poll or reconcile status if delayed.",
        )
    if status == "rejected":
        if is_retryable and retry_count < max_retries:
            return (
                "retry_eligible",
                f"Transient retryable failure ({row.get('provider_error_category') or 'transient'}). Eligible for safe idempotent retry.",
            )
        return (
            "contact_provider",
            f"Terminal or non-retryable rejection ({row.get('provider_error_code') or row.get('raw_provider_status')}). Fix customer/tax data or contact certified provider.",
        )
    if status == "dead_letter":
        return (
            "contact_provider",
            f"Retry limit ({max_retries}) exhausted and moved to dead-letter queue. Escalate to engineering or upstream provider.",
        )
    if status == "reconciled_rejected":
        return (
            "contact_provider",
            "Reconciliation confirmed upstream terminal rejection. Review validation error with customer/provider.",
        )
    return ("reconcile", "Verify status with upstream provider.")


def append_transaction_event(
    conn: sqlite3.Connection,
    *,
    tenant_id: int,
    integration_transaction_id: int,
    source_transaction_id: int,
    correlation_id: str,
    event_type: str,
    normalized_status: str,
    raw_provider_status: str,
    actor_type: str,
    actor_id: str,
    summary: str,
    details: Optional[Dict[str, Any]] = None,
    cipher: Optional[CipherBox] = None,
    occurred_at: Optional[str] = None,
) -> int:
    now = utc_now_iso()
    occ = occurred_at or now
    redacted = redact_sensitive_dict(details or {}, redact_pii=True)
    enc_details = ""
    if cipher is not None:
        enc_details = cipher.encrypt_json(redacted, aad=f"tenant:{tenant_id}:tx_event")
    else:
        enc_details = json.dumps(redacted, sort_keys=True)

    cur = conn.execute(
        """
        INSERT INTO transaction_events (
            tenant_id, integration_transaction_id, source_transaction_id,
            correlation_id, event_type, normalized_status, raw_provider_status,
            actor_type, actor_id, summary, redacted_details_enc, occurred_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            tenant_id,
            integration_transaction_id,
            source_transaction_id,
            correlation_id,
            event_type,
            normalized_status,
            raw_provider_status,
            actor_type,
            str(actor_id),
            summary,
            enc_details,
            occ,
            now,
        ),
    )
    return int(cur.lastrowid)


def search_transactions(
    conn: sqlite3.Connection,
    tenant_id: int,
    *,
    q: str = "",
    business_id: Optional[int] = None,
    branch_id: Optional[int] = None,
    device_id: Optional[int] = None,
    status: str = "",
    next_action_filter: str = "",
    date_from: str = "",
    date_to: str = "",
    limit: int = 100,
    offset: int = 0,
) -> Dict[str, Any]:
    clauses = ["it.tenant_id = ?"]
    params: List[Any] = [tenant_id]

    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append(
            "(st.source_invoice_id LIKE ? OR it.correlation_id LIKE ? OR it.provider_tx_id LIKE ? "
            "OR it.provider_receipt_no LIKE ? OR b.name LIKE ? OR d.serial_number LIKE ?)"
        )
        params.extend([like, like, like, like, like, like])
    if business_id:
        clauses.append("it.business_id = ?")
        params.append(business_id)
    if branch_id:
        clauses.append("it.branch_id = ?")
        params.append(branch_id)
    if device_id:
        clauses.append("it.device_id = ?")
        params.append(device_id)
    if status.strip():
        clauses.append("it.normalized_status = ?")
        params.append(status.strip())
    if date_from.strip():
        clauses.append("st.source_created_at >= ?")
        params.append(date_from.strip())
    if date_to.strip():
        d_to = date_to.strip()
        if len(d_to) == 10:
            d_to = d_to + "T23:59:59Z"
        clauses.append("st.source_created_at <= ?")
        params.append(d_to)

    sql = f"""
        SELECT it.id, it.tenant_id, it.source_transaction_id, it.business_id, it.branch_id, it.device_id,
               st.source_invoice_id, st.doc_type, st.currency, st.total_amount, st.tax_amount,
               st.customer_ref_masked, st.source_created_at,
               b.name AS business_name, b.kra_pin_masked,
               br.name AS branch_name, br.branch_code,
               d.name AS device_name, d.device_type, d.serial_number, d.mapping_status,
               it.provider_tx_id, it.provider_receipt_no, it.correlation_id,
               it.normalized_status, it.raw_provider_status,
               it.provider_error_code, it.provider_error_category, it.provider_message,
               it.is_retryable, it.last_event_seq, it.last_event_at,
               it.retry_count, it.max_retries, it.next_retry_at,
               it.requires_manual_approval, it.retry_approved_by, it.retry_approved_at,
               it.submitted_at, it.acknowledged_at, it.created_at, it.updated_at
        FROM integration_transactions it
        JOIN source_transactions st ON st.id = it.source_transaction_id
        JOIN businesses b ON b.id = it.business_id
        JOIN branches br ON br.id = it.branch_id
        JOIN devices d ON d.id = it.device_id
        WHERE {' AND '.join(clauses)}
        ORDER BY it.id DESC
    """
    rows = conn.execute(sql, params).fetchall()
    items: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        action, reason = compute_next_action(item)
        item["next_action"] = action
        item["next_action_reason"] = reason
        if next_action_filter and action != next_action_filter:
            continue
        items.append(item)

    total = len(items)
    sliced = items[offset : offset + limit]
    return {"items": sliced, "total": total}


def get_transaction_detail(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    cipher: CipherBox,
    tx_id: int,
    *,
    record_view_audit: bool = False,
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "transactions.read")
    row = conn.execute(
        """
        SELECT it.*, st.source_invoice_id, st.doc_type, st.currency, st.total_amount, st.tax_amount,
               st.customer_ref_masked, st.source_payload_redacted_enc, st.source_created_at,
               b.name AS business_name, b.kra_pin_masked, b.provider_business_id,
               br.name AS branch_name, br.branch_code, br.provider_branch_id,
               d.name AS device_name, d.device_type, d.serial_number, d.provider_device_id, d.mapping_status
        FROM integration_transactions it
        JOIN source_transactions st ON st.id = it.source_transaction_id
        JOIN businesses b ON b.id = it.business_id
        JOIN branches br ON br.id = it.branch_id
        JOIN devices d ON d.id = it.device_id
        WHERE it.id = ? AND it.tenant_id = ?
        """,
        (tx_id, ctx.tenant_id),
    ).fetchone()
    if not row:
        raise AuthError("not_found", "Transaction not found in this tenant workspace.", 404)

    tx = dict(row)
    enc_payload = tx.pop("source_payload_redacted_enc", "")
    if enc_payload:
        try:
            tx["source_payload_redacted"] = cipher.decrypt_json(
                enc_payload, aad=f"tenant:{ctx.tenant_id}:source_payload"
            )
        except Exception:
            tx["source_payload_redacted"] = {"note": "Redacted payload unavailable"}
    else:
        tx["source_payload_redacted"] = {}

    action, reason = compute_next_action(tx)
    tx["next_action"] = action
    tx["next_action_reason"] = reason

    event_rows = conn.execute(
        """
        SELECT id, correlation_id, event_type, normalized_status, raw_provider_status,
               actor_type, actor_id, summary, redacted_details_enc, occurred_at, created_at
        FROM transaction_events
        WHERE integration_transaction_id = ? AND tenant_id = ?
        ORDER BY id ASC
        """,
        (tx_id, ctx.tenant_id),
    ).fetchall()
    timeline = []
    for ev in event_rows:
        ev_dict = dict(ev)
        raw_det = ev_dict.pop("redacted_details_enc", "")
        if raw_det.startswith("enc:v1:"):
            try:
                ev_dict["details"] = cipher.decrypt_json(raw_det, aad=f"tenant:{ctx.tenant_id}:tx_event")
            except Exception:
                ev_dict["details"] = {}
        else:
            try:
                ev_dict["details"] = json.loads(raw_det or "{}")
            except Exception:
                ev_dict["details"] = {}
        timeline.append(ev_dict)

    retries = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, idempotency_key, attempt_number, triggered_by, approval_by,
                   status, provider_response_status, error_category, error_message,
                   backoff_seconds, scheduled_for, executed_at, created_at
            FROM retry_attempts
            WHERE integration_transaction_id = ? AND tenant_id = ?
            ORDER BY attempt_number ASC, id ASC
            """,
            (tx_id, ctx.tenant_id),
        ).fetchall()
    ]

    if record_view_audit:
        record_audit_event(
            conn,
            tenant_id=ctx.tenant_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.email,
            actor_role=ctx.role,
            action="transaction.timeline_viewed",
            resource_type="integration_transaction",
            resource_id=str(tx_id),
            correlation_id=tx["correlation_id"],
            details={"source_invoice_id": tx["source_invoice_id"]},
            ip_address=ip_address,
        )

    return {"transaction": tx, "timeline": timeline, "retry_attempts": retries}


def submit_simulated_invoice(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    cipher: CipherBox,
    payload: Dict[str, Any],
    *,
    adapter: UpstreamProviderAdapter = DEFAULT_ADAPTER,
    timeout_sec: float = 5.0,
    ip_address: str = "",
) -> Dict[str, Any]:
    """Create a source invoice and submit through the upstream certified integration adapter."""
    require_permission(ctx, "transactions.submit")
    device_id = int(payload.get("device_id", 0))
    dev = conn.execute(
        """
        SELECT d.*, br.branch_code, b.id AS biz_id
        FROM devices d
        JOIN branches br ON br.id = d.branch_id
        JOIN businesses b ON b.id = d.business_id
        WHERE d.id = ? AND d.tenant_id = ?
        """,
        (device_id, ctx.tenant_id),
    ).fetchone()
    if not dev:
        raise AuthError("not_found", "Device not found in this tenant workspace.", 404)

    source_invoice_id = str(payload.get("source_invoice_id") or f"INV-SIM-{uuid.uuid4().hex[:6].upper()}").strip()
    total_amount = float(payload.get("total_amount", 12500.0))
    tax_amount = round(total_amount * 0.16 / 1.16, 2)
    doc_type = str(payload.get("doc_type", "invoice")).strip()
    if doc_type not in ("invoice", "credit_note", "debit_note"):
        doc_type = "invoice"
    scenario = str(payload.get("scenario", "accepted")).strip()
    correlation_id = f"corr-{uuid.uuid4().hex[:12]}"
    now = utc_now_iso()

    redacted_payload = redact_sensitive_dict(
        {
            "source_invoice_id": source_invoice_id,
            "doc_type": doc_type,
            "currency": "KES",
            "total_amount": total_amount,
            "tax_amount": tax_amount,
            "buyer_pin": payload.get("buyer_pin", "A001234567Z"),
            "buyer_name": payload.get("buyer_name", "Sample Buyer"),
            "device_serial": dev["serial_number"],
        },
        redact_pii=True,
    )
    enc_src = cipher.encrypt_json(redacted_payload, aad=f"tenant:{ctx.tenant_id}:source_payload")

    cur_src = conn.execute(
        """
        INSERT INTO source_transactions (
            tenant_id, business_id, branch_id, device_id, source_invoice_id,
            doc_type, currency, total_amount, tax_amount, customer_ref_masked,
            source_payload_redacted_enc, source_created_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'KES', ?, ?, 'Customer-Redacted', ?, ?, ?)
        """,
        (
            ctx.tenant_id,
            dev["biz_id"],
            dev["branch_id"],
            dev["id"],
            source_invoice_id,
            doc_type,
            total_amount,
            tax_amount,
            enc_src,
            now,
            now,
        ),
    )
    source_tx_id = int(cur_src.lastrowid)

    cur_it = conn.execute(
        """
        INSERT INTO integration_transactions (
            tenant_id, source_transaction_id, business_id, branch_id, device_id,
            correlation_id, normalized_status, raw_provider_status, last_event_seq,
            last_event_at, submitted_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'submitted', 'DISPATCHING', 1, ?, ?, ?, ?)
        """,
        (ctx.tenant_id, source_tx_id, dev["biz_id"], dev["branch_id"], dev["id"], correlation_id, now, now, now, now),
    )
    it_id = int(cur_it.lastrowid)

    append_transaction_event(
        conn,
        tenant_id=ctx.tenant_id,
        integration_transaction_id=it_id,
        source_transaction_id=source_tx_id,
        correlation_id=correlation_id,
        event_type="source_received",
        normalized_status="submitted",
        raw_provider_status="DISPATCHING",
        actor_type="user",
        actor_id=ctx.email,
        summary=f"Source {doc_type} {source_invoice_id} queued for certified upstream submission.",
        details={"device_type": dev["device_type"], "branch_code": dev["branch_code"]},
        cipher=cipher,
    )

    res = adapter.submit_invoice(
        conn,
        ctx.tenant_id,
        cipher,
        source_invoice_id=source_invoice_id,
        device_type=dev["device_type"],
        total_amount=total_amount,
        correlation_id=correlation_id,
        scenario=scenario,
        timeout_sec=timeout_sec,
    )

    ack_at = now if res.outcome == "accepted" else None
    conn.execute(
        """
        UPDATE integration_transactions
        SET provider_tx_id = ?, provider_receipt_no = ?, normalized_status = ?,
            raw_provider_status = ?, provider_error_code = ?, provider_error_category = ?,
            provider_message = ?, is_retryable = ?, last_event_seq = 2,
            last_event_at = ?, acknowledged_at = ?, updated_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (
            res.provider_tx_id,
            res.provider_receipt_no,
            res.outcome,
            res.raw_provider_status,
            res.error_code,
            res.error_category,
            res.message,
            1 if res.is_retryable else 0,
            now,
            ack_at,
            now,
            it_id,
            ctx.tenant_id,
        ),
    )

    event_type = (
        "timeout_unknown"
        if res.outcome == "unknown_timeout"
        else ("accepted" if res.outcome == "accepted" else ("queued" if res.outcome == "queued" else "rejected"))
    )
    append_transaction_event(
        conn,
        tenant_id=ctx.tenant_id,
        integration_transaction_id=it_id,
        source_transaction_id=source_tx_id,
        correlation_id=correlation_id,
        event_type=event_type,
        normalized_status=res.outcome,
        raw_provider_status=res.raw_provider_status,
        actor_type="system",
        actor_id="upstream_adapter",
        summary=res.message,
        details={
            "provider_tx_id": res.provider_tx_id,
            "error_code": res.error_code,
            "error_category": res.error_category,
            "is_retryable": res.is_retryable,
        },
        cipher=cipher,
    )

    if res.outcome == "unknown_timeout":
        evaluate_and_dispatch_alerts(
            conn,
            tenant_id=ctx.tenant_id,
            event_trigger="unknown_timeout",
            source_invoice_id=source_invoice_id,
            correlation_id=correlation_id,
            error_category=res.error_category,
            branch_code=dev["branch_code"],
            device_serial=dev["serial_number"],
            extra_summary="Blind retry blocked until reconciled.",
        )
    elif res.outcome == "rejected":
        evaluate_and_dispatch_alerts(
            conn,
            tenant_id=ctx.tenant_id,
            event_trigger="repeated_rejection",
            source_invoice_id=source_invoice_id,
            correlation_id=correlation_id,
            error_category=res.error_category,
            branch_code=dev["branch_code"],
            device_serial=dev["serial_number"],
        )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="transaction.submitted",
        resource_type="integration_transaction",
        resource_id=str(it_id),
        correlation_id=correlation_id,
        details={"source_invoice_id": source_invoice_id, "scenario": scenario, "outcome": res.outcome},
        ip_address=ip_address,
    )

    return get_transaction_detail(conn, ctx, cipher, it_id)
