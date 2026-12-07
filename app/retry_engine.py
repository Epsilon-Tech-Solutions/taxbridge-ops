"""Exception queue and safe idempotent retry engine with backoff and dead-letter queue."""

from __future__ import annotations

import random
import sqlite3
import uuid
from datetime import timedelta
from typing import Any, Callable, Dict, List, Optional

from app.alerts import evaluate_and_dispatch_alerts
from app.audit import record_audit_event
from app.auth import AuthContext, AuthError, require_permission
from app.config import Settings
from app.crypto import CipherBox
from app.db import iso_from_dt, parse_iso, utc_now, utc_now_iso
from app.ledger import append_transaction_event, compute_next_action, get_transaction_detail
from app.provider_adapter import DEFAULT_ADAPTER, UpstreamProviderAdapter


class RetryBlockedError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 409, retry_after: int = 0):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.retry_after = retry_after


def compute_backoff_seconds(
    attempt_number: int,
    *,
    base_delay: int = 30,
    max_delay: int = 900,
    retry_after: int = 0,
    jitter_fn: Optional[Callable[[int, int], int]] = None,
) -> int:
    """Compute exponential backoff with jitter, honoring upstream retry-after."""
    exp = min(max_delay, base_delay * (2 ** max(0, attempt_number - 1)))
    max_jitter = max(1, base_delay // 2)
    jitter = jitter_fn(0, max_jitter) if jitter_fn else random.randint(0, max_jitter)
    return max(retry_after, min(max_delay, exp + jitter))


def get_exception_queue(conn: sqlite3.Connection, tenant_id: int) -> Dict[str, Any]:
    rows = conn.execute(
        """
        SELECT it.*, st.source_invoice_id, st.currency, st.total_amount, st.source_created_at,
               b.name AS business_name, br.name AS branch_name, br.branch_code,
               d.name AS device_name, d.device_type, d.serial_number
        FROM integration_transactions it
        JOIN source_transactions st ON st.id = it.source_transaction_id
        JOIN businesses b ON b.id = it.business_id
        JOIN branches br ON br.id = it.branch_id
        JOIN devices d ON d.id = it.device_id
        WHERE it.tenant_id = ?
          AND it.normalized_status NOT IN ('accepted', 'reconciled_accepted')
        ORDER BY it.updated_at DESC, it.id DESC
        """,
        (tenant_id,),
    ).fetchall()

    ambiguous_timeouts: List[Dict[str, Any]] = []
    retry_eligible: List[Dict[str, Any]] = []
    dead_letter: List[Dict[str, Any]] = []
    terminal_rejections: List[Dict[str, Any]] = []
    pending_async: List[Dict[str, Any]] = []

    for r in rows:
        item = dict(r)
        action, reason = compute_next_action(item)
        item["next_action"] = action
        item["next_action_reason"] = reason
        st = item["normalized_status"]
        if st in ("unknown_timeout", "pending_reconciliation"):
            ambiguous_timeouts.append(item)
        elif st == "dead_letter":
            dead_letter.append(item)
        elif action == "retry_eligible":
            retry_eligible.append(item)
        elif st in ("rejected", "reconciled_rejected"):
            terminal_rejections.append(item)
        else:
            pending_async.append(item)

    attempts = [
        dict(a)
        for a in conn.execute(
            """
            SELECT ra.*, st.source_invoice_id, it.correlation_id
            FROM retry_attempts ra
            JOIN integration_transactions it ON it.id = ra.integration_transaction_id
            JOIN source_transactions st ON st.id = it.source_transaction_id
            WHERE ra.tenant_id = ?
            ORDER BY ra.id DESC
            LIMIT 50
            """,
            (tenant_id,),
        ).fetchall()
    ]

    return {
        "ambiguous_timeouts": ambiguous_timeouts,
        "retry_eligible": retry_eligible,
        "dead_letter": dead_letter,
        "terminal_rejections": terminal_rejections,
        "pending_async": pending_async,
        "retry_attempts": attempts,
    }


def approve_retry(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    cipher: CipherBox,
    tx_id: int,
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "retry.approve")
    tx = conn.execute(
        """
        SELECT it.*, st.source_invoice_id
        FROM integration_transactions it
        JOIN source_transactions st ON st.id = it.source_transaction_id
        WHERE it.id = ? AND it.tenant_id = ?
        """,
        (tx_id, ctx.tenant_id),
    ).fetchone()
    if not tx:
        raise AuthError("not_found", "Transaction not found in this tenant workspace.", 404)

    tx_dict = dict(tx)
    if tx_dict["normalized_status"] in ("unknown_timeout", "pending_reconciliation"):
        raise RetryBlockedError(
            "ambiguous_outcome_requires_reconciliation",
            "Cannot approve retry for an ambiguous timeout. Reconcile with the upstream provider first.",
            status_code=409,
        )
    action, reason = compute_next_action(tx_dict)
    if action != "retry_eligible":
        raise RetryBlockedError("not_retry_eligible", reason, status_code=409)

    now = utc_now_iso()
    conn.execute(
        """
        UPDATE integration_transactions
        SET retry_approved_by = ?, retry_approved_at = ?, updated_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (ctx.user_id, now, now, tx_id, ctx.tenant_id),
    )
    append_transaction_event(
        conn,
        tenant_id=ctx.tenant_id,
        integration_transaction_id=tx_id,
        source_transaction_id=int(tx["source_transaction_id"]),
        correlation_id=tx["correlation_id"],
        event_type="retry_approved",
        normalized_status=tx["normalized_status"],
        raw_provider_status=tx["raw_provider_status"],
        actor_type="user",
        actor_id=ctx.email,
        summary=f"Operator {ctx.email} approved safe idempotent retry.",
        details={"retry_count": tx["retry_count"], "max_retries": tx["max_retries"]},
        cipher=cipher,
    )
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="retry.approved",
        resource_type="integration_transaction",
        resource_id=str(tx_id),
        correlation_id=tx["correlation_id"],
        details={"source_invoice_id": tx["source_invoice_id"]},
        ip_address=ip_address,
    )
    return get_transaction_detail(conn, ctx, cipher, tx_id)


def execute_safe_retry(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    settings: Settings,
    cipher: CipherBox,
    tx_id: int,
    *,
    idempotency_key: str = "",
    confirm_approval: bool = False,
    scenario: str = "accepted",
    respect_backoff: bool = True,
    adapter: UpstreamProviderAdapter = DEFAULT_ADAPTER,
    ip_address: str = "",
    jitter_fn: Optional[Callable[[int, int], int]] = None,
) -> Dict[str, Any]:
    """Execute a policy-checked, idempotent retry. Strictly blocks ambiguous timeouts."""
    require_permission(ctx, "retry.execute")
    tx = conn.execute(
        """
        SELECT it.*, st.source_invoice_id, br.branch_code, d.serial_number
        FROM integration_transactions it
        JOIN source_transactions st ON st.id = it.source_transaction_id
        JOIN branches br ON br.id = it.branch_id
        JOIN devices d ON d.id = it.device_id
        WHERE it.id = ? AND it.tenant_id = ?
        """,
        (tx_id, ctx.tenant_id),
    ).fetchone()
    if not tx:
        raise AuthError("not_found", "Transaction not found in this tenant workspace.", 404)

    idem_key = idempotency_key.strip() or f"idem-{tx['source_invoice_id']}-att-{int(tx['retry_count']) + 1}-{uuid.uuid4().hex[:6]}"

    # 1. Idempotency check BEFORE executing anything — never create duplicate internal attempts!
    existing_attempt = conn.execute(
        """
        SELECT * FROM retry_attempts
        WHERE tenant_id = ? AND idempotency_key = ?
        """,
        (ctx.tenant_id, idem_key),
    ).fetchone()
    if existing_attempt:
        detail = get_transaction_detail(conn, ctx, cipher, tx_id)
        detail["idempotent_replay"] = True
        detail["retry_attempt"] = dict(existing_attempt)
        return detail

    tx_dict = dict(tx)
    now_dt = utc_now()
    now_iso = iso_from_dt(now_dt)

    # 2. Strict safety gate: ambiguous timeouts CANNOT be blindly retried!
    if tx_dict["normalized_status"] in ("unknown_timeout", "pending_reconciliation"):
        record_audit_event(
            conn,
            tenant_id=ctx.tenant_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.email,
            actor_role=ctx.role,
            action="retry.blocked_ambiguous_timeout",
            resource_type="integration_transaction",
            resource_id=str(tx_id),
            correlation_id=tx["correlation_id"],
            details={"source_invoice_id": tx["source_invoice_id"], "status": tx_dict["normalized_status"]},
            ip_address=ip_address,
        )
        raise RetryBlockedError(
            "ambiguous_outcome_requires_reconciliation",
            "Unsafe retry blocked: transaction is in 'unknown_timeout' state. Reconcile with the upstream provider before retrying.",
            status_code=409,
        )

    # 3. Retry policy eligibility check
    if tx_dict["normalized_status"] == "dead_letter" or int(tx_dict["retry_count"]) >= int(tx_dict["max_retries"]):
        raise RetryBlockedError(
            "retry_limit_exhausted",
            f"Retry limit ({tx_dict['max_retries']}) exhausted; transaction is in dead-letter state.",
            status_code=409,
        )

    action, reason = compute_next_action(tx_dict)
    if action != "retry_eligible":
        raise RetryBlockedError("not_retry_eligible", reason, status_code=409)

    # 4. Manual approval gate
    approved_by = tx_dict["retry_approved_by"]
    if tx_dict["requires_manual_approval"] and not approved_by:
        if confirm_approval:
            require_permission(ctx, "retry.approve")
            approved_by = ctx.user_id
            conn.execute(
                "UPDATE integration_transactions SET retry_approved_by = ?, retry_approved_at = ? WHERE id = ?",
                (ctx.user_id, now_iso, tx_id),
            )
            append_transaction_event(
                conn,
                tenant_id=ctx.tenant_id,
                integration_transaction_id=tx_id,
                source_transaction_id=int(tx["source_transaction_id"]),
                correlation_id=tx["correlation_id"],
                event_type="retry_approved",
                normalized_status=tx["normalized_status"],
                raw_provider_status=tx["raw_provider_status"],
                actor_type="user",
                actor_id=ctx.email,
                summary=f"Manual retry approval confirmed by {ctx.email}.",
                cipher=cipher,
            )
        else:
            raise RetryBlockedError(
                "manual_approval_required",
                "Manual operator approval is required before executing retry.",
                status_code=409,
            )

    # 5. Backoff / cooldown enforcement
    if respect_backoff and tx_dict["next_retry_at"]:
        next_dt = parse_iso(tx_dict["next_retry_at"])
        if next_dt > now_dt:
            wait_sec = max(1, int((next_dt - now_dt).total_seconds()))
            raise RetryBlockedError(
                "backoff_active",
                f"Exponential backoff cooldown active. Retry allowed in {wait_sec}s (at {tx_dict['next_retry_at']}).",
                status_code=429,
                retry_after=wait_sec,
            )

    attempt_num = int(tx_dict["retry_count"]) + 1

    # 6. Execute via upstream certified adapter
    res = adapter.retry_invoice(
        conn,
        ctx.tenant_id,
        cipher,
        source_invoice_id=tx["source_invoice_id"],
        idempotency_key=idem_key,
        correlation_id=tx["correlation_id"],
        scenario=scenario,
        timeout_sec=settings.external_request_timeout_seconds,
    )

    new_seq = int(tx_dict["last_event_seq"] or 0) + 1
    if res.outcome == "accepted":
        attempt_status = "succeeded"
        new_norm_status = "accepted"
        backoff_sec = 0
        next_retry_iso = None
        conn.execute(
            """
            UPDATE integration_transactions
            SET normalized_status = 'accepted', raw_provider_status = ?,
                provider_tx_id = ?, provider_receipt_no = ?,
                provider_error_code = '', provider_error_category = '',
                provider_message = ?, is_retryable = 0,
                retry_count = ?, next_retry_at = NULL,
                last_event_seq = ?, last_event_at = ?,
                acknowledged_at = ?, updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (
                res.raw_provider_status,
                res.provider_tx_id,
                res.provider_receipt_no,
                res.message,
                attempt_num,
                new_seq,
                now_iso,
                now_iso,
                now_iso,
                tx_id,
                ctx.tenant_id,
            ),
        )
    elif res.outcome == "unknown_timeout":
        attempt_status = "blocked_ambiguous"
        new_norm_status = "unknown_timeout"
        backoff_sec = 0
        next_retry_iso = None
        conn.execute(
            """
            UPDATE integration_transactions
            SET normalized_status = 'unknown_timeout', raw_provider_status = ?,
                provider_error_code = ?, provider_error_category = 'ambiguous_timeout',
                provider_message = ?, is_retryable = 0,
                retry_count = ?, retry_approved_by = NULL, retry_approved_at = NULL,
                last_event_seq = ?, last_event_at = ?, updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (
                res.raw_provider_status,
                res.error_code,
                res.message,
                attempt_num,
                new_seq,
                now_iso,
                now_iso,
                tx_id,
                ctx.tenant_id,
            ),
        )
        evaluate_and_dispatch_alerts(
            conn,
            tenant_id=ctx.tenant_id,
            event_trigger="unknown_timeout",
            source_invoice_id=tx["source_invoice_id"],
            correlation_id=tx["correlation_id"],
            error_category="ambiguous_timeout",
            branch_code=tx["branch_code"],
            device_serial=tx["serial_number"],
        )
    elif not res.is_retryable or attempt_num >= int(tx_dict["max_retries"]):
        # Move to dead-letter queue when retries exhausted or failure becomes terminal
        is_exhausted = res.is_retryable and attempt_num >= int(tx_dict["max_retries"])
        new_norm_status = "dead_letter" if is_exhausted else "rejected"
        attempt_status = "dead_lettered" if is_exhausted else "failed_terminal"
        backoff_sec = 0
        next_retry_iso = None
        conn.execute(
            """
            UPDATE integration_transactions
            SET normalized_status = ?, raw_provider_status = ?,
                provider_error_code = ?, provider_error_category = ?,
                provider_message = ?, is_retryable = 0,
                retry_count = ?, next_retry_at = NULL,
                retry_approved_by = NULL, retry_approved_at = NULL,
                last_event_seq = ?, last_event_at = ?, updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (
                new_norm_status,
                res.raw_provider_status,
                res.error_code,
                res.error_category,
                res.message,
                attempt_num,
                new_seq,
                now_iso,
                now_iso,
                tx_id,
                ctx.tenant_id,
            ),
        )
        if is_exhausted:
            conn.execute(
                """
                INSERT INTO background_jobs (
                    tenant_id, job_type, status, reference_id, payload_json,
                    attempts, max_attempts, run_after, last_error, created_at, completed_at
                ) VALUES (?, 'retry_execute', 'dead_letter', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ctx.tenant_id,
                    str(tx_id),
                    f'{{"source_invoice_id": "{tx["source_invoice_id"]}"}}',
                    attempt_num,
                    int(tx_dict["max_retries"]),
                    now_iso,
                    res.message,
                    now_iso,
                    now_iso,
                ),
            )
            evaluate_and_dispatch_alerts(
                conn,
                tenant_id=ctx.tenant_id,
                event_trigger="dead_letter",
                source_invoice_id=tx["source_invoice_id"],
                correlation_id=tx["correlation_id"],
                error_category=res.error_category,
                branch_code=tx["branch_code"],
                device_serial=tx["serial_number"],
                extra_summary=f"Moved to dead-letter queue after {attempt_num} attempts.",
            )
    else:
        # Retryable failure with remaining retry budget -> schedule exponential backoff
        attempt_status = "failed_retryable"
        new_norm_status = "rejected"
        backoff_sec = compute_backoff_seconds(
            attempt_num,
            base_delay=settings.base_backoff_seconds,
            max_delay=settings.max_backoff_seconds,
            retry_after=res.retry_after_seconds,
            jitter_fn=jitter_fn,
        )
        next_retry_iso = iso_from_dt(now_dt + timedelta(seconds=backoff_sec))
        conn.execute(
            """
            UPDATE integration_transactions
            SET normalized_status = 'rejected', raw_provider_status = ?,
                provider_error_code = ?, provider_error_category = ?,
                provider_message = ?, is_retryable = 1,
                retry_count = ?, next_retry_at = ?,
                retry_approved_by = NULL, retry_approved_at = NULL,
                last_event_seq = ?, last_event_at = ?, updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (
                res.raw_provider_status,
                res.error_code,
                res.error_category,
                res.message,
                attempt_num,
                next_retry_iso,
                new_seq,
                now_iso,
                now_iso,
                tx_id,
                ctx.tenant_id,
            ),
        )

    cur_att = conn.execute(
        """
        INSERT INTO retry_attempts (
            tenant_id, integration_transaction_id, idempotency_key, attempt_number,
            triggered_by, approval_by, status, provider_response_status,
            error_category, error_message, backoff_seconds, scheduled_for, executed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ctx.tenant_id,
            tx_id,
            idem_key,
            attempt_num,
            ctx.user_id,
            approved_by,
            attempt_status,
            res.raw_provider_status,
            res.error_category,
            res.message,
            backoff_sec,
            next_retry_iso,
            now_iso,
            now_iso,
        ),
    )

    append_transaction_event(
        conn,
        tenant_id=ctx.tenant_id,
        integration_transaction_id=tx_id,
        source_transaction_id=int(tx["source_transaction_id"]),
        correlation_id=tx["correlation_id"],
        event_type="dead_lettered" if attempt_status == "dead_lettered" else "retry_executed",
        normalized_status=new_norm_status,
        raw_provider_status=res.raw_provider_status,
        actor_type="user",
        actor_id=ctx.email,
        summary=f"Idempotent retry #{attempt_num} ({idem_key}) -> {attempt_status}: {res.message}",
        details={
            "idempotency_key": idem_key,
            "attempt_number": attempt_num,
            "attempt_status": attempt_status,
            "backoff_seconds": backoff_sec,
            "next_retry_at": next_retry_iso,
        },
        cipher=cipher,
    )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="retry.executed",
        resource_type="integration_transaction",
        resource_id=str(tx_id),
        correlation_id=tx["correlation_id"],
        details={
            "source_invoice_id": tx["source_invoice_id"],
            "idempotency_key": idem_key,
            "attempt_number": attempt_num,
            "attempt_status": attempt_status,
        },
        ip_address=ip_address,
    )

    detail = get_transaction_detail(conn, ctx, cipher, tx_id)
    detail["idempotent_replay"] = False
    attempt_row = conn.execute("SELECT * FROM retry_attempts WHERE id = ?", (cur_att.lastrowid,)).fetchone()
    detail["retry_attempt"] = dict(attempt_row)
    return detail
