"""Reconciliation engine (source vs upstream provider), discrepancy resolution, and redacted CSV exports."""

from __future__ import annotations

import csv
import io
import sqlite3
from typing import Any, Dict, List, Optional

from app.alerts import evaluate_and_dispatch_alerts
from app.audit import record_audit_event
from app.auth import AuthContext, AuthError, require_permission
from app.crypto import CipherBox
from app.db import utc_now_iso
from app.ledger import append_transaction_event, get_transaction_detail
from app.provider_adapter import DEFAULT_ADAPTER, UpstreamProviderAdapter


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @) in CSV cells."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@"):
        return "'" + s
    return s


def reconcile_single_transaction(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    cipher: CipherBox,
    tx_id: int,
    *,
    adapter: UpstreamProviderAdapter = DEFAULT_ADAPTER,
    ip_address: str = "",
) -> Dict[str, Any]:
    """Query authoritative upstream provider status for an unknown_timeout/pending transaction."""
    require_permission(ctx, "reconcile.run")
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

    status_res = adapter.fetch_transaction_status(
        conn, ctx.tenant_id, tx["source_invoice_id"]
    )
    now = utc_now_iso()
    new_seq = int(tx["last_event_seq"] or 0) + 1

    if status_res.upstream_status == "accepted":
        new_norm = "reconciled_accepted"
        is_retryable = 0
        summary = (
            f"Reconciliation confirmed upstream ALREADY ACCEPTED invoice "
            f"(receipt {status_res.provider_receipt_no}). Resubmission prevented."
        )
    elif status_res.upstream_status in ("not_found", "rejected_retryable"):
        new_norm = "rejected"
        is_retryable = 1
        summary = (
            f"Reconciliation confirmed upstream did not finalize invoice ({status_res.raw_provider_status}). "
            "Safe idempotent retry is now unlocked."
        )
    elif status_res.upstream_status == "queued":
        new_norm = "queued"
        is_retryable = 0
        summary = "Reconciliation confirmed invoice is currently queued upstream."
    else:
        new_norm = "reconciled_rejected"
        is_retryable = 0
        summary = f"Reconciliation confirmed terminal upstream rejection ({status_res.raw_provider_status})."

    conn.execute(
        """
        UPDATE integration_transactions
        SET normalized_status = ?, raw_provider_status = ?,
            provider_tx_id = CASE WHEN ? != '' THEN ? ELSE provider_tx_id END,
            provider_receipt_no = CASE WHEN ? != '' THEN ? ELSE provider_receipt_no END,
            provider_error_code = ?, provider_error_category = ?, provider_message = ?,
            is_retryable = ?, last_event_seq = ?, last_event_at = ?,
            acknowledged_at = CASE WHEN ? = 'reconciled_accepted' THEN ? ELSE acknowledged_at END,
            updated_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (
            new_norm,
            status_res.raw_provider_status,
            status_res.provider_tx_id,
            status_res.provider_tx_id,
            status_res.provider_receipt_no,
            status_res.provider_receipt_no,
            status_res.error_code,
            status_res.error_category,
            summary,
            is_retryable,
            new_seq,
            now,
            new_norm,
            now,
            now,
            tx_id,
            ctx.tenant_id,
        ),
    )

    append_transaction_event(
        conn,
        tenant_id=ctx.tenant_id,
        integration_transaction_id=tx_id,
        source_transaction_id=int(tx["source_transaction_id"]),
        correlation_id=tx["correlation_id"],
        event_type="reconciliation_checked",
        normalized_status=new_norm,
        raw_provider_status=status_res.raw_provider_status,
        actor_type="user",
        actor_id=ctx.email,
        summary=summary,
        details={
            "upstream_status": status_res.upstream_status,
            "provider_tx_id": status_res.provider_tx_id,
            "provider_receipt_no": status_res.provider_receipt_no,
            "is_retryable": bool(is_retryable),
        },
        cipher=cipher,
    )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="transaction.reconciled",
        resource_type="integration_transaction",
        resource_id=str(tx_id),
        correlation_id=tx["correlation_id"],
        details={
            "source_invoice_id": tx["source_invoice_id"],
            "upstream_status": status_res.upstream_status,
            "new_normalized_status": new_norm,
        },
        ip_address=ip_address,
    )
    return get_transaction_detail(conn, ctx, cipher, tx_id)


def run_reconciliation(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    *,
    date_from: str = "",
    date_to: str = "",
    run_type: str = "manual",
    adapter: UpstreamProviderAdapter = DEFAULT_ADAPTER,
    ip_address: str = "",
) -> Dict[str, Any]:
    """Compare source_transactions vs integration_transactions vs upstream provider settlement records."""
    require_permission(ctx, "reconcile.run")
    now = utc_now_iso()

    cur_run = conn.execute(
        """
        INSERT INTO reconciliation_runs (
            tenant_id, triggered_by, run_type, date_from, date_to, status, started_at
        ) VALUES (?, ?, ?, ?, ?, 'running', ?)
        """,
        (ctx.tenant_id, ctx.user_id, run_type, date_from, date_to, now),
    )
    run_id = int(cur_run.lastrowid)

    clauses = ["st.tenant_id = ?"]
    params: List[Any] = [ctx.tenant_id]
    if date_from.strip():
        clauses.append("st.source_created_at >= ?")
        params.append(date_from.strip())
    if date_to.strip():
        d_to = date_to.strip()
        if len(d_to) == 10:
            d_to = d_to + "T23:59:59Z"
        clauses.append("st.source_created_at <= ?")
        params.append(d_to)

    source_rows = conn.execute(
        f"""
        SELECT st.id AS source_transaction_id, st.source_invoice_id, st.total_amount, st.source_created_at,
               it.id AS integration_transaction_id, it.provider_tx_id, it.normalized_status,
               it.raw_provider_status
        FROM source_transactions st
        LEFT JOIN integration_transactions it
          ON it.source_transaction_id = st.id AND it.tenant_id = st.tenant_id
        WHERE {' AND '.join(clauses)}
        ORDER BY st.id ASC
        """,
        params,
    ).fetchall()

    provider_records = adapter.list_settlement_records(conn, ctx.tenant_id)
    provider_by_inv = {r["source_invoice_id"]: r for r in provider_records}
    seen_provider_invoices = set()

    matched_cnt = 0
    missing_cnt = 0
    unmatched_cnt = 0
    conflicting_cnt = 0

    for src in source_rows:
        inv_id = src["source_invoice_id"]
        it_id = src["integration_transaction_id"]
        local_norm = src["normalized_status"] or "no_integration_record"
        prv = provider_by_inv.get(inv_id)
        if prv:
            seen_provider_invoices.add(inv_id)

        if not prv or prv["upstream_status"] == "not_found" or it_id is None:
            match_status = "missing"
            prv_status = prv["raw_provider_status"] if prv else "NOT_FOUND_UPSTREAM"
            reason = (
                "Source invoice exists locally without an integration submission record."
                if it_id is None
                else "No confirmed transaction outcome recorded on upstream certified provider."
            )
            missing_cnt += 1
        else:
            prv_up = prv["upstream_status"]
            prv_amt = float(prv["total_amount"])
            src_amt = float(src["total_amount"])
            amt_mismatch = prv_amt > 0 and abs(prv_amt - src_amt) > 0.01

            local_is_acc = local_norm in ("accepted", "reconciled_accepted")
            local_is_rej = local_norm in ("rejected", "reconciled_rejected", "dead_letter")
            prv_is_acc = prv_up == "accepted"
            prv_is_rej = prv_up in ("rejected_retryable", "rejected_terminal")

            if amt_mismatch:
                match_status = "conflicting"
                reason = f"Amount mismatch: source={src_amt:.2f} vs provider={prv_amt:.2f}"
                conflicting_cnt += 1
            elif (local_is_acc and prv_is_acc) or (local_is_rej and prv_is_rej) or (local_norm == "queued" and prv_up == "queued"):
                match_status = "matched"
                reason = ""
                matched_cnt += 1
            else:
                match_status = "conflicting"
                reason = f"Status conflict: local='{local_norm}' vs upstream='{prv_up}' ({prv['raw_provider_status']})"
                conflicting_cnt += 1
            prv_status = prv["raw_provider_status"]

        res_status = "resolved_accepted" if match_status == "matched" and local_norm in ("accepted", "reconciled_accepted") else ("open" if match_status != "matched" else "dismissed")
        conn.execute(
            """
            INSERT INTO reconciliation_items (
                tenant_id, reconciliation_run_id, source_transaction_id, integration_transaction_id,
                source_invoice_id, provider_tx_id, match_status, source_status, provider_status,
                discrepancy_reason, resolution_status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ctx.tenant_id,
                run_id,
                src["source_transaction_id"],
                it_id,
                inv_id,
                (prv["provider_tx_id"] if prv else "") or (src["provider_tx_id"] or ""),
                match_status,
                local_norm,
                prv_status,
                reason,
                res_status,
                now,
            ),
        )

    # Check unmatched provider records (exist on upstream provider but missing in source_transactions)
    # Only evaluate unmatched against full tenant scope when no date filter excludes older source rows
    for inv_id, prv in provider_by_inv.items():
        if inv_id in seen_provider_invoices:
            continue
        exists_src = conn.execute(
            "SELECT id FROM source_transactions WHERE tenant_id = ? AND source_invoice_id = ?",
            (ctx.tenant_id, inv_id),
        ).fetchone()
        if exists_src:
            continue
        unmatched_cnt += 1
        conn.execute(
            """
            INSERT INTO reconciliation_items (
                tenant_id, reconciliation_run_id, source_transaction_id, integration_transaction_id,
                source_invoice_id, provider_tx_id, match_status, source_status, provider_status,
                discrepancy_reason, resolution_status, created_at
            ) VALUES (?, ?, NULL, NULL, ?, ?, 'unmatched', 'missing_in_source', ?, ?, 'open', ?)
            """,
            (
                ctx.tenant_id,
                run_id,
                inv_id,
                prv["provider_tx_id"],
                prv["raw_provider_status"],
                "Upstream provider settlement record has no matching source transaction in vendor ledger.",
                now,
            ),
        )

    completed_at = utc_now_iso()
    conn.execute(
        """
        UPDATE reconciliation_runs
        SET status = 'completed', total_source = ?, total_provider = ?,
            matched_count = ?, missing_count = ?, unmatched_count = ?, conflicting_count = ?,
            completed_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (
            len(source_rows),
            len(provider_records),
            matched_cnt,
            missing_cnt,
            unmatched_cnt,
            conflicting_cnt,
            completed_at,
            run_id,
            ctx.tenant_id,
        ),
    )

    if conflicting_cnt > 0 or missing_cnt > 0 or unmatched_cnt > 0:
        evaluate_and_dispatch_alerts(
            conn,
            tenant_id=ctx.tenant_id,
            event_trigger="reconciliation_conflict",
            extra_summary=(
                f"Reconciliation run #{run_id}: missing={missing_cnt}, "
                f"unmatched={unmatched_cnt}, conflicting={conflicting_cnt}."
            ),
        )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="reconciliation.completed",
        resource_type="reconciliation_run",
        resource_id=str(run_id),
        details={
            "matched": matched_cnt,
            "missing": missing_cnt,
            "unmatched": unmatched_cnt,
            "conflicting": conflicting_cnt,
        },
        ip_address=ip_address,
    )
    return get_reconciliation_run(conn, ctx.tenant_id, run_id)


def list_reconciliation_runs(conn: sqlite3.Connection, tenant_id: int) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT r.*, u.email AS triggered_by_email
        FROM reconciliation_runs r
        LEFT JOIN users u ON u.id = r.triggered_by
        WHERE r.tenant_id = ?
        ORDER BY r.id DESC
        """,
        (tenant_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_reconciliation_run(
    conn: sqlite3.Connection,
    tenant_id: int,
    run_id: int,
    *,
    match_status: str = "",
) -> Dict[str, Any]:
    run_row = conn.execute(
        """
        SELECT r.*, u.email AS triggered_by_email
        FROM reconciliation_runs r
        LEFT JOIN users u ON u.id = r.triggered_by
        WHERE r.id = ? AND r.tenant_id = ?
        """,
        (run_id, tenant_id),
    ).fetchone()
    if not run_row:
        raise AuthError("not_found", "Reconciliation run not found in this tenant workspace.", 404)

    clauses = ["ri.reconciliation_run_id = ?", "ri.tenant_id = ?"]
    params: List[Any] = [run_id, tenant_id]
    if match_status.strip():
        clauses.append("ri.match_status = ?")
        params.append(match_status.strip())

    items = [
        dict(r)
        for r in conn.execute(
            f"""
            SELECT ri.*, it.correlation_id, it.provider_receipt_no,
                   st.currency, st.total_amount, b.name AS business_name, br.branch_code, d.serial_number
            FROM reconciliation_items ri
            LEFT JOIN integration_transactions it ON it.id = ri.integration_transaction_id
            LEFT JOIN source_transactions st ON st.id = ri.source_transaction_id
            LEFT JOIN businesses b ON b.id = st.business_id
            LEFT JOIN branches br ON br.id = st.branch_id
            LEFT JOIN devices d ON d.id = st.device_id
            WHERE {' AND '.join(clauses)}
            ORDER BY CASE ri.match_status
                WHEN 'conflicting' THEN 1
                WHEN 'missing' THEN 2
                WHEN 'unmatched' THEN 3
                ELSE 4
            END, ri.id ASC
            """,
            params,
        ).fetchall()
    ]
    return {"run": dict(run_row), "items": items}


def resolve_reconciliation_item(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    run_id: int,
    item_id: int,
    *,
    resolution_status: str,
    note: str = "",
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "reconcile.resolve")
    if resolution_status not in ("resolved_accepted", "resolved_rejected", "dismissed"):
        raise ValueError("Invalid resolution_status")

    item = conn.execute(
        """
        SELECT * FROM reconciliation_items
        WHERE id = ? AND reconciliation_run_id = ? AND tenant_id = ?
        """,
        (item_id, run_id, ctx.tenant_id),
    ).fetchone()
    if not item:
        raise AuthError("not_found", "Reconciliation item not found in this tenant workspace.", 404)

    now = utc_now_iso()
    conn.execute(
        """
        UPDATE reconciliation_items
        SET resolution_status = ?, resolved_by = ?, resolved_at = ?, resolution_note = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (resolution_status, ctx.user_id, now, note.strip(), item_id, ctx.tenant_id),
    )

    if item["integration_transaction_id"] and resolution_status in ("resolved_accepted", "resolved_rejected"):
        new_norm = "reconciled_accepted" if resolution_status == "resolved_accepted" else "reconciled_rejected"
        it = conn.execute(
            "SELECT * FROM integration_transactions WHERE id = ? AND tenant_id = ?",
            (item["integration_transaction_id"], ctx.tenant_id),
        ).fetchone()
        if it:
            conn.execute(
                """
                UPDATE integration_transactions
                SET normalized_status = ?, is_retryable = 0, last_event_seq = last_event_seq + 1,
                    last_event_at = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (new_norm, now, now, it["id"], ctx.tenant_id),
            )
            append_transaction_event(
                conn,
                tenant_id=ctx.tenant_id,
                integration_transaction_id=int(it["id"]),
                source_transaction_id=int(it["source_transaction_id"]),
                correlation_id=it["correlation_id"],
                event_type="reconciliation_checked",
                normalized_status=new_norm,
                raw_provider_status=item["provider_status"],
                actor_type="user",
                actor_id=ctx.email,
                summary=f"Reconciliation discrepancy manually resolved as {new_norm}. {note.strip()}".strip(),
            )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="reconciliation.item_resolved",
        resource_type="reconciliation_item",
        resource_id=str(item_id),
        details={"run_id": run_id, "resolution_status": resolution_status, "note": note.strip()},
        ip_address=ip_address,
    )
    updated = conn.execute("SELECT * FROM reconciliation_items WHERE id = ?", (item_id,)).fetchone()
    return dict(updated)


def export_reconciliation_csv(
    conn: sqlite3.Connection, ctx: AuthContext, run_id: int, ip_address: str = ""
) -> str:
    """Export redacted, tenant-authorized reconciliation CSV (strictly omitting taxpayer PII and secrets)."""
    require_permission(ctx, "export.csv")
    data = get_reconciliation_run(conn, ctx.tenant_id, run_id)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "reconciliation_run_id",
            "source_invoice_id",
            "business_name",
            "branch_code",
            "device_serial",
            "match_status",
            "source_status",
            "provider_status",
            "provider_tx_id",
            "provider_receipt_no",
            "currency",
            "total_amount",
            "discrepancy_reason",
            "resolution_status",
            "correlation_id",
            "redaction_notice",
        ]
    )
    for item in data["items"]:
        writer.writerow(
            [
                run_id,
                _csv_safe(item.get("source_invoice_id")),
                _csv_safe(item.get("business_name") or "External/Unmapped"),
                _csv_safe(item.get("branch_code") or ""),
                _csv_safe(item.get("serial_number") or ""),
                _csv_safe(item.get("match_status")),
                _csv_safe(item.get("source_status")),
                _csv_safe(item.get("provider_status")),
                _csv_safe(item.get("provider_tx_id")),
                _csv_safe(item.get("provider_receipt_no")),
                _csv_safe(item.get("currency") or "KES"),
                f"{float(item.get('total_amount') or 0.0):.2f}",
                _csv_safe(item.get("discrepancy_reason")),
                _csv_safe(item.get("resolution_status")),
                _csv_safe(item.get("correlation_id")),
                "PII_AND_SECRETS_REDACTED",
            ]
        )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="export.reconciliation_csv",
        resource_type="reconciliation_run",
        resource_id=str(run_id),
        details={"row_count": len(data["items"])},
        ip_address=ip_address,
    )
    return buf.getvalue()


def export_transactions_csv(
    conn: sqlite3.Connection, ctx: AuthContext, *, status: str = "", q: str = "", ip_address: str = ""
) -> str:
    """Export redacted, tenant-authorized transaction ledger CSV."""
    require_permission(ctx, "export.csv")
    from app.ledger import search_transactions

    res = search_transactions(conn, ctx.tenant_id, q=q, status=status, limit=2000, offset=0)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "source_invoice_id",
            "correlation_id",
            "business_name",
            "kra_pin_masked",
            "branch_code",
            "device_serial",
            "device_type",
            "normalized_status",
            "raw_provider_status",
            "next_action",
            "provider_tx_id",
            "provider_receipt_no",
            "currency",
            "total_amount",
            "retry_count",
            "source_created_at",
            "redaction_notice",
        ]
    )
    for item in res["items"]:
        writer.writerow(
            [
                _csv_safe(item.get("source_invoice_id")),
                _csv_safe(item.get("correlation_id")),
                _csv_safe(item.get("business_name")),
                _csv_safe(item.get("kra_pin_masked")),
                _csv_safe(item.get("branch_code")),
                _csv_safe(item.get("serial_number")),
                _csv_safe(item.get("device_type")),
                _csv_safe(item.get("normalized_status")),
                _csv_safe(item.get("raw_provider_status")),
                _csv_safe(item.get("next_action")),
                _csv_safe(item.get("provider_tx_id")),
                _csv_safe(item.get("provider_receipt_no")),
                _csv_safe(item.get("currency")),
                f"{float(item.get('total_amount') or 0.0):.2f}",
                int(item.get("retry_count") or 0),
                _csv_safe(item.get("source_created_at")),
                "PII_AND_SECRETS_REDACTED",
            ]
        )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="export.transactions_csv",
        resource_type="transaction_ledger",
        resource_id=ctx.tenant_slug,
        details={"row_count": len(res["items"]), "status_filter": status},
        ip_address=ip_address,
    )
    return buf.getvalue()
