"""Alert rule evaluation and sanitized notification outbox (zero taxpayer PII / invoice payloads)."""

from __future__ import annotations

import re
import sqlite3
from datetime import timedelta
from typing import Any, Dict, List, Optional

from app.audit import record_audit_event
from app.auth import AuthContext, require_permission
from app.crypto import redact_log_text
from app.db import iso_from_dt, utc_now, utc_now_iso

VALID_TRIGGERS = (
    "unknown_timeout",
    "dead_letter",
    "provider_outage",
    "repeated_rejection",
    "reconciliation_conflict",
)

# Scrub any accidental KRA PIN or email/phone pattern inside operational alert bodies
_PIN_RE = re.compile(r"\b[PA]\d{9}[A-Z]\b", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?:\+?254|0)7\d{8}\b")


def sanitize_alert_body(text: str) -> str:
    cleaned = redact_log_text(text)
    cleaned = _PIN_RE.sub("[REDACTED_PIN]", cleaned)
    cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    return cleaned


def list_alert_rules(conn: sqlite3.Connection, tenant_id: int) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, tenant_id, rule_name, event_trigger, threshold_count, window_minutes,
               channel, destination_email, is_enabled, created_at, updated_at
        FROM notification_preferences
        WHERE tenant_id = ?
        ORDER BY id ASC
        """,
        (tenant_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def create_alert_rule(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "alerts.manage")
    rule_name = str(payload.get("rule_name", "")).strip()
    trigger = str(payload.get("event_trigger", "")).strip()
    dest = str(payload.get("destination_email", "")).strip()
    threshold = max(1, int(payload.get("threshold_count", 1)))
    window = max(1, int(payload.get("window_minutes", 15)))
    if not rule_name or trigger not in VALID_TRIGGERS or "@" not in dest:
        raise ValueError(f"Valid rule_name, destination_email, and trigger in {VALID_TRIGGERS} required.")

    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO notification_preferences (
            tenant_id, rule_name, event_trigger, threshold_count, window_minutes,
            channel, destination_email, is_enabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'email', ?, 1, ?, ?)
        """,
        (ctx.tenant_id, rule_name, trigger, threshold, window, dest, now, now),
    )
    rule_id = int(cur.lastrowid)
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="alert.rule_created",
        resource_type="notification_preference",
        resource_id=str(rule_id),
        details={"rule_name": rule_name, "event_trigger": trigger, "threshold_count": threshold},
        ip_address=ip_address,
    )
    row = conn.execute("SELECT * FROM notification_preferences WHERE id = ?", (rule_id,)).fetchone()
    return dict(row)


def update_alert_rule(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    rule_id: int,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "alerts.manage")
    row = conn.execute(
        "SELECT * FROM notification_preferences WHERE id = ? AND tenant_id = ?",
        (rule_id, ctx.tenant_id),
    ).fetchone()
    if not row:
        raise LookupError("Alert rule not found")

    is_enabled = 1 if payload.get("is_enabled", bool(row["is_enabled"])) else 0
    threshold = max(1, int(payload.get("threshold_count", row["threshold_count"])))
    window = max(1, int(payload.get("window_minutes", row["window_minutes"])))
    dest = str(payload.get("destination_email") or row["destination_email"]).strip()
    now = utc_now_iso()

    conn.execute(
        """
        UPDATE notification_preferences
        SET is_enabled = ?, threshold_count = ?, window_minutes = ?, destination_email = ?, updated_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (is_enabled, threshold, window, dest, now, rule_id, ctx.tenant_id),
    )
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="alert.rule_updated",
        resource_type="notification_preference",
        resource_id=str(rule_id),
        details={"is_enabled": bool(is_enabled), "threshold_count": threshold},
        ip_address=ip_address,
    )
    updated = conn.execute("SELECT * FROM notification_preferences WHERE id = ?", (rule_id,)).fetchone()
    return dict(updated)


def list_outbox_notifications(
    conn: sqlite3.Connection, tenant_id: int, limit: int = 50
) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT o.id, o.tenant_id, o.rule_id, np.rule_name, o.recipient_email,
               o.subject, o.body_sanitized, o.severity, o.correlation_id,
               o.status, o.created_at, o.sent_at
        FROM notification_outbox o
        LEFT JOIN notification_preferences np ON np.id = o.rule_id
        WHERE o.tenant_id = ?
        ORDER BY o.id DESC
        LIMIT ?
        """,
        (tenant_id, limit),
    ).fetchall()
    return [dict(r) for r in rows]


def evaluate_and_dispatch_alerts(
    conn: sqlite3.Connection,
    *,
    tenant_id: int,
    event_trigger: str,
    source_invoice_id: str = "",
    correlation_id: str = "",
    error_category: str = "",
    branch_code: str = "",
    device_serial: str = "",
    extra_summary: str = "",
) -> List[int]:
    """Evaluate active rules for the tenant and enqueue sanitized outbox alerts."""
    if event_trigger not in VALID_TRIGGERS:
        return []

    tenant_row = conn.execute("SELECT name, slug FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
    tenant_name = tenant_row["name"] if tenant_row else f"Tenant-{tenant_id}"

    rules = conn.execute(
        """
        SELECT * FROM notification_preferences
        WHERE tenant_id = ? AND event_trigger = ? AND is_enabled = 1
        """,
        (tenant_id, event_trigger),
    ).fetchall()
    if not rules:
        return []

    now_dt = utc_now()
    now_iso = iso_from_dt(now_dt)
    dispatched_ids: List[int] = []

    for rule in rules:
        window_start = iso_from_dt(now_dt - timedelta(minutes=int(rule["window_minutes"])))
        recent_count = 1
        if event_trigger == "unknown_timeout":
            row_cnt = conn.execute(
                """
                SELECT COUNT(*) AS c FROM transaction_events
                WHERE tenant_id = ? AND event_type = 'timeout_unknown' AND occurred_at >= ?
                """,
                (tenant_id, window_start),
            ).fetchone()
            recent_count = max(1, int(row_cnt["c"]))
        elif event_trigger in ("repeated_rejection", "provider_outage"):
            row_cnt = conn.execute(
                """
                SELECT COUNT(*) AS c FROM transaction_events
                WHERE tenant_id = ? AND normalized_status IN ('rejected', 'unknown_timeout', 'dead_letter')
                  AND occurred_at >= ?
                """,
                (tenant_id, window_start),
            ).fetchone()
            recent_count = max(1, int(row_cnt["c"]))
        elif event_trigger == "reconciliation_conflict":
            row_cnt = conn.execute(
                """
                SELECT COUNT(*) AS c FROM reconciliation_items
                WHERE tenant_id = ? AND match_status IN ('conflicting', 'missing', 'unmatched')
                  AND created_at >= ?
                """,
                (tenant_id, window_start),
            ).fetchone()
            recent_count = max(1, int(row_cnt["c"]))

        if recent_count < int(rule["threshold_count"]):
            continue

        severity = "critical" if event_trigger in ("dead_letter", "provider_outage") else "high"
        subject = sanitize_alert_body(
            f"[TaxBridge Ops][{severity.upper()}] {tenant_name}: {rule['rule_name']}"
        )
        # Strictly exclude taxpayer PII, customer names, amounts, and invoice line items.
        body_parts = [
            f"Operational alert triggered for workspace '{tenant_name}'.",
            f"Rule: {rule['rule_name']} ({event_trigger}, count={recent_count} in last {rule['window_minutes']}m).",
        ]
        if source_invoice_id:
            body_parts.append(f"Source Reference: {source_invoice_id}.")
        if branch_code or device_serial:
            body_parts.append(f"Endpoint: branch={branch_code or 'n/a'}, device={device_serial or 'n/a'}.")
        if error_category:
            body_parts.append(f"Error Category: {error_category}.")
        if correlation_id:
            body_parts.append(f"Correlation ID: {correlation_id}.")
        if extra_summary:
            body_parts.append(extra_summary)
        body_parts.append(
            "Notice: Taxpayer PII, KRA PINs, and invoice payload contents are intentionally omitted from notifications."
        )
        body_sanitized = sanitize_alert_body(" ".join(body_parts))

        cur = conn.execute(
            """
            INSERT INTO notification_outbox (
                tenant_id, rule_id, recipient_email, subject, body_sanitized,
                severity, correlation_id, status, created_at, sent_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'sent_simulated', ?, ?)
            """,
            (
                tenant_id,
                rule["id"],
                rule["destination_email"],
                subject,
                body_sanitized,
                severity,
                correlation_id,
                now_iso,
                now_iso,
            ),
        )
        dispatched_ids.append(int(cur.lastrowid))

    return dispatched_ids
