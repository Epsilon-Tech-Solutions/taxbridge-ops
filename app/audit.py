"""Append-only audit logging with automatic secret/PII redaction."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional

from app.crypto import redact_sensitive_dict
from app.db import utc_now_iso


def record_audit_event(
    conn: sqlite3.Connection,
    *,
    tenant_id: int,
    action: str,
    resource_type: str,
    resource_id: str = "",
    actor_user_id: Optional[int] = None,
    actor_email: str = "system",
    actor_role: str = "system",
    correlation_id: str = "",
    details: Optional[Dict[str, Any]] = None,
    ip_address: str = "",
    created_at: Optional[str] = None,
) -> int:
    sanitized = redact_sensitive_dict(details or {}, redact_pii=True)
    cur = conn.execute(
        """
        INSERT INTO audit_events (
            tenant_id, actor_user_id, actor_email, actor_role,
            action, resource_type, resource_id, correlation_id,
            details_redacted, ip_address, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            tenant_id,
            actor_user_id,
            actor_email,
            actor_role,
            action,
            resource_type,
            str(resource_id),
            correlation_id,
            json.dumps(sanitized, sort_keys=True),
            ip_address,
            created_at or utc_now_iso(),
        ),
    )
    return int(cur.lastrowid)


def list_audit_events(
    conn: sqlite3.Connection,
    tenant_id: int,
    *,
    action: str = "",
    q: str = "",
    limit: int = 100,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    clauses = ["tenant_id = ?"]
    params: List[Any] = [tenant_id]
    if action:
        clauses.append("action = ?")
        params.append(action)
    if q:
        like = f"%{q.strip()}%"
        clauses.append(
            "(action LIKE ? OR actor_email LIKE ? OR resource_id LIKE ? OR correlation_id LIKE ? OR details_redacted LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    sql = f"""
        SELECT id, tenant_id, actor_user_id, actor_email, actor_role,
               action, resource_type, resource_id, correlation_id,
               details_redacted, ip_address, created_at
        FROM audit_events
        WHERE {' AND '.join(clauses)}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
    """
    params.extend([limit, offset])
    rows = conn.execute(sql, params).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item["details_redacted"])
        except Exception:
            item["details"] = {}
        out.append(item)
    return out
