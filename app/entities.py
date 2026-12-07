"""Tenant workspace administration and Business -> Branch -> Device hierarchy & mapping."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

from app.audit import record_audit_event
from app.auth import AuthContext, AuthError, require_permission
from app.config import VALID_DEVICE_TYPES
from app.crypto import CipherBox, mask_kra_pin
from app.db import utc_now_iso


def get_tenant_summary(conn: sqlite3.Connection, tenant_id: int) -> Dict[str, Any]:
    tenant = conn.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
    if not tenant:
        raise LookupError("Tenant not found")

    counts = conn.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM businesses WHERE tenant_id = ?) AS business_count,
            (SELECT COUNT(*) FROM branches WHERE tenant_id = ?) AS branch_count,
            (SELECT COUNT(*) FROM devices WHERE tenant_id = ?) AS device_count,
            (SELECT COUNT(*) FROM integration_transactions WHERE tenant_id = ?) AS tx_total,
            (SELECT COUNT(*) FROM integration_transactions WHERE tenant_id = ? AND normalized_status IN ('accepted', 'reconciled_accepted')) AS tx_accepted,
            (SELECT COUNT(*) FROM integration_transactions WHERE tenant_id = ? AND normalized_status IN ('unknown_timeout', 'pending_reconciliation')) AS tx_timeouts,
            (SELECT COUNT(*) FROM integration_transactions WHERE tenant_id = ? AND normalized_status = 'rejected' AND is_retryable = 1) AS tx_retry_eligible,
            (SELECT COUNT(*) FROM integration_transactions WHERE tenant_id = ? AND normalized_status = 'dead_letter') AS tx_dead_letter,
            (SELECT COUNT(*) FROM background_jobs WHERE tenant_id = ? AND status IN ('queued', 'running')) AS jobs_active,
            (SELECT COUNT(*) FROM background_jobs WHERE tenant_id = ? AND status = 'dead_letter') AS jobs_dead_letter,
            (SELECT COUNT(*) FROM notification_outbox WHERE tenant_id = ?) AS alerts_sent
        """,
        (tenant_id,) * 11,
    ).fetchone()

    out = dict(tenant)
    out["stats"] = dict(counts)
    return out


def update_tenant_settings(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    # Allow vendor_admin to reactivate a suspended tenant
    require_permission(ctx, "tenant.manage", allow_when_suspended=True)
    row = conn.execute("SELECT * FROM tenants WHERE id = ?", (ctx.tenant_id,)).fetchone()
    if not row:
        raise LookupError("Tenant not found")

    name = str(payload.get("name") or row["name"]).strip()
    retention_days = max(30, int(payload.get("retention_days", row["retention_days"])))
    status = str(payload.get("status") or row["status"]).strip()
    if status not in ("active", "suspended"):
        raise ValueError("status must be 'active' or 'suspended'")
    suspension_reason = str(payload.get("suspension_reason", row["suspension_reason"] or "")).strip()
    if status == "active":
        suspension_reason = ""

    now = utc_now_iso()
    conn.execute(
        """
        UPDATE tenants
        SET name = ?, retention_days = ?, status = ?, suspension_reason = ?, updated_at = ?
        WHERE id = ?
        """,
        (name, retention_days, status, suspension_reason, now, ctx.tenant_id),
    )
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="tenant.updated",
        resource_type="tenant",
        resource_id=str(ctx.tenant_id),
        details={"status": status, "retention_days": retention_days, "suspension_reason": suspension_reason},
        ip_address=ip_address,
    )
    return get_tenant_summary(conn, ctx.tenant_id)


def list_entities(conn: sqlite3.Connection, tenant_id: int) -> Dict[str, List[Dict[str, Any]]]:
    businesses = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, tenant_id, name, registration_ref, kra_pin_masked,
                   provider_business_id, status, created_at
            FROM businesses
            WHERE tenant_id = ?
            ORDER BY id ASC
            """,
            (tenant_id,),
        ).fetchall()
    ]
    branches = [
        dict(r)
        for r in conn.execute(
            """
            SELECT br.id, br.tenant_id, br.business_id, b.name AS business_name,
                   br.name, br.branch_code, br.provider_branch_id, br.location, br.status, br.created_at
            FROM branches br
            JOIN businesses b ON b.id = br.business_id
            WHERE br.tenant_id = ?
            ORDER BY br.id ASC
            """,
            (tenant_id,),
        ).fetchall()
    ]
    devices = [
        dict(r)
        for r in conn.execute(
            """
            SELECT d.id, d.tenant_id, d.business_id, d.branch_id,
                   b.name AS business_name, br.name AS branch_name, br.branch_code,
                   d.name, d.device_type, d.serial_number, d.provider_device_id,
                   d.mapping_status, d.last_heartbeat_at, d.created_at
            FROM devices d
            JOIN businesses b ON b.id = d.business_id
            JOIN branches br ON br.id = d.branch_id
            WHERE d.tenant_id = ?
            ORDER BY d.id ASC
            """,
            (tenant_id,),
        ).fetchall()
    ]
    return {"businesses": businesses, "branches": branches, "devices": devices}


def create_business(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    cipher: CipherBox,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "entities.write")
    name = str(payload.get("name", "")).strip()
    reg_ref = str(payload.get("registration_ref", "")).strip()
    kra_pin = str(payload.get("kra_pin", "")).strip().upper()
    provider_business_id = str(payload.get("provider_business_id", "")).strip()
    if not name or not reg_ref or not kra_pin or not provider_business_id:
        raise ValueError("name, registration_ref, kra_pin, and provider_business_id are required.")

    masked = mask_kra_pin(kra_pin)
    enc = cipher.encrypt_text(kra_pin, aad=f"tenant:{ctx.tenant_id}:kra_pin")
    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO businesses (
            tenant_id, name, registration_ref, kra_pin_masked, kra_pin_enc,
            provider_business_id, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?)
        """,
        (ctx.tenant_id, name, reg_ref, masked, enc, provider_business_id, now),
    )
    bid = int(cur.lastrowid)
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="entity.business_created",
        resource_type="business",
        resource_id=str(bid),
        details={"name": name, "kra_pin_masked": masked, "provider_business_id": provider_business_id},
        ip_address=ip_address,
    )
    row = conn.execute(
        "SELECT id, tenant_id, name, registration_ref, kra_pin_masked, provider_business_id, status, created_at FROM businesses WHERE id = ?",
        (bid,),
    ).fetchone()
    return dict(row)


def create_branch(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "entities.write")
    business_id = int(payload.get("business_id", 0))
    biz = conn.execute(
        "SELECT id FROM businesses WHERE id = ? AND tenant_id = ?", (business_id, ctx.tenant_id)
    ).fetchone()
    if not biz:
        raise AuthError("not_found", "Business not found in this tenant.", 404)

    name = str(payload.get("name", "")).strip()
    branch_code = str(payload.get("branch_code", "")).strip()
    provider_branch_id = str(payload.get("provider_branch_id", "")).strip()
    location = str(payload.get("location", "")).strip()
    if not name or not branch_code or not provider_branch_id:
        raise ValueError("business_id, name, branch_code, and provider_branch_id are required.")

    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO branches (
            tenant_id, business_id, name, branch_code, provider_branch_id, location, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?)
        """,
        (ctx.tenant_id, business_id, name, branch_code, provider_branch_id, location, now),
    )
    br_id = int(cur.lastrowid)
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="entity.branch_created",
        resource_type="branch",
        resource_id=str(br_id),
        details={"branch_code": branch_code, "provider_branch_id": provider_branch_id},
        ip_address=ip_address,
    )
    row = conn.execute("SELECT * FROM branches WHERE id = ?", (br_id,)).fetchone()
    return dict(row)


def create_device(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "entities.write")
    branch_id = int(payload.get("branch_id", 0))
    branch = conn.execute(
        "SELECT id, business_id FROM branches WHERE id = ? AND tenant_id = ?",
        (branch_id, ctx.tenant_id),
    ).fetchone()
    if not branch:
        raise AuthError("not_found", "Branch not found in this tenant.", 404)

    name = str(payload.get("name", "")).strip()
    device_type = str(payload.get("device_type", "OSCU")).strip().upper()
    serial_number = str(payload.get("serial_number", "")).strip()
    provider_device_id = str(payload.get("provider_device_id", "")).strip()
    if device_type not in VALID_DEVICE_TYPES:
        raise ValueError("device_type must be OSCU or VSCU")
    if not name or not serial_number:
        raise ValueError("name and serial_number are required.")

    mapping_status = "mapped" if provider_device_id else "unmapped"
    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO devices (
            tenant_id, business_id, branch_id, name, device_type,
            serial_number, provider_device_id, mapping_status, last_heartbeat_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ctx.tenant_id,
            branch["business_id"],
            branch_id,
            name,
            device_type,
            serial_number,
            provider_device_id,
            mapping_status,
            now if mapping_status == "mapped" else None,
            now,
        ),
    )
    dev_id = int(cur.lastrowid)
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="entity.device_created",
        resource_type="device",
        resource_id=str(dev_id),
        details={
            "serial_number": serial_number,
            "device_type": device_type,
            "mapping_status": mapping_status,
        },
        ip_address=ip_address,
    )
    row = conn.execute("SELECT * FROM devices WHERE id = ?", (dev_id,)).fetchone()
    return dict(row)


def update_device_mapping(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    device_id: int,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "entities.write")
    row = conn.execute(
        "SELECT * FROM devices WHERE id = ? AND tenant_id = ?", (device_id, ctx.tenant_id)
    ).fetchone()
    if not row:
        raise AuthError("not_found", "Device not found in this tenant.", 404)

    provider_device_id = str(payload.get("provider_device_id", row["provider_device_id"])).strip()
    mapping_status = "mapped" if provider_device_id else "unmapped"
    now = utc_now_iso()
    conn.execute(
        """
        UPDATE devices
        SET provider_device_id = ?, mapping_status = ?, last_heartbeat_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (provider_device_id, mapping_status, now if mapping_status == "mapped" else row["last_heartbeat_at"], device_id, ctx.tenant_id),
    )
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="entity.device_mapped",
        resource_type="device",
        resource_id=str(device_id),
        details={"provider_device_id": provider_device_id, "mapping_status": mapping_status},
        ip_address=ip_address,
    )
    updated = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
    return dict(updated)
