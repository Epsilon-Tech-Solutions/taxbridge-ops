"""Authentication, sessions, CSRF protection, RBAC, rate limiting, and workspace onboarding."""

from __future__ import annotations

import hmac
import re
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from typing import Deque, Dict, FrozenSet, List, Optional, Tuple

from app.audit import record_audit_event
from app.config import ROLE_LABELS, Settings, VALID_ROLES
from app.crypto import generate_token, hash_password, sha256_hex, verify_password
from app.db import iso_from_dt, parse_iso, utc_now, utc_now_iso

ROLE_PERMISSIONS: Dict[str, FrozenSet[str]] = {
    "vendor_admin": frozenset(
        {
            "tenant.manage",
            "users.read",
            "users.manage",
            "provider.read",
            "provider.write",
            "provider.test",
            "entities.read",
            "entities.write",
            "transactions.read",
            "transactions.inspect_payload",
            "transactions.submit",
            "retry.approve",
            "retry.execute",
            "reconcile.run",
            "reconcile.resolve",
            "export.csv",
            "alerts.read",
            "alerts.manage",
            "audit.read",
            "simulator.run",
        }
    ),
    "cto_developer": frozenset(
        {
            "users.read",
            "provider.read",
            "provider.write",
            "provider.test",
            "entities.read",
            "entities.write",
            "transactions.read",
            "transactions.inspect_payload",
            "transactions.submit",
            "retry.approve",
            "retry.execute",
            "reconcile.run",
            "reconcile.resolve",
            "export.csv",
            "alerts.read",
            "alerts.manage",
            "audit.read",
            "simulator.run",
        }
    ),
    "support_lead": frozenset(
        {
            "provider.read",
            "provider.test",
            "entities.read",
            "transactions.read",
            "transactions.inspect_payload",
            "transactions.submit",
            "retry.approve",
            "retry.execute",
            "reconcile.run",
            "reconcile.resolve",
            "export.csv",
            "alerts.read",
            "audit.read",
            "simulator.run",
        }
    ),
    "finance_ops": frozenset(
        {
            "provider.read",
            "entities.read",
            "transactions.read",
            "reconcile.run",
            "reconcile.resolve",
            "export.csv",
            "alerts.read",
            "audit.read",
        }
    ),
}


class AuthError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 401):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass
class AuthContext:
    user_id: int
    email: str
    full_name: str
    tenant_id: int
    tenant_slug: str
    tenant_name: str
    tenant_status: str
    tenant_plan: str
    role: str
    csrf_token: str
    session_id: int
    permissions: FrozenSet[str]

    def has_perm(self, permission: str) -> bool:
        return permission in self.permissions


class SlidingWindowRateLimiter:
    """Thread-safe in-memory rate limiter for login, webhook, and admin routes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)

    def check_and_consume(self, bucket: str, key: str, limit: int, window_seconds: int) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        full_key = (bucket, key)
        with self._lock:
            dq = self._buckets[full_key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(dq[0] + window_seconds - now) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


def slugify_tenant(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return base[:36] or "vendor"


def create_session(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    tenant_id: int,
    settings: Settings,
) -> Tuple[str, str]:
    raw_token = generate_token(32)
    token_hash = sha256_hex(raw_token)
    csrf_token = generate_token(24)
    now = utc_now()
    expires_at = iso_from_dt(now + timedelta(seconds=settings.session_ttl_seconds))
    now_iso = iso_from_dt(now)
    conn.execute(
        """
        INSERT INTO sessions (token_hash, user_id, tenant_id, csrf_token, expires_at, created_at, last_seen_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (token_hash, user_id, tenant_id, csrf_token, expires_at, now_iso, now_iso),
    )
    return raw_token, csrf_token


def authenticate_user(
    conn: sqlite3.Connection,
    *,
    email: str,
    password: str,
    settings: Settings,
    ip_address: str = "",
) -> Tuple[str, AuthContext]:
    normalized_email = email.strip().lower()
    row = conn.execute(
        """
        SELECT u.id AS user_id, u.email, u.full_name, u.password_hash, u.email_verified,
               u.is_active, tur.tenant_id, tur.role,
               t.slug AS tenant_slug, t.name AS tenant_name, t.status AS tenant_status, t.plan AS tenant_plan
        FROM users u
        JOIN tenant_user_roles tur ON tur.user_id = u.id
        JOIN tenants t ON t.id = tur.tenant_id
        WHERE lower(u.email) = ?
        ORDER BY tur.id ASC
        LIMIT 1
        """,
        (normalized_email,),
    ).fetchone()

    if not row or not verify_password(password, row["password_hash"]):
        if row:
            record_audit_event(
                conn,
                tenant_id=row["tenant_id"],
                actor_user_id=row["user_id"],
                actor_email=row["email"],
                actor_role=row["role"],
                action="auth.login_failed",
                resource_type="session",
                resource_id=row["email"],
                details={"reason": "invalid_password"},
                ip_address=ip_address,
            )
        raise AuthError("invalid_credentials", "Invalid email or password.", status_code=401)

    if not row["is_active"]:
        raise AuthError("account_disabled", "This user account has been disabled.", status_code=403)

    if not row["email_verified"]:
        raise AuthError(
            "email_unverified",
            "Please verify your email address before signing in.",
            status_code=403,
        )

    if row["tenant_status"] == "suspended" and row["role"] != "vendor_admin":
        raise AuthError(
            "tenant_suspended",
            "This vendor workspace is currently suspended. Contact your Vendor Admin.",
            status_code=403,
        )

    now_iso = utc_now_iso()
    conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso, row["user_id"]))

    raw_token, csrf_token = create_session(
        conn, user_id=row["user_id"], tenant_id=row["tenant_id"], settings=settings
    )
    sess_row = conn.execute(
        "SELECT id FROM sessions WHERE token_hash = ?", (sha256_hex(raw_token),)
    ).fetchone()

    record_audit_event(
        conn,
        tenant_id=row["tenant_id"],
        actor_user_id=row["user_id"],
        actor_email=row["email"],
        actor_role=row["role"],
        action="auth.login_success",
        resource_type="session",
        resource_id=str(sess_row["id"]),
        details={"role": row["role"]},
        ip_address=ip_address,
    )

    ctx = AuthContext(
        user_id=row["user_id"],
        email=row["email"],
        full_name=row["full_name"],
        tenant_id=row["tenant_id"],
        tenant_slug=row["tenant_slug"],
        tenant_name=row["tenant_name"],
        tenant_status=row["tenant_status"],
        tenant_plan=row["tenant_plan"],
        role=row["role"],
        csrf_token=csrf_token,
        session_id=int(sess_row["id"]),
        permissions=ROLE_PERMISSIONS.get(row["role"], frozenset()),
    )
    return raw_token, ctx


def get_auth_context(conn: sqlite3.Connection, raw_token: str) -> AuthContext:
    if not raw_token:
        raise AuthError("unauthenticated", "Authentication required.", status_code=401)

    token_hash = sha256_hex(raw_token)
    row = conn.execute(
        """
        SELECT s.id AS session_id, s.csrf_token, s.expires_at, s.revoked_at,
               u.id AS user_id, u.email, u.full_name, u.is_active, u.email_verified,
               t.id AS tenant_id, t.slug AS tenant_slug, t.name AS tenant_name,
               t.status AS tenant_status, t.plan AS tenant_plan,
               tur.role
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        JOIN tenants t ON t.id = s.tenant_id
        JOIN tenant_user_roles tur ON tur.user_id = u.id AND tur.tenant_id = t.id
        WHERE s.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()

    if not row or row["revoked_at"] is not None:
        raise AuthError("invalid_session", "Session is invalid or revoked.", status_code=401)

    if parse_iso(row["expires_at"]) < utc_now():
        raise AuthError("session_expired", "Session has expired. Please sign in again.", status_code=401)

    if not row["is_active"] or not row["email_verified"]:
        raise AuthError("account_disabled", "User account is inactive or unverified.", status_code=403)

    conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (utc_now_iso(), row["session_id"]))

    return AuthContext(
        user_id=row["user_id"],
        email=row["email"],
        full_name=row["full_name"],
        tenant_id=row["tenant_id"],
        tenant_slug=row["tenant_slug"],
        tenant_name=row["tenant_name"],
        tenant_status=row["tenant_status"],
        tenant_plan=row["tenant_plan"],
        role=row["role"],
        csrf_token=row["csrf_token"],
        session_id=row["session_id"],
        permissions=ROLE_PERMISSIONS.get(row["role"], frozenset()),
    )


def revoke_session(conn: sqlite3.Connection, raw_token: str, ctx: Optional[AuthContext] = None) -> None:
    if not raw_token:
        return
    conn.execute(
        "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
        (utc_now_iso(), sha256_hex(raw_token)),
    )
    if ctx:
        record_audit_event(
            conn,
            tenant_id=ctx.tenant_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.email,
            actor_role=ctx.role,
            action="auth.logout",
            resource_type="session",
            resource_id=str(ctx.session_id),
        )


def verify_csrf(ctx: AuthContext, header_token: str) -> None:
    if not header_token or not hmac.compare_digest(ctx.csrf_token, header_token.strip()):
        raise AuthError("csrf_failed", "Missing or invalid CSRF token.", status_code=403)


def require_permission(ctx: AuthContext, permission: str, allow_when_suspended: bool = False) -> None:
    if ctx.tenant_status == "suspended" and not allow_when_suspended:
        raise AuthError(
            "tenant_suspended",
            "Workspace is suspended. Operational actions are blocked until reactivated.",
            status_code=403,
        )
    if not ctx.has_perm(permission):
        raise AuthError(
            "forbidden",
            f"Role '{ROLE_LABELS.get(ctx.role, ctx.role)}' lacks permission '{permission}'.",
            status_code=403,
        )


def register_workspace(
    conn: sqlite3.Connection,
    *,
    company_name: str,
    full_name: str,
    email: str,
    password: str,
    plan: str = "Growth",
    ip_address: str = "",
) -> Dict[str, object]:
    clean_name = company_name.strip()
    clean_email = email.strip().lower()
    clean_full = full_name.strip()
    if not clean_name or not clean_email or "@" not in clean_email or not clean_full:
        raise AuthError("validation_error", "Company name, full name, and valid email are required.", 400)
    if plan not in ("Developer", "Growth", "Vendor Pro"):
        plan = "Growth"

    existing = conn.execute("SELECT id FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
    if existing:
        raise AuthError("email_exists", "An account with that email already exists.", 409)

    base_slug = slugify_tenant(clean_name)
    slug = base_slug
    counter = 2
    while conn.execute("SELECT id FROM tenants WHERE slug = ?", (slug,)).fetchone():
        slug = f"{base_slug}-{counter}"
        counter += 1

    now = utc_now_iso()
    cur_t = conn.execute(
        """
        INSERT INTO tenants (slug, name, plan, status, retention_days, created_at, updated_at)
        VALUES (?, ?, ?, 'active', 90, ?, ?)
        """,
        (slug, clean_name, plan, now, now),
    )
    tenant_id = int(cur_t.lastrowid)

    verification_token = generate_token(24)
    pw_hash = hash_password(password)
    cur_u = conn.execute(
        """
        INSERT INTO users (
            email, full_name, password_hash, email_verified, verification_token_hash,
            mfa_enabled, is_active, created_at
        ) VALUES (?, ?, ?, 0, ?, 0, 1, ?)
        """,
        (clean_email, clean_full, pw_hash, sha256_hex(verification_token), now),
    )
    user_id = int(cur_u.lastrowid)

    conn.execute(
        """
        INSERT INTO tenant_user_roles (tenant_id, user_id, role, invited_by, created_at)
        VALUES (?, ?, 'vendor_admin', NULL, ?)
        """,
        (tenant_id, user_id, now),
    )

    # Seed baseline alert rules for the new workspace
    conn.execute(
        """
        INSERT INTO notification_preferences (
            tenant_id, rule_name, event_trigger, threshold_count, window_minutes,
            channel, destination_email, is_enabled, created_at, updated_at
        ) VALUES (?, 'Ambiguous Timeout Escalation', 'unknown_timeout', 1, 15, 'email', ?, 1, ?, ?)
        """,
        (tenant_id, clean_email, now, now),
    )

    conn.execute(
        """
        INSERT INTO notification_outbox (
            tenant_id, rule_id, recipient_email, subject, body_sanitized,
            severity, correlation_id, status, created_at, sent_at
        ) VALUES (?, NULL, ?, ?, ?, 'info', '', 'sent_simulated', ?, ?)
        """,
        (
            tenant_id,
            clean_email,
            f"[TaxBridge Ops] Verify workspace '{clean_name}'",
            (
                f"Workspace '{slug}' created. Verify your admin email to activate sign-in. "
                "No sensitive credentials or taxpayer data are included in this message."
            ),
            now,
            now,
        ),
    )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=clean_email,
        actor_role="vendor_admin",
        action="workspace.registered",
        resource_type="tenant",
        resource_id=str(tenant_id),
        details={"slug": slug, "plan": plan},
        ip_address=ip_address,
    )

    return {
        "tenant_id": tenant_id,
        "tenant_slug": slug,
        "email": clean_email,
        "email_verified": False,
        "verification_token": verification_token,
    }


def verify_user_email(conn: sqlite3.Connection, email: str, token: str) -> Dict[str, object]:
    clean_email = email.strip().lower()
    row = conn.execute(
        """
        SELECT u.id, u.email_verified, u.verification_token_hash, tur.tenant_id
        FROM users u
        JOIN tenant_user_roles tur ON tur.user_id = u.id
        WHERE lower(u.email) = ?
        LIMIT 1
        """,
        (clean_email,),
    ).fetchone()
    if not row:
        raise AuthError("not_found", "User account not found.", 404)
    if row["email_verified"]:
        return {"email": clean_email, "email_verified": True}
    if not row["verification_token_hash"] or not hmac.compare_digest(
        row["verification_token_hash"], sha256_hex(token.strip())
    ):
        raise AuthError("invalid_token", "Invalid verification token.", 400)

    conn.execute(
        "UPDATE users SET email_verified = 1, verification_token_hash = NULL WHERE id = ?",
        (row["id"],),
    )
    record_audit_event(
        conn,
        tenant_id=row["tenant_id"],
        actor_user_id=row["id"],
        actor_email=clean_email,
        actor_role="vendor_admin",
        action="user.email_verified",
        resource_type="user",
        resource_id=str(row["id"]),
    )
    return {"email": clean_email, "email_verified": True}


def list_tenant_users(conn: sqlite3.Connection, tenant_id: int) -> List[Dict[str, object]]:
    rows = conn.execute(
        """
        SELECT u.id, u.email, u.full_name, u.email_verified, u.mfa_enabled,
               u.is_active, u.last_login_at, u.created_at, tur.role
        FROM users u
        JOIN tenant_user_roles tur ON tur.user_id = u.id
        WHERE tur.tenant_id = ?
        ORDER BY u.id ASC
        """,
        (tenant_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def invite_tenant_user(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    *,
    email: str,
    full_name: str,
    role: str,
    password: str,
    ip_address: str = "",
) -> Dict[str, object]:
    require_permission(ctx, "users.manage")
    clean_email = email.strip().lower()
    clean_name = full_name.strip()
    if role not in VALID_ROLES:
        raise AuthError("invalid_role", f"Role must be one of {VALID_ROLES}", 400)
    if not clean_email or "@" not in clean_email or not clean_name:
        raise AuthError("validation_error", "Valid email and full name are required.", 400)
    if conn.execute("SELECT id FROM users WHERE lower(email) = ?", (clean_email,)).fetchone():
        raise AuthError("email_exists", "Email is already registered.", 409)

    now = utc_now_iso()
    pw_hash = hash_password(password)
    cur = conn.execute(
        """
        INSERT INTO users (email, full_name, password_hash, email_verified, mfa_enabled, is_active, created_at)
        VALUES (?, ?, ?, 1, 0, 1, ?)
        """,
        (clean_email, clean_name, pw_hash, now),
    )
    new_user_id = int(cur.lastrowid)
    conn.execute(
        """
        INSERT INTO tenant_user_roles (tenant_id, user_id, role, invited_by, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (ctx.tenant_id, new_user_id, role, ctx.user_id, now),
    )
    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="user.invited",
        resource_type="user",
        resource_id=str(new_user_id),
        details={"invited_email": clean_email, "role": role},
        ip_address=ip_address,
    )
    return {
        "id": new_user_id,
        "email": clean_email,
        "full_name": clean_name,
        "role": role,
        "is_active": 1,
        "email_verified": 1,
    }


def update_tenant_user(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    *,
    target_user_id: int,
    role: Optional[str] = None,
    is_active: Optional[bool] = None,
    ip_address: str = "",
) -> Dict[str, object]:
    require_permission(ctx, "users.manage")
    row = conn.execute(
        """
        SELECT u.id, u.email, u.full_name, u.is_active, tur.role
        FROM users u
        JOIN tenant_user_roles tur ON tur.user_id = u.id
        WHERE u.id = ? AND tur.tenant_id = ?
        """,
        (target_user_id, ctx.tenant_id),
    ).fetchone()
    if not row:
        raise AuthError("not_found", "User not found in this tenant workspace.", 404)

    new_role = row["role"]
    new_active = row["is_active"]
    if role is not None:
        if role not in VALID_ROLES:
            raise AuthError("invalid_role", f"Role must be one of {VALID_ROLES}", 400)
        new_role = role
    if is_active is not None:
        if target_user_id == ctx.user_id and not is_active:
            raise AuthError("cannot_disable_self", "You cannot disable your own active account.", 400)
        new_active = 1 if is_active else 0

    conn.execute(
        "UPDATE tenant_user_roles SET role = ? WHERE tenant_id = ? AND user_id = ?",
        (new_role, ctx.tenant_id, target_user_id),
    )
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_active, target_user_id))
    if not new_active:
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (utc_now_iso(), target_user_id),
        )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="user.updated",
        resource_type="user",
        resource_id=str(target_user_id),
        details={"role": new_role, "is_active": bool(new_active)},
        ip_address=ip_address,
    )
    return {
        "id": target_user_id,
        "email": row["email"],
        "full_name": row["full_name"],
        "role": new_role,
        "is_active": new_active,
    }
