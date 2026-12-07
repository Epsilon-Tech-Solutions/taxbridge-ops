"""Upstream KRA-certified provider adapter interface and deterministic pilot simulator.

IMPORTANT BOUNDARY:
TaxBridge Ops connects ONLY to an existing KRA-certified upstream integrator or
taxpayer-authorized endpoint. It is NOT a KRA-certified integrator itself.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from app.audit import record_audit_event
from app.auth import AuthContext, require_permission
from app.crypto import CipherBox, mask_secret
from app.db import utc_now_iso


@dataclass
class ConnectionDiagnostics:
    ok: bool
    provider_name: str
    environment: str
    status: str
    last_successful_request: Optional[str]
    permissions: List[str]
    latency_ms: int
    diagnostic_message: str


@dataclass
class ProviderSubmitResult:
    outcome: str  # accepted | rejected | unknown_timeout | queued
    raw_provider_status: str
    provider_tx_id: str
    provider_receipt_no: str
    error_code: str
    error_category: str
    is_retryable: bool
    retry_after_seconds: int
    message: str


@dataclass
class ProviderStatusResult:
    found: bool
    upstream_status: str  # accepted | rejected_retryable | rejected_terminal | not_found | queued
    raw_provider_status: str
    provider_tx_id: str
    provider_receipt_no: str
    error_code: str
    error_category: str
    is_retryable: bool
    total_amount: float
    message: str


# Canonical mapping from upstream provider error codes to (error_category, is_retryable)
PROVIDER_ERROR_MAP: Dict[str, Tuple[str, bool]] = {
    "ETIMS_ERR_RATE_LIMIT_429": ("rate_limited", True),
    "ETIMS_ERR_UPSTREAM_503": ("transient_provider_error", True),
    "ETIMS_ERR_DEVICE_SYNC": ("device_sync_pending", True),
    "ETIMS_ERR_NETWORK_PRE_SEND": ("pre_transmission_failure", True),
    "HTTP_504_GATEWAY_TIMEOUT": ("ambiguous_timeout", False),
    "CONN_RESET_POST_WRITE": ("ambiguous_timeout", False),
    "ETIMS_ERR_INVALID_TAX_CODE": ("validation_error", False),
    "ETIMS_ERR_INVALID_PIN": ("invalid_taxpayer_config", False),
    "ETIMS_ERR_CERT_MISMATCH": ("certification_mismatch", False),
    "ETIMS_ERR_DUPLICATE_SEQ": ("duplicate_sequence", False),
    "ETIMS_ERR_AUTH_401": ("auth_error", False),
}


def map_provider_error(raw_status: str, error_code: str = "") -> Tuple[str, bool]:
    key = (error_code or raw_status or "").strip()
    if key in PROVIDER_ERROR_MAP:
        return PROVIDER_ERROR_MAP[key]
    if "429" in key or "503" in key or "SYNC" in key or "TEMP" in key:
        return ("transient_provider_error", True)
    if "TIMEOUT" in key or "RESET" in key:
        return ("ambiguous_timeout", False)
    return ("provider_rejected", False)


class UpstreamProviderAdapter(ABC):
    """Stable adapter contract for one upstream KRA-certified eTIMS integration."""

    @abstractmethod
    def test_connection(
        self, conn: sqlite3.Connection, tenant_id: int, cipher: CipherBox, timeout_sec: float = 5.0
    ) -> ConnectionDiagnostics:
        ...

    @abstractmethod
    def submit_invoice(
        self,
        conn: sqlite3.Connection,
        tenant_id: int,
        cipher: CipherBox,
        *,
        source_invoice_id: str,
        device_type: str,
        total_amount: float,
        correlation_id: str,
        scenario: str = "accepted",
        timeout_sec: float = 5.0,
    ) -> ProviderSubmitResult:
        ...

    @abstractmethod
    def retry_invoice(
        self,
        conn: sqlite3.Connection,
        tenant_id: int,
        cipher: CipherBox,
        *,
        source_invoice_id: str,
        idempotency_key: str,
        correlation_id: str,
        scenario: str = "accepted",
        timeout_sec: float = 5.0,
    ) -> ProviderSubmitResult:
        ...

    @abstractmethod
    def fetch_transaction_status(
        self,
        conn: sqlite3.Connection,
        tenant_id: int,
        source_invoice_id: str,
        timeout_sec: float = 5.0,
    ) -> ProviderStatusResult:
        ...

    @abstractmethod
    def list_settlement_records(
        self, conn: sqlite3.Connection, tenant_id: int
    ) -> List[Dict[str, Any]]:
        ...

    @abstractmethod
    def poll_status_updates(
        self, conn: sqlite3.Connection, tenant_id: int
    ) -> List[Dict[str, Any]]:
        ...


class SimulatedCertifiedEtimsAdapter(UpstreamProviderAdapter):
    """Deterministic adapter modeling a KRA-verified third-party eTIMS partner API."""

    @staticmethod
    def _load_credentials(
        conn: sqlite3.Connection, tenant_id: int, cipher: CipherBox
    ) -> Tuple[sqlite3.Row, Dict[str, Any]]:
        row = conn.execute(
            "SELECT * FROM provider_connections WHERE tenant_id = ?", (tenant_id,)
        ).fetchone()
        if not row:
            raise ValueError("Provider connection is not configured for this workspace.")
        creds = cipher.decrypt_json(row["credentials_enc"], aad=f"tenant:{tenant_id}:provider_creds")
        return row, creds

    def test_connection(
        self, conn: sqlite3.Connection, tenant_id: int, cipher: CipherBox, timeout_sec: float = 5.0
    ) -> ConnectionDiagnostics:
        row, creds = self._load_credentials(conn, tenant_id, cipher)
        api_key = str(creds.get("api_key", "")).strip()
        client_secret = str(creds.get("client_secret", "")).strip()
        secret_material = api_key or client_secret
        perms = ["invoices:submit", "invoices:status", "webhooks:verify", "reconcile:read"]

        # Deterministic invalid/expired credential detection without exposing secret values
        if (
            not secret_material
            or len(secret_material) < 12
            or "invalid" in secret_material.lower()
            or "expired" in secret_material.lower()
        ):
            diag = (
                f"Upstream partner rejected credentials (hint {row['secret_hint'] or 'unset'}). "
                "Verify active partner API key or OAuth secret in provider portal."
            )
            now = utc_now_iso()
            conn.execute(
                """
                UPDATE provider_connections
                SET status = 'error', last_tested_at = ?, last_diagnostic = ?, updated_at = ?
                WHERE tenant_id = ?
                """,
                (now, diag, now, tenant_id),
            )
            return ConnectionDiagnostics(
                ok=False,
                provider_name=row["provider_name"],
                environment=row["environment"],
                status="error",
                last_successful_request=row["last_success_at"],
                permissions=[],
                latency_ms=84,
                diagnostic_message=diag,
            )

        now = utc_now_iso()
        diag = (
            f"Partner gateway reachable within {timeout_sec:.1f}s timeout budget; "
            f"certified endpoint verified ({row['environment']})."
        )
        conn.execute(
            """
            UPDATE provider_connections
            SET status = 'connected', last_tested_at = ?, last_success_at = ?,
                last_diagnostic = ?, permissions_json = ?, updated_at = ?
            WHERE tenant_id = ?
            """,
            (now, now, diag, json.dumps(perms), now, tenant_id),
        )
        return ConnectionDiagnostics(
            ok=True,
            provider_name=row["provider_name"],
            environment=row["environment"],
            status="connected",
            last_successful_request=now,
            permissions=perms,
            latency_ms=42,
            diagnostic_message=diag,
        )

    def submit_invoice(
        self,
        conn: sqlite3.Connection,
        tenant_id: int,
        cipher: CipherBox,
        *,
        source_invoice_id: str,
        device_type: str,
        total_amount: float,
        correlation_id: str,
        scenario: str = "accepted",
        timeout_sec: float = 5.0,
    ) -> ProviderSubmitResult:
        self._load_credentials(conn, tenant_id, cipher)
        now = utc_now_iso()
        tx_id = f"PRV-{uuid.uuid4().hex[:10].upper()}"
        receipt = f"KRA-{uuid.uuid4().hex[:8].upper()}"

        if scenario == "accepted":
            conn.execute(
                """
                INSERT INTO simulated_upstream_records (
                    tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
                    upstream_status, raw_provider_status, error_code, error_category,
                    message, total_amount, updated_at
                ) VALUES (?, ?, ?, ?, 'accepted', 'ETIMS_000_ACCEPTED', '', '', 'Invoice signed and acknowledged by certified partner', ?, ?)
                ON CONFLICT(tenant_id, source_invoice_id) DO UPDATE SET
                    provider_tx_id = excluded.provider_tx_id,
                    provider_receipt_no = excluded.provider_receipt_no,
                    upstream_status = 'accepted',
                    raw_provider_status = 'ETIMS_000_ACCEPTED',
                    error_code = '',
                    error_category = '',
                    message = excluded.message,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, source_invoice_id, tx_id, receipt, total_amount, now),
            )
            return ProviderSubmitResult(
                outcome="accepted",
                raw_provider_status="ETIMS_000_ACCEPTED",
                provider_tx_id=tx_id,
                provider_receipt_no=receipt,
                error_code="",
                error_category="",
                is_retryable=False,
                retry_after_seconds=0,
                message="Invoice accepted via certified upstream integration.",
            )

        if scenario in ("timeout", "timeout_accepted", "timeout_lost"):
            # Request left our network and timed out waiting for partner HTTP response.
            # Depending on scenario, upstream either persisted it (timeout_accepted) or never got it (timeout_lost).
            if scenario == "timeout_accepted":
                conn.execute(
                    """
                    INSERT INTO simulated_upstream_records (
                        tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
                        upstream_status, raw_provider_status, error_code, error_category,
                        message, total_amount, updated_at
                    ) VALUES (?, ?, ?, ?, 'accepted', 'ETIMS_000_ACCEPTED', '', '', 'Processed upstream before client read timeout', ?, ?)
                    ON CONFLICT(tenant_id, source_invoice_id) DO UPDATE SET
                        upstream_status = 'accepted',
                        raw_provider_status = 'ETIMS_000_ACCEPTED',
                        provider_receipt_no = excluded.provider_receipt_no,
                        updated_at = excluded.updated_at
                    """,
                    (tenant_id, source_invoice_id, tx_id, receipt, total_amount, now),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO simulated_upstream_records (
                        tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
                        upstream_status, raw_provider_status, error_code, error_category,
                        message, total_amount, updated_at
                    ) VALUES (?, ?, ?, '', 'not_found', 'ETIMS_NOT_RECEIVED', 'ETIMS_ERR_UPSTREAM_503', 'transient_provider_error', 'No upstream submission recorded before timeout', ?, ?)
                    ON CONFLICT(tenant_id, source_invoice_id) DO UPDATE SET
                        upstream_status = 'not_found',
                        raw_provider_status = 'ETIMS_NOT_RECEIVED',
                        updated_at = excluded.updated_at
                    """,
                    (tenant_id, source_invoice_id, tx_id, total_amount, now),
                )
            return ProviderSubmitResult(
                outcome="unknown_timeout",
                raw_provider_status="HTTP_504_GATEWAY_TIMEOUT",
                provider_tx_id="",
                provider_receipt_no="",
                error_code="HTTP_504_GATEWAY_TIMEOUT",
                error_category="ambiguous_timeout",
                is_retryable=False,
                retry_after_seconds=0,
                message=(
                    f"Request timed out after {timeout_sec:.1f}s waiting on partner response. "
                    "Outcome is UNKNOWN; reconcile before any retry."
                ),
            )

        if scenario in ("rejected_retryable", "rate_limited"):
            err_code = "ETIMS_ERR_RATE_LIMIT_429" if scenario == "rate_limited" else "ETIMS_ERR_UPSTREAM_503"
            cat, retryable = map_provider_error(err_code, err_code)
            retry_after = 45 if scenario == "rate_limited" else 15
            conn.execute(
                """
                INSERT INTO simulated_upstream_records (
                    tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
                    upstream_status, raw_provider_status, error_code, error_category,
                    message, total_amount, updated_at
                ) VALUES (?, ?, ?, '', 'rejected_retryable', ?, ?, ?, 'Transient upstream failure; safe for idempotent retry', ?, ?)
                ON CONFLICT(tenant_id, source_invoice_id) DO UPDATE SET
                    upstream_status = 'rejected_retryable',
                    raw_provider_status = excluded.raw_provider_status,
                    error_code = excluded.error_code,
                    error_category = excluded.error_category,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, source_invoice_id, tx_id, err_code, err_code, cat, total_amount, now),
            )
            return ProviderSubmitResult(
                outcome="rejected",
                raw_provider_status=err_code,
                provider_tx_id=tx_id,
                provider_receipt_no="",
                error_code=err_code,
                error_category=cat,
                is_retryable=retryable,
                retry_after_seconds=retry_after,
                message="Upstream partner returned transient retryable error.",
            )

        if scenario == "queued":
            raw_code = "VSCU_BATCH_QUEUED" if device_type == "VSCU" else "PENDING_ASYNC"
            conn.execute(
                """
                INSERT INTO simulated_upstream_records (
                    tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
                    upstream_status, raw_provider_status, error_code, error_category,
                    message, total_amount, updated_at
                ) VALUES (?, ?, ?, '', 'queued', ?, '', '', 'Queued at upstream certified gateway', ?, ?)
                ON CONFLICT(tenant_id, source_invoice_id) DO UPDATE SET
                    upstream_status = 'queued',
                    raw_provider_status = excluded.raw_provider_status,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, source_invoice_id, tx_id, raw_code, total_amount, now),
            )
            return ProviderSubmitResult(
                outcome="queued",
                raw_provider_status=raw_code,
                provider_tx_id=tx_id,
                provider_receipt_no="",
                error_code="",
                error_category="",
                is_retryable=False,
                retry_after_seconds=0,
                message="Accepted into upstream async processing queue.",
            )

        # Default terminal validation rejection
        err_code = "ETIMS_ERR_INVALID_TAX_CODE"
        cat, retryable = map_provider_error(err_code, err_code)
        conn.execute(
            """
            INSERT INTO simulated_upstream_records (
                tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
                upstream_status, raw_provider_status, error_code, error_category,
                message, total_amount, updated_at
            ) VALUES (?, ?, ?, '', 'rejected_terminal', ?, ?, ?, 'Tax classification code rejected by KRA eTIMS rules', ?, ?)
            ON CONFLICT(tenant_id, source_invoice_id) DO UPDATE SET
                upstream_status = 'rejected_terminal',
                raw_provider_status = excluded.raw_provider_status,
                error_code = excluded.error_code,
                error_category = excluded.error_category,
                updated_at = excluded.updated_at
            """,
            (tenant_id, source_invoice_id, tx_id, err_code, err_code, cat, total_amount, now),
        )
        return ProviderSubmitResult(
            outcome="rejected",
            raw_provider_status=err_code,
            provider_tx_id=tx_id,
            provider_receipt_no="",
            error_code=err_code,
            error_category=cat,
            is_retryable=retryable,
            retry_after_seconds=0,
            message="Upstream partner rejected invoice due to validation rule; contact provider/customer.",
        )

    def retry_invoice(
        self,
        conn: sqlite3.Connection,
        tenant_id: int,
        cipher: CipherBox,
        *,
        source_invoice_id: str,
        idempotency_key: str,
        correlation_id: str,
        scenario: str = "accepted",
        timeout_sec: float = 5.0,
    ) -> ProviderSubmitResult:
        src = conn.execute(
            """
            SELECT s.total_amount, d.device_type
            FROM source_transactions s
            JOIN devices d ON d.id = s.device_id
            WHERE s.tenant_id = ? AND s.source_invoice_id = ?
            """,
            (tenant_id, source_invoice_id),
        ).fetchone()
        total_amount = float(src["total_amount"]) if src else 0.0
        device_type = src["device_type"] if src else "OSCU"
        return self.submit_invoice(
            conn,
            tenant_id,
            cipher,
            source_invoice_id=source_invoice_id,
            device_type=device_type,
            total_amount=total_amount,
            correlation_id=correlation_id,
            scenario=scenario,
            timeout_sec=timeout_sec,
        )

    def fetch_transaction_status(
        self,
        conn: sqlite3.Connection,
        tenant_id: int,
        source_invoice_id: str,
        timeout_sec: float = 5.0,
    ) -> ProviderStatusResult:
        row = conn.execute(
            """
            SELECT * FROM simulated_upstream_records
            WHERE tenant_id = ? AND source_invoice_id = ?
            """,
            (tenant_id, source_invoice_id),
        ).fetchone()
        if not row:
            return ProviderStatusResult(
                found=False,
                upstream_status="not_found",
                raw_provider_status="ETIMS_NOT_FOUND",
                provider_tx_id="",
                provider_receipt_no="",
                error_code="ETIMS_ERR_UPSTREAM_503",
                error_category="transient_provider_error",
                is_retryable=True,
                total_amount=0.0,
                message="Upstream partner confirmed invoice was never persisted.",
            )

        err_code = row["error_code"] or ""
        cat, retryable = map_provider_error(row["raw_provider_status"], err_code)
        if row["upstream_status"] == "not_found":
            retryable = True
            cat = "transient_provider_error"
        elif row["upstream_status"] == "rejected_retryable":
            retryable = True
        elif row["upstream_status"] in ("accepted", "rejected_terminal"):
            retryable = False

        return ProviderStatusResult(
            found=row["upstream_status"] != "not_found",
            upstream_status=row["upstream_status"],
            raw_provider_status=row["raw_provider_status"],
            provider_tx_id=row["provider_tx_id"] or "",
            provider_receipt_no=row["provider_receipt_no"] or "",
            error_code=err_code,
            error_category=row["error_category"] or cat,
            is_retryable=retryable,
            total_amount=float(row["total_amount"]),
            message=row["message"] or "",
        )

    def list_settlement_records(
        self, conn: sqlite3.Connection, tenant_id: int
    ) -> List[Dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT source_invoice_id, provider_tx_id, provider_receipt_no,
                   upstream_status, raw_provider_status, error_code, error_category,
                   total_amount, updated_at
            FROM simulated_upstream_records
            WHERE tenant_id = ?
            ORDER BY id ASC
            """,
            (tenant_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def poll_status_updates(
        self, conn: sqlite3.Connection, tenant_id: int
    ) -> List[Dict[str, Any]]:
        # Returns non-accepted or queued items that have an upstream resolution ready
        rows = conn.execute(
            """
            SELECT it.id AS integration_transaction_id,
                   st.source_invoice_id,
                   it.normalized_status,
                   sur.upstream_status,
                   sur.raw_provider_status,
                   sur.provider_tx_id,
                   sur.provider_receipt_no,
                   sur.error_code,
                   sur.error_category,
                   sur.message
            FROM integration_transactions it
            JOIN source_transactions st ON st.id = it.source_transaction_id
            JOIN simulated_upstream_records sur
              ON sur.tenant_id = it.tenant_id AND sur.source_invoice_id = st.source_invoice_id
            WHERE it.tenant_id = ?
              AND it.normalized_status IN ('queued', 'submitted', 'pending_reconciliation')
              AND sur.upstream_status IN ('accepted', 'rejected_retryable', 'rejected_terminal')
            """,
            (tenant_id,),
        ).fetchall()
        return [dict(r) for r in rows]


DEFAULT_ADAPTER = SimulatedCertifiedEtimsAdapter()


def get_provider_connection_summary(conn: sqlite3.Connection, tenant_id: int) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        """
        SELECT id, tenant_id, provider_name, adapter_type, environment, endpoint_url,
               auth_mode, secret_hint, webhook_secret_hint, status, last_tested_at,
               last_success_at, last_diagnostic, permissions_json, rate_limit_rpm,
               polling_enabled, polling_interval_sec, last_polled_at, created_at, updated_at
        FROM provider_connections
        WHERE tenant_id = ?
        """,
        (tenant_id,),
    ).fetchone()
    if not row:
        return None
    out = dict(row)
    try:
        out["permissions"] = json.loads(out.pop("permissions_json") or "[]")
    except Exception:
        out["permissions"] = []
    out["credentials_configured"] = bool(out.get("secret_hint"))
    out["webhook_secret_configured"] = bool(out.get("webhook_secret_hint"))
    return out


def upsert_provider_connection(
    conn: sqlite3.Connection,
    ctx: AuthContext,
    cipher: CipherBox,
    payload: Dict[str, Any],
    ip_address: str = "",
) -> Dict[str, Any]:
    require_permission(ctx, "provider.write")
    existing = conn.execute(
        "SELECT * FROM provider_connections WHERE tenant_id = ?", (ctx.tenant_id,)
    ).fetchone()

    provider_name = str(payload.get("provider_name") or (existing["provider_name"] if existing else "Certified eTIMS Partner")).strip()
    environment = str(payload.get("environment") or (existing["environment"] if existing else "sandbox")).strip()
    if environment not in ("sandbox", "production"):
        raise ValueError("environment must be 'sandbox' or 'production'")
    endpoint_url = str(payload.get("endpoint_url") or (existing["endpoint_url"] if existing else "https://sandbox.partner-etims.example.ke/v1")).strip()
    auth_mode = str(payload.get("auth_mode") or (existing["auth_mode"] if existing else "api_key")).strip()
    if auth_mode not in ("api_key", "oauth_client"):
        raise ValueError("auth_mode must be 'api_key' or 'oauth_client'")

    api_key_raw = str(payload.get("api_key", "")).strip()
    client_secret_raw = str(payload.get("client_secret", "")).strip()
    webhook_secret_raw = str(payload.get("webhook_secret", "")).strip()

    if api_key_raw or client_secret_raw:
        creds_obj = {"api_key": api_key_raw, "client_secret": client_secret_raw}
        credentials_enc = cipher.encrypt_json(creds_obj, aad=f"tenant:{ctx.tenant_id}:provider_creds")
        secret_hint = mask_secret(api_key_raw or client_secret_raw)
    elif existing:
        credentials_enc = existing["credentials_enc"]
        secret_hint = existing["secret_hint"]
    else:
        raise ValueError("Initial provider configuration requires an API key or client secret.")

    if webhook_secret_raw:
        webhook_secret_enc = cipher.encrypt_text(
            webhook_secret_raw, aad=f"tenant:{ctx.tenant_id}:webhook_secret"
        )
        webhook_secret_hint = mask_secret(webhook_secret_raw)
    elif existing:
        webhook_secret_enc = existing["webhook_secret_enc"]
        webhook_secret_hint = existing["webhook_secret_hint"]
    else:
        raise ValueError("Initial provider configuration requires a webhook secret.")

    polling_enabled = 1 if payload.get("polling_enabled", True) else 0
    polling_interval_sec = max(15, int(payload.get("polling_interval_sec", existing["polling_interval_sec"] if existing else 60)))
    rate_limit_rpm = max(10, int(payload.get("rate_limit_rpm", existing["rate_limit_rpm"] if existing else 120)))
    now = utc_now_iso()

    if existing:
        conn.execute(
            """
            UPDATE provider_connections
            SET provider_name = ?, environment = ?, endpoint_url = ?, auth_mode = ?,
                credentials_enc = ?, secret_hint = ?, webhook_secret_enc = ?, webhook_secret_hint = ?,
                polling_enabled = ?, polling_interval_sec = ?, rate_limit_rpm = ?,
                status = 'untested', updated_at = ?
            WHERE tenant_id = ?
            """,
            (
                provider_name,
                environment,
                endpoint_url,
                auth_mode,
                credentials_enc,
                secret_hint,
                webhook_secret_enc,
                webhook_secret_hint,
                polling_enabled,
                polling_interval_sec,
                rate_limit_rpm,
                now,
                ctx.tenant_id,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO provider_connections (
                tenant_id, provider_name, adapter_type, environment, endpoint_url, auth_mode,
                credentials_enc, secret_hint, webhook_secret_enc, webhook_secret_hint,
                status, rate_limit_rpm, polling_enabled, polling_interval_sec, created_at, updated_at
            ) VALUES (?, ?, 'simba_etims_partner_v1', ?, ?, ?, ?, ?, ?, ?, 'untested', ?, ?, ?, ?, ?)
            """,
            (
                ctx.tenant_id,
                provider_name,
                environment,
                endpoint_url,
                auth_mode,
                credentials_enc,
                secret_hint,
                webhook_secret_enc,
                webhook_secret_hint,
                rate_limit_rpm,
                polling_enabled,
                polling_interval_sec,
                now,
                now,
            ),
        )

    record_audit_event(
        conn,
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        actor_role=ctx.role,
        action="provider.connection_saved",
        resource_type="provider_connection",
        resource_id=str(ctx.tenant_id),
        details={
            "provider_name": provider_name,
            "environment": environment,
            "auth_mode": auth_mode,
            "secret_hint": secret_hint,
            "webhook_secret_hint": webhook_secret_hint,
        },
        ip_address=ip_address,
    )
    return get_provider_connection_summary(conn, ctx.tenant_id) or {}
