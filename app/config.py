"""Application configuration and operational constants."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

REGULATORY_NOTICE = (
    "TaxBridge Ops is an operational monitoring and reconciliation layer around an "
    "existing KRA-certified eTIMS integration. It is NOT a KRA-certified integrator, "
    "does not replace KRA eTIMS, and does not issue tax advice or alter invoices."
)

VALID_ROLES = (
    "vendor_admin",
    "cto_developer",
    "support_lead",
    "finance_ops",
)

ROLE_LABELS = {
    "vendor_admin": "Vendor Admin",
    "cto_developer": "CTO / Developer",
    "support_lead": "Support Lead",
    "finance_ops": "Finance / Ops",
}

VALID_DEVICE_TYPES = ("OSCU", "VSCU")

NORMALIZED_STATUSES = (
    "queued",
    "submitted",
    "accepted",
    "rejected",
    "unknown_timeout",
    "pending_reconciliation",
    "dead_letter",
    "reconciled_accepted",
    "reconciled_rejected",
)

NEXT_ACTIONS = (
    "no_action",
    "reconcile",
    "retry_eligible",
    "contact_provider",
)


@dataclass
class Settings:
    host: str
    port: int
    db_path: Path
    key_path: Path
    web_dir: Path
    schema_path: Path
    master_key_env: str
    session_ttl_seconds: int = 86400
    max_webhook_age_seconds: int = 300
    max_webhook_future_skew_seconds: int = 60
    max_request_body_bytes: int = 1_048_576  # 1 MiB
    default_max_retries: int = 3
    base_backoff_seconds: int = 30
    max_backoff_seconds: int = 900
    external_request_timeout_seconds: float = 5.0
    cookie_secure: bool = False
    enable_background_worker: bool = True

    @classmethod
    def from_env(cls) -> "Settings":
        port_raw = os.environ.get("PORT", "8103")
        try:
            port = int(port_raw)
        except ValueError:
            port = 8103

        db_path = Path(
            os.environ.get(
                "TAXBRIDGE_DB_PATH",
                str(PROJECT_ROOT / "db" / "taxbridge_ops.db"),
            )
        )
        key_path = Path(
            os.environ.get(
                "TAXBRIDGE_KEY_PATH",
                str(PROJECT_ROOT / ".keys" / "master.key"),
            )
        )
        cookie_secure = os.environ.get("TAXBRIDGE_COOKIE_SECURE", "0") == "1"

        return cls(
            host=os.environ.get("TAXBRIDGE_HOST", "127.0.0.1"),
            port=port,
            db_path=db_path,
            key_path=key_path,
            web_dir=PROJECT_ROOT / "web",
            schema_path=PROJECT_ROOT / "db" / "schema.sql",
            master_key_env=os.environ.get("TAXBRIDGE_MASTER_KEY", ""),
            cookie_secure=cookie_secure,
        )
