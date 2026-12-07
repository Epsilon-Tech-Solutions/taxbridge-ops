"""Database initialization and realistic multi-tenant pilot seeding."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from typing import Dict

from app.audit import record_audit_event
from app.auth import AuthContext, ROLE_PERMISSIONS
from app.config import Settings
from app.crypto import (
    CipherBox,
    hash_password,
    load_or_create_master_key,
    mask_kra_pin,
    mask_secret,
    redact_sensitive_dict,
)
from app.db import db_session, initialize_database, iso_from_dt, utc_now
from app.ledger import append_transaction_event
from app.reconciliation import run_reconciliation

DEMO_CREDENTIALS = {
    "savannapos": {
        "vendor_admin": ("admin@savannapos.co.ke", "SavannaAdmin!2026"),
        "cto_developer": ("cto@savannapos.co.ke", "SavannaCto!2026"),
        "support_lead": ("support@savannapos.co.ke", "SavannaSupport!2026"),
        "finance_ops": ("finance@savannapos.co.ke", "SavannaFinance!2026"),
        "webhook_secret": "whsec_savanna_sandbox_9f8a7b6c5d4e3f2a1b",
    },
    "riftvalley": {
        "vendor_admin": ("admin@riftvalleyerp.co.ke", "RiftAdmin!2026"),
        "support_lead": ("support@riftvalleyerp.co.ke", "RiftSupport!2026"),
        "webhook_secret": "whsec_riftvalley_sandbox_4c3d2e1f0a9b8c7d",
    },
}


def seed_if_empty(settings: Settings) -> bool:
    """Initialize DB and seed sample tenants only if no tenants exist yet."""
    initialize_database(settings)
    master_key = load_or_create_master_key(settings.key_path, settings.master_key_env)
    cipher = CipherBox(master_key)
    with db_session(settings.db_path) as conn:
        cnt = conn.execute("SELECT COUNT(*) AS c FROM tenants").fetchone()["c"]
        if cnt > 0:
            return False
        _populate_seed_data(conn, cipher)
    return True


def reset_and_seed(settings: Settings) -> None:
    """Wipe existing SQLite DB files and re-initialize + seed clean pilot data."""
    for suffix in ("", "-wal", "-shm"):
        p = settings.db_path.parent / f"{settings.db_path.name}{suffix}"
        if p.exists():
            p.unlink()
    initialize_database(settings)
    master_key = load_or_create_master_key(settings.key_path, settings.master_key_env)
    cipher = CipherBox(master_key)
    with db_session(settings.db_path) as conn:
        _populate_seed_data(conn, cipher)


def _populate_seed_data(conn: sqlite3.Connection, cipher: CipherBox) -> None:
    now_dt = utc_now()

    def ts(minutes_ago: int = 0) -> str:
        return iso_from_dt(now_dt - timedelta(minutes=minutes_ago))

    # =========================================================================
    # TENANT 1: SavannaPOS Solutions Ltd
    # =========================================================================
    t1_id = int(
        conn.execute(
            """
            INSERT INTO tenants (slug, name, plan, status, retention_days, created_at, updated_at)
            VALUES ('savannapos', 'SavannaPOS Solutions Ltd', 'Vendor Pro', 'active', 90, ?, ?)
            """,
            (ts(4320), ts(10)),
        ).lastrowid
    )

    t1_users: Dict[str, int] = {}
    for role, full_name, email, pw in (
        ("vendor_admin", "Wanjiku Kamau", "admin@savannapos.co.ke", "SavannaAdmin!2026"),
        ("cto_developer", "Brian Ochieng", "cto@savannapos.co.ke", "SavannaCto!2026"),
        ("support_lead", "Faith Muthoni", "support@savannapos.co.ke", "SavannaSupport!2026"),
        ("finance_ops", "David Kiprop", "finance@savannapos.co.ke", "SavannaFinance!2026"),
    ):
        uid = int(
            conn.execute(
                """
                INSERT INTO users (email, full_name, password_hash, email_verified, mfa_enabled, is_active, created_at)
                VALUES (?, ?, ?, 1, 1, 1, ?)
                """,
                (email, full_name, hash_password(pw), ts(4300)),
            ).lastrowid
        )
        conn.execute(
            """
            INSERT INTO tenant_user_roles (tenant_id, user_id, role, invited_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (t1_id, uid, role, t1_users.get("vendor_admin"), ts(4300)),
        )
        t1_users[role] = uid

    t1_api_key = "sk_sandbox_savanna_partner_8831ab7e4c"
    t1_wh_secret = DEMO_CREDENTIALS["savannapos"]["webhook_secret"]
    conn.execute(
        """
        INSERT INTO provider_connections (
            tenant_id, provider_name, adapter_type, environment, endpoint_url, auth_mode,
            credentials_enc, secret_hint, webhook_secret_enc, webhook_secret_hint,
            status, last_tested_at, last_success_at, last_diagnostic, permissions_json,
            rate_limit_rpm, polling_enabled, polling_interval_sec, last_polled_at, created_at, updated_at
        ) VALUES (?, ?, 'simba_etims_partner_v1', 'sandbox', ?, 'api_key', ?, ?, ?, ?, 'connected', ?, ?, ?, ?, 120, 1, 60, ?, ?, ?)
        """,
        (
            t1_id,
            "SimbaPay KRA-Verified eTIMS Gateway",
            "https://sandbox.simbapay-etims.example.ke/api/v1",
            cipher.encrypt_json({"api_key": t1_api_key, "client_secret": ""}, aad=f"tenant:{t1_id}:provider_creds"),
            mask_secret(t1_api_key),
            cipher.encrypt_text(t1_wh_secret, aad=f"tenant:{t1_id}:webhook_secret"),
            mask_secret(t1_wh_secret),
            ts(20),
            ts(12),
            "Partner gateway reachable within 5.0s timeout budget; certified endpoint verified (sandbox).",
            json.dumps(["invoices:submit", "invoices:status", "webhooks:verify", "reconcile:read"]),
            ts(15),
            ts(4200),
            ts(15),
        ),
    )

    # Businesses -> Branches -> Devices for Tenant 1
    b_kfm = int(
        conn.execute(
            """
            INSERT INTO businesses (tenant_id, name, registration_ref, kra_pin_masked, kra_pin_enc, provider_business_id, status, created_at)
            VALUES (?, 'Kilimani Fresh Mart Ltd', 'PVT-KFM-2021', ?, ?, 'PRV-BIZ-KFM-01', 'active', ?)
            """,
            (t1_id, mask_kra_pin("P051442982Q"), cipher.encrypt_text("P051442982Q", aad=f"tenant:{t1_id}:kra_pin"), ts(4000)),
        ).lastrowid
    )
    b_mmp = int(
        conn.execute(
            """
            INSERT INTO businesses (tenant_id, name, registration_ref, kra_pin_masked, kra_pin_enc, provider_business_id, status, created_at)
            VALUES (?, 'Mombasa MedCare Pharmacy', 'PVT-MMP-2023', ?, ?, 'PRV-BIZ-MMP-02', 'active', ?)
            """,
            (t1_id, mask_kra_pin("P052881019K"), cipher.encrypt_text("P052881019K", aad=f"tenant:{t1_id}:kra_pin"), ts(3900)),
        ).lastrowid
    )

    br_klm = int(
        conn.execute(
            """
            INSERT INTO branches (tenant_id, business_id, name, branch_code, provider_branch_id, location, status, created_at)
            VALUES (?, ?, 'Kilimani Flagship', 'BR-KLM-01', 'PRV-BR-001', 'Nairobi, Argwings Kodhek Rd', 'active', ?)
            """,
            (t1_id, b_kfm, ts(3800)),
        ).lastrowid
    )
    br_wst = int(
        conn.execute(
            """
            INSERT INTO branches (tenant_id, business_id, name, branch_code, provider_branch_id, location, status, created_at)
            VALUES (?, ?, 'Westlands Express', 'BR-WST-02', 'PRV-BR-002', 'Nairobi, Waiyaki Way', 'active', ?)
            """,
            (t1_id, b_kfm, ts(3800)),
        ).lastrowid
    )
    br_nyl = int(
        conn.execute(
            """
            INSERT INTO branches (tenant_id, business_id, name, branch_code, provider_branch_id, location, status, created_at)
            VALUES (?, ?, 'Nyali Centre Branch', 'BR-NYL-01', 'PRV-BR-003', 'Mombasa, Links Rd', 'active', ?)
            """,
            (t1_id, b_mmp, ts(3700)),
        ).lastrowid
    )

    dev_klm_1 = int(
        conn.execute(
            """
            INSERT INTO devices (tenant_id, business_id, branch_id, name, device_type, serial_number, provider_device_id, mapping_status, last_heartbeat_at, created_at)
            VALUES (?, ?, ?, 'POS Counter 1', 'OSCU', 'KRA-OSCU-KLM-001', 'PRV-DEV-101', 'mapped', ?, ?)
            """,
            (t1_id, b_kfm, br_klm, ts(5), ts(3600)),
        ).lastrowid
    )
    dev_klm_2 = int(
        conn.execute(
            """
            INSERT INTO devices (tenant_id, business_id, branch_id, name, device_type, serial_number, provider_device_id, mapping_status, last_heartbeat_at, created_at)
            VALUES (?, ?, ?, 'POS Counter 2', 'OSCU', 'KRA-OSCU-KLM-002', 'PRV-DEV-102', 'mapped', ?, ?)
            """,
            (t1_id, b_kfm, br_klm, ts(8), ts(3600)),
        ).lastrowid
    )
    dev_wst_1 = int(
        conn.execute(
            """
            INSERT INTO devices (tenant_id, business_id, branch_id, name, device_type, serial_number, provider_device_id, mapping_status, last_heartbeat_at, created_at)
            VALUES (?, ?, ?, 'Backoffice Bulk Invoicer', 'VSCU', 'KRA-VSCU-WST-101', 'PRV-DEV-103', 'mapped', ?, ?)
            """,
            (t1_id, b_kfm, br_wst, ts(11), ts(3600)),
        ).lastrowid
    )
    dev_nyl_1 = int(
        conn.execute(
            """
            INSERT INTO devices (tenant_id, business_id, branch_id, name, device_type, serial_number, provider_device_id, mapping_status, last_heartbeat_at, created_at)
            VALUES (?, ?, ?, 'Dispensary Terminal A', 'OSCU', 'KRA-OSCU-NYL-201', 'PRV-DEV-201', 'mapped', ?, ?)
            """,
            (t1_id, b_mmp, br_nyl, ts(7), ts(3500)),
        ).lastrowid
    )
    conn.execute(
        """
        INSERT INTO devices (tenant_id, business_id, branch_id, name, device_type, serial_number, provider_device_id, mapping_status, last_heartbeat_at, created_at)
        VALUES (?, ?, ?, 'Unmapped Spare Terminal', 'VSCU', 'KRA-VSCU-NYL-299', '', 'unmapped', NULL, ?)
        """,
        (t1_id, b_mmp, br_nyl, ts(1200)),
    )

    def add_tx(
        *,
        tenant_id: int,
        biz_id: int,
        branch_id: int,
        device_id: int,
        inv_id: str,
        amount: float,
        corr_id: str,
        norm_status: str,
        raw_status: str,
        prv_tx_id: str = "",
        prv_receipt: str = "",
        err_code: str = "",
        err_cat: str = "",
        msg: str = "",
        retryable: int = 0,
        retry_count: int = 0,
        seq: int = 2,
        mins_ago: int = 60,
        upstream_status: str = "",
        upstream_raw: str = "",
        skip_integration: bool = False,
    ) -> int:
        tax = round(amount * 0.16 / 1.16, 2)
        src_payload = redact_sensitive_dict(
            {
                "source_invoice_id": inv_id,
                "currency": "KES",
                "total_amount": amount,
                "tax_amount": tax,
                "buyer_pin": "A004411229B",
                "buyer_name": "Retail Customer",
            },
            redact_pii=True,
        )
        src_id = int(
            conn.execute(
                """
                INSERT INTO source_transactions (
                    tenant_id, business_id, branch_id, device_id, source_invoice_id,
                    doc_type, currency, total_amount, tax_amount, customer_ref_masked,
                    source_payload_redacted_enc, source_created_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 'invoice', 'KES', ?, ?, 'Customer-Redacted', ?, ?, ?)
                """,
                (
                    tenant_id,
                    biz_id,
                    branch_id,
                    device_id,
                    inv_id,
                    amount,
                    tax,
                    cipher.encrypt_json(src_payload, aad=f"tenant:{tenant_id}:source_payload"),
                    ts(mins_ago + 2),
                    ts(mins_ago + 2),
                ),
            ).lastrowid
        )
        if skip_integration:
            return 0

        ack_at = ts(mins_ago) if norm_status in ("accepted", "reconciled_accepted") else None
        it_id = int(
            conn.execute(
                """
                INSERT INTO integration_transactions (
                    tenant_id, source_transaction_id, business_id, branch_id, device_id,
                    provider_tx_id, provider_receipt_no, correlation_id, normalized_status,
                    raw_provider_status, provider_error_code, provider_error_category,
                    provider_message, is_retryable, last_event_seq, last_event_at,
                    retry_count, max_retries, requires_manual_approval, submitted_at,
                    acknowledged_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 3, 1, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    src_id,
                    biz_id,
                    branch_id,
                    device_id,
                    prv_tx_id,
                    prv_receipt,
                    corr_id,
                    norm_status,
                    raw_status,
                    err_code,
                    err_cat,
                    msg,
                    retryable,
                    seq,
                    ts(mins_ago),
                    retry_count,
                    ts(mins_ago + 1),
                    ack_at,
                    ts(mins_ago + 2),
                    ts(mins_ago),
                ),
            ).lastrowid
        )

        append_transaction_event(
            conn,
            tenant_id=tenant_id,
            integration_transaction_id=it_id,
            source_transaction_id=src_id,
            correlation_id=corr_id,
            event_type="source_received",
            normalized_status="submitted",
            raw_provider_status="DISPATCHING",
            actor_type="system",
            actor_id="pos_connector",
            summary=f"Source invoice {inv_id} received and queued for upstream certified gateway.",
            cipher=cipher,
            occurred_at=ts(mins_ago + 2),
        )

        evt_type = (
            "timeout_unknown"
            if norm_status == "unknown_timeout"
            else (
                "dead_lettered"
                if norm_status == "dead_letter"
                else (
                    "reconciliation_checked"
                    if norm_status == "reconciled_accepted"
                    else ("accepted" if norm_status == "accepted" else ("queued" if norm_status in ("queued", "submitted") else "rejected"))
                )
            )
        )
        append_transaction_event(
            conn,
            tenant_id=tenant_id,
            integration_transaction_id=it_id,
            source_transaction_id=src_id,
            correlation_id=corr_id,
            event_type=evt_type,
            normalized_status=norm_status,
            raw_provider_status=raw_status,
            actor_type="system",
            actor_id="upstream_adapter",
            summary=msg,
            details={"provider_tx_id": prv_tx_id, "error_code": err_code},
            cipher=cipher,
            occurred_at=ts(mins_ago),
        )

        if upstream_status:
            conn.execute(
                """
                INSERT INTO simulated_upstream_records (
                    tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
                    upstream_status, raw_provider_status, error_code, error_category,
                    message, total_amount, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    inv_id,
                    prv_tx_id or f"PRV-UP-{src_id}",
                    prv_receipt,
                    upstream_status,
                    upstream_raw or raw_status,
                    err_code,
                    err_cat,
                    msg,
                    amount,
                    ts(mins_ago),
                ),
            )
        return it_id

    # 12 realistic Tenant 1 transactions
    add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_klm, device_id=dev_klm_1,
        inv_id="INV-KLM-2026-1001", amount=14500.0, corr_id="corr-klm-1001",
        norm_status="accepted", raw_status="ETIMS_000_ACCEPTED",
        prv_tx_id="PRV-9001001", prv_receipt="KRA-RCP-881001",
        msg="Invoice accepted and signed via KRA-verified partner.",
        mins_ago=240, upstream_status="accepted",
    )
    add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_wst, device_id=dev_wst_1,
        inv_id="INV-KLM-2026-1002", amount=86200.0, corr_id="corr-wst-1002",
        norm_status="accepted", raw_status="ETIMS_000_ACCEPTED",
        prv_tx_id="PRV-9001002", prv_receipt="KRA-RCP-881002",
        msg="VSCU bulk invoice batch acknowledged.",
        mins_ago=180, upstream_status="accepted",
    )
    # Timeout #1: Upstream actually accepted it! Reconcile proves duplicate prevention.
    add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_klm, device_id=dev_klm_2,
        inv_id="INV-KLM-2026-1003", amount=23800.0, corr_id="corr-klm-1003",
        norm_status="unknown_timeout", raw_status="HTTP_504_GATEWAY_TIMEOUT",
        err_code="HTTP_504_GATEWAY_TIMEOUT", err_cat="ambiguous_timeout",
        msg="Gateway read timeout after request transmission. Reconcile before any retry.",
        mins_ago=55, upstream_status="accepted", upstream_raw="ETIMS_000_ACCEPTED",
        prv_receipt="KRA-RCP-881003",
    )
    # Timeout #2: Upstream never got it! Reconcile unlocks safe retry.
    add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_wst, device_id=dev_wst_1,
        inv_id="INV-WST-2026-1004", amount=41000.0, corr_id="corr-wst-1004",
        norm_status="unknown_timeout", raw_status="CONN_RESET_POST_WRITE",
        err_code="CONN_RESET_POST_WRITE", err_cat="ambiguous_timeout",
        msg="TCP reset after write on VSCU relay. Outcome unknown until reconciled.",
        mins_ago=40, upstream_status="not_found", upstream_raw="ETIMS_NOT_FOUND",
    )
    # Retryable rejection (1 prior attempt)
    tx_1005 = add_tx(
        tenant_id=t1_id, biz_id=b_mmp, branch_id=br_nyl, device_id=dev_nyl_1,
        inv_id="INV-NYL-2026-1005", amount=9450.0, corr_id="corr-nyl-1005",
        norm_status="rejected", raw_status="ETIMS_ERR_RATE_LIMIT_429",
        prv_tx_id="PRV-9001005", err_code="ETIMS_ERR_RATE_LIMIT_429", err_cat="rate_limited",
        msg="Partner rate limit 429 received; eligible for idempotent retry after approval.",
        retryable=1, retry_count=1, mins_ago=30, upstream_status="rejected_retryable",
    )
    conn.execute(
        """
        INSERT INTO retry_attempts (
            tenant_id, integration_transaction_id, idempotency_key, attempt_number,
            triggered_by, approval_by, status, provider_response_status, error_category,
            error_message, backoff_seconds, scheduled_for, executed_at, created_at
        ) VALUES (?, ?, 'idem-nyl-1005-att-1', 1, ?, ?, 'failed_retryable', 'ETIMS_ERR_RATE_LIMIT_429',
                  'rate_limited', 'Partner rate limit 429; scheduled backoff', 35, ?, ?, ?)
        """,
        (t1_id, tx_1005, t1_users["support_lead"], t1_users["support_lead"], ts(35), ts(36), ts(36)),
    )
    # Terminal validation error
    add_tx(
        tenant_id=t1_id, biz_id=b_mmp, branch_id=br_nyl, device_id=dev_nyl_1,
        inv_id="INV-NYL-2026-1006", amount=5200.0, corr_id="corr-nyl-1006",
        norm_status="rejected", raw_status="ETIMS_ERR_INVALID_TAX_CODE",
        prv_tx_id="PRV-9001006", err_code="ETIMS_ERR_INVALID_TAX_CODE", err_cat="validation_error",
        msg="Invalid tax item classification code on source line. Fix SKU tax mapping before resubmission.",
        retryable=0, mins_ago=70, upstream_status="rejected_terminal",
    )
    # Dead letter exhausted
    tx_1007 = add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_klm, device_id=dev_klm_1,
        inv_id="INV-KLM-2026-1007", amount=18900.0, corr_id="corr-klm-1007",
        norm_status="dead_letter", raw_status="ETIMS_ERR_UPSTREAM_503",
        prv_tx_id="PRV-9001007", err_code="ETIMS_ERR_UPSTREAM_503", err_cat="transient_provider_error",
        msg="Exhausted 3 retry attempts due to sustained 503 upstream outage. Moved to dead-letter queue.",
        retryable=0, retry_count=3, mins_ago=95, upstream_status="rejected_retryable",
    )
    conn.execute(
        """
        INSERT INTO background_jobs (
            tenant_id, job_type, status, reference_id, payload_json, attempts, max_attempts,
            run_after, last_error, created_at, completed_at
        ) VALUES (?, 'retry_execute', 'dead_letter', ?, '{"source_invoice_id":"INV-KLM-2026-1007"}', 3, 3, ?, 'Upstream 503 exhausted', ?, ?)
        """,
        (t1_id, str(tx_1007), ts(95), ts(100), ts(95)),
    )
    # Queued VSCU invoice whose upstream record is ready to be picked up by Controlled Poll Sync!
    add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_wst, device_id=dev_wst_1,
        inv_id="INV-WST-2026-1008", amount=31400.0, corr_id="corr-wst-1008",
        norm_status="queued", raw_status="VSCU_BATCH_QUEUED",
        prv_tx_id="PRV-9001008", prv_receipt="KRA-RCP-881008",
        msg="Queued in VSCU partner batch awaiting poll or callback.",
        mins_ago=25, upstream_status="accepted", upstream_raw="ETIMS_000_ACCEPTED",
    )
    # Reconciled accepted history item
    add_tx(
        tenant_id=t1_id, biz_id=b_mmp, branch_id=br_nyl, device_id=dev_nyl_1,
        inv_id="INV-NYL-2026-1009", amount=12100.0, corr_id="corr-nyl-1009",
        norm_status="reconciled_accepted", raw_status="ETIMS_000_ACCEPTED",
        prv_tx_id="PRV-9001009", prv_receipt="KRA-RCP-881009",
        msg="Earlier timeout reconciled against upstream partner; confirmed accepted.",
        mins_ago=140, upstream_status="accepted",
    )
    # Retryable device sync rejection (0 attempts yet)
    add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_klm, device_id=dev_klm_2,
        inv_id="INV-KLM-2026-1010", amount=7750.0, corr_id="corr-klm-1010",
        norm_status="rejected", raw_status="ETIMS_ERR_DEVICE_SYNC",
        prv_tx_id="PRV-9001010", err_code="ETIMS_ERR_DEVICE_SYNC", err_cat="device_sync_pending",
        msg="OSCU device sequence sync pending; eligible for manual approval and retry.",
        retryable=1, retry_count=0, mins_ago=18, upstream_status="rejected_retryable",
    )
    # Missing in integration (source only)
    add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_klm, device_id=dev_klm_1,
        inv_id="INV-KLM-2026-1011", amount=4300.0, corr_id="corr-klm-1011",
        norm_status="queued", raw_status="", msg="", mins_ago=300, skip_integration=True,
    )
    # Conflicting status (local submitted vs upstream accepted)
    add_tx(
        tenant_id=t1_id, biz_id=b_kfm, branch_id=br_klm, device_id=dev_klm_1,
        inv_id="INV-KLM-2026-1012", amount=15800.0, corr_id="corr-klm-1012",
        norm_status="submitted", raw_status="PENDING_ASYNC",
        prv_tx_id="PRV-9001012", prv_receipt="KRA-RCP-881012",
        msg="Awaiting confirmation locally while partner settled invoice.",
        mins_ago=90, upstream_status="accepted", upstream_raw="ETIMS_000_ACCEPTED",
    )
    # Unmatched upstream settlement record (direct portal / untracked submission)
    conn.execute(
        """
        INSERT INTO simulated_upstream_records (
            tenant_id, source_invoice_id, provider_tx_id, provider_receipt_no,
            upstream_status, raw_provider_status, error_code, error_category,
            message, total_amount, updated_at
        ) VALUES (?, 'EXT-PORTAL-9001', 'PRV-EXT-9001', 'KRA-RCP-EXT-9001', 'accepted',
                  'ETIMS_000_ACCEPTED', '', '', 'Submitted outside POS ledger', 29500.0, ?)
        """,
        (t1_id, ts(110)),
    )

    # Seeded alert rules & sanitized outbox alerts for Tenant 1
    r1_id = int(
        conn.execute(
            """
            INSERT INTO notification_preferences (
                tenant_id, rule_name, event_trigger, threshold_count, window_minutes,
                channel, destination_email, is_enabled, created_at, updated_at
            ) VALUES (?, 'Unknown Timeout Immediate Alert', 'unknown_timeout', 1, 15, 'email', 'ops-alerts@savannapos.co.ke', 1, ?, ?)
            """,
            (t1_id, ts(3000), ts(3000)),
        ).lastrowid
    )
    r2_id = int(
        conn.execute(
            """
            INSERT INTO notification_preferences (
                tenant_id, rule_name, event_trigger, threshold_count, window_minutes,
                channel, destination_email, is_enabled, created_at, updated_at
            ) VALUES (?, 'Dead-Letter Escalation', 'dead_letter', 1, 30, 'email', 'oncall-eng@savannapos.co.ke', 1, ?, ?)
            """,
            (t1_id, ts(3000), ts(3000)),
        ).lastrowid
    )
    conn.execute(
        """
        INSERT INTO notification_preferences (
            tenant_id, rule_name, event_trigger, threshold_count, window_minutes,
            channel, destination_email, is_enabled, created_at, updated_at
        ) VALUES (?, 'Reconciliation Conflict Summary', 'reconciliation_conflict', 1, 60, 'email', 'finance@savannapos.co.ke', 1, ?, ?)
        """,
        (t1_id, ts(3000), ts(3000)),
    )

    conn.execute(
        """
        INSERT INTO notification_outbox (
            tenant_id, rule_id, recipient_email, subject, body_sanitized,
            severity, correlation_id, status, created_at, sent_at
        ) VALUES (?, ?, 'ops-alerts@savannapos.co.ke',
                  '[TaxBridge Ops][HIGH] SavannaPOS Solutions Ltd: Unknown Timeout Immediate Alert',
                  'Operational alert triggered for workspace SavannaPOS Solutions Ltd. Source Reference: INV-KLM-2026-1003. Endpoint: branch=BR-KLM-01, device=KRA-OSCU-KLM-002. Error Category: ambiguous_timeout. Correlation ID: corr-klm-1003. Notice: Taxpayer PII, KRA PINs, and invoice payload contents are intentionally omitted from notifications.',
                  'high', 'corr-klm-1003', 'sent_simulated', ?, ?)
        """,
        (t1_id, r1_id, ts(55), ts(55)),
    )
    conn.execute(
        """
        INSERT INTO notification_outbox (
            tenant_id, rule_id, recipient_email, subject, body_sanitized,
            severity, correlation_id, status, created_at, sent_at
        ) VALUES (?, ?, 'oncall-eng@savannapos.co.ke',
                  '[TaxBridge Ops][CRITICAL] SavannaPOS Solutions Ltd: Dead-Letter Escalation',
                  'Operational alert triggered for workspace SavannaPOS Solutions Ltd. Source Reference: INV-KLM-2026-1007. Endpoint: branch=BR-KLM-01, device=KRA-OSCU-KLM-001. Error Category: transient_provider_error. Correlation ID: corr-klm-1007. Moved to dead-letter queue after 3 attempts. Notice: Taxpayer PII, KRA PINs, and invoice payload contents are intentionally omitted from notifications.',
                  'critical', 'corr-klm-1007', 'sent_simulated', ?, ?)
        """,
        (t1_id, r2_id, ts(95), ts(95)),
    )

    # Seeded webhook event example for Tenant 1
    wh_sample = redact_sensitive_dict(
        {
            "event_id": "evt_seed_klm_1001",
            "source_invoice_id": "INV-KLM-2026-1001",
            "raw_provider_status": "ETIMS_000_ACCEPTED",
            "buyer_pin": "A004411229B",
        },
        redact_pii=True,
    )
    conn.execute(
        """
        INSERT INTO webhook_events (
            tenant_id, provider_event_id, event_timestamp, event_seq, signature_hash,
            signature_valid, replay_rejected, processing_state, raw_headers_redacted,
            payload_enc, payload_redacted_summary, correlation_id, received_at, processed_at
        ) VALUES (?, 'evt_seed_klm_1001', 1765090000, 2, 'seed_sig_hash_1001', 1, 0, 'processed',
                  '{"x-provider-signature":"[REDACTED_SECRET]"}', ?, ?, 'corr-klm-1001', ?, ?)
        """,
        (
            t1_id,
            cipher.encrypt_json(wh_sample, aad=f"tenant:{t1_id}:webhook_payload"),
            json.dumps({"event_id": "evt_seed_klm_1001", "source_invoice_id": "INV-KLM-2026-1001", "raw_provider_status": "ETIMS_000_ACCEPTED"}),
            ts(240),
            ts(239),
        ),
    )

    # Initial reconciliation run for Tenant 1
    t1_finance_ctx = AuthContext(
        user_id=t1_users["finance_ops"],
        email="finance@savannapos.co.ke",
        full_name="David Kiprop",
        tenant_id=t1_id,
        tenant_slug="savannapos",
        tenant_name="SavannaPOS Solutions Ltd",
        tenant_status="active",
        tenant_plan="Vendor Pro",
        role="finance_ops",
        csrf_token="seed",
        session_id=0,
        permissions=ROLE_PERMISSIONS["finance_ops"],
    )
    run_reconciliation(conn, t1_finance_ctx, run_type="scheduled", ip_address="127.0.0.1")

    record_audit_event(
        conn,
        tenant_id=t1_id,
        actor_user_id=t1_users["vendor_admin"],
        actor_email="admin@savannapos.co.ke",
        actor_role="vendor_admin",
        action="provider.connection_tested",
        resource_type="provider_connection",
        resource_id=str(t1_id),
        details={"environment": "sandbox", "status": "connected"},
        created_at=ts(20),
    )

    # =========================================================================
    # TENANT 2: RiftValley ERP Systems (completely isolated second tenant)
    # =========================================================================
    t2_id = int(
        conn.execute(
            """
            INSERT INTO tenants (slug, name, plan, status, retention_days, created_at, updated_at)
            VALUES ('riftvalley', 'RiftValley ERP Systems', 'Growth', 'active', 90, ?, ?)
            """,
            (ts(3000), ts(15)),
        ).lastrowid
    )

    t2_admin_id = int(
        conn.execute(
            """
            INSERT INTO users (email, full_name, password_hash, email_verified, mfa_enabled, is_active, created_at)
            VALUES ('admin@riftvalleyerp.co.ke', 'Mercy Chebet', ?, 1, 0, 1, ?)
            """,
            (hash_password("RiftAdmin!2026"), ts(2900)),
        ).lastrowid
    )
    conn.execute(
        "INSERT INTO tenant_user_roles (tenant_id, user_id, role, created_at) VALUES (?, ?, 'vendor_admin', ?)",
        (t2_id, t2_admin_id, ts(2900)),
    )

    t2_sup_id = int(
        conn.execute(
            """
            INSERT INTO users (email, full_name, password_hash, email_verified, mfa_enabled, is_active, created_at)
            VALUES ('support@riftvalleyerp.co.ke', 'Peter Mutua', ?, 1, 0, 1, ?)
            """,
            (hash_password("RiftSupport!2026"), ts(2800)),
        ).lastrowid
    )
    conn.execute(
        "INSERT INTO tenant_user_roles (tenant_id, user_id, role, invited_by, created_at) VALUES (?, ?, 'support_lead', ?, ?)",
        (t2_id, t2_sup_id, t2_admin_id, ts(2800)),
    )

    t2_api_key = "sk_sandbox_riftvalley_erp_5520fe9b1d"
    t2_wh_secret = DEMO_CREDENTIALS["riftvalley"]["webhook_secret"]
    conn.execute(
        """
        INSERT INTO provider_connections (
            tenant_id, provider_name, adapter_type, environment, endpoint_url, auth_mode,
            credentials_enc, secret_hint, webhook_secret_enc, webhook_secret_hint,
            status, last_tested_at, last_success_at, last_diagnostic, permissions_json,
            rate_limit_rpm, polling_enabled, polling_interval_sec, created_at, updated_at
        ) VALUES (?, ?, 'simba_etims_partner_v1', 'sandbox', ?, 'oauth_client', ?, ?, ?, ?, 'connected', ?, ?, ?, ?, 90, 1, 60, ?, ?)
        """,
        (
            t2_id,
            "Highland Certified eTIMS Relay",
            "https://sandbox.highland-etims.example.ke/v1",
            cipher.encrypt_json({"api_key": "", "client_secret": t2_api_key}, aad=f"tenant:{t2_id}:provider_creds"),
            mask_secret(t2_api_key),
            cipher.encrypt_text(t2_wh_secret, aad=f"tenant:{t2_id}:webhook_secret"),
            mask_secret(t2_wh_secret),
            ts(30),
            ts(30),
            "Partner gateway reachable within 5.0s timeout budget; certified endpoint verified (sandbox).",
            json.dumps(["invoices:submit", "invoices:status", "webhooks:verify", "reconcile:read"]),
            ts(2800),
            ts(30),
        ),
    )

    b_eaw = int(
        conn.execute(
            """
            INSERT INTO businesses (tenant_id, name, registration_ref, kra_pin_masked, kra_pin_enc, provider_business_id, status, created_at)
            VALUES (?, 'Eldoret Agrovet Wholesalers', 'PVT-EAW-2022', ?, ?, 'PRV-RV-BIZ-01', 'active', ?)
            """,
            (t2_id, mask_kra_pin("P059771244M"), cipher.encrypt_text("P059771244M", aad=f"tenant:{t2_id}:kra_pin"), ts(2700)),
        ).lastrowid
    )
    b_nll = int(
        conn.execute(
            """
            INSERT INTO businesses (tenant_id, name, registration_ref, kra_pin_masked, kra_pin_enc, provider_business_id, status, created_at)
            VALUES (?, 'Naivasha Lakeview Lodge', 'PVT-NLL-2020', ?, ?, 'PRV-RV-BIZ-02', 'active', ?)
            """,
            (t2_id, mask_kra_pin("P058330177L"), cipher.encrypt_text("P058330177L", aad=f"tenant:{t2_id}:kra_pin"), ts(2700)),
        ).lastrowid
    )

    br_eld = int(
        conn.execute(
            """
            INSERT INTO branches (tenant_id, business_id, name, branch_code, provider_branch_id, location, status, created_at)
            VALUES (?, ?, 'Eldoret Main Depot', 'BR-ELD-01', 'PRV-RV-BR-01', 'Eldoret, Uganda Rd', 'active', ?)
            """,
            (t2_id, b_eaw, ts(2600)),
        ).lastrowid
    )
    br_nvs = int(
        conn.execute(
            """
            INSERT INTO branches (tenant_id, business_id, name, branch_code, provider_branch_id, location, status, created_at)
            VALUES (?, ?, 'Lodge Reception', 'BR-NVS-01', 'PRV-RV-BR-02', 'Naivasha, Moi South Lake Rd', 'active', ?)
            """,
            (t2_id, b_nll, ts(2600)),
        ).lastrowid
    )

    dev_eld = int(
        conn.execute(
            """
            INSERT INTO devices (tenant_id, business_id, branch_id, name, device_type, serial_number, provider_device_id, mapping_status, last_heartbeat_at, created_at)
            VALUES (?, ?, ?, 'Depot Bulk ERP Unit', 'VSCU', 'KRA-VSCU-ELD-01', 'PRV-RV-DEV-01', 'mapped', ?, ?)
            """,
            (t2_id, b_eaw, br_eld, ts(12), ts(2500)),
        ).lastrowid
    )
    dev_nvs = int(
        conn.execute(
            """
            INSERT INTO devices (tenant_id, business_id, branch_id, name, device_type, serial_number, provider_device_id, mapping_status, last_heartbeat_at, created_at)
            VALUES (?, ?, ?, 'Front Desk POS', 'OSCU', 'KRA-OSCU-NVS-01', 'PRV-RV-DEV-02', 'mapped', ?, ?)
            """,
            (t2_id, b_nll, br_nvs, ts(14), ts(2500)),
        ).lastrowid
    )

    add_tx(
        tenant_id=t2_id, biz_id=b_eaw, branch_id=br_eld, device_id=dev_eld,
        inv_id="RV-ELD-2026-2001", amount=125000.0, corr_id="corr-rv-2001",
        norm_status="accepted", raw_status="ETIMS_000_ACCEPTED",
        prv_tx_id="PRV-RV-2001", prv_receipt="KRA-RV-992001",
        msg="Wholesale invoice acknowledged via certified relay.",
        mins_ago=120, upstream_status="accepted",
    )
    add_tx(
        tenant_id=t2_id, biz_id=b_nll, branch_id=br_nvs, device_id=dev_nvs,
        inv_id="RV-NVS-2026-2002", amount=34600.0, corr_id="corr-rv-2002",
        norm_status="unknown_timeout", raw_status="HTTP_504_GATEWAY_TIMEOUT",
        err_code="HTTP_504_GATEWAY_TIMEOUT", err_cat="ambiguous_timeout",
        msg="Partner gateway timeout during check-out billing.",
        mins_ago=45, upstream_status="accepted", upstream_raw="ETIMS_000_ACCEPTED",
        prv_receipt="KRA-RV-992002",
    )
    add_tx(
        tenant_id=t2_id, biz_id=b_eaw, branch_id=br_eld, device_id=dev_eld,
        inv_id="RV-ELD-2026-2003", amount=19200.0, corr_id="corr-rv-2003",
        norm_status="rejected", raw_status="ETIMS_ERR_UPSTREAM_503",
        prv_tx_id="PRV-RV-2003", err_code="ETIMS_ERR_UPSTREAM_503", err_cat="transient_provider_error",
        msg="Temporary upstream outage; eligible for safe idempotent retry.",
        retryable=1, mins_ago=20, upstream_status="rejected_retryable",
    )

    conn.execute(
        """
        INSERT INTO notification_preferences (
            tenant_id, rule_name, event_trigger, threshold_count, window_minutes,
            channel, destination_email, is_enabled, created_at, updated_at
        ) VALUES (?, 'RiftValley Timeout Alert', 'unknown_timeout', 1, 15, 'email', 'ops@riftvalleyerp.co.ke', 1, ?, ?)
        """,
        (t2_id, ts(2400), ts(2400)),
    )
    record_audit_event(
        conn,
        tenant_id=t2_id,
        actor_user_id=t2_admin_id,
        actor_email="admin@riftvalleyerp.co.ke",
        actor_role="vendor_admin",
        action="workspace.initialized",
        resource_type="tenant",
        resource_id=str(t2_id),
        details={"slug": "riftvalley", "plan": "Growth"},
        created_at=ts(2800),
    )
