-- TaxBridge Ops SQLite Schema (v1)
-- Enforces tenant_id on every tenant-owned table, unique idempotency constraints,
-- partial unique webhook deduplication, and append-only event/audit triggers.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'Growth',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    suspension_reason TEXT DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 90,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 0,
    verification_token_hash TEXT,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    last_login_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_user_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('vendor_admin', 'cto_developer', 'support_lead', 'finance_ops')),
    invited_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS businesses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    registration_ref TEXT NOT NULL,
    kra_pin_masked TEXT NOT NULL,
    kra_pin_enc TEXT NOT NULL,
    provider_business_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, registration_ref)
);

CREATE TABLE IF NOT EXISTS branches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    business_id INTEGER NOT NULL REFERENCES businesses(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    branch_code TEXT NOT NULL,
    provider_branch_id TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, business_id, branch_code)
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    business_id INTEGER NOT NULL REFERENCES businesses(id) ON DELETE CASCADE,
    branch_id INTEGER NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    device_type TEXT NOT NULL CHECK (device_type IN ('OSCU', 'VSCU')),
    serial_number TEXT NOT NULL,
    provider_device_id TEXT NOT NULL DEFAULT '',
    mapping_status TEXT NOT NULL DEFAULT 'mapped' CHECK (mapping_status IN ('mapped', 'unmapped', 'error')),
    last_heartbeat_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, serial_number)
);

CREATE TABLE IF NOT EXISTS provider_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE CASCADE,
    provider_name TEXT NOT NULL,
    adapter_type TEXT NOT NULL DEFAULT 'simba_etims_partner_v1',
    environment TEXT NOT NULL DEFAULT 'sandbox' CHECK (environment IN ('sandbox', 'production')),
    endpoint_url TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT 'api_key' CHECK (auth_mode IN ('api_key', 'oauth_client')),
    credentials_enc TEXT NOT NULL,
    secret_hint TEXT NOT NULL,
    webhook_secret_enc TEXT NOT NULL,
    webhook_secret_hint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'untested' CHECK (status IN ('connected', 'degraded', 'error', 'untested')),
    last_tested_at TEXT,
    last_success_at TEXT,
    last_diagnostic TEXT DEFAULT '',
    permissions_json TEXT NOT NULL DEFAULT '[]',
    rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
    polling_enabled INTEGER NOT NULL DEFAULT 1,
    polling_interval_sec INTEGER NOT NULL DEFAULT 60,
    last_polled_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    business_id INTEGER NOT NULL REFERENCES businesses(id) ON DELETE CASCADE,
    branch_id INTEGER NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    source_invoice_id TEXT NOT NULL,
    doc_type TEXT NOT NULL DEFAULT 'invoice' CHECK (doc_type IN ('invoice', 'credit_note', 'debit_note')),
    currency TEXT NOT NULL DEFAULT 'KES',
    total_amount REAL NOT NULL,
    tax_amount REAL NOT NULL DEFAULT 0.0,
    customer_ref_masked TEXT NOT NULL DEFAULT 'Walk-in',
    source_payload_redacted_enc TEXT NOT NULL,
    source_created_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, source_invoice_id)
);

CREATE TABLE IF NOT EXISTS integration_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_transaction_id INTEGER NOT NULL UNIQUE REFERENCES source_transactions(id) ON DELETE CASCADE,
    business_id INTEGER NOT NULL REFERENCES businesses(id) ON DELETE CASCADE,
    branch_id INTEGER NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    provider_tx_id TEXT DEFAULT '',
    provider_receipt_no TEXT DEFAULT '',
    correlation_id TEXT NOT NULL,
    normalized_status TEXT NOT NULL CHECK (
        normalized_status IN (
            'queued', 'submitted', 'accepted', 'rejected',
            'unknown_timeout', 'pending_reconciliation', 'dead_letter',
            'reconciled_accepted', 'reconciled_rejected'
        )
    ),
    raw_provider_status TEXT NOT NULL DEFAULT '',
    provider_error_code TEXT DEFAULT '',
    provider_error_category TEXT DEFAULT '',
    provider_message TEXT DEFAULT '',
    is_retryable INTEGER NOT NULL DEFAULT 0,
    last_event_seq INTEGER NOT NULL DEFAULT 0,
    last_event_at TEXT NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    next_retry_at TEXT,
    requires_manual_approval INTEGER NOT NULL DEFAULT 1,
    retry_approved_by INTEGER REFERENCES users(id),
    retry_approved_at TEXT,
    submitted_at TEXT,
    acknowledged_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transaction_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    integration_transaction_id INTEGER NOT NULL REFERENCES integration_transactions(id) ON DELETE CASCADE,
    source_transaction_id INTEGER NOT NULL REFERENCES source_transactions(id) ON DELETE CASCADE,
    correlation_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    normalized_status TEXT NOT NULL,
    raw_provider_status TEXT NOT NULL DEFAULT '',
    actor_type TEXT NOT NULL CHECK (actor_type IN ('system', 'user', 'provider_webhook', 'provider_poll')),
    actor_id TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    redacted_details_enc TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_transaction_events_no_update
BEFORE UPDATE ON transaction_events
BEGIN
    SELECT RAISE(ABORT, 'transaction_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_transaction_events_no_delete
BEFORE DELETE ON transaction_events
BEGIN
    SELECT RAISE(ABORT, 'transaction_events is append-only');
END;

CREATE TABLE IF NOT EXISTS reconciliation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    triggered_by INTEGER REFERENCES users(id),
    run_type TEXT NOT NULL DEFAULT 'manual' CHECK (run_type IN ('manual', 'scheduled')),
    date_from TEXT DEFAULT '',
    date_to TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('running', 'completed', 'failed')),
    total_source INTEGER NOT NULL DEFAULT 0,
    total_provider INTEGER NOT NULL DEFAULT 0,
    matched_count INTEGER NOT NULL DEFAULT 0,
    missing_count INTEGER NOT NULL DEFAULT 0,
    unmatched_count INTEGER NOT NULL DEFAULT 0,
    conflicting_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS reconciliation_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    reconciliation_run_id INTEGER NOT NULL REFERENCES reconciliation_runs(id) ON DELETE CASCADE,
    source_transaction_id INTEGER REFERENCES source_transactions(id) ON DELETE SET NULL,
    integration_transaction_id INTEGER REFERENCES integration_transactions(id) ON DELETE SET NULL,
    source_invoice_id TEXT DEFAULT '',
    provider_tx_id TEXT DEFAULT '',
    match_status TEXT NOT NULL CHECK (match_status IN ('matched', 'missing', 'unmatched', 'conflicting')),
    source_status TEXT DEFAULT '',
    provider_status TEXT DEFAULT '',
    discrepancy_reason TEXT DEFAULT '',
    resolution_status TEXT NOT NULL DEFAULT 'open' CHECK (
        resolution_status IN ('open', 'resolved_accepted', 'resolved_rejected', 'dismissed')
    ),
    resolved_by INTEGER REFERENCES users(id),
    resolved_at TEXT,
    resolution_note TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS retry_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    integration_transaction_id INTEGER NOT NULL REFERENCES integration_transactions(id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    attempt_number INTEGER NOT NULL,
    triggered_by INTEGER REFERENCES users(id),
    approval_by INTEGER REFERENCES users(id),
    status TEXT NOT NULL CHECK (
        status IN ('pending', 'succeeded', 'failed_retryable', 'failed_terminal', 'blocked_ambiguous', 'dead_lettered')
    ),
    provider_response_status TEXT DEFAULT '',
    error_category TEXT DEFAULT '',
    error_message TEXT DEFAULT '',
    backoff_seconds INTEGER NOT NULL DEFAULT 0,
    scheduled_for TEXT,
    executed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS webhook_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    provider_event_id TEXT NOT NULL,
    event_timestamp INTEGER NOT NULL DEFAULT 0,
    event_seq INTEGER NOT NULL DEFAULT 0,
    signature_hash TEXT NOT NULL DEFAULT '',
    signature_valid INTEGER NOT NULL DEFAULT 0,
    replay_rejected INTEGER NOT NULL DEFAULT 0,
    processing_state TEXT NOT NULL CHECK (
        processing_state IN (
            'received', 'processed', 'duplicate_ignored',
            'out_of_order_ignored', 'rejected_signature', 'rejected_stale', 'failed'
        )
    ),
    raw_headers_redacted TEXT NOT NULL DEFAULT '{}',
    payload_enc TEXT NOT NULL DEFAULT '',
    payload_redacted_summary TEXT NOT NULL DEFAULT '',
    correlation_id TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL,
    processed_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_webhook_verified_dedup
ON webhook_events(tenant_id, provider_event_id)
WHERE signature_valid = 1 AND replay_rejected = 0 AND processing_state IN ('received', 'processed', 'out_of_order_ignored');

CREATE INDEX IF NOT EXISTS idx_webhook_sig_hash
ON webhook_events(tenant_id, signature_hash);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_user_id INTEGER REFERENCES users(id),
    actor_email TEXT NOT NULL DEFAULT 'system',
    actor_role TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL DEFAULT '',
    correlation_id TEXT NOT NULL DEFAULT '',
    details_redacted TEXT NOT NULL DEFAULT '{}',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE IF NOT EXISTS notification_preferences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    rule_name TEXT NOT NULL,
    event_trigger TEXT NOT NULL CHECK (
        event_trigger IN (
            'unknown_timeout', 'dead_letter', 'provider_outage',
            'repeated_rejection', 'reconciliation_conflict'
        )
    ),
    threshold_count INTEGER NOT NULL DEFAULT 1,
    window_minutes INTEGER NOT NULL DEFAULT 15,
    channel TEXT NOT NULL DEFAULT 'email',
    destination_email TEXT NOT NULL,
    is_enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    rule_id INTEGER REFERENCES notification_preferences(id) ON DELETE SET NULL,
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_sanitized TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'high' CHECK (severity IN ('info', 'warning', 'high', 'critical')),
    correlation_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'sent_simulated' CHECK (status IN ('queued', 'sent_simulated', 'suppressed')),
    created_at TEXT NOT NULL,
    sent_at TEXT
);

CREATE TABLE IF NOT EXISTS background_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    job_type TEXT NOT NULL CHECK (
        job_type IN ('webhook_process', 'provider_poll', 'reconcile_run', 'retry_execute', 'alert_dispatch')
    ),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (
        status IN ('queued', 'running', 'completed', 'failed', 'dead_letter')
    ),
    reference_id TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    run_after TEXT NOT NULL,
    last_error TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    completed_at TEXT
);

-- Models the external certified upstream provider's transaction ledger for local pilot simulation.
CREATE TABLE IF NOT EXISTS simulated_upstream_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_invoice_id TEXT NOT NULL,
    provider_tx_id TEXT NOT NULL,
    provider_receipt_no TEXT DEFAULT '',
    upstream_status TEXT NOT NULL CHECK (
        upstream_status IN ('accepted', 'rejected_retryable', 'rejected_terminal', 'not_found', 'queued')
    ),
    raw_provider_status TEXT NOT NULL,
    error_code TEXT DEFAULT '',
    error_category TEXT DEFAULT '',
    message TEXT DEFAULT '',
    total_amount REAL NOT NULL DEFAULT 0.0,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, source_invoice_id)
);

CREATE INDEX IF NOT EXISTS idx_tx_tenant_status ON integration_transactions(tenant_id, normalized_status);
CREATE INDEX IF NOT EXISTS idx_tx_tenant_corr ON integration_transactions(tenant_id, correlation_id);
CREATE INDEX IF NOT EXISTS idx_src_tenant_inv ON source_transactions(tenant_id, source_invoice_id);
CREATE INDEX IF NOT EXISTS idx_events_tx ON transaction_events(tenant_id, integration_transaction_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_events(tenant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON background_jobs(status, run_after);
