# TaxBridge Ops — Quickstart Guide

> **Regulatory Boundary Notice:** TaxBridge Ops is an operational monitoring and reconciliation layer around an existing KRA-certified eTIMS integration. It is **not** a KRA-certified integrator, does not replace KRA eTIMS, and does not issue tax advice or alter invoices.

## 1. Prerequisites

- **Python 3.9+** (tested on Python 3.9.6)
- **SQLite 3** (tested on SQLite 3.43.2)
- **Zero external `pip` or `npm` dependencies** — runs entirely on the Python standard library and vanilla HTML/CSS/JS.

## 2. Quick Start Commands

Run all commands from `/Users/lycht/Documents/Epsilon/projects/taxbridge-ops`:

### Start the Server (Auto-initializes & seeds SQLite)
```bash
./bin/start
```
- Default URL: `http://127.0.0.1:8103`
- Override port or host if needed:
  ```bash
  PORT=8190 ./bin/start
  ```
- On first startup, `./bin/start` creates `db/taxbridge_ops.db` and generates a local 32-byte encryption master key outside the database in `.keys/master.key` (or reads `TAXBRIDGE_MASTER_KEY` from environment).

### Reset & Re-Seed the Database
```bash
./bin/reset-db
```
Wipes the SQLite database and re-seeds both isolated vendor tenants with realistic Kenyan POS/ERP businesses, branches, `OSCU`/`VSCU` devices, transaction lifecycles, retry attempts, reconciliation items, alert rules, and audit logs.

### Run the Automated Test Suite
```bash
./bin/test
```
Executes the `unittest` suite covering:
- PBKDF2-SHA256 password hashing, Encrypt-then-MAC credential encryption with tenant AAD binding, and log/payload redaction
- Append-only SQLite triggers on `transaction_events` and `audit_events`
- Schema migrations and database backup/restore verification
- Signed webhook HMAC verification, stale-timestamp replay rejection, exact signature replay blocking, `provider_event_id` deduplication, and out-of-order callback handling
- `unknown_timeout` safe-retry lock, reconciliation-before-retry resolution, unique `idempotency_key` enforcement, exponential backoff with jitter, and dead-letter queue transitions
- Cross-tenant isolation, RBAC enforcement across all 4 roles, CSRF protection, login rate limiting, workspace registration/email verification, and redacted CSV exports

---

## 3. Demo Accounts (2 Isolated Vendor Tenants)

You can sign in using either email/password below or click any quick-fill role button on the login page.

### Tenant 1: **SavannaPOS Solutions Ltd** (`savannapos` — Vendor Pro)
| Role | Email | Password | Key Capabilities |
|---|---|---|---|
| **Vendor Admin** | `admin@savannapos.co.ke` | `SavannaAdmin!2026` | Full workspace administration, user invites/roles, workspace suspension, provider credentials, entities, retries, reconciliation, CSV exports |
| **CTO / Developer** | `cto@savannapos.co.ke` | `SavannaCto!2026` | Provider connection & diagnostics, device mapping, simulator, alert rules, safe retries, reconciliation, audit log |
| **Support Lead** | `support@savannapos.co.ke` | `SavannaSupport!2026` | Transaction search & timelines, provider connection test/poll, simulator, reconciliation, safe retries, CSV exports |
| **Finance / Ops** | `finance@savannapos.co.ke` | `SavannaFinance!2026` | Transaction ledger & timelines, run & resolve reconciliations, redacted CSV exports, alerts & audit log (read-only on retries & credentials) |

### Tenant 2: **RiftValley ERP Systems** (`riftvalley` — Growth)
| Role | Email | Password | Key Capabilities |
|---|---|---|---|
| **Vendor Admin** | `admin@riftvalleyerp.co.ke` | `RiftAdmin!2026` | Completely isolated workspace (`RV-*` invoices); cannot access any SavannaPOS data |
| **Support Lead** | `support@riftvalleyerp.co.ke` | `RiftSupport!2026` | Completely isolated support operations for RiftValley ERP |

---

## 4. Suggested Pilot Walkthrough Scenarios

1. **Regulatory Notice & Multi-Tenant Isolation:**
   - Sign in as `support@savannapos.co.ke` and note `INV-*` invoices.
   - Sign out and sign in as `admin@riftvalleyerp.co.ke` and note only `RV-*` invoices appear; cross-tenant API calls return `404`.
2. **Timeout -> Reconcile -> Retry Safety:**
   - In **Exceptions & Retries** (or **Transaction Ledger**), inspect `INV-KLM-2026-1003` (`unknown_timeout`). Notice **Retry is strictly locked**. Click **Reconcile with Upstream Provider**: TaxBridge Ops discovers upstream already accepted it (`reconciled_accepted`), preventing a duplicate tax invoice!
   - Inspect `INV-WST-2026-1004` (`unknown_timeout`). Click **Reconcile**: upstream confirms it was never received, unlocking `retry_eligible`. Confirm manual approval and execute an idempotent retry.
3. **In-UI Provider & Webhook Event Simulator:**
   - Open **Provider & Simulator** and dispatch `Accepted`, `Duplicate Webhook Delivery`, `Out-of-Order Callback`, or `Invalid HMAC Signature` against `INV-WST-2026-1008` to watch verification, deduplication, and monotonic sequence preservation in real time.
4. **Reconciliation & Redacted CSV Export:**
   - Open **Reconciliation & CSV**, run a new reconciliation, inspect `matched`, `missing`, `unmatched`, and `conflicting` records, resolve a discrepancy, and download a redacted CSV export (`PII_AND_SECRETS_REDACTED`).
5. **External Signed Webhook Example (`curl`):**
   ```bash
   # Webhook secret for SavannaPOS pilot sandbox: whsec_savanna_sandbox_9f8a7b6c5d4e3f2a1b
   python3 - <<'PY'
   import json, time, urllib.request
   from app.crypto import compute_webhook_signature

   secret = "whsec_savanna_sandbox_9f8a7b6c5d4e3f2a1b"
   ts = int(time.time())
   body = json.dumps({
       "event_id": "evt_cli_demo_1008",
       "source_invoice_id": "INV-WST-2026-1008",
       "raw_provider_status": "ETIMS_000_ACCEPTED",
       "business_outcome": "ETIMS_000_ACCEPTED",
       "provider_receipt_no": "KRA-RCP-CLI-1008",
       "event_seq": 99
   }, separators=(",", ":")).encode("utf-8")
   sig = compute_webhook_signature(secret, ts, body)
   req = urllib.request.Request(
       "http://127.0.0.1:8103/api/v1/webhooks/provider/savannapos",
       data=body,
       headers={
           "Content-Type": "application/json",
           "X-Provider-Timestamp": str(ts),
           "X-Provider-Signature": sig,
           "X-Provider-Event-Id": "evt_cli_demo_1008",
       },
       method="POST",
   )
   with urllib.request.urlopen(req) as resp:
       print(resp.status, resp.read().decode())
   PY
   ```
