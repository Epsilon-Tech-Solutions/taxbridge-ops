# TaxBridge Ops — eTIMS Integration Operations Platform

> **Delivery target:** production pilot in 30 calendar days from project kickoff  
> **Initial market:** Kenya  
> **Primary buyer:** Kenyan POS, ERP, accounting and vertical-software vendors  
> **Release boundary:** operational monitoring and reconciliation around an existing KRA-certified eTIMS integration. This product is **not** represented as a KRA-certified integrator.

## 1. Product brief

TaxBridge Ops gives software vendors one operational console for monitoring eTIMS invoice traffic across their customer businesses, branches and devices. It makes failed, pending, duplicated and unreconciled transactions visible; provides controlled retries where safe; and gives support teams an audit trail they can use to resolve incidents quickly.

The product is intended for software vendors that already have an eTIMS integration, or that can connect through an existing KRA-certified third-party integrator. It does not replace KRA eTIMS, certify a trader invoicing system, issue tax advice, or bypass KRA's approval process.

### Outcome promised to customers

A support or finance operator should be able to answer, without asking an engineer to query production logs:

- Which invoices were accepted, rejected, queued or left without a confirmed result?
- Which customer, branch, device and source transaction does an invoice belong to?
- What did the upstream integration return, and when?
- Is a retry safe, or could it create a duplicate?
- Which transactions need manual follow-up or reconciliation?
- What happened to this transaction over its complete lifecycle?

## 2. Market research and why the product is needed

### 2.1 Evidence from Kenyan developer discussions

The demand signal is strongest among software vendors that must add eTIMS to an existing accounting, POS or vertical-business system:

1. In an r/nairobitechies discussion on **1 October 2025**, a developer said an approved integrator had quoted **KES 150,000 plus VAT** for API integration and that they were looking for alternatives. This is a reported quotation, not proof that the amount was paid. It nevertheless shows that developers encounter material integration costs. [Forum thread: eTims API Integration](https://www.reddit.com/r/nairobitechies/comments/1nv3wt7/etims_api_integration/).
2. In an r/nairobitechies discussion on **19 October 2026**, a developer building installable web-based accounting software asked how eTIMS integration works and how much a client might invest to add it to an existing system. Replies highlighted the difference between OSCU and VSCU, offline queues, retries, branch/device registration, invoice sequencing and reconciliation. [Forum thread: e-Tims integration into an accounting software — tips and price](https://www.reddit.com/r/nairobitechies/comments/1x9x88o/etims_integration_into_an_accounting_software/).
3. A separate discussion on **13 January 2026** asked about integrating eTIMS into a POS application through a third party and specifically asked about one-time and monthly costs. [Forum thread: KRA eTIMS integration](https://www.reddit.com/r/nairobitechies/comments/1qc1pu3/kra_etims_integration/).

These are first-hand forum discussions, not a representative survey. They establish that developers are actively seeking implementation help and pricing information; they do not establish total addressable market or prove the proposed product's pricing.

### 2.2 Official regulatory and technical constraints

KRA describes two system-to-system options:

- **OSCU (Online Sales Control Unit):** for invoicing systems that operate online.
- **VSCU (Virtual Sales Control Unit):** for bulk invoicing systems that may not always be online.

KRA states that self-integrating taxpayers and third-party software integrators must go through development, testing, vetting and certification. The published third-party vendor requirements include business and tax documents, evidence of at least three qualified technical staff, architecture documentation and the integration software. KRA also states that taxpayers can use KRA-verified integrators. Read the current requirements before signing any customer or partner agreement.

Official sources:

- [KRA — eTIMS system-to-system integration](https://www.kra.go.ke/business/etims-electronic-tax-invoice-management-system/learn-about-etims/etims-system-to-system-integration)
- [KRA — eTIMS taxpayer portal, integration and certification steps](https://etims.kra.go.ke/main/signup/indexLearnMore)
- [KRA — eTIMS FAQs](https://www.kra.go.ke/helping-tax-payers/faqs/learn-about-etims)
- [KRA — integration resources and sandbox](https://www.kra.go.ke/services/service/16)

### 2.3 Why the operational layer is needed

The recurring product problem is not simply making an API request. A production invoicing workflow must cope with upstream timeouts, ambiguous responses, duplicate submissions, delayed acknowledgements, offline operation where applicable, branch/device configuration, invoice-to-source reconciliation and support investigations. The October 2026 developer discussion specifically calls out offline queuing, retries and reconciliation as the difficult parts.

TaxBridge Ops is positioned around this operational burden. It should only automate actions that the connected certified integration supports and that can be performed safely and idempotently.

## 3. Target customer and buyer

### Ideal customer profile

A Kenyan software company with:

- A live or nearly live POS, ERP, accounting, hospital, pharmacy, retail or hospitality application.
- Multiple taxpayer customers, branches or cashier devices.
- An existing approved eTIMS integration partner or its own valid KRA approval.
- Support staff who currently ask developers to inspect logs or manually reconcile invoice statuses.
- Enough transaction activity that unresolved invoices create daily support work.

### Buying committee

| Role | Need | Buying influence |
|---|---|---|
| Founder / managing director | Reduce support cost and integration risk | Economic buyer |
| CTO / lead developer | Trace requests, errors, retries and upstream responses | Technical approver |
| Customer support lead | Resolve customer complaints without engineering access | Champion / daily user |
| Finance or operations manager | Reconcile source transactions to tax invoice outcomes | Operational user |

### Exclude from the first release

- Businesses that only need KRA's free standard eTIMS portal/client and have no integrated invoicing system.
- Customers expecting TaxBridge Ops itself to provide KRA certification.
- Customers asking for unapproved tax treatment, invoice alteration or bypasses of KRA controls.
- Very large enterprise integrations requiring multiple certified upstream providers, custom on-premise deployments or bespoke ERP transformations.

## 4. Product scope for the 30-day delivery

### Included in production pilot

1. **Multi-tenant workspace:** one vendor account can manage multiple customer businesses, branches and devices. All records must be isolated by tenant.
2. **One upstream integration adapter:** connect to one existing KRA-certified integration partner or a customer-owned certified integration endpoint. The adapter contract must be documented and tested with that partner before committing to live traffic.
3. **Transaction ingestion:** accept signed webhooks where supported; otherwise poll the partner API on a controlled schedule. Store source identifiers, request/response metadata, timestamps and normalized status.
4. **Transaction ledger:** searchable invoice event history, with filters for customer, branch, device, status, date and source reference.
5. **Exception queue:** identify timeouts, rejections, incomplete acknowledgements, duplicate references and transactions awaiting reconciliation.
6. **Safe retry controls:** retry only operations that the upstream provider confirms are retryable and that have an idempotency key or equivalent duplicate-protection mechanism. Ambiguous outcomes must be reconciled before resubmission.
7. **Reconciliation:** compare source invoice references against upstream transaction outcomes; show missing, unmatched and conflicting records.
8. **Alerts:** email notifications for configurable high-priority failures and repeated provider outages. Do not send taxpayer personal or invoice contents in notification bodies.
9. **Audit log:** record who viewed, retried, acknowledged, exported or changed configuration and when.
10. **Exports:** downloadable CSV for operational reconciliation and support investigation.
11. **Operational administration:** tenant management, user roles, provider connection status, job health and account suspension.

### Explicitly out of scope for the first production pilot

- Becoming a KRA-certified third-party integrator or claiming KRA approval.
- Building a new OSCU/VSCU implementation from scratch.
- Creating or editing tax invoices, credit notes, tax classifications or tax calculations.
- Replacing an accounting, ERP or POS application.
- Supporting multiple upstream providers before the first provider is stable.
- Native mobile applications, offline POS terminals or direct KRA API credentials unless they are already part of the customer's certified integration arrangement.
- Automated resubmission when the upstream result is ambiguous.

## 5. User workflows and acceptance criteria

### Workflow A — connect a software vendor

1. Vendor administrator creates a workspace and verifies email.
2. Administrator invites support/operations users and assigns roles.
3. Administrator enters the provider connection details using an encrypted secret field or completes the provider's OAuth/API-key flow.
4. The system performs a connection test and displays the provider, environment, last successful request and permissions.
5. Administrator maps provider business/branch/device identifiers to internal customer records.

**Acceptance:** credentials are never displayed again in plaintext after save; connection tests leave an audit record; an invalid or expired credential produces a non-sensitive diagnostic.

### Workflow B — investigate an invoice

1. Operator searches by source invoice ID, customer, branch, date or normalized status.
2. Operator opens a transaction timeline.
3. Timeline displays received/submitted/acknowledged/rejected/reconciled events and redacted provider response details.
4. Operator sees a clear next action: no action, reconcile, retry if safe, or contact provider/customer.

**Acceptance:** a support user can find a seeded transaction and explain its current state without database access; every state transition is traceable.

### Workflow C — retry and reconcile

1. A job identifies an eligible retryable failure.
2. The system checks idempotency and retry policy.
3. Operator reviews the failure and confirms retry when manual approval is required.
4. The system records the attempt and provider response.
5. Reconciliation marks the source item accepted, rejected, pending or unresolved.

**Acceptance:** the same idempotency key cannot create duplicate internal attempts; ambiguous provider timeouts are not blindly resubmitted; retry policy is test-covered.

## 6. Technical architecture

### Recommended implementation stack

Use one maintainable stack for the application and worker processes:

- **Backend:** Laravel on the current supported stable PHP/Laravel release at kickoff.
- **Frontend:** React + TypeScript using the Laravel-supported integration approach selected by the team.
- **Database:** PostgreSQL.
- **Queue/cache:** Redis-backed queue with separate worker processes.
- **File storage:** private S3-compatible object storage for exports and diagnostic attachments, with short-lived signed download links.
- **Deployment:** managed application runtime or hardened Linux VPS with separate web, queue-worker and scheduler processes.
- **Observability:** structured application logs, error tracking, queue-lag metrics, provider latency/error metrics and uptime checks.

Pin all runtime and package versions in lockfiles. Do not rely on floating dependencies in production.

### Main components

- **Web application:** tenant workspace, transactions, exception queue, reconciliation, users and settings.
- **Provider adapter:** a stable internal interface for authentication, connection checks, status retrieval, submission metadata, provider webhooks and provider-specific error mapping.
- **Webhook receiver:** verifies signature, enforces replay protection, stores the event and returns quickly; processing occurs asynchronously.
- **Ingestion worker:** normalizes partner records and writes immutable transaction events.
- **Reconciliation worker:** matches source records to provider outcomes and detects gaps.
- **Retry worker:** executes only policy-approved, idempotent operations.
- **Notification worker:** sends alert summaries without exposing invoice payloads.

### Data model requirements

At minimum, persist:

- `tenants`, `users`, `tenant_user_roles`
- `businesses`, `branches`, `devices`
- `provider_connections` (encrypted credentials and environment metadata)
- `source_transactions` (tenant, source ID, branch/device, amount/currency where needed, created time)
- `integration_transactions` (provider ID, normalized status, timestamps)
- `transaction_events` (append-only event history)
- `reconciliation_runs`, `reconciliation_items`
- `retry_attempts` (idempotency key, attempt result, actor/system source)
- `webhook_events` (provider event ID, signature result, processing state)
- `audit_events`, `notification_preferences`

Every tenant-owned table must carry a tenant key. Enforce tenant filtering in the data-access layer and test cross-tenant access denial. Consider database row-level security as an additional safeguard.

### Integration rules

- Treat provider callbacks as untrusted until signature verification succeeds.
- Make webhook processing idempotent using the provider event ID and a unique constraint.
- Store normalized status separately from the original provider status.
- Preserve raw payloads only when required for support or audit, encrypt them, redact sensitive fields and apply a documented retention schedule.
- Never infer success from an HTTP 200 alone; use the provider's business-level response/status.
- A network timeout after submission is an **unknown outcome**, not a failed invoice. Reconcile before retrying.
- Apply exponential backoff with jitter to transient provider errors and a dead-letter queue for exhausted jobs.
- Respect provider rate limits and retry-after responses.

## 7. Security, privacy and compliance

Production launch is blocked until all items below pass:

- TLS for all external traffic; secure headers and CSRF protection for browser sessions.
- Secure password hashing, email verification, optional/required MFA for administrators and role-based access control.
- Encrypt provider credentials at rest using managed key encryption or an equivalent production-grade key-management mechanism. Keep encryption keys outside the database and source control.
- Never log full API credentials, authentication headers, private keys or full invoice payloads.
- Validate webhook signatures and reject replayed or stale events.
- Apply per-tenant authorization to every read, export, job and background task.
- Rate-limit login, webhook and administrative endpoints.
- Maintain audit logs for sensitive actions; make event history append-only to normal application users.
- Enforce least-privilege access for staff and support personnel.
- Provide data export, correction and deletion workflows consistent with contractual and legal retention obligations.
- Review obligations under Kenya's Data Protection Act and any other applicable privacy rules with qualified counsel before processing live personal data.
- Back up the database daily, encrypt backups, test restoration and document retention/deletion.

**Regulatory rule:** only connect to KRA through a taxpayer's approved self-integration or a KRA-verified third-party integrator. A commercial partner agreement does not itself establish KRA approval. Confirm the exact allowed operating model with KRA and the partner before processing live taxpayer invoices.

## 8. API and operational requirements

Internal endpoints should be versioned and authenticated. The first release needs endpoints for:

- Tenant and user administration.
- Provider connection test and status.
- Transaction search and transaction timeline.
- Exception queue and retry eligibility.
- Retry request and retry history.
- Reconciliation run, results and export.
- Webhook intake, with provider-specific verification.

Set explicit timeouts for every external request. Do not hold browser requests open while calling the provider. Return a job/reference ID for long-running operations.

### Reliability targets for the pilot

- 99.5% monthly application availability target after launch, excluding upstream KRA/provider outages and announced maintenance.
- Webhook acknowledgment p95 under 2 seconds when signature verification and durable event storage succeed.
- 99% of eligible ingestion jobs processed within 5 minutes under normal provider conditions.
- No known cross-tenant data exposure.
- No duplicate invoice submission caused by the platform's retry logic.
- All provider errors surfaced with a correlation ID and actionable category.

These are engineering targets, not guaranteed provider SLAs.

## 9. Testing and release gates

### Required automated tests

- Tenant isolation and role authorization.
- Provider adapter contract tests using recorded/sanitized fixtures.
- Valid, invalid, expired and replayed webhook signatures.
- Duplicate webhook delivery and out-of-order event processing.
- Timeout after request transmission and reconciliation before retry.
- Retry limit, backoff and dead-letter behavior.
- Branch/device mapping and invoice reconciliation edge cases.
- CSV export authorization and data redaction.
- Credential encryption/decryption and secret redaction in logs.
- Database migration and backup restoration test.

### Manual pilot acceptance

The customer must sign off on a scenario-based test covering one real or sandbox business, at least two branches/devices where applicable, accepted and rejected transactions, a provider timeout, a safe retry, a duplicate callback and a reconciliation export.

### Go-live checklist

- Written agreement and technical access with the certified upstream provider.
- Confirmation that the exact use case and operating arrangement comply with KRA certification requirements.
- Production credentials stored in secret management.
- TLS, backups, monitoring, error alerts and support contacts configured.
- Data-processing terms and retention policy approved.
- Customer admin training completed and rollback procedure tested.

## 10. 30-day delivery plan

| Days | Deliverable | Exit condition |
|---|---|---|
| 1–3 | Confirm certified provider, API contract, sandbox/production access, customer workflows and exact certification boundary | Written provider access and viable integration path. If unavailable, do not promise live eTIMS connectivity. |
| 4–8 | Tenant/user model, database, authentication, provider adapter contract, webhook/polling ingestion | One provider transaction can be ingested idempotently into a tenant. |
| 9–14 | Transaction ledger, timeline, search, status normalization, exception queue | Support user can trace accepted, rejected and pending transactions. |
| 15–19 | Retry policy, reconciliation worker, exports, alerts, audit events | Timeout and duplicate scenarios pass without unsafe resubmission. |
| 20–24 | Security hardening, integration tests, backup/restore, monitoring, performance checks | No release-blocking security or data-integrity defect. |
| 25–27 | Customer UAT, fix critical issues, admin training, operational runbook | Customer signs UAT acceptance. |
| 28–30 | Production deployment, smoke tests, first live reconciliation and handover | Production pilot accepted with support ownership documented. |

### Critical schedule risk

KRA certification, sandbox access and an upstream provider contract are external dependencies. They cannot be guaranteed within 30 days by application development alone. The first three days are a hard go/no-go gate. If the customer or partner cannot provide authorized access, ship the operational console connected to the partner's existing API in a controlled pilot environment; do not simulate live tax acceptance or imply certification.

## 11. Pricing hypothesis

These are proposed prices to test, not published competitor rates:

| Plan | Suggested price | Intended account |
|---|---:|---|
| Developer | KES 5,000/month | One software vendor, limited connected businesses |
| Growth | KES 15,000/month | Growing vendor with multiple branches and support users |
| Vendor Pro | KES 30,000–50,000/month | Higher volume, more users and operational reporting |
| Onboarding | KES 30,000–75,000 once-off | Mapping, provider setup and training |

Price by connected businesses/branches or transaction volume, but never make retries or critical error visibility so expensive that operators avoid using them. Confirm gross margin against provider API charges, storage and support time.

## 12. Marketing and sales plan

### Positioning

**“Know which eTIMS transactions need attention before your customer calls.”**

Sell reduced engineering interruptions, faster support resolution and an auditable integration record. Do not market the product as a way to evade KRA obligations or obtain automatic tax compliance.

### First 30–60 day acquisition channels

1. Direct outreach to Kenyan POS, ERP, accounting, pharmacy, hospital and retail software vendors.
2. Partnerships with KRA-verified integrators that need a monitoring/support layer for their software-vendor customers.
3. Technical demonstrations in Kenyan developer communities, including r/nairobitechies, without spam or unsupported claims.
4. Practical content: “How to investigate a stuck eTIMS invoice”, “OSCU/VSCU operational differences” and “Why a timeout is not proof an invoice failed”. Have regulatory content reviewed before publishing.
5. Referral partnerships with local IT consultants and accounting-software implementers.

### Sales motion

- Qualify whether the prospect already has a certified integration path.
- Ask for anonymized examples of support tickets and reconciliation work.
- Demonstrate the prospect's own test data in a 30-minute workflow.
- Offer a paid 30-day pilot with a named transaction-volume limit and agreed acceptance scenarios.
- Convert to annual subscription only after the support team confirms the product saves measurable time.

### Validation measures

- Five qualified software-vendor interviews.
- Two paid design-partner pilots.
- At least 30% reduction in time to investigate a failed/pending transaction for pilot users.
- At least 90% of test transactions have a traceable source-to-provider lifecycle.
- No unsafe duplicate submissions during pilot tests.

## 13. Risks and mitigations

| Risk | Mitigation |
|---|---|
| KRA certification misunderstanding | Operate only through an approved customer/partner path; make product status explicit in contracts and UI. |
| Partner API access delayed | Day-3 go/no-go; secure sandbox and written technical agreement before building the live adapter. |
| Duplicate tax invoices on retry | Idempotency, unknown-outcome state, reconciliation-first retry policy and explicit audit trail. |
| Provider schema or API changes | Adapter isolation, contract tests, version monitoring and controlled releases. |
| Sensitive taxpayer data exposure | Tenant isolation, encryption, data minimization, strict staff access and log redaction. |
| One provider is not representative | Keep an adapter interface; validate a second provider only after the first release is stable. |

## 14. Definition of done

The product is ready for the first production customer when the customer can connect through an authorized certified provider, trace an invoice end-to-end, identify unresolved transactions, perform only safe retries, reconcile outcomes, export an audit trail and manage user access—with monitoring, backups, documentation and no unresolved critical/high security issue.

## 15. Research and technical references

- [Reddit — eTims API Integration (KES 150,000 + VAT quote; 1 October 2025)](https://www.reddit.com/r/nairobitechies/comments/1nv3wt7/etims_api_integration/)
- [Reddit — e-Tims integration into an accounting software: tips and price (19 October 2026)](https://www.reddit.com/r/nairobitechies/comments/1x9x88o/etims_integration_into_an_accounting_software/)
- [Reddit — KRA eTIMS integration (13 January 2026)](https://www.reddit.com/r/nairobitechies/comments/1qc1pu3/kra_etims_integration/)
- [KRA — eTIMS system-to-system integration and certification](https://www.kra.go.ke/business/etims-electronic-tax-invoice-management-system/learn-about-etims/etims-system-to-system-integration)
- [KRA — eTIMS portal certification steps and documentation](https://etims.kra.go.ke/main/signup/indexLearnMore)
- [KRA — eTIMS FAQ](https://www.kra.go.ke/helping-tax-payers/faqs/learn-about-etims)
- [KRA — eTIMS technical resources and sandbox](https://www.kra.go.ke/services/service/16)

---

**Document owner:** Engineering / Product  
**Status:** Implementation specification for a 30-day production pilot  
**Important:** This README is a delivery specification; it is not evidence that software has already been built, security-reviewed or certified by KRA.
