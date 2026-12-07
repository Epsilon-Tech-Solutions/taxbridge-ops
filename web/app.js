"use strict";

const state = {
  user: null,
  tenant: null,
  csrfToken: "",
  activeView: "overview",
  entities: { businesses: [], branches: [], devices: [] },
  transactions: [],
  selectedRunId: null,
  selectedTxId: null,
};

function esc(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function hasPerm(perm) {
  return Boolean(state.user && Array.isArray(state.user.permissions) && state.user.permissions.includes(perm));
}

function pillClass(val) {
  const clean = String(val || "").toLowerCase().replace(/[^a-z0-9_]/g, "");
  if (["accepted", "reconciled_accepted", "no_action", "matched", "processed", "connected", "active"].includes(clean)) {
    return "pill-accepted";
  }
  if (["unknown_timeout", "pending_reconciliation", "reconcile", "missing", "conflicting", "queued", "submitted", "degraded", "out_of_order_ignored", "duplicate_ignored"].includes(clean)) {
    return "pill-warn";
  }
  if (["retry_eligible", "unmatched", "received"].includes(clean)) {
    return "pill-info";
  }
  return "pill-err";
}

function showToast(msg, kind = "ok") {
  const el = document.getElementById("global-toast");
  el.textContent = msg;
  el.className = `alert alert-${kind === "err" ? "err" : kind === "warn" ? "warn" : "ok"}`;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 5500);
}

function showAuthAlert(msg, kind = "err") {
  const el = document.getElementById("auth-alert");
  el.textContent = msg;
  el.className = `alert alert-${kind}`;
  el.classList.remove("hidden");
}

async function apiFetch(url, options = {}) {
  const opts = { ...options, headers: { ...(options.headers || {}) } };
  const method = (opts.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    if (state.csrfToken) {
      opts.headers["X-CSRF-Token"] = state.csrfToken;
    }
    if (opts.body && typeof opts.body === "object" && !(opts.body instanceof FormData)) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
  }
  const resp = await fetch(url, opts);
  const text = await resp.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch (_) {
    data = { message: text };
  }
  if (!resp.ok) {
    const err = new Error(data.message || `HTTP ${resp.status}`);
    err.status = resp.status;
    err.code = data.error || "error";
    err.data = data;
    throw err;
  }
  return data;
}

// ---------- Boot & Session ----------
async function initApp() {
  bindEvents();
  try {
    const me = await apiFetch("/api/v1/auth/me");
    setSession(me);
    await loadAllViews();
  } catch (_) {
    showLoginScreen();
  }
}

function setSession(me) {
  state.user = me.user;
  state.tenant = me.tenant;
  state.csrfToken = me.csrf_token || "";
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  document.getElementById("sidebar-tenant").textContent = `${me.tenant.name} (${me.tenant.plan})`;
  document.getElementById("user-name").textContent = me.user.full_name;
  document.getElementById("user-email").textContent = me.user.email;
  document.getElementById("user-role").textContent = me.user.role_label;

  const badge = document.getElementById("tenant-status-badge");
  badge.textContent = me.tenant.status.toUpperCase();
  badge.className = `pill ${me.tenant.status === "active" ? "pill-accepted" : "pill-err"}`;
}

function showLoginScreen() {
  state.user = null;
  state.tenant = null;
  state.csrfToken = "";
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("tx-drawer").classList.add("hidden");
  document.getElementById("auth-screen").classList.remove("hidden");
}

function switchView(view) {
  state.activeView = view;
  const titles = {
    overview: ["Overview & Health", "Real-time operational status across connected businesses, branches, and OSCU/VSCU devices"],
    transactions: ["Transaction Ledger", "Searchable invoice ledger with normalized status, raw provider status, and append-only timeline"],
    exceptions: ["Exception Queue & Safe Retries", "Ambiguous timeouts require reconciliation before retry; retries require idempotency keys & approval"],
    reconciliation: ["Reconciliation & Exports", "Compare source invoices vs certified upstream outcomes and download redacted CSVs"],
    provider: ["Provider & Webhook Simulator", "Encrypted partner credentials, connection diagnostics, polling, and signed webhook simulator"],
    entities: ["Businesses, Branches & Devices", "Manage taxpayer customer hierarchy and OSCU/VSCU device mappings"],
    alerts: ["Alerts & Notification Outbox", "Configurable alert thresholds with zero taxpayer PII or invoice payload exposure"],
    admin: ["Workspace Administration & Audit Log", "RBAC user management, workspace suspension, and immutable audit trail"],
  };
  const [title, subtitle] = titles[view] || ["TaxBridge Ops", ""];
  document.getElementById("view-title").textContent = title;
  document.getElementById("view-subtitle").textContent = subtitle;

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === view);
  });
  document.querySelectorAll(".view-section").forEach((sec) => {
    sec.classList.toggle("hidden", sec.id !== `view-${view}`);
  });
  loadViewData(view).catch((e) => showToast(e.message, "err"));
}

async function loadAllViews() {
  await Promise.all([loadEntities(), loadTransactions()]);
  await loadViewData(state.activeView);
}

async function loadViewData(view) {
  if (view === "overview") return loadOverview();
  if (view === "transactions") return loadTransactions();
  if (view === "exceptions") return loadExceptions();
  if (view === "reconciliation") return loadReconciliations();
  if (view === "provider") return loadProviderAndWebhooks();
  if (view === "entities") return loadEntities();
  if (view === "alerts") return loadAlerts();
  if (view === "admin") return loadAdmin();
}

// ---------- Overview ----------
async function loadOverview() {
  const [ten, prv, jobs, txRes] = await Promise.all([
    apiFetch("/api/v1/tenant"),
    apiFetch("/api/v1/provider-connection"),
    apiFetch("/api/v1/jobs"),
    apiFetch("/api/v1/transactions?limit=50"),
  ]);
  const s = ten.stats || {};
  const kpis = [
    ["Total Transactions", s.tx_total ?? 0],
    ["Accepted / Reconciled", s.tx_accepted ?? 0],
    ["Unknown Timeouts (Reconcile)", s.tx_timeouts ?? 0],
    ["Retry-Eligible Failures", s.tx_retry_eligible ?? 0],
    ["Dead-Letter Queue", s.tx_dead_letter ?? 0],
    ["Devices / Businesses", `${s.device_count ?? 0} / ${s.business_count ?? 0}`],
  ];
  document.getElementById("kpi-grid").innerHTML = kpis
    .map(
      ([label, val]) =>
        `<div class="kpi-card"><div class="kpi-label">${esc(label)}</div><div class="kpi-value">${esc(val)}</div></div>`
    )
    .join("");

  const c = prv.connection;
  document.getElementById("ov-provider-card").innerHTML = c
    ? `
      <div class="kv-row"><span>Provider</span><strong>${esc(c.provider_name)}</strong></div>
      <div class="kv-row"><span>Environment</span><span class="mono">${esc(c.environment)}</span></div>
      <div class="kv-row"><span>Status</span><span class="pill ${pillClass(c.status)}">${esc(c.status)}</span></div>
      <div class="kv-row"><span>Credential Hint</span><span class="mono">${esc(c.secret_hint || "unset")}</span></div>
      <div class="kv-row"><span>Last Success</span><span class="mono">${esc(c.last_success_at || "never")}</span></div>
      <div class="kv-row"><span>Diagnostics</span><span>${esc(c.last_diagnostic || "-")}</span></div>
    `
    : `<p class="muted">No provider connection configured yet.</p>`;

  const jc = jobs.counts || {};
  document.getElementById("ov-jobs-card").innerHTML = `
    <div class="kv-row"><span>Queued / Running</span><strong>${esc((jc.queued || 0) + (jc.running || 0))}</strong></div>
    <div class="kv-row"><span>Completed Jobs</span><strong>${esc(jc.completed || 0)}</strong></div>
    <div class="kv-row"><span>Dead-Letter Jobs</span><strong class="${(jc.dead_letter || 0) > 0 ? "pill pill-err" : ""}">${esc(jc.dead_letter || 0)}</strong></div>
    <div class="kv-row"><span>Last Poll Sync</span><span class="mono">${esc(c?.last_polled_at || "never")}</span></div>
    <div class="kv-row"><span>Alerts Dispatched</span><strong>${esc(s.alerts_sent ?? 0)}</strong></div>
  `;

  const attn = (txRes.items || []).filter((t) => t.next_action !== "no_action").slice(0, 8);
  const tbody = document.getElementById("ov-attention-body");
  tbody.innerHTML = attn.length
    ? attn
        .map(
          (t) => `
          <tr>
            <td class="mono">${esc(t.source_invoice_id)}</td>
            <td>${esc(t.business_name)} <span class="muted">(${esc(t.branch_code)})</span></td>
            <td class="mono">${esc(t.device_type)} · ${esc(t.serial_number)}</td>
            <td><span class="pill ${pillClass(t.normalized_status)}">${esc(t.normalized_status)}</span></td>
            <td class="mono">${esc(t.raw_provider_status || "-")}</td>
            <td><span class="pill ${pillClass(t.next_action)}">${esc(t.next_action)}</span></td>
            <td><button type="button" class="btn btn-secondary btn-sm btn-open-tx" data-tx="${t.id}">Timeline</button></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="7" class="muted">All transactions are resolved.</td></tr>`;
}

// ---------- Entities ----------
async function loadEntities() {
  const data = await apiFetch("/api/v1/entities");
  state.entities = data;
  populateEntityDropdowns();

  const tbody = document.getElementById("entities-devices-body");
  if (tbody) {
    tbody.innerHTML = (data.devices || [])
      .map(
        (d) => `
        <tr>
          <td><strong>${esc(d.name)}</strong></td>
          <td><span class="pill pill-info">${esc(d.device_type)}</span></td>
          <td class="mono">${esc(d.serial_number)}</td>
          <td>${esc(d.business_name)}</td>
          <td>${esc(d.branch_name)} <span class="mono">(${esc(d.branch_code)})</span></td>
          <td class="mono">${esc(d.provider_device_id || "—")}</td>
          <td><span class="pill ${d.mapping_status === "mapped" ? "pill-accepted" : "pill-warn"}">${esc(d.mapping_status)}</span></td>
          <td>
            ${
              hasPerm("entities.write")
                ? `<button type="button" class="btn btn-secondary btn-sm btn-map-dev" data-dev="${d.id}" data-serial="${esc(d.serial_number)}" data-cur="${esc(d.provider_device_id)}">Map ID</button>`
                : `<span class="muted">Read-only</span>`
            }
          </td>
        </tr>`
      )
      .join("");
  }
}

function populateEntityDropdowns() {
  const bizSel = document.getElementById("tx-biz-filter");
  const brSel = document.getElementById("tx-branch-filter");
  const devSel = document.getElementById("tx-device-filter");
  const brBizSel = document.getElementById("br-biz-id");
  const devBrSel = document.getElementById("dev-branch-id");
  const subDevSel = document.getElementById("sub-device-id");

  const bizOpts = state.entities.businesses
    .map((b) => `<option value="${b.id}">${esc(b.name)} (${esc(b.kra_pin_masked)})</option>`)
    .join("");
  const brOpts = state.entities.branches
    .map((br) => `<option value="${br.id}">${esc(br.name)} (${esc(br.branch_code)})</option>`)
    .join("");
  const devOpts = state.entities.devices
    .map((d) => `<option value="${d.id}">${esc(d.name)} [${esc(d.device_type)}] — ${esc(d.serial_number)}</option>`)
    .join("");

  if (bizSel) bizSel.innerHTML = `<option value="">All Businesses</option>${bizOpts}`;
  if (brSel) brSel.innerHTML = `<option value="">All Branches</option>${brOpts}`;
  if (devSel) devSel.innerHTML = `<option value="">All Devices</option>${devOpts}`;
  if (brBizSel) brBizSel.innerHTML = bizOpts;
  if (devBrSel) devBrSel.innerHTML = brOpts;
  if (subDevSel) subDevSel.innerHTML = devOpts;
}

// ---------- Transactions Ledger & Timeline Drawer ----------
async function loadTransactions() {
  const params = new URLSearchParams();
  const q = document.getElementById("tx-q")?.value.trim() || "";
  const biz = document.getElementById("tx-biz-filter")?.value || "";
  const br = document.getElementById("tx-branch-filter")?.value || "";
  const dev = document.getElementById("tx-device-filter")?.value || "";
  const st = document.getElementById("tx-status-filter")?.value || "";
  const act = document.getElementById("tx-action-filter")?.value || "";
  const df = document.getElementById("tx-date-from")?.value || "";
  const dt = document.getElementById("tx-date-to")?.value || "";

  if (q) params.set("q", q);
  if (biz) params.set("business_id", biz);
  if (br) params.set("branch_id", br);
  if (dev) params.set("device_id", dev);
  if (st) params.set("status", st);
  if (act) params.set("next_action", act);
  if (df) params.set("date_from", df);
  if (dt) params.set("date_to", dt);

  const data = await apiFetch(`/api/v1/transactions?${params.toString()}`);
  state.transactions = data.items || [];

  const tbody = document.getElementById("tx-table-body");
  if (tbody) {
    tbody.innerHTML = state.transactions.length
      ? state.transactions
          .map(
            (t) => `
          <tr>
            <td><strong class="mono">${esc(t.source_invoice_id)}</strong><div class="mono muted">${esc(t.correlation_id)}</div></td>
            <td>${esc(t.business_name)}<div class="muted">${esc(t.branch_name)} (${esc(t.branch_code)})</div></td>
            <td class="mono">${esc(t.device_type)} · ${esc(t.serial_number)}</td>
            <td class="mono">${esc(t.currency)} ${Number(t.total_amount).toLocaleString()}</td>
            <td><span class="pill ${pillClass(t.normalized_status)}">${esc(t.normalized_status)}</span></td>
            <td class="mono">${esc(t.raw_provider_status || "-")}</td>
            <td><span class="pill ${pillClass(t.next_action)}">${esc(t.next_action)}</span></td>
            <td class="mono">${esc(t.retry_count)}/${esc(t.max_retries)}</td>
            <td class="mono">${esc(t.updated_at)}</td>
            <td><button type="button" class="btn btn-secondary btn-sm btn-open-tx" data-tx="${t.id}">Inspect</button></td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="10" class="muted">No transactions match current filters.</td></tr>`;
  }

  const simSel = document.getElementById("sim-wh-invoice");
  if (simSel) {
    simSel.innerHTML = state.transactions
      .map(
        (t) =>
          `<option value="${esc(t.source_invoice_id)}">${esc(t.source_invoice_id)} [${esc(t.normalized_status)}]</option>`
      )
      .join("");
  }

  const expLink = document.getElementById("export-ledger-csv");
  if (expLink) {
    const expParams = new URLSearchParams();
    if (q) expParams.set("q", q);
    if (st) expParams.set("status", st);
    expLink.href = `/api/v1/transactions/export.csv?${expParams.toString()}`;
  }
}

async function openTransactionDrawer(txId) {
  state.selectedTxId = txId;
  const data = await apiFetch(`/api/v1/transactions/${txId}`);
  renderTransactionDrawer(data);
  document.getElementById("tx-drawer").classList.remove("hidden");
}

function renderTransactionDrawer(data) {
  const tx = data.transaction;
  const timeline = data.timeline || [];
  const attempts = data.retry_attempts || [];

  document.getElementById("drawer-inv-id").textContent = `${tx.source_invoice_id} (${tx.currency} ${Number(tx.total_amount).toLocaleString()})`;
  document.getElementById("drawer-corr").textContent = `Correlation: ${tx.correlation_id} · Provider TX: ${tx.provider_tx_id || "none"}`;

  const isTimeout = tx.normalized_status === "unknown_timeout" || tx.normalized_status === "pending_reconciliation";
  const isRetryable = tx.next_action === "retry_eligible";

  let actionBlock = "";
  if (isTimeout) {
    actionBlock = `
      <div class="alert alert-warn">
        <strong>Retry Strictly Blocked:</strong> Network timeout is an <em>unknown outcome</em>.
        Reconcile against the certified upstream provider first to prevent duplicate invoices.
      </div>
      <div class="row-actions">
        <button type="button" id="drw-reconcile-btn" class="btn btn-primary btn-sm" data-tx="${tx.id}" ${hasPerm("reconcile.run") ? "" : "disabled"}>
          Reconcile with Upstream Provider
        </button>
        <button type="button" class="btn btn-danger btn-sm" disabled title="Blocked until reconciled">
          Retry Locked (Unknown Outcome)
        </button>
      </div>`;
  } else if (isRetryable) {
    const defaultIdem = `idem-${tx.source_invoice_id}-att-${Number(tx.retry_count) + 1}-${Date.now().toString(36)}`;
    actionBlock = `
      <div class="card">
        <h4>Safe Idempotent Retry Controls</h4>
        <p class="muted">${esc(tx.next_action_reason)}</p>
        <div class="stack-form">
          <label>
            <span>Idempotency Key (prevents duplicate internal attempts)</span>
            <input type="text" id="drw-idem-key" value="${esc(defaultIdem)}" />
          </label>
          <label>
            <span>Simulated Upstream Retry Outcome</span>
            <select id="drw-retry-scenario">
              <option value="accepted">Succeed (ETIMS_000_ACCEPTED)</option>
              <option value="rejected_retryable">Transient 503 (tests backoff / DLQ limit)</option>
              <option value="rate_limited">Rate Limit 429 (tests retry-after)</option>
              <option value="timeout_accepted">Timeout After Send (tests lock re-engagement)</option>
            </select>
          </label>
          <label class="row-actions">
            <input type="checkbox" id="drw-confirm-approval" ${tx.retry_approved_by ? "checked" : ""} />
            <span>Operator confirms manual retry approval</span>
          </label>
          <div class="row-actions">
            <button type="button" id="drw-retry-btn" class="btn btn-primary btn-sm" data-tx="${tx.id}" ${hasPerm("retry.execute") ? "" : "disabled"}>
              Execute Safe Idempotent Retry
            </button>
          </div>
        </div>
      </div>`;
  } else {
    actionBlock = `<div class="alert ${tx.next_action === "no_action" ? "alert-ok" : "alert-err"}">${esc(tx.next_action_reason)}</div>`;
  }

  document.getElementById("drawer-content").innerHTML = `
    <div class="kv-list" style="margin-bottom:14px;">
      <div class="kv-row"><span>Business / PIN</span><strong>${esc(tx.business_name)} (${esc(tx.kra_pin_masked)})</strong></div>
      <div class="kv-row"><span>Branch / Device</span><span>${esc(tx.branch_name)} · <span class="mono">${esc(tx.device_type)} ${esc(tx.serial_number)}</span></span></div>
      <div class="kv-row"><span>Normalized Status</span><span class="pill ${pillClass(tx.normalized_status)}">${esc(tx.normalized_status)}</span></div>
      <div class="kv-row"><span>Raw Provider Status</span><span class="mono">${esc(tx.raw_provider_status || "-")}</span></div>
      <div class="kv-row"><span>Provider Receipt</span><span class="mono">${esc(tx.provider_receipt_no || "-")}</span></div>
      <div class="kv-row"><span>Next Action</span><span class="pill ${pillClass(tx.next_action)}">${esc(tx.next_action)}</span></div>
      <div class="kv-row"><span>Retry Budget</span><span class="mono">${esc(tx.retry_count)} / ${esc(tx.max_retries)} (Next: ${esc(tx.next_retry_at || "now")})</span></div>
    </div>

    ${actionBlock}

    <h4 style="margin-top:16px;">Append-Only Lifecycle Timeline</h4>
    <div class="timeline">
      ${timeline
        .map(
          (ev) => `
          <div class="timeline-item">
            <div>
              <strong>${esc(ev.event_type)}</strong>
              <span class="pill ${pillClass(ev.normalized_status)}">${esc(ev.normalized_status)}</span>
              <span class="mono muted">${esc(ev.occurred_at)}</span>
            </div>
            <div>${esc(ev.summary)}</div>
            <div class="mono muted">Actor: ${esc(ev.actor_type)} (${esc(ev.actor_id)}) · Raw: ${esc(ev.raw_provider_status || "-")}</div>
          </div>`
        )
        .join("")}
    </div>

    ${
      attempts.length
        ? `<h4>Retry Attempts</h4>
           <div class="table-wrap"><table>
             <thead><tr><th>#</th><th>Idempotency Key</th><th>Status</th><th>Backoff</th></tr></thead>
             <tbody>${attempts
               .map(
                 (a) =>
                   `<tr><td>${a.attempt_number}</td><td class="mono">${esc(a.idempotency_key)}</td><td><span class="pill ${pillClass(a.status === "succeeded" ? "accepted" : "rejected")}">${esc(a.status)}</span></td><td>${a.backoff_seconds}s</td></tr>`
               )
               .join("")}</tbody>
           </table></div>`
        : ""
    }

    <h4>Redacted Source Snapshot</h4>
    <pre class="code-box">${esc(JSON.stringify(tx.source_payload_redacted || {}, null, 2))}</pre>
  `;
}

// ---------- Exceptions ----------
async function loadExceptions() {
  const data = await apiFetch("/api/v1/exceptions");
  const tBody = document.getElementById("exc-timeouts-body");
  tBody.innerHTML = (data.ambiguous_timeouts || []).length
    ? data.ambiguous_timeouts
        .map(
          (t) => `
          <tr>
            <td class="mono"><strong>${esc(t.source_invoice_id)}</strong><div class="muted">${esc(t.correlation_id)}</div></td>
            <td>${esc(t.branch_code)} · <span class="mono">${esc(t.serial_number)}</span></td>
            <td class="mono">${esc(t.raw_provider_status)}</td>
            <td class="muted">${esc(t.next_action_reason)}</td>
            <td class="row-actions">
              <button type="button" class="btn btn-primary btn-sm btn-quick-reconcile" data-tx="${t.id}" ${hasPerm("reconcile.run") ? "" : "disabled"}>Reconcile</button>
              <button type="button" class="btn btn-secondary btn-sm btn-open-tx" data-tx="${t.id}">Inspect</button>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted">No ambiguous timeouts pending reconciliation.</td></tr>`;

  const rBody = document.getElementById("exc-retryable-body");
  rBody.innerHTML = (data.retry_eligible || []).length
    ? data.retry_eligible
        .map(
          (t) => `
          <tr>
            <td class="mono"><strong>${esc(t.source_invoice_id)}</strong><div class="muted">${esc(t.raw_provider_status)}</div></td>
            <td class="mono">${esc(t.provider_error_category)}</td>
            <td class="mono">${t.retry_count} / ${t.max_retries}</td>
            <td class="mono">${t.retry_approved_by ? "Approved" : "Needs approval"} · Next: ${esc(t.next_retry_at || "ready")}</td>
            <td class="row-actions">
              <button type="button" class="btn btn-primary btn-sm btn-open-tx" data-tx="${t.id}">Review &amp; Retry</button>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted">No retry-eligible failures queued.</td></tr>`;

  const dlqItems = [...(data.dead_letter || []), ...(data.terminal_rejections || [])];
  document.getElementById("exc-dlq-body").innerHTML = dlqItems.length
    ? dlqItems
        .map(
          (t) => `
          <tr>
            <td class="mono">${esc(t.source_invoice_id)}</td>
            <td><span class="pill ${pillClass(t.normalized_status)}">${esc(t.normalized_status)}</span></td>
            <td class="mono">${esc(t.raw_provider_status)}</td>
            <td><button type="button" class="btn btn-secondary btn-sm btn-open-tx" data-tx="${t.id}">Inspect</button></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="4" class="muted">No dead-letter or terminal rejections.</td></tr>`;

  document.getElementById("exc-attempts-body").innerHTML = (data.retry_attempts || []).length
    ? data.retry_attempts
        .map(
          (a) => `
          <tr>
            <td class="mono">${esc(a.source_invoice_id)}</td>
            <td class="mono">${esc(a.idempotency_key)}</td>
            <td>${a.attempt_number}</td>
            <td><span class="pill ${pillClass(a.status === "succeeded" ? "accepted" : "rejected")}">${esc(a.status)}</span></td>
            <td class="mono">${a.backoff_seconds}s</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted">No retry attempts recorded yet.</td></tr>`;
}

// ---------- Reconciliation ----------
async function loadReconciliations() {
  const data = await apiFetch("/api/v1/reconciliations");
  const runs = data.runs || [];
  document.getElementById("rec-runs-body").innerHTML = runs.length
    ? runs
        .map(
          (r) => `
          <tr>
            <td><strong>#${r.id}</strong></td>
            <td>${esc(r.run_type)}</td>
            <td><span class="pill pill-matched">${r.matched_count}</span></td>
            <td><span class="pill pill-missing">${r.missing_count}</span></td>
            <td><span class="pill pill-unmatched">${r.unmatched_count}</span></td>
            <td><span class="pill pill-conflicting">${r.conflicting_count}</span></td>
            <td class="mono">${esc(r.completed_at || r.started_at)}</td>
            <td class="row-actions">
              <button type="button" class="btn btn-secondary btn-sm btn-view-run" data-run="${r.id}">Open Items</button>
              <a href="/api/v1/reconciliations/${r.id}/export.csv" class="btn btn-secondary btn-sm">CSV</a>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="8" class="muted">No reconciliation runs yet. Click "Run Reconciliation" above.</td></tr>`;

  if (runs.length > 0) {
    const targetRun = state.selectedRunId && runs.some((r) => r.id === state.selectedRunId) ? state.selectedRunId : runs[0].id;
    await loadReconciliationDetail(targetRun);
  } else {
    document.getElementById("rec-items-body").innerHTML = `<tr><td colspan="7" class="muted">No run selected.</td></tr>`;
  }
}

async function loadReconciliationDetail(runId) {
  state.selectedRunId = runId;
  const filter = document.getElementById("rec-match-filter")?.value || "";
  const qs = filter ? `?match_status=${encodeURIComponent(filter)}` : "";
  const data = await apiFetch(`/api/v1/reconciliations/${runId}${qs}`);
  document.getElementById("rec-detail-title").textContent = `Reconciliation Run #${runId} Items`;
  const link = document.getElementById("rec-export-link");
  link.href = `/api/v1/reconciliations/${runId}/export.csv`;
  link.classList.remove("hidden");

  document.getElementById("rec-items-body").innerHTML = (data.items || [])
    .map(
      (it) => `
      <tr>
        <td class="mono">${esc(it.source_invoice_id || "-")}</td>
        <td><span class="pill ${pillClass(it.match_status)}">${esc(it.match_status)}</span></td>
        <td class="mono">${esc(it.source_status)}</td>
        <td class="mono">${esc(it.provider_status)}</td>
        <td class="muted">${esc(it.discrepancy_reason || "—")}</td>
        <td class="mono">${esc(it.resolution_status)}</td>
        <td>
          ${
            it.resolution_status === "open" && hasPerm("reconcile.resolve")
              ? `<div class="row-actions">
                   <button type="button" class="btn btn-primary btn-sm btn-res-rec" data-run="${runId}" data-item="${it.id}" data-res="resolved_accepted">Accept</button>
                   <button type="button" class="btn btn-secondary btn-sm btn-res-rec" data-run="${runId}" data-item="${it.id}" data-res="dismissed">Dismiss</button>
                 </div>`
              : `<span class="muted">${esc(it.resolution_note || it.resolution_status)}</span>`
          }
        </td>
      </tr>`
    )
    .join("");
}

// ---------- Provider & Simulator ----------
async function loadProviderAndWebhooks() {
  const [prv, wh] = await Promise.all([
    apiFetch("/api/v1/provider-connection"),
    apiFetch("/api/v1/webhooks/events"),
  ]);
  const c = prv.connection;
  if (c) {
    document.getElementById("prv-name").value = c.provider_name || "";
    document.getElementById("prv-env").value = c.environment || "sandbox";
    document.getElementById("prv-url").value = c.endpoint_url || "";
    document.getElementById("prv-auth-mode").value = c.auth_mode || "api_key";
    document.getElementById("prv-secret-hint").textContent = c.secret_hint || "unset";
    document.getElementById("prv-wh-hint").textContent = c.webhook_secret_hint || "unset";
  }

  document.getElementById("wh-events-body").innerHTML = (wh.events || []).length
    ? wh.events
        .map(
          (w) => `
          <tr>
            <td class="mono">${esc(w.provider_event_id)}</td>
            <td class="mono">${w.event_seq}</td>
            <td><span class="pill ${w.signature_valid ? "pill-accepted" : "pill-err"}">${w.signature_valid ? "valid" : "invalid"}</span></td>
            <td>${w.replay_rejected ? `<span class="pill pill-err">blocked</span>` : "no"}</td>
            <td><span class="pill ${pillClass(w.processing_state)}">${esc(w.processing_state)}</span></td>
            <td class="mono">${esc(w.summary?.source_invoice_id || "")} · ${esc(w.summary?.raw_provider_status || "")}</td>
            <td class="mono">${esc(w.received_at)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="7" class="muted">No webhook events logged yet.</td></tr>`;
}

// ---------- Alerts & Outbox ----------
async function loadAlerts() {
  const [rules, outbox] = await Promise.all([
    apiFetch("/api/v1/alerts/rules"),
    apiFetch("/api/v1/alerts/outbox"),
  ]);
  document.getElementById("alert-rules-body").innerHTML = (rules.rules || [])
    .map(
      (r) => `
      <tr>
        <td><strong>${esc(r.rule_name)}</strong></td>
        <td class="mono">${esc(r.event_trigger)}</td>
        <td class="mono">${r.threshold_count} / ${r.window_minutes}m</td>
        <td class="mono">${esc(r.destination_email)}</td>
        <td><span class="pill ${r.is_enabled ? "pill-accepted" : "pill-warn"}">${r.is_enabled ? "enabled" : "paused"}</span></td>
        <td>
          ${
            hasPerm("alerts.manage")
              ? `<button type="button" class="btn btn-secondary btn-sm btn-toggle-rule" data-id="${r.id}" data-en="${r.is_enabled ? 0 : 1}">${r.is_enabled ? "Pause" : "Enable"}</button>`
              : "-"
          }
        </td>
      </tr>`
    )
    .join("");

  document.getElementById("alert-outbox-body").innerHTML = (outbox.outbox || []).length
    ? outbox.outbox
        .map(
          (o) => `
          <tr>
            <td><span class="pill ${o.severity === "critical" ? "pill-err" : "pill-warn"}">${esc(o.severity)}</span></td>
            <td class="mono">${esc(o.recipient_email)}</td>
            <td><strong>${esc(o.subject)}</strong></td>
            <td>${esc(o.body_sanitized)}</td>
            <td class="mono">${esc(o.sent_at || o.created_at)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted">No alerts dispatched yet.</td></tr>`;
}

// ---------- Admin & Audit ----------
async function loadAdmin() {
  const ten = await apiFetch("/api/v1/tenant");
  document.getElementById("ten-name").value = ten.name || "";
  document.getElementById("ten-retention").value = ten.retention_days || 90;
  document.getElementById("ten-status").value = ten.status || "active";
  document.getElementById("ten-reason").value = ten.suspension_reason || "";

  if (hasPerm("users.read")) {
    const uRes = await apiFetch("/api/v1/users");
    document.getElementById("admin-users-body").innerHTML = (uRes.users || [])
      .map(
        (u) => `
        <tr>
          <td><strong>${esc(u.full_name)}</strong></td>
          <td class="mono">${esc(u.email)}</td>
          <td>
            ${
              hasPerm("users.manage")
                ? `<select class="sel-user-role" data-uid="${u.id}">
                     <option value="vendor_admin" ${u.role === "vendor_admin" ? "selected" : ""}>vendor_admin</option>
                     <option value="cto_developer" ${u.role === "cto_developer" ? "selected" : ""}>cto_developer</option>
                     <option value="support_lead" ${u.role === "support_lead" ? "selected" : ""}>support_lead</option>
                     <option value="finance_ops" ${u.role === "finance_ops" ? "selected" : ""}>finance_ops</option>
                   </select>`
                : `<span class="mono">${esc(u.role)}</span>`
            }
          </td>
          <td>${u.email_verified ? "Yes" : "No"}</td>
          <td><span class="pill ${u.is_active ? "pill-accepted" : "pill-err"}">${u.is_active ? "active" : "disabled"}</span></td>
          <td>
            ${
              hasPerm("users.manage") && u.id !== state.user.id
                ? `<button type="button" class="btn btn-secondary btn-sm btn-toggle-user" data-uid="${u.id}" data-act="${u.is_active ? 0 : 1}">${u.is_active ? "Disable" : "Activate"}</button>`
                : "-"
            }
          </td>
        </tr>`
      )
      .join("");
  } else {
    document.getElementById("admin-users-body").innerHTML = `<tr><td colspan="6" class="muted">User list requires Vendor Admin or CTO role.</td></tr>`;
  }

  const aq = document.getElementById("audit-q")?.value.trim() || "";
  const aRes = await apiFetch(`/api/v1/audit-events${aq ? `?q=${encodeURIComponent(aq)}` : ""}`);
  document.getElementById("audit-events-body").innerHTML = (aRes.events || [])
    .map(
      (e) => `
      <tr>
        <td class="mono">${esc(e.created_at)}</td>
        <td class="mono">${esc(e.actor_email)}</td>
        <td class="mono">${esc(e.actor_role)}</td>
        <td class="mono"><strong>${esc(e.action)}</strong></td>
        <td class="mono">${esc(e.resource_type)}:${esc(e.resource_id)}</td>
        <td class="mono">${esc(e.correlation_id || "-")}</td>
        <td class="mono">${esc(e.details_redacted)}</td>
      </tr>`
    )
    .join("");
}

// ---------- Event Bindings ----------
function bindEvents() {
  // Login & Demo buttons
  document.querySelectorAll(".demo-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      document.getElementById("login-email").value = btn.dataset.email;
      document.getElementById("login-password").value = btn.dataset.pass;
      document.getElementById("login-form").requestSubmit();
    });
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const me = await apiFetch("/api/v1/auth/login", {
        method: "POST",
        body: {
          email: document.getElementById("login-email").value,
          password: document.getElementById("login-password").value,
        },
      });
      document.getElementById("auth-alert").classList.add("hidden");
      setSession(me);
      await loadAllViews();
    } catch (err) {
      showAuthAlert(err.message, "err");
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST" });
    } catch (_) {}
    showLoginScreen();
  });

  // Workspace Register Modal
  document.getElementById("open-register-btn").addEventListener("click", () => {
    document.getElementById("register-modal").classList.remove("hidden");
    document.getElementById("verify-form").classList.add("hidden");
    document.getElementById("register-alert").classList.add("hidden");
  });
  document.getElementById("close-register-btn").addEventListener("click", () => {
    document.getElementById("register-modal").classList.add("hidden");
  });

  document.getElementById("register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const al = document.getElementById("register-alert");
    try {
      const res = await apiFetch("/api/v1/auth/register-workspace", {
        method: "POST",
        body: {
          company_name: document.getElementById("reg-company").value,
          full_name: document.getElementById("reg-fullname").value,
          email: document.getElementById("reg-email").value,
          password: document.getElementById("reg-password").value,
          plan: document.getElementById("reg-plan").value,
        },
      });
      al.textContent = `Workspace '${res.tenant_slug}' created! Pilot verification token generated below.`;
      al.className = "alert alert-ok";
      al.classList.remove("hidden");
      document.getElementById("verify-email").value = res.email;
      document.getElementById("verify-token").value = res.verification_token;
      document.getElementById("verify-form").classList.remove("hidden");
    } catch (err) {
      al.textContent = err.message;
      al.className = "alert alert-err";
      al.classList.remove("hidden");
    }
  });

  document.getElementById("verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const al = document.getElementById("register-alert");
    try {
      const res = await apiFetch("/api/v1/auth/verify-email", {
        method: "POST",
        body: {
          email: document.getElementById("verify-email").value,
          token: document.getElementById("verify-token").value,
        },
      });
      document.getElementById("login-email").value = res.email;
      document.getElementById("register-modal").classList.add("hidden");
      showAuthAlert(`Email ${res.email} verified! You may now sign in.`, "ok");
    } catch (err) {
      al.textContent = err.message;
      al.className = "alert alert-err";
      al.classList.remove("hidden");
    }
  });

  // Nav & Refresh
  document.getElementById("nav-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-item");
    if (btn && btn.dataset.view) switchView(btn.dataset.view);
  });
  document.getElementById("refresh-all-btn").addEventListener("click", () => {
    loadViewData(state.activeView).then(() => showToast("Refreshed")).catch((e) => showToast(e.message, "err"));
  });

  // Ledger filters & modal
  document.getElementById("tx-filter-btn").addEventListener("click", () => loadTransactions().catch((e) => showToast(e.message, "err")));
  document.getElementById("open-sim-submit-btn").addEventListener("click", () => {
    document.getElementById("sim-submit-modal").classList.remove("hidden");
  });
  document.getElementById("close-sim-submit-btn").addEventListener("click", () => {
    document.getElementById("sim-submit-modal").classList.add("hidden");
  });

  document.getElementById("sim-submit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const detail = await apiFetch("/api/v1/transactions/simulate-submit", {
        method: "POST",
        body: {
          device_id: Number(document.getElementById("sub-device-id").value),
          source_invoice_id: document.getElementById("sub-inv-id").value,
          total_amount: Number(document.getElementById("sub-amount").value),
          scenario: document.getElementById("sub-scenario").value,
        },
      });
      document.getElementById("sim-submit-modal").classList.add("hidden");
      showToast(`Invoice ${detail.transaction.source_invoice_id} -> ${detail.transaction.normalized_status}`);
      await loadTransactions();
      renderTransactionDrawer(detail);
      document.getElementById("tx-drawer").classList.remove("hidden");
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  // Drawer close & dynamic delegated clicks
  document.getElementById("close-drawer-btn").addEventListener("click", () => {
    document.getElementById("tx-drawer").classList.add("hidden");
  });

  document.body.addEventListener("click", async (e) => {
    const openBtn = e.target.closest(".btn-open-tx");
    if (openBtn) {
      try {
        await openTransactionDrawer(Number(openBtn.dataset.tx));
      } catch (err) {
        showToast(err.message, "err");
      }
      return;
    }

    const recBtn = e.target.closest("#drw-reconcile-btn, .btn-quick-reconcile");
    if (recBtn) {
      try {
        const res = await apiFetch(`/api/v1/transactions/${recBtn.dataset.tx}/reconcile`, { method: "POST", body: {} });
        showToast(`Reconciled: ${res.transaction.normalized_status} (next action: ${res.transaction.next_action})`);
        if (!document.getElementById("tx-drawer").classList.contains("hidden")) {
          renderTransactionDrawer(res);
        }
        await loadAllViews();
      } catch (err) {
        showToast(err.message, "err");
      }
      return;
    }

    const retryBtn = e.target.closest("#drw-retry-btn");
    if (retryBtn) {
      try {
        const idem = document.getElementById("drw-idem-key").value;
        const confirmApp = document.getElementById("drw-confirm-approval").checked;
        const scenario = document.getElementById("drw-retry-scenario").value;
        const res = await apiFetch(`/api/v1/transactions/${retryBtn.dataset.tx}/retry`, {
          method: "POST",
          body: {
            idempotency_key: idem,
            confirm_approval: confirmApp,
            scenario,
            respect_backoff: true,
          },
        });
        showToast(
          res.idempotent_replay
            ? `Idempotent replay detected for key ${idem}; duplicate attempt prevented.`
            : `Retry executed -> ${res.transaction.normalized_status}`
        );
        renderTransactionDrawer(res);
        await loadAllViews();
      } catch (err) {
        showToast(err.message, "err");
      }
      return;
    }

    const viewRunBtn = e.target.closest(".btn-view-run");
    if (viewRunBtn) {
      loadReconciliationDetail(Number(viewRunBtn.dataset.run)).catch((err) => showToast(err.message, "err"));
      return;
    }

    const resRecBtn = e.target.closest(".btn-res-rec");
    if (resRecBtn) {
      try {
        await apiFetch(`/api/v1/reconciliations/${resRecBtn.dataset.run}/items/${resRecBtn.dataset.item}/resolve`, {
          method: "POST",
          body: { resolution_status: resRecBtn.dataset.res, note: "Resolved via ops console" },
        });
        showToast("Reconciliation discrepancy updated");
        await loadReconciliationDetail(Number(resRecBtn.dataset.run));
      } catch (err) {
        showToast(err.message, "err");
      }
      return;
    }

    const mapDevBtn = e.target.closest(".btn-map-dev");
    if (mapDevBtn) {
      const nextId = window.prompt(
        `Enter certified provider device ID for ${mapDevBtn.dataset.serial}:`,
        mapDevBtn.dataset.cur || `PRV-DEV-${Math.floor(100 + Math.random() * 900)}`
      );
      if (nextId !== null) {
        try {
          await apiFetch(`/api/v1/devices/${mapDevBtn.dataset.dev}`, {
            method: "PATCH",
            body: { provider_device_id: nextId },
          });
          showToast("Device provider mapping updated");
          await loadEntities();
        } catch (err) {
          showToast(err.message, "err");
        }
      }
      return;
    }

    const toggleRuleBtn = e.target.closest(".btn-toggle-rule");
    if (toggleRuleBtn) {
      try {
        await apiFetch(`/api/v1/alerts/rules/${toggleRuleBtn.dataset.id}`, {
          method: "PATCH",
          body: { is_enabled: toggleRuleBtn.dataset.en === "1" },
        });
        await loadAlerts();
      } catch (err) {
        showToast(err.message, "err");
      }
      return;
    }

    const toggleUserBtn = e.target.closest(".btn-toggle-user");
    if (toggleUserBtn) {
      try {
        await apiFetch(`/api/v1/users/${toggleUserBtn.dataset.uid}`, {
          method: "PATCH",
          body: { is_active: toggleUserBtn.dataset.act === "1" },
        });
        showToast("User status updated");
        await loadAdmin();
      } catch (err) {
        showToast(err.message, "err");
      }
    }
  });

  document.body.addEventListener("change", async (e) => {
    if (e.target.classList.contains("sel-user-role")) {
      try {
        await apiFetch(`/api/v1/users/${e.target.dataset.uid}`, {
          method: "PATCH",
          body: { role: e.target.value },
        });
        showToast("User role updated");
      } catch (err) {
        showToast(err.message, "err");
        loadAdmin();
      }
    }
  });

  // Reconciliation controls
  document.getElementById("run-reconcile-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/reconciliations/run", {
        method: "POST",
        body: {
          date_from: document.getElementById("rec-date-from").value,
          date_to: document.getElementById("rec-date-to").value,
        },
      });
      state.selectedRunId = res.run.id;
      showToast(`Reconciliation #${res.run.id} completed: matched=${res.run.matched_count}, missing=${res.run.missing_count}, conflicting=${res.run.conflicting_count}`);
      await loadReconciliations();
    } catch (err) {
      showToast(err.message, "err");
    }
  });
  document.getElementById("rec-match-filter").addEventListener("change", () => {
    if (state.selectedRunId) loadReconciliationDetail(state.selectedRunId);
  });

  // Provider Connection, Test & Poll
  async function runConnectionTest() {
    const res = await apiFetch("/api/v1/provider-connection/test", { method: "POST", body: {} });
    const d = res.diagnostics;
    const box = document.getElementById("prv-diag-box");
    if (box) {
      box.textContent = `${d.ok ? "OK" : "ERROR"} (${d.environment}, ${d.latency_ms}ms): ${d.diagnostic_message}`;
      box.className = `alert ${d.ok ? "alert-ok" : "alert-err"}`;
      box.classList.remove("hidden");
    }
    showToast(d.diagnostic_message, d.ok ? "ok" : "err");
    if (state.activeView === "overview") await loadOverview();
    if (state.activeView === "provider") await loadProviderAndWebhooks();
  }

  async function runPollSync() {
    const res = await apiFetch("/api/v1/provider-connection/poll", { method: "POST", body: {} });
    showToast(`Controlled poll completed: ${res.updates_applied} transaction(s) updated.`);
    await loadAllViews();
  }

  document.getElementById("ov-test-conn-btn").addEventListener("click", () => runConnectionTest().catch((e) => showToast(e.message, "err")));
  document.getElementById("prv-test-btn").addEventListener("click", () => runConnectionTest().catch((e) => showToast(e.message, "err")));
  document.getElementById("ov-poll-btn").addEventListener("click", () => runPollSync().catch((e) => showToast(e.message, "err")));
  document.getElementById("prv-poll-btn").addEventListener("click", () => runPollSync().catch((e) => showToast(e.message, "err")));

  document.getElementById("provider-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/provider-connection", {
        method: "PUT",
        body: {
          provider_name: document.getElementById("prv-name").value,
          environment: document.getElementById("prv-env").value,
          endpoint_url: document.getElementById("prv-url").value,
          auth_mode: document.getElementById("prv-auth-mode").value,
          api_key: document.getElementById("prv-api-key").value,
          webhook_secret: document.getElementById("prv-wh-secret").value,
        },
      });
      document.getElementById("prv-api-key").value = "";
      document.getElementById("prv-wh-secret").value = "";
      showToast("Encrypted credentials saved. Plaintext secrets are never shown again.");
      await loadProviderAndWebhooks();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  // Webhook Simulator
  document.getElementById("sim-webhook-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = document.getElementById("sim-wh-output");
    try {
      const res = await apiFetch("/api/v1/simulator/webhook", {
        method: "POST",
        body: {
          source_invoice_id: document.getElementById("sim-wh-invoice").value,
          scenario: document.getElementById("sim-wh-scenario").value,
        },
      });
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove("hidden");
      showToast(`Simulated webhook (${res.scenario}) -> HTTP ${res.http_status}`);
      await loadProviderAndWebhooks();
      await loadTransactions();
    } catch (err) {
      out.textContent = JSON.stringify({ status: err.status, error: err.code, message: err.message }, null, 2);
      out.classList.remove("hidden");
      showToast(err.message, "err");
    }
  });

  // Entities forms
  document.getElementById("biz-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/businesses", {
        method: "POST",
        body: {
          name: document.getElementById("biz-name").value,
          registration_ref: document.getElementById("biz-reg").value,
          kra_pin: document.getElementById("biz-pin").value,
          provider_business_id: document.getElementById("biz-prv-id").value,
        },
      });
      e.target.reset();
      showToast("Customer business added (KRA PIN encrypted & masked)");
      await loadEntities();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  document.getElementById("branch-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/branches", {
        method: "POST",
        body: {
          business_id: Number(document.getElementById("br-biz-id").value),
          name: document.getElementById("br-name").value,
          branch_code: document.getElementById("br-code").value,
          provider_branch_id: document.getElementById("br-prv-id").value,
          location: document.getElementById("br-loc").value,
        },
      });
      e.target.reset();
      showToast("Branch created");
      await loadEntities();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  document.getElementById("device-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/devices", {
        method: "POST",
        body: {
          branch_id: Number(document.getElementById("dev-branch-id").value),
          name: document.getElementById("dev-name").value,
          device_type: document.getElementById("dev-type").value,
          serial_number: document.getElementById("dev-serial").value,
          provider_device_id: document.getElementById("dev-prv-id").value,
        },
      });
      e.target.reset();
      showToast("Device registered");
      await loadEntities();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  // Alerts
  document.getElementById("alert-rule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/alerts/rules", {
        method: "POST",
        body: {
          rule_name: document.getElementById("al-name").value,
          event_trigger: document.getElementById("al-trigger").value,
          threshold_count: Number(document.getElementById("al-threshold").value),
          window_minutes: Number(document.getElementById("al-window").value),
          destination_email: document.getElementById("al-email").value,
        },
      });
      e.target.reset();
      showToast("Alert rule created");
      await loadAlerts();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  // Admin forms
  document.getElementById("tenant-settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const updated = await apiFetch("/api/v1/tenant", {
        method: "PATCH",
        body: {
          name: document.getElementById("ten-name").value,
          retention_days: Number(document.getElementById("ten-retention").value),
          status: document.getElementById("ten-status").value,
          suspension_reason: document.getElementById("ten-reason").value,
        },
      });
      state.tenant.status = updated.status;
      state.tenant.name = updated.name;
      const badge = document.getElementById("tenant-status-badge");
      badge.textContent = updated.status.toUpperCase();
      badge.className = `pill ${updated.status === "active" ? "pill-accepted" : "pill-err"}`;
      showToast(`Workspace updated (${updated.status})`);
      await loadAdmin();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  document.getElementById("invite-user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/users", {
        method: "POST",
        body: {
          full_name: document.getElementById("inv-name").value,
          email: document.getElementById("inv-email").value,
          role: document.getElementById("inv-role").value,
          password: document.getElementById("inv-pass").value,
        },
      });
      e.target.reset();
      showToast("Workspace user invited");
      await loadAdmin();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  document.getElementById("audit-filter-btn").addEventListener("click", () => {
    loadAdmin().catch((e) => showToast(e.message, "err"));
  });
}

document.addEventListener("DOMContentLoaded", initApp);
