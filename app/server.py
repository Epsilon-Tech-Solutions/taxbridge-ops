"""Threaded HTTP server, REST API v1 routing, security headers, CSRF & rate limiting."""

from __future__ import annotations

import json
import logging
import mimetypes
import re
import sqlite3
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from app.alerts import (
    create_alert_rule,
    list_alert_rules,
    list_outbox_notifications,
    update_alert_rule,
)
from app.audit import list_audit_events, record_audit_event
from app.auth import (
    AuthContext,
    AuthError,
    SlidingWindowRateLimiter,
    authenticate_user,
    get_auth_context,
    invite_tenant_user,
    list_tenant_users,
    register_workspace,
    require_permission,
    revoke_session,
    update_tenant_user,
    verify_csrf,
    verify_user_email,
)
from app.config import REGULATORY_NOTICE, ROLE_LABELS, Settings
from app.crypto import CipherBox, RedactingLogFilter, load_or_create_master_key
from app.db import db_session, utc_now_iso
from app.entities import (
    create_branch,
    create_business,
    create_device,
    get_tenant_summary,
    list_entities,
    update_device_mapping,
    update_tenant_settings,
)
from app.ingestion import (
    list_webhook_events,
    receive_signed_webhook,
    run_controlled_poll,
    simulate_webhook_from_ui,
)
from app.jobs import BackgroundWorker, list_jobs
from app.ledger import get_transaction_detail, search_transactions, submit_simulated_invoice
from app.provider_adapter import (
    DEFAULT_ADAPTER,
    UpstreamProviderAdapter,
    get_provider_connection_summary,
    upsert_provider_connection,
)
from app.reconciliation import (
    export_reconciliation_csv,
    export_transactions_csv,
    get_reconciliation_run,
    list_reconciliation_runs,
    reconcile_single_transaction,
    resolve_reconciliation_item,
    run_reconciliation,
)
from app.retry_engine import RetryBlockedError, approve_retry, execute_safe_retry, get_exception_queue
from app.seed import seed_if_empty

logger = logging.getLogger("taxbridge.server")


def configure_logging() -> None:
    root = logging.getLogger("taxbridge")
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
        )
        handler.addFilter(RedactingLogFilter())
        root.addHandler(handler)
    root.setLevel(logging.INFO)


class TaxBridgeApp:
    """Container holding shared app runtime state, cipher, rate limiter, and worker."""

    def __init__(
        self,
        settings: Settings,
        *,
        adapter: UpstreamProviderAdapter = DEFAULT_ADAPTER,
        login_rate_limit: int = 25,
        webhook_rate_limit: int = 120,
        admin_rate_limit: int = 60,
    ) -> None:
        self.settings = settings
        master_key = load_or_create_master_key(settings.key_path, settings.master_key_env)
        self.cipher = CipherBox(master_key)
        self.adapter = adapter
        self.rate_limiter = SlidingWindowRateLimiter()
        self.login_rate_limit = login_rate_limit
        self.webhook_rate_limit = webhook_rate_limit
        self.admin_rate_limit = admin_rate_limit
        self.worker = BackgroundWorker(settings, self.cipher)

    def start_worker(self) -> None:
        if self.settings.enable_background_worker:
            self.worker.start()

    def stop_worker(self) -> None:
        self.worker.stop()


def make_handler(app: TaxBridgeApp) -> type[BaseHTTPRequestHandler]:
    class RequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            logger.info("%s - %s", self.client_address[0], format % args)

        def _client_ip(self) -> str:
            return self.client_address[0] if self.client_address else "127.0.0.1"

        def _add_security_headers(self, is_api: bool = True) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
            )
            if is_api:
                self.send_header("Cache-Control", "no-store")

        def _send_json(
            self,
            status: int,
            data: Any,
            *,
            extra_headers: Optional[Dict[str, str]] = None,
            set_cookie: str = "",
        ) -> None:
            body = json.dumps(data, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self._add_security_headers(is_api=True)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if set_cookie:
                self.send_header("Set-Cookie", set_cookie)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_csv(self, filename: str, content: str) -> None:
            body = content.encode("utf-8")
            self.send_response(200)
            self._add_security_headers(is_api=True)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_error_json(
            self, status: int, code: str, message: str, extra_headers: Optional[Dict[str, str]] = None
        ) -> None:
            self._send_json(status, {"error": code, "message": message}, extra_headers=extra_headers)

        def _read_raw_body(self) -> bytes:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                raise AuthError("invalid_content_length", "Invalid Content-Length header.", 400)
            if length < 0 or length > app.settings.max_request_body_bytes:
                raise AuthError("payload_too_large", "Request body exceeds maximum size limit.", 413)
            if length == 0:
                return b""
            return self.rfile.read(length)

        def _read_json_body(self) -> Dict[str, Any]:
            raw = self._read_raw_body()
            if not raw:
                return {}
            try:
                obj = json.loads(raw.decode("utf-8"))
                if not isinstance(obj, dict):
                    raise ValueError("JSON object expected")
                return obj
            except Exception:
                raise AuthError("invalid_json", "Request body must be a valid JSON object.", 400)

        def _get_session_token(self) -> str:
            cookie_hdr = self.headers.get("Cookie", "")
            if not cookie_hdr:
                return ""
            c = cookies.SimpleCookie()
            c.load(cookie_hdr)
            morsel = c.get("tb_session")
            return morsel.value if morsel else ""

        def _session_cookie_header(self, token: str, max_age: int) -> str:
            attrs = [
                f"tb_session={token}",
                "HttpOnly",
                "SameSite=Lax",
                "Path=/",
                f"Max-Age={max_age}",
            ]
            if app.settings.cookie_secure or self.headers.get("X-Forwarded-Proto") == "https":
                attrs.append("Secure")
            return "; ".join(attrs)

        def _authenticate(self, conn: sqlite3.Connection, require_csrf: bool = False) -> AuthContext:
            token = self._get_session_token()
            ctx = get_auth_context(conn, token)
            if require_csrf:
                csrf_hdr = self.headers.get("X-CSRF-Token", "")
                verify_csrf(ctx, csrf_hdr)
            return ctx

        def _serve_static(self, path: str) -> None:
            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            web_root = app.settings.web_dir.resolve()
            target = (web_root / rel).resolve()
            try:
                target.relative_to(web_root)
            except ValueError:
                self._send_error_json(403, "forbidden", "Invalid asset path.")
                return
            if not target.exists() or not target.is_file():
                self._send_error_json(404, "not_found", "Asset not found.")
                return

            ctype, _ = mimetypes.guess_type(str(target))
            if target.suffix == ".svg":
                ctype = "image/svg+xml"
            data = target.read_bytes()
            self.send_response(200)
            self._add_security_headers(is_api=False)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _check_rate_limit(self, bucket: str, key: str, limit: int, window_sec: int = 60) -> None:
            ok, retry_after = app.rate_limiter.check_and_consume(bucket, key, limit, window_sec)
            if not ok:
                raise RetryBlockedError(
                    "rate_limited",
                    "Too many requests. Please wait before retrying.",
                    status_code=429,
                    retry_after=retry_after,
                )

        def _dispatch(self, method: str) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            if not path.startswith("/api/"):
                if method == "GET":
                    self._serve_static(path)
                else:
                    self._send_error_json(405, "method_not_allowed", "Method not allowed.")
                return

            try:
                self._route_api(method, path, query)
            except AuthError as ae:
                self._send_error_json(ae.status_code, ae.code, ae.message)
            except RetryBlockedError as rbe:
                hdrs = {"Retry-After": str(rbe.retry_after)} if rbe.retry_after else None
                self._send_error_json(rbe.status_code, rbe.code, rbe.message, extra_headers=hdrs)
            except LookupError as le:
                self._send_error_json(404, "not_found", str(le))
            except ValueError as ve:
                self._send_error_json(400, "validation_error", str(ve))
            except sqlite3.IntegrityError as ie:
                self._send_error_json(409, "conflict", f"Database constraint conflict: {ie}")
            except Exception as exc:
                logger.exception("Unhandled API error on %s %s: %s", method, path, exc)
                self._send_error_json(500, "internal_error", "Internal server error.")

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_PUT(self) -> None:
            self._dispatch("PUT")

        def do_PATCH(self) -> None:
            self._dispatch("PATCH")

        def do_DELETE(self) -> None:
            self._dispatch("DELETE")

        def _q1(self, query: Dict[str, list[str]], key: str, default: str = "") -> str:
            vals = query.get(key)
            return vals[0] if vals else default

        def _route_api(self, method: str, path: str, query: Dict[str, list[str]]) -> None:
            ip = self._client_ip()

            # Health endpoint
            if method == "GET" and path == "/api/v1/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "taxbridge-ops",
                        "regulatory_notice": REGULATORY_NOTICE,
                        "worker_running": app.worker.is_running(),
                        "timestamp": utc_now_iso(),
                    },
                )
                return

            # Public signed webhook receiver
            m_wh = re.fullmatch(r"/api/v1/webhooks/provider/([a-z0-9\-]+)", path)
            if method == "POST" and m_wh:
                tenant_slug = m_wh.group(1)
                self._check_rate_limit("webhook", f"{tenant_slug}:{ip}", app.webhook_rate_limit, 60)
                raw_body = self._read_raw_body()
                hdrs = {k: v for k, v in self.headers.items()}
                with db_session(app.settings.db_path) as conn:
                    code, resp = receive_signed_webhook(
                        conn,
                        settings=app.settings,
                        cipher=app.cipher,
                        tenant_slug=tenant_slug,
                        raw_body=raw_body,
                        headers=hdrs,
                        ip_address=ip,
                    )
                if code == 202:
                    app.worker.notify()
                self._send_json(code, resp)
                return

            # Auth: login / register / verify
            if method == "POST" and path == "/api/v1/auth/login":
                body = self._read_json_body()
                email = str(body.get("email", "")).strip().lower()
                self._check_rate_limit("login", f"{ip}:{email}", app.login_rate_limit, 60)
                password = str(body.get("password", ""))
                with db_session(app.settings.db_path) as conn:
                    raw_token, ctx = authenticate_user(
                        conn, email=email, password=password, settings=app.settings, ip_address=ip
                    )
                self._send_json(
                    200,
                    {
                        "user": {
                            "id": ctx.user_id,
                            "email": ctx.email,
                            "full_name": ctx.full_name,
                            "role": ctx.role,
                            "role_label": ROLE_LABELS.get(ctx.role, ctx.role),
                            "permissions": sorted(ctx.permissions),
                        },
                        "tenant": {
                            "id": ctx.tenant_id,
                            "slug": ctx.tenant_slug,
                            "name": ctx.tenant_name,
                            "status": ctx.tenant_status,
                            "plan": ctx.tenant_plan,
                        },
                        "csrf_token": ctx.csrf_token,
                        "regulatory_notice": REGULATORY_NOTICE,
                    },
                    set_cookie=self._session_cookie_header(raw_token, app.settings.session_ttl_seconds),
                )
                return

            if method == "POST" and path == "/api/v1/auth/register-workspace":
                self._check_rate_limit("login", f"reg:{ip}", app.login_rate_limit, 60)
                body = self._read_json_body()
                with db_session(app.settings.db_path) as conn:
                    res = register_workspace(
                        conn,
                        company_name=str(body.get("company_name", "")),
                        full_name=str(body.get("full_name", "")),
                        email=str(body.get("email", "")),
                        password=str(body.get("password", "")),
                        plan=str(body.get("plan", "Growth")),
                        ip_address=ip,
                    )
                self._send_json(201, res)
                return

            if method == "POST" and path == "/api/v1/auth/verify-email":
                body = self._read_json_body()
                with db_session(app.settings.db_path) as conn:
                    res = verify_user_email(
                        conn, email=str(body.get("email", "")), token=str(body.get("token", ""))
                    )
                self._send_json(200, res)
                return

            # All routes below require authenticated session (and CSRF for non-GET)
            is_mutating = method != "GET"

            with db_session(app.settings.db_path) as conn:
                ctx = self._authenticate(conn, require_csrf=is_mutating)
                result = self._route_authenticated(conn, ctx, method, path, query, ip)

            kind = result[0]
            if kind == "json":
                _, status_code, data, set_cookie = result
                self._send_json(status_code, data, set_cookie=set_cookie)
            elif kind == "csv":
                _, filename, csv_data = result
                self._send_csv(filename, csv_data)
            else:
                _, status_code, err_code, err_msg = result
                self._send_error_json(status_code, err_code, err_msg)

        def _route_authenticated(
            self,
            conn: sqlite3.Connection,
            ctx: AuthContext,
            method: str,
            path: str,
            query: Dict[str, list[str]],
            ip: str,
        ) -> Tuple[Any, ...]:
            if method == "GET" and path == "/api/v1/auth/me":
                return (
                    "json",
                    200,
                    {
                        "user": {
                            "id": ctx.user_id,
                            "email": ctx.email,
                            "full_name": ctx.full_name,
                            "role": ctx.role,
                            "role_label": ROLE_LABELS.get(ctx.role, ctx.role),
                            "permissions": sorted(ctx.permissions),
                        },
                        "tenant": {
                            "id": ctx.tenant_id,
                            "slug": ctx.tenant_slug,
                            "name": ctx.tenant_name,
                            "status": ctx.tenant_status,
                            "plan": ctx.tenant_plan,
                        },
                        "csrf_token": ctx.csrf_token,
                        "regulatory_notice": REGULATORY_NOTICE,
                    },
                    "",
                )

            if method == "POST" and path == "/api/v1/auth/logout":
                revoke_session(conn, self._get_session_token(), ctx=ctx)
                return ("json", 200, {"logged_out": True}, self._session_cookie_header("", 0))

            # Tenant administration
            if method == "GET" and path == "/api/v1/tenant":
                return ("json", 200, get_tenant_summary(conn, ctx.tenant_id), "")

            if method == "PATCH" and path == "/api/v1/tenant":
                self._check_rate_limit("admin", f"{ctx.tenant_id}:{ctx.user_id}", app.admin_rate_limit, 60)
                body = self._read_json_body()
                return ("json", 200, update_tenant_settings(conn, ctx, body, ip_address=ip), "")

            # Users & RBAC
            if method == "GET" and path == "/api/v1/users":
                require_permission(ctx, "users.read")
                return ("json", 200, {"users": list_tenant_users(conn, ctx.tenant_id)}, "")

            if method == "POST" and path == "/api/v1/users":
                self._check_rate_limit("admin", f"{ctx.tenant_id}:{ctx.user_id}", app.admin_rate_limit, 60)
                body = self._read_json_body()
                user = invite_tenant_user(
                    conn,
                    ctx,
                    email=str(body.get("email", "")),
                    full_name=str(body.get("full_name", "")),
                    role=str(body.get("role", "support_lead")),
                    password=str(body.get("password", "")),
                    ip_address=ip,
                )
                return ("json", 201, {"user": user}, "")

            m_user = re.fullmatch(r"/api/v1/users/(\d+)", path)
            if method == "PATCH" and m_user:
                self._check_rate_limit("admin", f"{ctx.tenant_id}:{ctx.user_id}", app.admin_rate_limit, 60)
                body = self._read_json_body()
                user = update_tenant_user(
                    conn,
                    ctx,
                    target_user_id=int(m_user.group(1)),
                    role=body.get("role"),
                    is_active=body.get("is_active"),
                    ip_address=ip,
                )
                return ("json", 200, {"user": user}, "")

            # Businesses / Branches / Devices
            if method == "GET" and path == "/api/v1/entities":
                require_permission(ctx, "entities.read")
                return ("json", 200, list_entities(conn, ctx.tenant_id), "")

            if method == "POST" and path == "/api/v1/businesses":
                body = self._read_json_body()
                return ("json", 201, {"business": create_business(conn, ctx, app.cipher, body, ip_address=ip)}, "")

            if method == "POST" and path == "/api/v1/branches":
                body = self._read_json_body()
                return ("json", 201, {"branch": create_branch(conn, ctx, body, ip_address=ip)}, "")

            if method == "POST" and path == "/api/v1/devices":
                body = self._read_json_body()
                return ("json", 201, {"device": create_device(conn, ctx, body, ip_address=ip)}, "")

            m_dev = re.fullmatch(r"/api/v1/devices/(\d+)", path)
            if method == "PATCH" and m_dev:
                body = self._read_json_body()
                return (
                    "json",
                    200,
                    {"device": update_device_mapping(conn, ctx, int(m_dev.group(1)), body, ip_address=ip)},
                    "",
                )

            # Provider connection & controlled polling
            if method == "GET" and path == "/api/v1/provider-connection":
                require_permission(ctx, "provider.read")
                return ("json", 200, {"connection": get_provider_connection_summary(conn, ctx.tenant_id)}, "")

            if method == "PUT" and path == "/api/v1/provider-connection":
                self._check_rate_limit("admin", f"{ctx.tenant_id}:{ctx.user_id}", app.admin_rate_limit, 60)
                body = self._read_json_body()
                conn_summary = upsert_provider_connection(conn, ctx, app.cipher, body, ip_address=ip)
                return ("json", 200, {"connection": conn_summary}, "")

            if method == "POST" and path == "/api/v1/provider-connection/test":
                require_permission(ctx, "provider.test")
                diag = app.adapter.test_connection(
                    conn, ctx.tenant_id, app.cipher, timeout_sec=app.settings.external_request_timeout_seconds
                )
                record_audit_event(
                    conn,
                    tenant_id=ctx.tenant_id,
                    actor_user_id=ctx.user_id,
                    actor_email=ctx.email,
                    actor_role=ctx.role,
                    action="provider.connection_tested",
                    resource_type="provider_connection",
                    resource_id=str(ctx.tenant_id),
                    details={"ok": diag.ok, "status": diag.status, "environment": diag.environment},
                    ip_address=ip,
                )
                return (
                    "json",
                    200,
                    {
                        "diagnostics": {
                            "ok": diag.ok,
                            "provider_name": diag.provider_name,
                            "environment": diag.environment,
                            "status": diag.status,
                            "last_successful_request": diag.last_successful_request,
                            "permissions": diag.permissions,
                            "latency_ms": diag.latency_ms,
                            "diagnostic_message": diag.diagnostic_message,
                        },
                        "connection": get_provider_connection_summary(conn, ctx.tenant_id),
                    },
                    "",
                )

            if method == "POST" and path == "/api/v1/provider-connection/poll":
                require_permission(ctx, "provider.test")
                poll_res = run_controlled_poll(
                    conn,
                    tenant_id=ctx.tenant_id,
                    cipher=app.cipher,
                    adapter=app.adapter,
                    actor_email=ctx.email,
                )
                return ("json", 200, poll_res, "")

            # Webhook events & UI simulator
            if method == "GET" and path == "/api/v1/webhooks/events":
                require_permission(ctx, "transactions.read")
                return ("json", 200, {"events": list_webhook_events(conn, ctx.tenant_id)}, "")

            if method == "POST" and path == "/api/v1/simulator/webhook":
                body = self._read_json_body()
                res = simulate_webhook_from_ui(conn, ctx, app.settings, app.cipher, body, ip_address=ip)
                return ("json", 200, res, "")

            # Transaction Ledger & Exports
            if method == "GET" and path == "/api/v1/transactions":
                require_permission(ctx, "transactions.read")
                biz_id = int(self._q1(query, "business_id")) if self._q1(query, "business_id") else None
                br_id = int(self._q1(query, "branch_id")) if self._q1(query, "branch_id") else None
                dev_id = int(self._q1(query, "device_id")) if self._q1(query, "device_id") else None
                limit = min(250, max(1, int(self._q1(query, "limit", "100"))))
                offset = max(0, int(self._q1(query, "offset", "0")))
                res = search_transactions(
                    conn,
                    ctx.tenant_id,
                    q=self._q1(query, "q"),
                    business_id=biz_id,
                    branch_id=br_id,
                    device_id=dev_id,
                    status=self._q1(query, "status"),
                    next_action_filter=self._q1(query, "next_action"),
                    date_from=self._q1(query, "date_from"),
                    date_to=self._q1(query, "date_to"),
                    limit=limit,
                    offset=offset,
                )
                return ("json", 200, res, "")

            if method == "GET" and path == "/api/v1/transactions/export.csv":
                self._check_rate_limit("admin", f"exp:{ctx.tenant_id}:{ctx.user_id}", app.admin_rate_limit, 60)
                csv_data = export_transactions_csv(
                    conn,
                    ctx,
                    status=self._q1(query, "status"),
                    q=self._q1(query, "q"),
                    ip_address=ip,
                )
                return ("csv", f"{ctx.tenant_slug}_transactions_redacted.csv", csv_data)

            if method == "POST" and path == "/api/v1/transactions/simulate-submit":
                body = self._read_json_body()
                res = submit_simulated_invoice(
                    conn,
                    ctx,
                    app.cipher,
                    body,
                    adapter=app.adapter,
                    timeout_sec=app.settings.external_request_timeout_seconds,
                    ip_address=ip,
                )
                return ("json", 201, res, "")

            m_tx = re.fullmatch(r"/api/v1/transactions/(\d+)", path)
            if method == "GET" and m_tx:
                detail = get_transaction_detail(
                    conn,
                    ctx,
                    app.cipher,
                    int(m_tx.group(1)),
                    record_view_audit=True,
                    ip_address=ip,
                )
                return ("json", 200, detail, "")

            m_tx_rec = re.fullmatch(r"/api/v1/transactions/(\d+)/reconcile", path)
            if method == "POST" and m_tx_rec:
                detail = reconcile_single_transaction(
                    conn,
                    ctx,
                    app.cipher,
                    int(m_tx_rec.group(1)),
                    adapter=app.adapter,
                    ip_address=ip,
                )
                return ("json", 200, detail, "")

            m_tx_app = re.fullmatch(r"/api/v1/transactions/(\d+)/approve-retry", path)
            if method == "POST" and m_tx_app:
                detail = approve_retry(conn, ctx, app.cipher, int(m_tx_app.group(1)), ip_address=ip)
                return ("json", 200, detail, "")

            m_tx_ret = re.fullmatch(r"/api/v1/transactions/(\d+)/retry", path)
            if method == "POST" and m_tx_ret:
                body = self._read_json_body()
                idem = self.headers.get("Idempotency-Key", "") or str(body.get("idempotency_key", ""))
                detail = execute_safe_retry(
                    conn,
                    ctx,
                    app.settings,
                    app.cipher,
                    int(m_tx_ret.group(1)),
                    idempotency_key=idem,
                    confirm_approval=bool(body.get("confirm_approval", False)),
                    scenario=str(body.get("scenario", "accepted")),
                    respect_backoff=bool(body.get("respect_backoff", True)),
                    adapter=app.adapter,
                    ip_address=ip,
                )
                return ("json", 200, detail, "")

            # Exception Queue
            if method == "GET" and path == "/api/v1/exceptions":
                require_permission(ctx, "transactions.read")
                return ("json", 200, get_exception_queue(conn, ctx.tenant_id), "")

            # Reconciliations & CSV Export
            if method == "GET" and path == "/api/v1/reconciliations":
                require_permission(ctx, "transactions.read")
                return ("json", 200, {"runs": list_reconciliation_runs(conn, ctx.tenant_id)}, "")

            if method == "POST" and path == "/api/v1/reconciliations/run":
                body = self._read_json_body()
                res = run_reconciliation(
                    conn,
                    ctx,
                    date_from=str(body.get("date_from", "")),
                    date_to=str(body.get("date_to", "")),
                    run_type="manual",
                    adapter=app.adapter,
                    ip_address=ip,
                )
                return ("json", 201, res, "")

            m_rec = re.fullmatch(r"/api/v1/reconciliations/(\d+)", path)
            if method == "GET" and m_rec:
                require_permission(ctx, "transactions.read")
                res = get_reconciliation_run(
                    conn,
                    ctx.tenant_id,
                    int(m_rec.group(1)),
                    match_status=self._q1(query, "match_status"),
                )
                return ("json", 200, res, "")

            m_rec_item = re.fullmatch(r"/api/v1/reconciliations/(\d+)/items/(\d+)/resolve", path)
            if method == "POST" and m_rec_item:
                body = self._read_json_body()
                res = resolve_reconciliation_item(
                    conn,
                    ctx,
                    int(m_rec_item.group(1)),
                    int(m_rec_item.group(2)),
                    resolution_status=str(body.get("resolution_status", "")),
                    note=str(body.get("note", "")),
                    ip_address=ip,
                )
                return ("json", 200, {"item": res}, "")

            m_rec_csv = re.fullmatch(r"/api/v1/reconciliations/(\d+)/export\.csv", path)
            if method == "GET" and m_rec_csv:
                self._check_rate_limit("admin", f"exp:{ctx.tenant_id}:{ctx.user_id}", app.admin_rate_limit, 60)
                run_id = int(m_rec_csv.group(1))
                csv_data = export_reconciliation_csv(conn, ctx, run_id, ip_address=ip)
                return ("csv", f"{ctx.tenant_slug}_reconciliation_run_{run_id}_redacted.csv", csv_data)

            # Alerts, Outbox, Audit & Jobs
            if method == "GET" and path == "/api/v1/alerts/rules":
                require_permission(ctx, "alerts.read")
                return ("json", 200, {"rules": list_alert_rules(conn, ctx.tenant_id)}, "")

            if method == "POST" and path == "/api/v1/alerts/rules":
                body = self._read_json_body()
                return ("json", 201, {"rule": create_alert_rule(conn, ctx, body, ip_address=ip)}, "")

            m_rule = re.fullmatch(r"/api/v1/alerts/rules/(\d+)", path)
            if method == "PATCH" and m_rule:
                body = self._read_json_body()
                return (
                    "json",
                    200,
                    {"rule": update_alert_rule(conn, ctx, int(m_rule.group(1)), body, ip_address=ip)},
                    "",
                )

            if method == "GET" and path == "/api/v1/alerts/outbox":
                require_permission(ctx, "alerts.read")
                return ("json", 200, {"outbox": list_outbox_notifications(conn, ctx.tenant_id)}, "")

            if method == "GET" and path == "/api/v1/audit-events":
                require_permission(ctx, "audit.read")
                events = list_audit_events(
                    conn,
                    ctx.tenant_id,
                    action=self._q1(query, "action"),
                    q=self._q1(query, "q"),
                )
                return ("json", 200, {"events": events}, "")

            if method == "GET" and path == "/api/v1/jobs":
                require_permission(ctx, "transactions.read")
                return ("json", 200, list_jobs(conn, ctx.tenant_id), "")

            return ("err", 404, "not_found", f"Endpoint {method} {path} not found.")

    return RequestHandler


def run_server() -> None:
    configure_logging()
    settings = Settings.from_env()
    seeded = seed_if_empty(settings)
    if seeded:
        logger.info("Initialized and seeded SQLite database at %s", settings.db_path)

    app = TaxBridgeApp(settings)
    app.start_worker()
    server = ThreadingHTTPServer((settings.host, settings.port), make_handler(app))
    logger.info("TaxBridge Ops listening on http://%s:%s", settings.host, settings.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down TaxBridge Ops...")
    finally:
        app.stop_worker()
        server.server_close()


if __name__ == "__main__":
    run_server()
