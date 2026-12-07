"""End-to-end HTTP/API integration tests: tenant isolation, RBAC, CSRF, rate limiting, and workflows."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from http.server import ThreadingHTTPServer
from pathlib import Path

from app.config import REGULATORY_NOTICE
from app.crypto import compute_webhook_signature
from app.seed import DEMO_CREDENTIALS
from app.server import TaxBridgeApp, make_handler
from tests.helpers import create_test_settings


class ApiClient:
    """Minimal stdlib HTTP client retaining session cookies and CSRF tokens."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.cj = CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf_token = ""

    def request(
        self,
        method: str,
        path: str,
        body: dict | bytes | None = None,
        headers: dict | None = None,
        use_csrf: bool = True,
    ) -> tuple[int, dict, str, dict]:
        req_headers = dict(headers or {})
        data_bytes: bytes | None = None
        if isinstance(body, dict):
            data_bytes = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            data_bytes = body

        if use_csrf and self.csrf_token and method.upper() not in ("GET", "HEAD"):
            req_headers.setdefault("X-CSRF-Token", self.csrf_token)

        req = urllib.request.Request(
            self.base_url + path, data=data_bytes, headers=req_headers, method=method.upper()
        )
        try:
            with self.opener.open(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, dict(resp.headers.items()), raw, self._try_json(raw)
        except urllib.error.HTTPError as he:
            raw = he.read().decode("utf-8", errors="replace")
            return he.code, dict(he.headers.items()), raw, self._try_json(raw)

    @staticmethod
    def _try_json(raw: str) -> dict:
        try:
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def login(self, email: str, password: str) -> tuple[int, dict]:
        status, _, _, data = self.request(
            "POST", "/api/v1/auth/login", {"email": email, "password": password}, use_csrf=False
        )
        if status == 200 and data.get("csrf_token"):
            self.csrf_token = data["csrf_token"]
        return status, data


class TestHttpIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = create_test_settings(self.tmp.name, enable_worker=True)
        self.app = TaxBridgeApp(self.settings, login_rate_limit=6)
        self.app.start_worker()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.app))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.stop_worker()
        self.tmp.cleanup()

    def test_security_headers_and_regulatory_notice(self) -> None:
        client = ApiClient(self.base_url)
        status, hdrs, raw, _ = client.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", hdrs.get("Content-Security-Policy", ""))
        self.assertIn("REGULATORY BOUNDARY", raw)
        self.assertIn("a KRA-certified integrator", raw)

        h_status, _, _, h_data = client.request("GET", "/api/v1/health")
        self.assertEqual(h_status, 200)
        self.assertEqual(h_data["regulatory_notice"], REGULATORY_NOTICE)

    def test_strict_cross_tenant_isolation_and_rbac(self) -> None:
        t1_admin = ApiClient(self.base_url)
        st1, _ = t1_admin.login(*DEMO_CREDENTIALS["savannapos"]["vendor_admin"])
        self.assertEqual(st1, 200)

        t2_admin = ApiClient(self.base_url)
        st2, _ = t2_admin.login(*DEMO_CREDENTIALS["riftvalley"]["vendor_admin"])
        self.assertEqual(st2, 200)

        # Fetch Tenant 2 transaction ID and verify Tenant 1 cannot read, reconcile, or retry it
        _, _, _, t2_txs = t2_admin.request("GET", "/api/v1/transactions")
        t2_tx_id = t2_txs["items"][0]["id"]
        self.assertTrue(all(it["source_invoice_id"].startswith("RV-") for it in t2_txs["items"]))

        s_get, _, _, _ = t1_admin.request("GET", f"/api/v1/transactions/{t2_tx_id}")
        self.assertEqual(s_get, 404)

        s_rec, _, _, _ = t1_admin.request("POST", f"/api/v1/transactions/{t2_tx_id}/reconcile", {})
        self.assertEqual(s_rec, 404)

        # Tenant 2 cannot export Tenant 1 reconciliation CSV (Run #1 belongs to Tenant 1)
        s_csv, _, _, _ = t2_admin.request("GET", "/api/v1/reconciliations/1/export.csv")
        self.assertEqual(s_csv, 404)

        # RBAC: finance_ops cannot retry or alter provider credentials or manage users
        t1_fin = ApiClient(self.base_url)
        st_f, _ = t1_fin.login(*DEMO_CREDENTIALS["savannapos"]["finance_ops"])
        self.assertEqual(st_f, 200)

        _, _, _, t1_txs = t1_fin.request("GET", "/api/v1/transactions?status=rejected")
        retryable_id = next(t["id"] for t in t1_txs["items"] if t["next_action"] == "retry_eligible")

        r_retry, _, _, d_retry = t1_fin.request(
            "POST", f"/api/v1/transactions/{retryable_id}/retry", {"confirm_approval": True}
        )
        self.assertEqual(r_retry, 403)
        self.assertEqual(d_retry["error"], "forbidden")

        r_prv, _, _, _ = t1_fin.request("PUT", "/api/v1/provider-connection", {"provider_name": "Evil"})
        self.assertEqual(r_prv, 403)

        # RBAC: support_lead cannot manage users or suspend tenant
        t1_sup = ApiClient(self.base_url)
        t1_sup.login(*DEMO_CREDENTIALS["savannapos"]["support_lead"])
        r_ten, _, _, _ = t1_sup.request("PATCH", "/api/v1/tenant", {"status": "suspended"})
        self.assertEqual(r_ten, 403)

    def test_csrf_protection_and_login_rate_limiting(self) -> None:
        client = ApiClient(self.base_url)
        st, _ = client.login(*DEMO_CREDENTIALS["savannapos"]["vendor_admin"])
        self.assertEqual(st, 200)

        # Mutating request without CSRF token MUST fail with 403
        code_no_csrf, _, _, d_csrf = client.request(
            "POST", "/api/v1/reconciliations/run", {}, use_csrf=False
        )
        self.assertEqual(code_no_csrf, 403)
        self.assertEqual(d_csrf["error"], "csrf_failed")

        # Rate limiting on login (limit configured to 6)
        attacker = ApiClient(self.base_url)
        got_429 = False
        for _ in range(8):
            s_att, _ = attacker.login("victim@savannapos.co.ke", "wrong_pw_123")
            if s_att == 429:
                got_429 = True
                break
        self.assertTrue(got_429)

    def test_http_webhook_intake_and_async_worker_processing(self) -> None:
        client = ApiClient(self.base_url)
        client.login(*DEMO_CREDENTIALS["savannapos"]["support_lead"])

        payload = {
            "event_id": "evt_http_live_1008",
            "source_invoice_id": "INV-WST-2026-1008",
            "raw_provider_status": "ETIMS_000_ACCEPTED",
            "business_outcome": "ETIMS_000_ACCEPTED",
            "provider_receipt_no": "KRA-HTTP-1008",
            "event_seq": 50,
        }
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ts_val = int(time.time())
        sig = compute_webhook_signature(DEMO_CREDENTIALS["savannapos"]["webhook_secret"], ts_val, raw)

        code, _, _, res = client.request(
            "POST",
            "/api/v1/webhooks/provider/savannapos",
            body=raw,
            headers={
                "Content-Type": "application/json",
                "X-Provider-Timestamp": str(ts_val),
                "X-Provider-Signature": sig,
                "X-Provider-Event-Id": payload["event_id"],
            },
            use_csrf=False,
        )
        self.assertEqual(code, 202)
        self.assertEqual(res["processing_state"], "received")

        # Wait briefly for background worker thread to process the queued webhook job
        deadline = time.time() + 3.0
        final_status = ""
        while time.time() < deadline:
            _, _, _, tx_list = client.request("GET", "/api/v1/transactions?q=INV-WST-2026-1008")
            if tx_list.get("items"):
                final_status = tx_list["items"][0]["normalized_status"]
                if final_status == "accepted":
                    break
            time.sleep(0.05)
        self.assertEqual(final_status, "accepted")

    def test_workspace_registration_and_email_verification(self) -> None:
        client = ApiClient(self.base_url)
        reg_status, _, _, reg_data = client.request(
            "POST",
            "/api/v1/auth/register-workspace",
            {
                "company_name": "Nairobi MedPos Ltd",
                "full_name": "Grace Wambui",
                "email": "grace@nairobimedpos.co.ke",
                "password": "MedPosPassword!2026",
                "plan": "Growth",
            },
            use_csrf=False,
        )
        self.assertEqual(reg_status, 201)
        self.assertFalse(reg_data["email_verified"])

        # Login before email verification MUST fail
        pre_st, pre_data = client.login("grace@nairobimedpos.co.ke", "MedPosPassword!2026")
        self.assertEqual(pre_st, 403)
        self.assertEqual(pre_data["error"], "email_unverified")

        # Verify email -> login succeeds
        ver_st, _, _, ver_data = client.request(
            "POST",
            "/api/v1/auth/verify-email",
            {"email": "grace@nairobimedpos.co.ke", "token": reg_data["verification_token"]},
            use_csrf=False,
        )
        self.assertEqual(ver_st, 200)
        self.assertTrue(ver_data["email_verified"])

        post_st, post_data = client.login("grace@nairobimedpos.co.ke", "MedPosPassword!2026")
        self.assertEqual(post_st, 200)
        self.assertEqual(post_data["tenant"]["slug"], "nairobi-medpos-ltd")

        # Encrypted credential never returned in plaintext after save
        save_st, _, _, save_res = client.request(
            "PUT",
            "/api/v1/provider-connection",
            {
                "provider_name": "Partner X",
                "environment": "sandbox",
                "endpoint_url": "https://sandbox.partnerx.ke/v1",
                "auth_mode": "api_key",
                "api_key": "sk_test_very_secret_987654",
                "webhook_secret": "whsec_very_secret_123456",
            },
        )
        self.assertEqual(save_st, 200)
        self.assertNotIn("sk_test_very_secret_987654", json.dumps(save_res))
        self.assertEqual(save_res["connection"]["secret_hint"], "••••7654")

    def test_http_timeout_reconcile_retry_simulator_csv_and_suspension(self) -> None:
        sup = ApiClient(self.base_url)
        st, _ = sup.login(*DEMO_CREDENTIALS["savannapos"]["support_lead"])
        self.assertEqual(st, 200)

        # 1. Submit simulated invoice that times out (upstream never received)
        _, _, _, ents = sup.request("GET", "/api/v1/entities")
        dev_id = ents["devices"][0]["id"]
        sub_st, _, _, sub_res = sup.request(
            "POST",
            "/api/v1/transactions/simulate-submit",
            {
                "device_id": dev_id,
                "source_invoice_id": "INV-HTTP-TIMEOUT-1",
                "total_amount": 19500.0,
                "scenario": "timeout_lost",
            },
        )
        self.assertEqual(sub_st, 201)
        tx_id = sub_res["transaction"]["id"]
        self.assertEqual(sub_res["transaction"]["normalized_status"], "unknown_timeout")
        self.assertEqual(sub_res["transaction"]["next_action"], "reconcile")

        # Blind retry MUST return 409
        blk_st, _, _, blk_res = sup.request(
            "POST", f"/api/v1/transactions/{tx_id}/retry", {"confirm_approval": True}
        )
        self.assertEqual(blk_st, 409)
        self.assertEqual(blk_res["error"], "ambiguous_outcome_requires_reconciliation")

        # Reconcile unlocks retry_eligible, then safe idempotent retry succeeds
        rec_st, _, _, rec_res = sup.request("POST", f"/api/v1/transactions/{tx_id}/reconcile", {})
        self.assertEqual(rec_st, 200)
        self.assertEqual(rec_res["transaction"]["next_action"], "retry_eligible")

        ret_st, _, _, ret_res = sup.request(
            "POST",
            f"/api/v1/transactions/{tx_id}/retry",
            {"idempotency_key": "http-idem-1", "confirm_approval": True, "scenario": "accepted"},
        )
        self.assertEqual(ret_st, 200)
        self.assertEqual(ret_res["transaction"]["normalized_status"], "accepted")

        # Ledger CSV export works and redacts PII/secrets
        csv_st, csv_hdrs, csv_body, _ = sup.request("GET", "/api/v1/transactions/export.csv")
        self.assertEqual(csv_st, 200)
        self.assertIn("text/csv", csv_hdrs.get("Content-Type", ""))
        self.assertIn("INV-HTTP-TIMEOUT-1", csv_body)
        self.assertIn("PII_AND_SECRETS_REDACTED", csv_body)

        # In-UI webhook simulator works
        sim_st, _, _, sim_res = sup.request(
            "POST",
            "/api/v1/simulator/webhook",
            {"source_invoice_id": "INV-WST-2026-1008", "scenario": "accepted"},
        )
        self.assertEqual(sim_st, 200)
        self.assertEqual(sim_res["http_status"], 202)
        self.assertEqual(sim_res["processing"]["normalized_status"], "accepted")

        # Workspace suspension blocks support user operations, admin can reactivate
        adm = ApiClient(self.base_url)
        adm.login(*DEMO_CREDENTIALS["savannapos"]["vendor_admin"])
        susp_st, _, _, _ = adm.request(
            "PATCH", "/api/v1/tenant", {"status": "suspended", "suspension_reason": "Audit hold"}
        )
        self.assertEqual(susp_st, 200)

        blk_run, _, _, blk_run_res = sup.request("POST", "/api/v1/reconciliations/run", {})
        self.assertEqual(blk_run, 403)
        self.assertEqual(blk_run_res["error"], "tenant_suspended")

        react_st, _, _, _ = adm.request("PATCH", "/api/v1/tenant", {"status": "active"})
        self.assertEqual(react_st, 200)
        ok_run, _, _, _ = sup.request("POST", "/api/v1/reconciliations/run", {})
        self.assertEqual(ok_run, 201)


if __name__ == "__main__":
    unittest.main()
