"""Unit tests for signed webhook intake, replay/dedup protection, out-of-order events, and polling."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from app.crypto import CipherBox, compute_webhook_signature, load_or_create_master_key
from app.db import db_session
from app.ingestion import process_webhook_event, receive_signed_webhook, run_controlled_poll
from app.provider_adapter import SimulatedCertifiedEtimsAdapter
from app.seed import DEMO_CREDENTIALS
from tests.helpers import create_test_settings


class TestWebhooksAndIngestion(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = create_test_settings(self.tmp.name)
        self.cipher = CipherBox(load_or_create_master_key(self.settings.key_path))
        self.secret = DEMO_CREDENTIALS["savannapos"]["webhook_secret"]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _signed_request(self, payload: dict, ts: int | None = None, secret: str | None = None):
        ts_val = int(ts if ts is not None else time.time())
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        sig = compute_webhook_signature(secret or self.secret, ts_val, raw)
        headers = {
            "X-Provider-Timestamp": str(ts_val),
            "X-Provider-Signature": sig,
            "X-Provider-Event-Id": payload["event_id"],
        }
        return raw, headers

    def test_valid_invalid_expired_and_replayed_signatures(self) -> None:
        now_ts = int(time.time())
        payload = {
            "event_id": "evt_test_valid_1008",
            "source_invoice_id": "INV-WST-2026-1008",
            "raw_provider_status": "ETIMS_000_ACCEPTED",
            "business_outcome": "ETIMS_000_ACCEPTED",
            "provider_receipt_no": "KRA-RCP-NEW1008",
            "event_seq": 10,
            "buyer_pin": "A009998887Z",
        }

        # 1. Invalid HMAC signature -> 401
        raw, hdrs = self._signed_request(payload, ts=now_ts, secret="wrong_secret")
        with db_session(self.settings.db_path) as conn:
            code, res = receive_signed_webhook(
                conn, settings=self.settings, cipher=self.cipher,
                tenant_slug="savannapos", raw_body=raw, headers=hdrs, now_epoch=now_ts,
            )
            self.assertEqual(code, 401)
            self.assertEqual(res["error"], "invalid_signature")

        # 2. Expired timestamp outside replay window -> 401
        stale_ts = now_ts - 600
        raw, hdrs = self._signed_request(payload, ts=stale_ts)
        with db_session(self.settings.db_path) as conn:
            code, res = receive_signed_webhook(
                conn, settings=self.settings, cipher=self.cipher,
                tenant_slug="savannapos", raw_body=raw, headers=hdrs, now_epoch=now_ts,
            )
            self.assertEqual(code, 401)
            self.assertEqual(res["error"], "stale_timestamp")

        # 3. Valid signature (despite prior invalid attempt using same event_id!) -> 202
        raw, hdrs = self._signed_request(payload, ts=now_ts)
        with db_session(self.settings.db_path) as conn:
            code, res = receive_signed_webhook(
                conn, settings=self.settings, cipher=self.cipher,
                tenant_slug="savannapos", raw_body=raw, headers=hdrs, now_epoch=now_ts,
            )
            self.assertEqual(code, 202)
            wh_id = res["webhook_event_id"]
            proc = process_webhook_event(conn, self.cipher, wh_id)
            self.assertEqual(proc["normalized_status"], "accepted")

            # Verify stored payload was encrypted & PII-redacted
            we_row = conn.execute("SELECT payload_enc FROM webhook_events WHERE id = ?", (wh_id,)).fetchone()
            dec = self.cipher.decrypt_json(we_row["payload_enc"], aad="tenant:1:webhook_payload")
            self.assertNotEqual(dec["buyer_pin"], "A009998887Z")

        # 4. Exact signature replay attack -> 409 blocked
        with db_session(self.settings.db_path) as conn:
            code, res = receive_signed_webhook(
                conn, settings=self.settings, cipher=self.cipher,
                tenant_slug="savannapos", raw_body=raw, headers=hdrs, now_epoch=now_ts,
            )
            self.assertEqual(code, 409)
            self.assertEqual(res["error"], "replayed_signature")

    def test_duplicate_delivery_and_out_of_order_events(self) -> None:
        now_ts = int(time.time())
        # Deliver event seq=20 accepted first
        p_new = {
            "event_id": "evt_ooo_newer_20",
            "source_invoice_id": "INV-WST-2026-1008",
            "raw_provider_status": "ETIMS_000_ACCEPTED",
            "business_outcome": "ETIMS_000_ACCEPTED",
            "event_seq": 20,
        }
        raw1, hdrs1 = self._signed_request(p_new, ts=now_ts)
        with db_session(self.settings.db_path) as conn:
            code, res = receive_signed_webhook(
                conn, settings=self.settings, cipher=self.cipher,
                tenant_slug="savannapos", raw_body=raw1, headers=hdrs1, now_epoch=now_ts,
            )
            self.assertEqual(code, 202)
            process_webhook_event(conn, self.cipher, res["webhook_event_id"])

        # Duplicate delivery with fresh timestamp/signature & SAME provider_event_id -> 200 duplicate_ignored
        raw_dup, hdrs_dup = self._signed_request(p_new, ts=now_ts + 5)
        with db_session(self.settings.db_path) as conn:
            before_evts = conn.execute("SELECT COUNT(*) AS c FROM transaction_events").fetchone()["c"]
            code, res = receive_signed_webhook(
                conn, settings=self.settings, cipher=self.cipher,
                tenant_slug="savannapos", raw_body=raw_dup, headers=hdrs_dup, now_epoch=now_ts + 5,
            )
            self.assertEqual(code, 200)
            self.assertTrue(res["deduplicated"])
            self.assertEqual(res["processing_state"], "duplicate_ignored")
            after_evts = conn.execute("SELECT COUNT(*) AS c FROM transaction_events").fetchone()["c"]
            self.assertEqual(before_evts, after_evts)

        # Out-of-order delayed event (seq=10 PENDING_ASYNC) -> ignored without downgrading accepted!
        p_old = {
            "event_id": "evt_ooo_older_10",
            "source_invoice_id": "INV-WST-2026-1008",
            "raw_provider_status": "PENDING_ASYNC",
            "business_outcome": "PENDING_ASYNC",
            "event_seq": 10,
        }
        raw_old, hdrs_old = self._signed_request(p_old, ts=now_ts + 10)
        with db_session(self.settings.db_path) as conn:
            code, res = receive_signed_webhook(
                conn, settings=self.settings, cipher=self.cipher,
                tenant_slug="savannapos", raw_body=raw_old, headers=hdrs_old, now_epoch=now_ts + 10,
            )
            self.assertEqual(code, 202)
            proc = process_webhook_event(conn, self.cipher, res["webhook_event_id"])
            self.assertEqual(proc["status"], "out_of_order_ignored")
            self.assertEqual(proc["preserved_status"], "accepted")

            tx = conn.execute(
                """
                SELECT it.normalized_status FROM integration_transactions it
                JOIN source_transactions st ON st.id = it.source_transaction_id
                WHERE st.source_invoice_id = 'INV-WST-2026-1008'
                """
            ).fetchone()
            self.assertEqual(tx["normalized_status"], "accepted")

    def test_controlled_polling_and_adapter_diagnostics(self) -> None:
        adapter = SimulatedCertifiedEtimsAdapter()
        with db_session(self.settings.db_path) as conn:
            diag = adapter.test_connection(conn, 1, self.cipher)
            self.assertTrue(diag.ok)
            self.assertEqual(diag.environment, "sandbox")

            poll_res = run_controlled_poll(conn, tenant_id=1, cipher=self.cipher, adapter=adapter)
            self.assertGreaterEqual(poll_res["updates_applied"], 1)

            # Queued invoice INV-WST-2026-1008 should now be accepted via controlled poll
            tx = conn.execute(
                """
                SELECT it.normalized_status FROM integration_transactions it
                JOIN source_transactions st ON st.id = it.source_transaction_id
                WHERE st.source_invoice_id = 'INV-WST-2026-1008'
                """
            ).fetchone()
            self.assertEqual(tx["normalized_status"], "accepted")

            # Invalid credential produces non-sensitive diagnostic
            conn.execute(
                "UPDATE provider_connections SET credentials_enc = ? WHERE tenant_id = 1",
                (self.cipher.encrypt_json({"api_key": "expired_key_test"}, aad="tenant:1:provider_creds"),),
            )
            bad_diag = adapter.test_connection(conn, 1, self.cipher)
            self.assertFalse(bad_diag.ok)
            self.assertNotIn("expired_key_test", bad_diag.diagnostic_message)


if __name__ == "__main__":
    unittest.main()
