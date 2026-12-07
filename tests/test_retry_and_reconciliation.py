"""Unit tests for timeout->reconcile->retry safety, backoff/DLQ, reconciliation edge cases, and redacted CSV exports."""

from __future__ import annotations

import csv
import io
import tempfile
import unittest
from pathlib import Path

from app.auth import AuthContext, ROLE_PERMISSIONS
from app.crypto import CipherBox, load_or_create_master_key
from app.db import db_session
from app.entities import create_device, update_device_mapping
from app.reconciliation import (
    _csv_safe,
    export_reconciliation_csv,
    reconcile_single_transaction,
    resolve_reconciliation_item,
    run_reconciliation,
)
from app.retry_engine import RetryBlockedError, approve_retry, compute_backoff_seconds, execute_safe_retry
from tests.helpers import create_test_settings


class TestRetryAndReconciliation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = create_test_settings(self.tmp.name)
        self.cipher = CipherBox(load_or_create_master_key(self.settings.key_path))

        with db_session(self.settings.db_path) as conn:
            u = conn.execute("SELECT id, email, full_name FROM users WHERE email = 'support@savannapos.co.ke'").fetchone()
            self.support_ctx = AuthContext(
                user_id=u["id"], email=u["email"], full_name=u["full_name"],
                tenant_id=1, tenant_slug="savannapos", tenant_name="SavannaPOS Solutions Ltd",
                tenant_status="active", tenant_plan="Vendor Pro", role="support_lead",
                csrf_token="csrf", session_id=1, permissions=ROLE_PERMISSIONS["support_lead"],
            )
            a = conn.execute("SELECT id, email, full_name FROM users WHERE email = 'admin@savannapos.co.ke'").fetchone()
            self.admin_ctx = AuthContext(
                user_id=a["id"], email=a["email"], full_name=a["full_name"],
                tenant_id=1, tenant_slug="savannapos", tenant_name="SavannaPOS Solutions Ltd",
                tenant_status="active", tenant_plan="Vendor Pro", role="vendor_admin",
                csrf_token="csrf", session_id=2, permissions=ROLE_PERMISSIONS["vendor_admin"],
            )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _tx_id(self, conn, inv_id: str) -> int:
        row = conn.execute(
            """
            SELECT it.id FROM integration_transactions it
            JOIN source_transactions st ON st.id = it.source_transaction_id
            WHERE st.source_invoice_id = ?
            """,
            (inv_id,),
        ).fetchone()
        return int(row["id"])

    def test_timeout_blocks_blind_retry_until_reconciled(self) -> None:
        with db_session(self.settings.db_path) as conn:
            # 1. INV-KLM-2026-1003 is unknown_timeout where upstream ACTUALLY accepted it
            tx_1003 = self._tx_id(conn, "INV-KLM-2026-1003")
            with self.assertRaises(RetryBlockedError) as cm:
                execute_safe_retry(conn, self.support_ctx, self.settings, self.cipher, tx_1003, confirm_approval=True)
            self.assertEqual(cm.exception.code, "ambiguous_outcome_requires_reconciliation")

            with self.assertRaises(RetryBlockedError):
                approve_retry(conn, self.support_ctx, self.cipher, tx_1003)

            # Reconcile reveals upstream ALREADY accepted -> prevents duplicate submission!
            rec_1003 = reconcile_single_transaction(conn, self.support_ctx, self.cipher, tx_1003)
            self.assertEqual(rec_1003["transaction"]["normalized_status"], "reconciled_accepted")
            self.assertEqual(rec_1003["transaction"]["next_action"], "no_action")

            # 2. INV-WST-2026-1004 is unknown_timeout where upstream NEVER received it
            tx_1004 = self._tx_id(conn, "INV-WST-2026-1004")
            rec_1004 = reconcile_single_transaction(conn, self.support_ctx, self.cipher, tx_1004)
            self.assertEqual(rec_1004["transaction"]["normalized_status"], "rejected")
            self.assertEqual(rec_1004["transaction"]["next_action"], "retry_eligible")

            # Safe retry now succeeds after manual approval
            res = execute_safe_retry(
                conn, self.support_ctx, self.settings, self.cipher, tx_1004,
                idempotency_key="idem-1004-after-rec", confirm_approval=True, scenario="accepted",
            )
            self.assertEqual(res["transaction"]["normalized_status"], "accepted")

    def test_idempotency_key_backoff_and_dead_letter(self) -> None:
        # Backoff calculation respects exponential growth + retry_after
        self.assertEqual(compute_backoff_seconds(1, base_delay=30, jitter_fn=lambda a, b: 2), 32)
        self.assertEqual(compute_backoff_seconds(2, base_delay=30, jitter_fn=lambda a, b: 5), 65)
        self.assertEqual(compute_backoff_seconds(1, base_delay=30, retry_after=120, jitter_fn=lambda a, b: 0), 120)

        with db_session(self.settings.db_path) as conn:
            tx_1010 = self._tx_id(conn, "INV-KLM-2026-1010")

            # Missing manual approval must block retry
            with self.assertRaises(RetryBlockedError) as cm_app:
                execute_safe_retry(conn, self.support_ctx, self.settings, self.cipher, tx_1010, idempotency_key="k1", confirm_approval=False)
            self.assertEqual(cm_app.exception.code, "manual_approval_required")

            # Attempt 1 fails retryably -> sets backoff cooldown
            res1 = execute_safe_retry(
                conn, self.support_ctx, self.settings, self.cipher, tx_1010,
                idempotency_key="idem-1010-att1", confirm_approval=True, scenario="rejected_retryable",
                jitter_fn=lambda a, b: 1,
            )
            self.assertEqual(res1["retry_attempt"]["status"], "failed_retryable")
            self.assertGreaterEqual(res1["retry_attempt"]["backoff_seconds"], 30)

            # Same idempotency key does NOT create duplicate attempt!
            replay = execute_safe_retry(
                conn, self.support_ctx, self.settings, self.cipher, tx_1010,
                idempotency_key="idem-1010-att1", confirm_approval=True,
            )
            self.assertTrue(replay["idempotent_replay"])
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM retry_attempts WHERE integration_transaction_id = ?", (tx_1010,)
            ).fetchone()["c"]
            self.assertEqual(cnt, 1)

            # Different key immediately while backoff active -> blocked 429
            with self.assertRaises(RetryBlockedError) as cm_bo:
                execute_safe_retry(
                    conn, self.support_ctx, self.settings, self.cipher, tx_1010,
                    idempotency_key="idem-1010-att2", confirm_approval=True, respect_backoff=True,
                )
            self.assertEqual(cm_bo.exception.status_code, 429)
            self.assertGreater(cm_bo.exception.retry_after, 0)

            # Exhaust remaining retries (attempt 2 and 3) -> transitions to dead_letter & triggers sanitized alert
            execute_safe_retry(
                conn, self.support_ctx, self.settings, self.cipher, tx_1010,
                idempotency_key="idem-1010-att2", confirm_approval=True,
                scenario="rejected_retryable", respect_backoff=False,
            )
            res3 = execute_safe_retry(
                conn, self.support_ctx, self.settings, self.cipher, tx_1010,
                idempotency_key="idem-1010-att3", confirm_approval=True,
                scenario="rejected_retryable", respect_backoff=False,
            )
            self.assertEqual(res3["transaction"]["normalized_status"], "dead_letter")
            self.assertEqual(res3["transaction"]["next_action"], "contact_provider")

            # Verify alert outbox created and omits PII/PINs
            alert = conn.execute(
                "SELECT * FROM notification_outbox WHERE tenant_id = 1 AND correlation_id = 'corr-klm-1010' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            self.assertIsNotNone(alert)
            self.assertNotIn("P051442982Q", alert["body_sanitized"])
            self.assertNotIn("A004411229B", alert["body_sanitized"])

    def test_reconciliation_edge_cases_device_mapping_and_csv_redaction(self) -> None:
        with db_session(self.settings.db_path) as conn:
            # Create unmapped device then map it
            br = conn.execute("SELECT id FROM branches WHERE tenant_id = 1 LIMIT 1").fetchone()
            dev = create_device(
                conn, self.admin_ctx,
                {"branch_id": br["id"], "name": "New VSCU", "device_type": "VSCU", "serial_number": "KRA-VSCU-TEST-99"},
            )
            self.assertEqual(dev["mapping_status"], "unmapped")
            mapped = update_device_mapping(conn, self.admin_ctx, dev["id"], {"provider_device_id": "PRV-DEV-999"})
            self.assertEqual(mapped["mapping_status"], "mapped")

            # Run full reconciliation
            rec = run_reconciliation(conn, self.support_ctx)
            run = rec["run"]
            self.assertGreater(run["matched_count"], 0)
            self.assertGreater(run["missing_count"], 0)
            self.assertGreater(run["unmatched_count"], 0)
            self.assertGreater(run["conflicting_count"], 0)

            # Resolve conflicting item
            conflict = next(i for i in rec["items"] if i["match_status"] == "conflicting")
            resolved = resolve_reconciliation_item(
                conn, self.support_ctx, run["id"], conflict["id"],
                resolution_status="resolved_accepted", note="Verified against KRA portal",
            )
            self.assertEqual(resolved["resolution_status"], "resolved_accepted")

            # CSV export redacts PII and secrets and leaves audit trail
            csv_text = export_reconciliation_csv(conn, self.support_ctx, run["id"])
            rows = list(csv.reader(io.StringIO(csv_text)))
            self.assertGreater(len(rows), 2)
            self.assertIn("PII_AND_SECRETS_REDACTED", rows[1])
            self.assertNotIn("P051442982Q", csv_text)
            self.assertNotIn("sk_sandbox_savanna", csv_text)
            self.assertEqual(_csv_safe("=CMD()"), "'=CMD()")
            self.assertEqual(_csv_safe("+1+1"), "'+1+1")
            self.assertEqual(_csv_safe("-1"), "'-1")
            self.assertEqual(_csv_safe("@SUM"), "'@SUM")


if __name__ == "__main__":
    unittest.main()
