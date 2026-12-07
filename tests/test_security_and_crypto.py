"""Unit tests for cryptography, secret/PII redaction, append-only DB triggers, migrations, and backup/restore."""

from __future__ import annotations

import logging
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app.crypto import (
    CipherBox,
    RedactingLogFilter,
    hash_password,
    load_or_create_master_key,
    redact_log_text,
    redact_sensitive_dict,
    verify_password,
)
from app.db import backup_database, db_session, restore_database
from tests.helpers import create_test_settings


class TestSecurityCryptoAndDB(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = create_test_settings(self.tmp.name)
        self.key = load_or_create_master_key(self.settings.key_path)
        self.cipher = CipherBox(self.key)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_password_hashing_pbkdf2_sha256(self) -> None:
        h = hash_password("StrongPass!2026")
        self.assertTrue(h.startswith("pbkdf2_sha256$260000$"))
        self.assertTrue(verify_password("StrongPass!2026", h))
        self.assertFalse(verify_password("WrongPass!2026", h))

    def test_credential_encryption_and_tenant_aad_binding(self) -> None:
        secret_obj = {"api_key": "sk_live_secret_9999", "webhook_secret": "whsec_abc123"}
        ct = self.cipher.encrypt_json(secret_obj, aad="tenant:1:provider_creds")
        self.assertNotIn("sk_live_secret_9999", ct)
        self.assertNotIn("whsec_abc123", ct)
        self.assertEqual(self.cipher.decrypt_json(ct, aad="tenant:1:provider_creds"), secret_obj)

        # Cross-tenant AAD decryption MUST fail integrity check
        with self.assertRaises(ValueError):
            self.cipher.decrypt_json(ct, aad="tenant:2:provider_creds")

        # Tampered ciphertext MUST fail HMAC tag verification
        tampered = ct[:-4] + ("aaaa" if not ct.endswith("aaaa") else "bbbb")
        with self.assertRaises(ValueError):
            self.cipher.decrypt_json(tampered, aad="tenant:1:provider_creds")

    def test_secrets_never_stored_plaintext_in_db(self) -> None:
        raw_bytes = self.settings.db_path.read_bytes()
        self.assertNotIn(b"sk_sandbox_savanna_partner_8831ab7e4c", raw_bytes)
        self.assertNotIn(b"whsec_savanna_sandbox_9f8a7b6c5d4e3f2a1b", raw_bytes)
        self.assertNotIn(b"P051442982Q", raw_bytes)

    def test_secret_and_pii_redaction_in_dicts_and_logs(self) -> None:
        payload = {
            "api_key": "sk_test_1234567890",
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secret",
            "kra_pin": "P051442982Q",
            "buyer_name": "Jane Doe",
            "phone": "+254712345678",
            "source_invoice_id": "INV-001",
        }
        redacted = redact_sensitive_dict(payload, redact_pii=True)
        self.assertEqual(redacted["api_key"], "[REDACTED_SECRET]")
        self.assertEqual(redacted["authorization"], "[REDACTED_SECRET]")
        self.assertNotEqual(redacted["kra_pin"], "P051442982Q")
        self.assertEqual(redacted["buyer_name"], "[REDACTED_PII]")
        self.assertEqual(redacted["phone"], "[REDACTED_PII]")
        self.assertEqual(redacted["source_invoice_id"], "INV-001")

        log_msg = redact_log_text("Calling partner with Bearer abcdef12345 and api_key=sk_live_xyz987")
        self.assertNotIn("abcdef12345", log_msg)
        self.assertNotIn("sk_live_xyz987", log_msg)

        flt = RedactingLogFilter()
        rec = logging.LogRecord("taxbridge", logging.INFO, "", 0, "Header authorization=secret_tok_99", (), None)
        flt.filter(rec)
        self.assertNotIn("secret_tok_99", rec.msg)

    def test_append_only_triggers_on_events_and_audit(self) -> None:
        with db_session(self.settings.db_path) as conn:
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE transaction_events SET summary = 'tampered' WHERE id = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM transaction_events WHERE id = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE audit_events SET action = 'tampered' WHERE id = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM audit_events WHERE id = 1")

    def test_migrations_and_backup_restore_roundtrip(self) -> None:
        with db_session(self.settings.db_path) as conn:
            versions = [r["version"] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
            self.assertEqual(versions, [1, 2])
            before_count = conn.execute("SELECT COUNT(*) AS c FROM integration_transactions").fetchone()["c"]

        backup_path = Path(self.tmp.name) / "backups" / "snapshot.db"
        backup_database(self.settings.db_path, backup_path)
        self.assertTrue(backup_path.exists())

        # Mutate live DB (e.g. delete alert rules and devices, or wipe DB file), then restore from backup
        with db_session(self.settings.db_path) as conn:
            conn.execute("DELETE FROM notification_preferences")
            after_del = conn.execute("SELECT COUNT(*) AS c FROM notification_preferences").fetchone()["c"]
            self.assertEqual(after_del, 0)

        for suffix in ("", "-wal", "-shm"):
            p = self.settings.db_path.parent / f"{self.settings.db_path.name}{suffix}"
            if p.exists():
                p.unlink()

        restore_database(backup_path, self.settings.db_path)
        with db_session(self.settings.db_path) as conn:
            restored_tx = conn.execute("SELECT COUNT(*) AS c FROM integration_transactions").fetchone()["c"]
            restored_rules = conn.execute("SELECT COUNT(*) AS c FROM notification_preferences").fetchone()["c"]
            self.assertEqual(restored_tx, before_count)
            self.assertGreater(restored_rules, 0)


if __name__ == "__main__":
    unittest.main()
