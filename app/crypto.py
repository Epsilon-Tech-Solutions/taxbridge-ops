"""Cryptographic primitives, key management, password hashing, and redaction helpers.

Uses Python 3.9 standard library primitives exclusively:
- PBKDF2-HMAC-SHA256 for password storage.
- Encrypt-then-MAC (HMAC-SHA256 key derivation + SHA-256 CTR stream + HMAC-SHA256 tag)
  with Associated Authenticated Data (AAD) binding for credentials and archived payloads.
- Constant-time comparisons for signatures, tags, and password verification.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import struct
from pathlib import Path
from typing import Any, Dict, Optional

PBKDF2_ITERATIONS = 260_000

SECRET_KEY_MARKERS = (
    "api_key",
    "apikey",
    "secret",
    "password",
    "token",
    "authorization",
    "private_key",
    "client_secret",
    "webhook_secret",
    "bearer",
    "credential",
)

PII_KEY_MARKERS = (
    "kra_pin",
    "buyer_pin",
    "taxpayer_pin",
    "tin",
    "phone",
    "mobile",
    "email",
    "customer_name",
    "buyer_name",
    "taxpayer_name",
    "national_id",
    "id_number",
    "address",
    "line_items",
)

LOG_SECRET_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE),
    re.compile(
        r"((?:api_key|apiKey|client_secret|webhook_secret|secret|password|token|authorization)"
        r"\s*[:=]\s*[\"']?)([^\"'\s,}]+)",
        re.IGNORECASE,
    ),
    re.compile(r"\b(whsec_[A-Za-z0-9_\-]+|sk_live_[A-Za-z0-9_\-]+|sk_test_[A-Za-z0-9_\-]+)"),
)


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def load_or_create_master_key(key_path: Path, env_value: str = "") -> bytes:
    """Load master encryption key from environment or local 0600 key file outside DB/repo."""
    if env_value:
        cleaned = env_value.strip()
        if len(cleaned) == 64 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
            return bytes.fromhex(cleaned)
        return hashlib.sha256(cleaned.encode("utf-8")).digest()

    if key_path.exists():
        raw = key_path.read_text(encoding="utf-8").strip()
        return bytes.fromhex(raw)

    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key.hex().encode("ascii"))
    finally:
        os.close(fd)
    return key


class CipherBox:
    """Authenticated symmetric encryption bound to context/tenant AAD."""

    def __init__(self, master_key: bytes):
        if len(master_key) < 32:
            raise ValueError("Master key must be at least 32 bytes")
        self._master_key = master_key

    def _derive_keys(self, aad: bytes) -> tuple[bytes, bytes]:
        enc_key = hmac.new(self._master_key, b"taxbridge:enc:v1|" + aad, hashlib.sha256).digest()
        mac_key = hmac.new(self._master_key, b"taxbridge:mac:v1|" + aad, hashlib.sha256).digest()
        return enc_key, mac_key

    def _keystream(self, enc_key: bytes, nonce: bytes, length: int) -> bytes:
        blocks = []
        counter = 0
        generated = 0
        while generated < length:
            block = hashlib.sha256(enc_key + nonce + struct.pack(">Q", counter)).digest()
            blocks.append(block)
            generated += len(block)
            counter += 1
        return b"".join(blocks)[:length]

    def encrypt_text(self, plaintext: str, aad: str = "") -> str:
        aad_bytes = aad.encode("utf-8")
        enc_key, mac_key = self._derive_keys(aad_bytes)
        nonce = os.urandom(16)
        pt_bytes = plaintext.encode("utf-8")
        stream = self._keystream(enc_key, nonce, len(pt_bytes))
        ct_bytes = bytes(a ^ b for a, b in zip(pt_bytes, stream))
        tag = hmac.new(mac_key, b"v1|" + aad_bytes + b"|" + nonce + ct_bytes, hashlib.sha256).digest()
        return f"enc:v1:{_b64e(nonce)}:{_b64e(ct_bytes)}:{_b64e(tag)}"

    def decrypt_text(self, token: str, aad: str = "") -> str:
        if not token or not token.startswith("enc:v1:"):
            raise ValueError("Unsupported or malformed ciphertext envelope")
        parts = token.split(":")
        if len(parts) != 5:
            raise ValueError("Malformed ciphertext structure")
        _, _, nonce_b64, ct_b64, tag_b64 = parts
        nonce = _b64d(nonce_b64)
        ct_bytes = _b64d(ct_b64)
        tag = _b64d(tag_b64)

        aad_bytes = aad.encode("utf-8")
        enc_key, mac_key = self._derive_keys(aad_bytes)
        expected_tag = hmac.new(
            mac_key, b"v1|" + aad_bytes + b"|" + nonce + ct_bytes, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Ciphertext integrity or tenant context verification failed")

        stream = self._keystream(enc_key, nonce, len(ct_bytes))
        pt_bytes = bytes(a ^ b for a, b in zip(ct_bytes, stream))
        return pt_bytes.decode("utf-8")

    def encrypt_json(self, payload: Any, aad: str = "") -> str:
        return self.encrypt_text(json.dumps(payload, separators=(",", ":"), sort_keys=True), aad=aad)

    def decrypt_json(self, token: str, aad: str = "") -> Any:
        return json.loads(self.decrypt_text(token, aad=aad))


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${_b64e(salt)}${_b64e(digest)}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_raw, salt_b64, digest_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_raw)
        salt = _b64d(salt_b64)
        expected = _b64d(digest_b64)
    except Exception:
        return False

    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def compute_webhook_signature(secret: str, timestamp: int, raw_body: bytes) -> str:
    msg = f"{timestamp}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"v1={digest}"


def verify_webhook_signature(secret: str, timestamp: int, raw_body: bytes, provided_sig: str) -> bool:
    if not provided_sig or not secret:
        return False
    expected = compute_webhook_signature(secret, timestamp, raw_body)
    return hmac.compare_digest(expected, provided_sig.strip())


def mask_secret(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 4:
        return "••••"
    return f"••••{secret[-4:]}"


def mask_kra_pin(pin: str) -> str:
    clean = (pin or "").strip()
    if len(clean) <= 5:
        return "P***"
    return f"{clean[:4]}***{clean[-2:]}"


def redact_sensitive_dict(data: Any, redact_pii: bool = True) -> Any:
    """Recursively redact secrets and optional taxpayer PII from payloads and diagnostics."""
    if isinstance(data, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if any(marker in key_lower for marker in SECRET_KEY_MARKERS):
                sanitized[k] = "[REDACTED_SECRET]"
            elif redact_pii and any(marker in key_lower for marker in PII_KEY_MARKERS):
                if isinstance(v, list):
                    sanitized[k] = f"[REDACTED_ITEMS:{len(v)}]"
                elif "pin" in key_lower and isinstance(v, str):
                    sanitized[k] = mask_kra_pin(v)
                else:
                    sanitized[k] = "[REDACTED_PII]"
            else:
                sanitized[k] = redact_sensitive_dict(v, redact_pii=redact_pii)
        return sanitized
    if isinstance(data, list):
        return [redact_sensitive_dict(item, redact_pii=redact_pii) for item in data]
    if isinstance(data, str):
        return redact_log_text(data)
    return data


def redact_log_text(text: str) -> str:
    out = text
    for idx, pattern in enumerate(LOG_SECRET_PATTERNS):
        if idx == 2:
            out = pattern.sub("[REDACTED_SECRET]", out)
        else:
            out = pattern.sub(r"\1[REDACTED]", out)
    return out


class RedactingLogFilter(logging.Filter):
    """Logging filter that scrubs credentials and auth headers from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_log_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_log_text(a) if isinstance(a, str) else a for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_log_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True
