"""Signed payment-batch manifests (threat T14, control C27).

The manifest is canonical JSON (:func:`paycheck.canonical.canonical_json`) describing exactly what the payment
file pays and on whose authority:

``{"v", "type", "batch_id", "created_at", "created_by", "payment_date", "currency", "file_format", "file_sha256",
"item_count", "total_pence", "signing_key_id", "items": [{"invoice", "mandate", "amount_pence", "payee_mac",
"approval_statements_sha256": [stage 1, stage 2]}]}`` (items sorted by invoice id).

It is signed with the server's export key ``Keyring.signing_key("export-signing", key_id)`` (HKDF-derived Ed25519,
purpose-separated from every other key) under the domain ``b"PAYCHECK-PAYMENT-BATCH-V1"``. Download re-verifies
the file's SHA-256 *and* the manifest signature before a byte is served, and anyone holding the public key
(``GET /exports/{id}/signature``) can verify independently: ``Ed25519.verify(sig, domain || 0x00 || manifest)``.
"""

from __future__ import annotations

import json
from typing import Any

from paycheck.canonical import canonical_json
from paycheck.crypto.keys import Keyring
from paycheck.crypto.signing import public_key_bytes, sign, verify
from paycheck.errors import ConfigurationError

MANIFEST_DOMAIN = b"PAYCHECK-PAYMENT-BATCH-V1"
MANIFEST_TYPE = "paycheck.payment-batch"
MANIFEST_VERSION = 1


def build_manifest(body: dict[str, Any]) -> bytes:
    full = {"v": MANIFEST_VERSION, "type": MANIFEST_TYPE, **body}
    return canonical_json(full)


def export_public_key(keyring: Keyring, key_id: str) -> bytes:
    return public_key_bytes(keyring.signing_key("export-signing", key_id))


def sign_manifest(keyring: Keyring, manifest: bytes) -> tuple[bytes, str]:
    key_id = keyring.active_key_id
    return sign(keyring.signing_key("export-signing", key_id), MANIFEST_DOMAIN, manifest), key_id


def verify_manifest(keyring: Keyring, key_id: str, manifest: bytes, signature: bytes) -> bool:
    try:
        public_key = export_public_key(keyring, key_id)
    except ConfigurationError:  # unknown/retired key id: unverifiable is invalid (fail closed)
        return False
    return verify(public_key, MANIFEST_DOMAIN, manifest, signature)


def parse_manifest(manifest: bytes) -> dict[str, Any] | None:
    """The manifest as an object, only if it is canonical (re-encoding reproduces the exact bytes)."""
    try:
        body = json.loads(bytes(manifest).decode("utf-8"))
        if not isinstance(body, dict) or canonical_json(body) != bytes(manifest):
            return None
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
        return None
    return body
