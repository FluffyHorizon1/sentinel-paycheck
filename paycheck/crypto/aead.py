"""Field-level authenticated encryption (AES-256-GCM) with context binding.

Ciphertext layout (versioned, self-describing)::

    b"PCE1" || len(key_id) (1 byte) || key_id (ASCII) || nonce (12 bytes) || ciphertext || tag (16 bytes)

Associated data binds every ciphertext to *where it lives*::

    AAD = b"paycheck-field-v1|" + table + b"|" + column + b"|" + owner_id

so a database insider who swaps two ciphertexts between rows or columns (for example moving a fraudster's
encrypted account number into a trusted supplier's mandate) causes decryption to fail loudly instead of
silently substituting data. ``owner_id`` must be a stable identifier known before the row is written
(use the row's application-generated UUID ``public_id``).

Nonces are random 96-bit values. NIST SP 800-38D limits random-nonce GCM to 2^32 invocations per key;
the key ring rotates long before that at this application's scale (documented in docs/SECURITY.md).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from paycheck.crypto.keys import Keyring
from paycheck.errors import IntegrityFailure

MAGIC = b"PCE1"
_NONCE_LEN = 12


@dataclass(frozen=True)
class FieldContext:
    table: str
    column: str
    owner_id: str

    def aad(self) -> bytes:
        for part in (self.table, self.column, self.owner_id):
            if "|" in part or not part:
                raise ValueError("field context parts must be non-empty and must not contain '|'")
        return f"paycheck-field-v1|{self.table}|{self.column}|{self.owner_id}".encode()


def encrypt_field(keyring: Keyring, plaintext: str | bytes, context: FieldContext) -> bytes:
    data = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    key_id = keyring.active_key_id
    key = keyring.subkey("field-encryption", key_id)
    nonce = os.urandom(_NONCE_LEN)
    sealed = AESGCM(key).encrypt(nonce, data, context.aad())
    kid = key_id.encode("ascii")
    return MAGIC + bytes([len(kid)]) + kid + nonce + sealed


def _split(blob: bytes) -> tuple[str, bytes, bytes]:
    if len(blob) < len(MAGIC) + 1 + _NONCE_LEN + 16 or not blob.startswith(MAGIC):
        raise IntegrityFailure(detail="ciphertext has an invalid header")
    kid_len = blob[len(MAGIC)]
    start = len(MAGIC) + 1
    kid = blob[start : start + kid_len].decode("ascii", errors="strict")
    nonce = blob[start + kid_len : start + kid_len + _NONCE_LEN]
    sealed = blob[start + kid_len + _NONCE_LEN :]
    if len(nonce) != _NONCE_LEN or len(sealed) < 16:
        raise IntegrityFailure(detail="ciphertext truncated")
    return kid, nonce, sealed


def decrypt_field_bytes(keyring: Keyring, blob: bytes, context: FieldContext) -> bytes:
    kid, nonce, sealed = _split(bytes(blob))
    key = keyring.subkey("field-encryption", kid)
    try:
        return AESGCM(key).decrypt(nonce, sealed, context.aad())
    except InvalidTag as exc:
        raise IntegrityFailure(detail=f"field authentication failed for {context.table}.{context.column}") from exc


def decrypt_field(keyring: Keyring, blob: bytes, context: FieldContext) -> str:
    return decrypt_field_bytes(keyring, blob, context).decode("utf-8")


def ciphertext_key_id(blob: bytes) -> str:
    return _split(bytes(blob))[0]


def reencrypt_field(keyring: Keyring, blob: bytes, context: FieldContext) -> bytes:
    """Re-encrypt under the active key (key rotation job)."""
    return encrypt_field(keyring, decrypt_field_bytes(keyring, blob, context), context)
