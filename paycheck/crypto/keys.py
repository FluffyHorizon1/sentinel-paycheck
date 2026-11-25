"""Key ring and purpose-bound key derivation.

Root keys never encrypt data directly. Each use derives its own subkey with HKDF-SHA256 (RFC 5869):

    subkey = HKDF(salt = b"paycheck-kdf-salt-v1", ikm = root_key[key_id],
                  info = b"paycheck/v1/" + purpose, length = 32)

Key separation means a weakness in one use (e.g. a blind index leaking equality) cannot be leveraged
against another (field encryption, signing-key wrapping, audit checkpoint signing). Rotation is by key
id: new ciphertexts carry the active key id, old ciphertexts remain decryptable until re-encrypted.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from functools import lru_cache

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from paycheck.errors import ConfigurationError

_SALT = b"paycheck-kdf-salt-v1"

# Registered purposes. Using an unregistered purpose is a programming error.
PURPOSES = frozenset(
    {
        "field-encryption",
        "blind-index/bank-account",
        "blind-index/phone",
        "totp-secret",
        "signing-key-wrap",
        "audit-checkpoint-signing",
        "export-signing",
        "signing-key-certification",  # server certifies each user's approval public key (planted keys fail)
        "ledger-import-signing",  # owner-run historical import signs the mandates it activates
        "audit-event-mac",  # HMAC inside every audit payload: rows not written by the app fail verification
        "session-token-mac",  # session tokens stored as HMAC(k, token): a DB writer cannot mint sessions
        "login-throttle",  # HMAC of submitted usernames keying the anonymous login throttle (auth round 2)
        "device-cookie",  # MAC of device cookies ("this browser completed a sign-in of this account") (auth round 2)
    }
)


@lru_cache(maxsize=256)
def _hkdf(root: bytes, purpose: str, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=_SALT, info=b"paycheck/v1/" + purpose.encode()).derive(root)


@dataclass(frozen=True)
class Keyring:
    root_keys: dict[str, bytes] = field(repr=False)
    active_key_id: str
    blind_index_key_id: str

    def __post_init__(self) -> None:
        if self.active_key_id not in self.root_keys or self.blind_index_key_id not in self.root_keys:
            raise ConfigurationError(detail="key ring is missing the active or blind-index key id")

    @classmethod
    def from_settings(cls, settings: object) -> Keyring:
        return cls(
            root_keys=dict(settings.root_keys),  # type: ignore[attr-defined]
            active_key_id=settings.active_key_id,  # type: ignore[attr-defined]
            blind_index_key_id=settings.blind_index_key_id,  # type: ignore[attr-defined]
        )

    def subkey(self, purpose: str, key_id: str | None = None, length: int = 32) -> bytes:
        if purpose not in PURPOSES:
            raise ConfigurationError(detail=f"unregistered key purpose {purpose!r}")
        kid = key_id or self.active_key_id
        try:
            root = self.root_keys[kid]
        except KeyError as exc:
            raise ConfigurationError(detail=f"unknown key id {kid!r}") from exc
        return _hkdf(root, purpose, length)

    def signing_key(self, purpose: str, key_id: str | None = None) -> Ed25519PrivateKey:
        """Deterministic Ed25519 key for server-side signatures (audit checkpoints, payment exports)."""
        if purpose not in {"audit-checkpoint-signing", "export-signing", "signing-key-certification", "ledger-import-signing"}:
            raise ConfigurationError(detail="not a signing purpose")
        return Ed25519PrivateKey.from_private_bytes(self.subkey(purpose, key_id))

    def __repr__(self) -> str:
        return f"Keyring(active={self.active_key_id!r}, ids={sorted(self.root_keys)!r})"


def constant_time_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)
