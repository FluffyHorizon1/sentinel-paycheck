"""Ed25519 signatures with domain separation, and password-bound per-user approval signing keys.

Domain separation
-----------------
Every signature is computed over ``domain || 0x00 || message`` where ``domain`` names the statement type
(:data:`DOMAINS`). A signature produced for one purpose (say an audit checkpoint) can therefore never be
replayed as another (a payment approval), even if the message bytes happened to coincide.

Per-user approval keys
----------------------
Each approver owns an Ed25519 key pair. The private key is wrapped twice::

    inner = AES-256-GCM( Argon2id(password, salt), priv,  aad = "user-signing-key|<user>|inner|v1" )
    outer = AES-256-GCM( HKDF(root, "signing-key-wrap"), inner, aad = "user-signing-key|<user>|outer|<kid>" )

* Without the user's password nobody - including a database administrator or an attacker holding a full
  database dump *and* the server key ring - can produce that user's approval signature.
* Without the server key ring, a stolen database cannot even be used to mount an offline password guessing
  attack against the inner layer (the outer layer acts as a pepper).
Approvals are verifiable by anyone holding the public key, which is stored in clear.

Limitation (documented in ADR-005): the server sees the password while it unwraps the key, so a fully
compromised application server could sign as a user *during* that user's sign-off. FIDO2/WebAuthn
transaction confirmation would remove this residual risk and is the recommended production upgrade.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from paycheck.config import Argon2Params
from paycheck.crypto.keys import Keyring
from paycheck.errors import IntegrityFailure, InvalidCredentials

DOMAINS = frozenset(
    {
        b"PAYCHECK-APPROVAL-V1",
        b"PAYCHECK-AUDIT-CHECKPOINT-V1",
        b"PAYCHECK-PAYMENT-BATCH-V1",
        b"PAYCHECK-MODEL-MANIFEST-V1",
        b"PAYCHECK-MANDATE-ACTIVATION-V1",
        b"PAYCHECK-SIGNING-KEY-CERT-V1",
        # Security review round 2: a call-back outcome (N1) and the independent verification of a supplier's
        # call-back number (N3) are attestations by a named person, signed with that person's certified key.
        b"PAYCHECK-CALLBACK-V1",
        b"PAYCHECK-CONTACT-VERIFICATION-V1",
    }
)


def _framed(domain: bytes, message: bytes) -> bytes:
    if domain not in DOMAINS:
        raise ValueError(f"unregistered signature domain {domain!r}")
    return domain + b"\x00" + message


def sign(private_key: Ed25519PrivateKey, domain: bytes, message: bytes) -> bytes:
    return private_key.sign(_framed(domain, message))


def verify(public_key: bytes, domain: bytes, message: bytes, signature: bytes) -> bool:
    """Return ``True`` only for a valid signature. Malformed keys or signatures return ``False``."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, _framed(domain, message))
    except (InvalidSignature, ValueError):
        return False
    return True


def public_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_fingerprint(public_key: bytes) -> str:
    """Short, human-comparable fingerprint (SHA-256, first 16 hex chars, grouped)."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_key)
    hexed = digest.finalize().hex()[:16]
    return ":".join(hexed[i : i + 4] for i in range(0, 16, 4))


@dataclass(frozen=True)
class WrappedSigningKey:
    public_key: bytes  # 32 bytes, stored in clear
    wrapped_private_key: bytes  # outer||inner envelope
    kdf_salt: bytes  # 16 bytes
    kdf_params: str  # "argon2id$v=19$m=65536,t=3,p=4"
    wrap_key_id: str  # server key id used for the outer layer


def _kdf_params_str(params: Argon2Params) -> str:
    return f"argon2id$v=19$m={params.memory_cost_kib},t={params.time_cost},p={params.parallelism}"


def _parse_kdf_params(text: str) -> Argon2Params:
    try:
        algo, version, rest = text.split("$")
        if algo != "argon2id" or version != "v=19":
            raise ValueError
        parts = dict(item.split("=") for item in rest.split(","))
        return Argon2Params(memory_cost_kib=int(parts["m"]), time_cost=int(parts["t"]), parallelism=int(parts["p"]))
    except (ValueError, KeyError) as exc:
        raise IntegrityFailure(detail="unparseable signing-key KDF parameters") from exc


def _password_key(password: str, salt: bytes, params: Argon2Params) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost_kib,
        parallelism=params.parallelism,
        hash_len=32,
        type=Type.ID,
    )


def _aad(user_ref: str, layer: str, key_id: str = "") -> bytes:
    if "|" in user_ref:
        raise ValueError("user reference must not contain '|'")
    return f"user-signing-key|{user_ref}|{layer}|{key_id or 'v1'}".encode()


def wrap_signing_key(
    private_key: Ed25519PrivateKey,
    *,
    password: str,
    user_ref: str,
    keyring: Keyring,
    params: Argon2Params,
) -> WrappedSigningKey:
    raw = private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    salt = os.urandom(16)
    inner_nonce = os.urandom(12)
    inner = inner_nonce + AESGCM(_password_key(password, salt, params)).encrypt(
        inner_nonce, raw, _aad(user_ref, "inner")
    )
    key_id = keyring.active_key_id
    outer_nonce = os.urandom(12)
    outer = outer_nonce + AESGCM(keyring.subkey("signing-key-wrap", key_id)).encrypt(
        outer_nonce, inner, _aad(user_ref, "outer", key_id)
    )
    return WrappedSigningKey(
        public_key=public_key_bytes(private_key),
        wrapped_private_key=outer,
        kdf_salt=salt,
        kdf_params=_kdf_params_str(params),
        wrap_key_id=key_id,
    )


def generate_signing_key(*, password: str, user_ref: str, keyring: Keyring, params: Argon2Params) -> WrappedSigningKey:
    return wrap_signing_key(Ed25519PrivateKey.generate(), password=password, user_ref=user_ref, keyring=keyring, params=params)


def unwrap_signing_key(wrapped: WrappedSigningKey, *, password: str, user_ref: str, keyring: Keyring) -> Ed25519PrivateKey:
    """Recover the private key. Raises :class:`InvalidCredentials` for a wrong password and
    :class:`IntegrityFailure` if the envelope was tampered with or bound to another user."""
    blob = bytes(wrapped.wrapped_private_key)
    try:
        inner = AESGCM(keyring.subkey("signing-key-wrap", wrapped.wrap_key_id)).decrypt(
            blob[:12], blob[12:], _aad(user_ref, "outer", wrapped.wrap_key_id)
        )
    except InvalidTag as exc:
        raise IntegrityFailure(detail="signing-key outer envelope failed authentication") from exc
    params = _parse_kdf_params(wrapped.kdf_params)
    try:
        raw = AESGCM(_password_key(password, bytes(wrapped.kdf_salt), params)).decrypt(
            inner[:12], inner[12:], _aad(user_ref, "inner")
        )
    except InvalidTag as exc:
        raise InvalidCredentials(detail="signing-key password unwrap failed") from exc
    private_key = Ed25519PrivateKey.from_private_bytes(raw)
    if public_key_bytes(private_key) != bytes(wrapped.public_key):
        raise IntegrityFailure(detail="unwrapped signing key does not match stored public key")
    return private_key


def rewrap_server_layer(wrapped: WrappedSigningKey, *, user_ref: str, keyring: Keyring) -> WrappedSigningKey:
    """Root-key retirement (#45): move the *outer* envelope to the active server key without the password.

    The inner, password-bound layer is carried over byte for byte, so the key pair, the KDF salt and parameters and
    the user's ability to unwrap with their password are unchanged. Raises :class:`IntegrityFailure` if the outer
    layer does not authenticate under the key id it names.
    """
    blob = bytes(wrapped.wrapped_private_key)
    try:
        inner = AESGCM(keyring.subkey("signing-key-wrap", wrapped.wrap_key_id)).decrypt(
            blob[:12], blob[12:], _aad(user_ref, "outer", wrapped.wrap_key_id)
        )
    except InvalidTag as exc:
        raise IntegrityFailure(detail="signing-key outer envelope failed authentication") from exc
    key_id = keyring.active_key_id
    outer_nonce = os.urandom(12)
    outer = outer_nonce + AESGCM(keyring.subkey("signing-key-wrap", key_id)).encrypt(
        outer_nonce, inner, _aad(user_ref, "outer", key_id)
    )
    return WrappedSigningKey(
        public_key=bytes(wrapped.public_key),
        wrapped_private_key=outer,
        kdf_salt=bytes(wrapped.kdf_salt),
        kdf_params=wrapped.kdf_params,
        wrap_key_id=key_id,
    )


def rewrap_signing_key(
    wrapped: WrappedSigningKey,
    *,
    old_password: str,
    new_password: str,
    user_ref: str,
    keyring: Keyring,
    params: Argon2Params,
) -> WrappedSigningKey:
    """Password change: same key pair, new password and active server key."""
    private_key = unwrap_signing_key(wrapped, password=old_password, user_ref=user_ref, keyring=keyring)
    return wrap_signing_key(private_key, password=new_password, user_ref=user_ref, keyring=keyring, params=params)
