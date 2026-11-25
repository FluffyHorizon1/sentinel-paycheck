"""Per-user approval signing keys: the :class:`paycheck.interfaces.SigningService` implementation.

Each approver owns one live Ed25519 key pair in ``user_signing_key`` (unique partial index
``user_signing_key_one_active``). The private key is wrapped by :mod:`paycheck.crypto.signing` with an Argon2id
key derived from the user's (NFKC-normalised) password *and* an outer AES-GCM layer under the server key ring,
both bound to ``user_ref = <user public_id>`` through the AEAD associated data. Consequences:

* nobody without the user's password - including a DBA with a full dump and the key ring - can produce that
  user's approval signature (non-repudiation of the sign-off, ASVS 1.6/6.2 key management);
* an envelope copied from one user's row to another's fails authentication (:class:`IntegrityFailure`) instead
  of letting the second user sign with the first user's key;
* signatures are verifiable by anyone from the stored public key, which is kept after revocation.

Key lifecycle (policy)
----------------------
* **Creation** - at the first successful password login when the user has no live key: the password is only
  ever known at login, password change and step-up. (API.md mentions the enrolment-confirm step; the key cannot
  be created there because the password is no longer available - the login step is used instead.)
* **Re-wrap** - on password change (same key pair, new password) and transparently at login when the KDF
  parameters (``Settings.signing_key_kdf``) or the active server key id changed (key rotation).
* **Revocation** - on administrator MFA reset and on deactivation. An administrator never learns the user's
  password, so the old key cannot be re-wrapped for them; it is revoked (``revoked_at``) and a *new* key pair is
  created at the user's next login. The same applies to any future administrator password reset. Revoked keys
  can no longer sign (the ``approval_guard`` trigger refuses them) but every signature they made stays
  verifiable from the stored public key. Whether approvals signed with a since-revoked key on invoices that are
  not yet paid should be invalidated is a workflow policy (recommended for revocations caused by suspected
  compromise).
* If a live key cannot be unwrapped with the user's correct password (a corrupted or tampered envelope), it is
  revoked and replaced during login/password change rather than leaving the user unable to sign.

Limitation (ADR-005): the server sees the password while unwrapping, so a fully compromised application server
could sign as a user *during* that user's sign-off; FIDO2 transaction confirmation is the production upgrade.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import psycopg
from psycopg import errors as pg_errors

from paycheck.auth.passwords import normalise_password
from paycheck.config import Argon2Params
from paycheck.crypto import signing as crypto_signing
from paycheck.crypto.keys import Keyring
from paycheck.crypto.signing import WrappedSigningKey
from paycheck.db.repositories import signing_keys as keys_repo
from paycheck.db.repositories.signing_keys import SigningKeyRow
from paycheck.errors import IntegrityFailure, InvalidCredentials
from paycheck.interfaces import SignedStatement

APPROVAL_DOMAIN = b"PAYCHECK-APPROVAL-V1"
STATEMENT_MIN_BYTES = 16
STATEMENT_MAX_BYTES = 8192


def kdf_params_text(params: Argon2Params) -> str:
    """Same encoding as ``paycheck.crypto.signing`` uses in ``user_signing_key.kdf_params``."""
    return f"argon2id$v=19$m={params.memory_cost_kib},t={params.time_cost},p={params.parallelism}"


class ApprovalSigningService:
    def __init__(self, keyring: Keyring, kdf_params: Argon2Params) -> None:
        self._keyring = keyring
        self._params = kdf_params

    # ------------------------------------------------------------------ SigningService protocol
    def sign_approval(
        self, conn: psycopg.Connection[Any], *, user_id: int, user_public_id: str, password: str, statement: bytes
    ) -> SignedStatement:
        """Sign ``statement`` (canonical JSON chosen by the caller) with the user's live approval key.

        Raises :class:`InvalidCredentials` for a wrong password or a user without a live key, and
        :class:`IntegrityFailure` if the key envelope fails authentication (tampered / bound to another user).
        Callers must run step-up verification first: this method does not count failures towards lockout.
        """
        if not STATEMENT_MIN_BYTES <= len(statement) <= STATEMENT_MAX_BYTES:
            raise ValueError("approval statement must be 16..8192 bytes")
        row = keys_repo.get_active(conn, user_id)
        if row is None:
            raise InvalidCredentials(detail="user has no live approval signing key")
        private_key = crypto_signing.unwrap_signing_key(
            row.envelope(), password=normalise_password(password), user_ref=user_public_id, keyring=self._keyring
        )
        signature = crypto_signing.sign(private_key, APPROVAL_DOMAIN, statement)
        # Verify-after-sign: a fault during signing must never yield a bad signature (or leak key material).
        if not crypto_signing.verify(row.public_key, APPROVAL_DOMAIN, statement, signature):
            raise IntegrityFailure(detail="approval signature failed self-verification")
        return SignedStatement(statement=statement, signature=signature, signing_key_id=row.signing_key_id,
                               public_key=row.public_key)

    def verify_approval(self, *, public_key: bytes, statement: bytes, signature: bytes) -> bool:
        return crypto_signing.verify(public_key, APPROVAL_DOMAIN, statement, signature)

    # ------------------------------------------------------------------ lifecycle helpers
    def prepare_new_key(self, *, user_public_id: str, password: str) -> WrappedSigningKey:
        """Generate and wrap a new key pair (CPU-heavy Argon2; call outside database transactions)."""
        return crypto_signing.generate_signing_key(
            password=normalise_password(password), user_ref=user_public_id, keyring=self._keyring, params=self._params
        )

    def needs_rewrap(self, row: SigningKeyRow) -> bool:
        return row.kdf_params != kdf_params_text(self._params) or row.wrap_key_id != self._keyring.active_key_id

    def rewrap(self, row: SigningKeyRow, *, user_public_id: str, old_password: str, new_password: str) -> WrappedSigningKey:
        """Same key pair under a new password / parameters / server key (raises like ``sign_approval``)."""
        return crypto_signing.rewrap_signing_key(
            row.envelope(),
            old_password=normalise_password(old_password),
            new_password=normalise_password(new_password),
            user_ref=user_public_id,
            keyring=self._keyring,
            params=self._params,
        )

    @staticmethod
    def store_new_key(conn: psycopg.Connection[Any], user_id: int, wrapped: WrappedSigningKey) -> int | None:
        """Insert a new live key; ``None`` if a concurrent request already created one (unique index)."""
        try:
            with conn.transaction():  # savepoint: a unique violation must not poison the caller's transaction
                return keys_repo.insert(conn, user_id, wrapped)
        except pg_errors.UniqueViolation:
            return None

    @staticmethod
    def store_rewrap(conn: psycopg.Connection[Any], row: SigningKeyRow, wrapped: WrappedSigningKey) -> bool:
        if wrapped.public_key != row.public_key:
            raise IntegrityFailure(detail="re-wrapped key does not match the stored public key")
        return keys_repo.update_wrapping(conn, row.signing_key_id, wrapped)

    @staticmethod
    def active_key(conn: psycopg.Connection[Any], user_id: int) -> SigningKeyRow | None:
        return keys_repo.get_active(conn, user_id)

    @staticmethod
    def revoke(conn: psycopg.Connection[Any], user_id: int, *, now: datetime) -> int | None:
        return keys_repo.revoke_active(conn, user_id, now=now)

    @staticmethod
    def public_key(conn: psycopg.Connection[Any], signing_key_id: int) -> bytes | None:
        """Public key of any key (revoked or not) - for re-verifying stored approvals."""
        row = keys_repo.get(conn, signing_key_id)
        return None if row is None else row.public_key

    @staticmethod
    def fingerprint(public_key: bytes) -> str:
        return crypto_signing.key_fingerprint(public_key)
