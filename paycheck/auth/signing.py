"""Per-user signing keys: the :class:`paycheck.interfaces.SigningService` implementation, server certification of
every public key, and the verifier the workflow uses for approvals and mandate activations.

Each user owns at most one live Ed25519 key pair in ``user_signing_key`` (unique partial index
``user_signing_key_one_active``). The private key is wrapped by :mod:`paycheck.crypto.signing` with an Argon2id
key derived from the user's (NFKC-normalised) password *and* an outer AES-GCM layer under the server key ring,
both bound to ``user_ref = <user public_id>`` through the AEAD associated data. Consequences:

* nobody without the user's password - including a DBA with a full dump and the key ring - can produce that
  user's signature (non-repudiation of the sign-off, ASVS 1.6/6.2 key management);
* an envelope copied from one user's row to another's fails authentication (:class:`IntegrityFailure`) instead
  of letting the second user sign with the first user's key.

Certification (security review F2)
----------------------------------
The public key is stored in clear and ``paycheck_app`` may INSERT keys, so a stored public key proves nothing on
its own: with the application role's credentials alone one could plant a key for an approver and sign in their
name. Every key the server creates is therefore **certified**: an Ed25519 signature by
``keyring.signing_key("signing-key-certification", cert_key_id)`` under domain ``b"PAYCHECK-SIGNING-KEY-CERT-V1"``
over the canonical JSON::

    {"v": 1, "user": <owner public_id>, "public_key": <base64>, "created_at": <ISO-8601 UTC, microseconds>}

stored in ``certificate`` / ``cert_key_id`` (migration 0011). The key ring never reaches the database, so a planted
row cannot carry a valid certificate. :meth:`ApprovalSigningService.verify_user_signature` is *the* verifier: it
accepts a signature only from a key whose certificate verifies under the key ring and names the stated user, made
no earlier than the key's creation and before its revocation. The ``signing_key_guard`` trigger makes owner, public
key, creation time and certificate immutable and revocation final, so a revoked key cannot be revived and a
backdated revocation can only invalidate signatures, never validate one. A live key without a valid certificate
is never used to sign and is replaced at the owner's next password login.

Statement domains
-----------------
User keys sign only :data:`USER_SIGNATURE_DOMAINS`: approvals (``b"PAYCHECK-APPROVAL-V1"``), mandate
activations (``b"PAYCHECK-MANDATE-ACTIVATION-V1"``), call-back outcomes (``b"PAYCHECK-CALLBACK-V1"``) and the
independent verification of a supplier's call-back number (``b"PAYCHECK-CONTACT-VERIFICATION-V1"``).
:mod:`paycheck.crypto.signing` frames every signature with its domain, so a signature for one statement type never
verifies as another.

Key lifecycle (policy)
----------------------
* **Creation** - at the first successful password login when the user has no live (certified) key: the password is
  only ever known at login, password change and step-up. (API.md mentions the enrolment-confirm step; the key cannot
  be created there because the password is no longer available - the login step is used instead.)
* **Re-wrap** - on password change (same key pair, new password) and transparently at login when the KDF
  parameters (``Settings.signing_key_kdf``) or the active server key id changed (key rotation). The certificate is
  unaffected: it covers the public key, which never changes.
* **Revocation** - on administrator MFA reset, password reset and deactivation. An administrator never learns the
  user's password, so the old key cannot be re-wrapped for them; it is revoked (``revoked_at``) and a *new* key pair
  is created at the user's next login. Revoked keys can no longer sign (the ``approval_guard`` trigger refuses
  them) but every signature they made *before* revocation stays verifiable. Whether approvals signed with a
  since-revoked key on invoices that are not yet paid should be invalidated is a workflow policy (recommended for
  revocations caused by suspected compromise).
* If a live key cannot be unwrapped with the user's correct password (a corrupted or tampered envelope) or has no
  valid certificate, it is revoked and replaced during login/password change rather than leaving the user unable
  to sign.
* **One revocation path** (round 2): every revocation goes through :meth:`ApprovalSigningService.revoke`, which
  runs the listeners registered in :mod:`paycheck.auth.hooks` inside the revoking transaction (a failing listener
  aborts the revocation - fail closed). Nothing else may set ``revoked_at``.
* **Bounded KDF memory** (round 2, B3): wrapping, unwrapping and re-wrapping run inside the process-wide Argon2
  gate (:mod:`paycheck.auth.argon2gate`); KDF parameters read from a stored envelope beyond the ceiling are refused
  as :class:`IntegrityFailure` instead of being computed. In a request, the unwrap of a sign-off runs inside the
  reservation its step-up made and kept (round 3, B3-1): a signature never waits for the gate, and is never
  refused by it, after the TOTP step was consumed.

Limitation (ADR-005): the server sees the password while unwrapping, so a fully compromised application server
could sign as a user *during* that user's sign-off; FIDO2 transaction confirmation is the production upgrade.
"""

from __future__ import annotations

import base64
import re
from datetime import datetime
from typing import Any

import psycopg
from psycopg import errors as pg_errors

from paycheck.audit.checkpoints import isoformat_utc
from paycheck.auth.argon2gate import Argon2Gate, process_gate, within_ceiling
from paycheck.auth.clock import Clock, SystemClock, utc
from paycheck.auth.hooks import notify_signing_key_revoked
from paycheck.auth.passwords import normalise_password
from paycheck.canonical import canonical_json
from paycheck.config import Argon2Params
from paycheck.crypto import signing as crypto_signing
from paycheck.crypto.keys import Keyring
from paycheck.crypto.signing import WrappedSigningKey
from paycheck.db.repositories import signing_keys as keys_repo
from paycheck.db.repositories.signing_keys import SigningKeyRow
from paycheck.errors import ConfigurationError, IntegrityFailure, InvalidCredentials
from paycheck.interfaces import SignedStatement

APPROVAL_DOMAIN = b"PAYCHECK-APPROVAL-V1"
MANDATE_ACTIVATION_DOMAIN = b"PAYCHECK-MANDATE-ACTIVATION-V1"
CALLBACK_DOMAIN = b"PAYCHECK-CALLBACK-V1"  # a recorded call-back outcome (security review round 2, N1)
CONTACT_VERIFICATION_DOMAIN = b"PAYCHECK-CONTACT-VERIFICATION-V1"  # independent check of a call-back number (N3)
USER_SIGNATURE_DOMAINS = frozenset(
    {APPROVAL_DOMAIN, MANDATE_ACTIVATION_DOMAIN, CALLBACK_DOMAIN, CONTACT_VERIFICATION_DOMAIN}
)
CERTIFICATE_DOMAIN = b"PAYCHECK-SIGNING-KEY-CERT-V1"
CERTIFICATION_PURPOSE = "signing-key-certification"
CERTIFICATE_VERSION = 1
STATEMENT_MIN_BYTES = 16
STATEMENT_MAX_BYTES = 8192
_KDF_TEXT = re.compile(r"argon2id\$v=19\$m=([0-9]{1,9}),t=([0-9]{1,4}),p=([0-9]{1,4})")


def kdf_params_text(params: Argon2Params) -> str:
    """Same encoding as ``paycheck.crypto.signing`` uses in ``user_signing_key.kdf_params``."""
    return f"argon2id$v=19$m={params.memory_cost_kib},t={params.time_cost},p={params.parallelism}"


def certificate_message(*, user_public_id: str, public_key: bytes, created_at: datetime) -> bytes:
    """The canonical bytes a key certificate signs (see the module docstring)."""
    return canonical_json(
        {
            "v": CERTIFICATE_VERSION,
            "user": user_public_id,
            "public_key": base64.b64encode(public_key).decode("ascii"),
            "created_at": isoformat_utc(created_at),
        }
    )


class ApprovalSigningService:
    def __init__(self, keyring: Keyring, kdf_params: Argon2Params, *, clock: Clock | None = None,
                 gate: Argon2Gate | None = None) -> None:
        self._keyring = keyring
        self._params = kdf_params
        self._clock = clock or SystemClock()
        self._gate = gate if gate is not None else process_gate()

    @property
    def kdf_cost_kib(self) -> int:
        """Memory of one KDF computation with the configured parameters (for callers admitting a whole flow)."""
        return self._params.memory_cost_kib

    def _stored_kdf_cost(self, row: SigningKeyRow) -> int:
        """Memory the stored envelope's KDF needs; parameters beyond the ceiling are refused (fail closed)."""
        match = _KDF_TEXT.fullmatch(row.kdf_params or "")
        if match is None:
            raise IntegrityFailure(detail="unparseable signing-key KDF parameters")
        memory, time_cost, lanes = (int(group) for group in match.groups())
        if not within_ceiling(self._gate, memory_kib=memory, time_cost=time_cost, parallelism=lanes):
            raise IntegrityFailure(detail="signing-key KDF parameters exceed the permitted ceiling")
        return memory

    def unwrap_cost_kib(self, conn: psycopg.Connection[Any], user_id: int) -> int:
        """Memory one signature by this user will need - what step-up reserves so that the signature which follows
        it in the same request never has to ask the gate again (round 3, B3-1). ``0`` when there is nothing to
        compute: no live key, or stored parameters that :meth:`sign_statement` will refuse anyway."""
        row = keys_repo.get_active(conn, user_id)
        if row is None:
            return 0
        try:
            return self._stored_kdf_cost(row)
        except IntegrityFailure:
            return 0

    # ------------------------------------------------------------------ signing
    def sign_statement(
        self,
        conn: psycopg.Connection[Any],
        *,
        user_id: int,
        user_public_id: str,
        password: str,
        domain: bytes,
        statement: bytes,
    ) -> SignedStatement:
        """Sign ``statement`` (canonical JSON chosen by the caller) under ``domain`` with the user's live, certified
        key - e.g. ``MANDATE_ACTIVATION_DOMAIN`` for a mandate activation.

        Raises :class:`ValueError` for a domain outside :data:`USER_SIGNATURE_DOMAINS` or an out-of-range
        statement, :class:`InvalidCredentials` for a wrong password or a user without a live key, and
        :class:`IntegrityFailure` if the key is not certified by the server or its envelope fails authentication.
        Callers must run step-up verification first: this method does not count failures towards lockout.
        """
        if domain not in USER_SIGNATURE_DOMAINS:
            raise ValueError("not a statement domain user keys may sign")
        if not STATEMENT_MIN_BYTES <= len(statement) <= STATEMENT_MAX_BYTES:
            raise ValueError("signed statements must be 16..8192 bytes")
        row = keys_repo.get_active(conn, user_id)
        if row is None:
            raise InvalidCredentials(detail="user has no live signing key")
        if row.owner_public_id != user_public_id or not self.certificate_valid(row):
            # Its signatures could never verify; the next password login replaces the key.
            raise IntegrityFailure(detail="live signing key is not certified by the server")
        with self._gate.admit(self._stored_kdf_cost(row)):
            private_key = crypto_signing.unwrap_signing_key(
                row.envelope(), password=normalise_password(password), user_ref=user_public_id, keyring=self._keyring
            )
        signature = crypto_signing.sign(private_key, domain, statement)
        # Verify-after-sign: a fault during signing must never yield a bad signature (or leak key material).
        if not crypto_signing.verify(row.public_key, domain, statement, signature):
            raise IntegrityFailure(detail="signature failed self-verification")
        return SignedStatement(statement=statement, signature=signature, signing_key_id=row.signing_key_id,
                               public_key=row.public_key)

    def sign_approval(
        self, conn: psycopg.Connection[Any], *, user_id: int, user_public_id: str, password: str, statement: bytes
    ) -> SignedStatement:
        """``SigningService`` protocol: :meth:`sign_statement` under ``APPROVAL_DOMAIN``."""
        return self.sign_statement(conn, user_id=user_id, user_public_id=user_public_id, password=password,
                                   domain=APPROVAL_DOMAIN, statement=statement)

    # ------------------------------------------------------------------ verification
    def verify_user_signature(
        self,
        conn: psycopg.Connection[Any],
        *,
        user_id: int,
        signing_key_id: int,
        signed_at: datetime,
        domain: bytes,
        statement: bytes,
        signature: bytes,
    ) -> bool:
        """``True`` only if ``signature`` over ``statement`` (``domain``) was made by user ``user_id`` with key
        ``signing_key_id`` at ``signed_at``: the key belongs to that user, its certificate verifies under the key ring
        and names that user, ``created_at <= signed_at`` and the key was not revoked at ``signed_at``
        (``revoked_at IS NULL OR signed_at < revoked_at``). Never raises for bad input; returns ``False``."""
        if domain not in USER_SIGNATURE_DOMAINS or signed_at.tzinfo is None:
            return False
        row = keys_repo.get(conn, signing_key_id)
        if row is None or row.user_id != user_id or not self.certificate_valid(row):
            return False
        if row.created_at > signed_at or (row.revoked_at is not None and signed_at >= row.revoked_at):
            return False
        return crypto_signing.verify(row.public_key, domain, statement, signature)

    def verify_approval(self, *, public_key: bytes, statement: bytes, signature: bytes) -> bool:
        """``SigningService`` protocol: the bare Ed25519 check under ``APPROVAL_DOMAIN``. It does not establish whose
        key ``public_key`` is - use :meth:`verify_user_signature` (or :meth:`public_key`, which returns certified keys
        only) to decide whether an approval is genuine."""
        return crypto_signing.verify(public_key, APPROVAL_DOMAIN, statement, signature)

    # ------------------------------------------------------------------ certification
    def certify(self, *, user_public_id: str, public_key: bytes, created_at: datetime) -> tuple[bytes, str]:
        """``(certificate, cert_key_id)`` for a key the server has just created."""
        key_id = self._keyring.active_key_id
        authority = self._keyring.signing_key(CERTIFICATION_PURPOSE, key_id)
        message = certificate_message(user_public_id=user_public_id, public_key=public_key, created_at=created_at)
        return crypto_signing.sign(authority, CERTIFICATE_DOMAIN, message), key_id

    def certificate_valid(self, row: SigningKeyRow) -> bool:
        """Whether the row's certificate is the server's, for this owner, public key and creation time."""
        if row.certificate is None or row.cert_key_id is None or row.owner_public_id is None:
            return False
        try:
            authority = crypto_signing.public_key_bytes(self._keyring.signing_key(CERTIFICATION_PURPOSE, row.cert_key_id))
        except ConfigurationError:
            return False  # certified under a key id this key ring does not hold
        message = certificate_message(user_public_id=row.owner_public_id, public_key=row.public_key,
                                      created_at=row.created_at)
        return crypto_signing.verify(authority, CERTIFICATE_DOMAIN, message, row.certificate)

    # ------------------------------------------------------------------ lifecycle helpers
    def prepare_new_key(self, *, user_public_id: str, password: str) -> WrappedSigningKey:
        """Generate and wrap a new key pair (CPU-heavy Argon2; call outside database transactions)."""
        with self._gate.admit(self._params.memory_cost_kib):
            return crypto_signing.generate_signing_key(
                password=normalise_password(password), user_ref=user_public_id, keyring=self._keyring,
                params=self._params,
            )

    def needs_rewrap(self, row: SigningKeyRow) -> bool:
        return row.kdf_params != kdf_params_text(self._params) or row.wrap_key_id != self._keyring.active_key_id

    def rewrap(self, row: SigningKeyRow, *, user_public_id: str, old_password: str, new_password: str) -> WrappedSigningKey:
        """Same key pair under a new password / parameters / server key (raises like ``sign_approval``)."""
        # Unwrap (stored parameters) then wrap (configured ones), one after the other: the peak is the larger.
        with self._gate.admit(max(self._stored_kdf_cost(row), self._params.memory_cost_kib)):
            return crypto_signing.rewrap_signing_key(
                row.envelope(),
                old_password=normalise_password(old_password),
                new_password=normalise_password(new_password),
                user_ref=user_public_id,
                keyring=self._keyring,
                params=self._params,
            )

    def store_new_key(
        self, conn: psycopg.Connection[Any], user_id: int, wrapped: WrappedSigningKey, *, now: datetime | None = None
    ) -> int | None:
        """Certify and insert a new live key (``created_at`` = ``now`` or the service clock); ``None`` if a concurrent
        request already created one (unique index)."""
        owner = keys_repo.owner_public_id(conn, user_id)
        if owner is None:
            raise ValueError("signing key for an unknown user")
        created_at = utc(now) if now is not None else self._clock.now()
        certificate, cert_key_id = self.certify(user_public_id=owner, public_key=wrapped.public_key,
                                                created_at=created_at)
        try:
            with conn.transaction():  # savepoint: a unique violation must not poison the caller's transaction
                return keys_repo.insert(conn, user_id, wrapped, created_at=created_at, certificate=certificate,
                                        cert_key_id=cert_key_id)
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

    def revoke(self, conn: psycopg.Connection[Any], user_id: int, *, now: datetime, reason: str = "unspecified") -> int | None:
        """Revoke the user's live key (if any) and return its id - **the** revocation path: the listeners of
        :mod:`paycheck.auth.hooks` run inside the caller's transaction right after the update; an exception from
        one propagates, so the caller's transaction rolls back and the key stays live (fail closed)."""
        revoked_at = utc(now)
        key_id = keys_repo.revoke_active(conn, user_id, now=revoked_at)
        if key_id is not None:
            notify_signing_key_revoked(conn, user_id=user_id, signing_key_id=key_id, reason=reason,
                                       revoked_at=revoked_at)
        return key_id

    def public_key(self, conn: psycopg.Connection[Any], signing_key_id: int) -> bytes | None:
        """Public key of a *certified* key (revoked or not), for re-verifying stored approvals; ``None`` for an
        unknown or uncertified (planted) key. Prefer :meth:`verify_user_signature`, which also checks the owner and
        the key's validity period."""
        row = keys_repo.get(conn, signing_key_id)
        return None if row is None or not self.certificate_valid(row) else row.public_key

    @staticmethod
    def fingerprint(public_key: bytes) -> str:
        return crypto_signing.key_fingerprint(public_key)
