"""Time-based one-time passwords (RFC 6238) as the mandatory second factor.

Parameters: HMAC-SHA-1, 6 digits, 30-second time-step, acceptance window of +/-1 step (RFC 6238 s5.2 resync
allowance for clock drift). SHA-1 is what every mainstream authenticator app implements; HMAC-SHA-1 remains a
sound PRF for this construction (RFC 6238 s1.2, NIST SP 800-63B s5.1.4.1 allows any approved block cipher or
hash *within an HMAC*).

Security properties
-------------------
* **Secret at rest**: the 160-bit base32 secret (RFC 4226 s4 R6) is AES-256-GCM encrypted with
  ``FieldContext("mfa_totp", "secret_ct", <user public_id>)``, so a ciphertext copied to another user's row fails
  authentication instead of silently working (ASVS 2.8.2, 6.2.1).
* **Single use** (ASVS 2.8.4/2.8.5): the accepted time-step is consumed with the atomic statement
  ``UPDATE mfa_totp SET last_used_step = s WHERE user_id = u AND last_used_step < s``; the row count decides.
  Of two concurrent requests with the same code exactly one succeeds, and no code from a step at or before the
  last accepted one can ever succeed again. Re-use is reported as :attr:`TotpResult.REPLAY` so callers log it.
* **Constant-time matching**: the candidate codes for all steps in the window are computed and compared with
  :func:`hmac.compare_digest` without early exit, so timing does not reveal which step (if any) matched.
* **Enrolment** produces an ``otpauth://`` URI and an SVG QR code generated locally with ``segno`` - the secret
  is never sent to a third-party QR service. The secret is shown only while enrolment is unconfirmed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

import psycopg
import pyotp
import segno

from paycheck.crypto.aead import FieldContext, decrypt_field, encrypt_field
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import mfa as mfa_repo
from paycheck.errors import StateConflict

TOTP_DIGITS = 6
TOTP_PERIOD_SECONDS = 30
TOTP_WINDOW_STEPS = 1
TOTP_ISSUER = "PayCheck"
_CODE_SHAPE = re.compile(r"[0-9]{6}")


class TotpResult(StrEnum):
    OK = "ok"
    INVALID = "invalid"  # wrong code (or malformed)
    REPLAY = "replay"  # correct code for a step that was already consumed
    NOT_ENROLLED = "not_enrolled"


@dataclass(frozen=True)
class EnrolmentMaterial:
    otpauth_uri: str = field(repr=False)
    secret_base32: str = field(repr=False)
    qr_svg: str = field(repr=False)
    created: bool  # True when this call generated the secret


def new_secret() -> str:
    """160 bits from the OS CSPRNG (RFC 4226 s4 R6; ASVS 6.3.1), as 32 unpadded base32 characters."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def time_step(moment: datetime) -> int:
    """RFC 6238 T = floor((unix_time - T0) / X) with T0 = 0, X = 30 s."""
    return int(moment.timestamp()) // TOTP_PERIOD_SECONDS


def _otp(secret_base32: str) -> pyotp.TOTP:
    return pyotp.TOTP(secret_base32, digits=TOTP_DIGITS, digest=hashlib.sha1, interval=TOTP_PERIOD_SECONDS)


def code_for_step(secret_base32: str, step: int) -> str:
    """The code valid for ``step`` (used by verification, tests and the CLI tooling)."""
    return _otp(secret_base32).generate_otp(step)


def matching_step(secret_base32: str, code: str, now: datetime, *, window: int = TOTP_WINDOW_STEPS) -> int | None:
    """Return the highest step within +/-``window`` whose code equals ``code`` (constant-time), else ``None``."""
    if not _CODE_SHAPE.fullmatch(code):
        return None
    current = time_step(now)
    presented = code.encode("ascii")
    matched: int | None = None
    for step in range(current - window, current + window + 1):
        if hmac.compare_digest(code_for_step(secret_base32, step).encode("ascii"), presented):
            matched = step  # keep scanning: no early exit, and prefer the highest matching step
    return matched


class TotpService:
    def __init__(self, keyring: Keyring, *, issuer: str = TOTP_ISSUER) -> None:
        self._keyring = keyring
        self._issuer = issuer

    @staticmethod
    def _context(public_id: str) -> FieldContext:
        return FieldContext("mfa_totp", "secret_ct", public_id)

    def _secret(self, row: mfa_repo.TotpRow, public_id: str) -> str:
        return decrypt_field(self._keyring, row.secret_ct, self._context(public_id))

    def is_enrolled(self, conn: psycopg.Connection[Any], user_id: int) -> bool:
        row = mfa_repo.get(conn, user_id)
        return row is not None and row.confirmed_at is not None

    def begin_enrolment(
        self, conn: psycopg.Connection[Any], *, user_id: int, public_id: str, username: str, now: datetime
    ) -> EnrolmentMaterial:
        """Create the (unconfirmed) secret once; later calls during the same enrolment return the same secret.

        Raises :class:`StateConflict` if the user already has a confirmed authenticator (it is never shown again).
        """
        row = mfa_repo.get(conn, user_id)
        created = False
        if row is None:
            secret = new_secret()
            ciphertext = encrypt_field(self._keyring, secret, self._context(public_id))
            created = mfa_repo.insert_unconfirmed(conn, user_id, ciphertext, now=now)
            row = mfa_repo.get(conn, user_id)
            if row is None:  # pragma: no cover - deleted concurrently
                raise StateConflict("MFA enrolment changed concurrently. Please try again.")
        if row.confirmed_at is not None:
            raise StateConflict("Multi-factor authentication is already set up for this account.")
        secret = self._secret(row, public_id)
        uri = _otp(secret).provisioning_uri(name=username, issuer_name=self._issuer)
        svg = segno.make_qr(uri, error="m").svg_inline(scale=4, border=4, dark="#000000", light="#ffffff")
        return EnrolmentMaterial(otpauth_uri=uri, secret_base32=secret, qr_svg=svg, created=created)

    def confirm_enrolment(
        self, conn: psycopg.Connection[Any], *, user_id: int, public_id: str, code: str, now: datetime
    ) -> TotpResult:
        row = mfa_repo.get(conn, user_id)
        if row is None or row.confirmed_at is not None:
            return TotpResult.NOT_ENROLLED
        step = matching_step(self._secret(row, public_id), code, now)
        if step is None:
            return TotpResult.INVALID
        if not mfa_repo.confirm_with_step(conn, user_id, step, now=now):
            return TotpResult.REPLAY
        return TotpResult.OK

    def verify(self, conn: psycopg.Connection[Any], *, user_id: int, public_id: str, code: str, now: datetime) -> TotpResult:
        """Verify and *consume* a code for a confirmed authenticator."""
        row = mfa_repo.get(conn, user_id)
        if row is None or row.confirmed_at is None:
            return TotpResult.NOT_ENROLLED
        step = matching_step(self._secret(row, public_id), code, now)
        if step is None:
            return TotpResult.INVALID
        if step <= row.last_used_step or not mfa_repo.consume_step(conn, user_id, step):
            return TotpResult.REPLAY
        return TotpResult.OK

    def reset(self, conn: psycopg.Connection[Any], user_id: int) -> bool:
        """Delete the authenticator (admin MFA reset): the user must enrol again at next login."""
        return mfa_repo.delete(conn, user_id)
