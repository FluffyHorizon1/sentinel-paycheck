"""Administrator-issued recovery codes and the lifetime of administrator-issued credentials (review round 2, B2).

Why
---
Round 1's MFA reset deleted the authenticator and set ``must_change_password`` but **kept the password**: whoever
held it - for instance a phisher who had then talked the help desk into the reset - logged in, "changed" it and
enrolled their own authenticator (PoC: approver account taken over, signing key wrapped under the attacker's
password). A reset must therefore invalidate the existing password.

What
----
:meth:`paycheck.auth.provisioning.UserAdministration.reset_mfa` (and ``reset_password_with_code``) replaces the
password hash with the Argon2id hash of a fresh **recovery code**, shown once to the administrator for out-of-band
delivery and never stored, logged or audited in clear. Format: 20 symbols of Crockford's base32 (100 bits from
``secrets``) in four groups, ``7KQ2M-X9TRC-4HWBN-ZD3FP``; input is canonicalised (case, separators, ``I/L -> 1``,
``O -> 0``) so it survives being read out over the phone. With the code the user signs in (stage
``password_change_required``), sets a password of their own (``current_password`` = the code) and enrols a new
authenticator - the existing flow, now gated by a secret the old password holder does not have.

* **Short-lived**: every administrator-issued credential - recovery codes and administrator-set passwords (new
  accounts, CLI resets) - is refused ``Settings.temporary_credential_ttl_hours`` (24) after it was issued
  (``app_user.password_changed_at``); afterwards an administrator must reset again (ASVS 2.3.1).
* **Single use**: the first successful sign-in with a code *redeems* it - inside the login transaction, under the
  user-row lock and only if the hash is still the one just verified (compare-and-swap), the stored hash is
  replaced by ``Argon2id(code + "\\0" + binding)``, ``binding`` naming the new session's creation instant. The code
  alone then opens nothing; only the redeeming session, presenting the code again as ``current_password``, can
  complete the change. A second sign-in with the code - even after the first session ended - fails.
* **Uniform cost**: a sign-in costs exactly one Argon2id verification whatever the credential; recognising a code
  is a pure string check applied only to accounts with ``must_change_password``.
"""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime, timedelta

from paycheck.db.repositories.users import UserRecord

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_SYMBOLS = 20
GROUP = 5
_TRANSLATE = str.maketrans({"I": "1", "L": "1", "O": "0"})
_SEPARATORS = re.compile(r"[\s\-_.]+")
_CANONICAL_BODY = re.compile(f"[{CROCKFORD}]{{{CODE_SYMBOLS}}}")
_BINDING_LABEL = "paycheck-recovery-redeemed-v1"


def new_code() -> str:
    """A fresh recovery code, ``XXXXX-XXXXX-XXXXX-XXXXX`` (100 bits from the OS CSPRNG)."""
    body = "".join(secrets.choice(CROCKFORD) for _ in range(CODE_SYMBOLS))
    return "-".join(body[i:i + GROUP] for i in range(0, CODE_SYMBOLS, GROUP))


def canonical_code(text: str) -> str | None:
    """The canonical form of something typed as a recovery code, or ``None`` if it cannot be one."""
    if len(text) > 64:
        return None
    body = _SEPARATORS.sub("", text).upper().translate(_TRANSLATE)
    if not _CANONICAL_BODY.fullmatch(body):
        return None
    return "-".join(body[i:i + GROUP] for i in range(0, CODE_SYMBOLS, GROUP))


def redeemed_secret(code: str, *, user_public_id: str, session_created_at: datetime) -> str:
    """What the stored hash covers once ``code`` was redeemed by the session created at ``session_created_at``."""
    moment = session_created_at.astimezone(UTC).isoformat(timespec="microseconds")
    return f"{code}\x00{_BINDING_LABEL}|{user_public_id}|{moment}"


def credential_expires_at(user: UserRecord, ttl: timedelta) -> datetime:
    return user.password_changed_at + ttl


def credential_expired(user: UserRecord, *, now: datetime, ttl: timedelta) -> bool:
    """Whether an administrator-issued credential (``must_change_password``) is past its lifetime."""
    return user.must_change_password and now >= credential_expires_at(user, ttl)
