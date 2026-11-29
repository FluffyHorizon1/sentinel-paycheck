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
``secrets``) in four groups, ``7KQ2M-X9TRC-4HWBN-ZD3FP``; input is canonicalised (case, the separators between the
groups, ``I/L -> 1``, ``O -> 0``) so it survives being read out over the phone. With the code the user signs in (stage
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
* **Always redeemable** (review round 3, B3-3): the *form* of a code - :func:`canonical_code` accepts the text - is
  what keeps a sign-in attempt out of the account-wide failure counter (:mod:`paycheck.auth.lockout`), so nobody
  can block a reset user from redeeming the code by guessing at the account. The form is deliberately narrow (four
  groups of five symbols, separators only between the groups) and the password policy refuses new passwords of
  exactly this form (:func:`paycheck.auth.passwords.has_recovery_code_form`): the text is NFKC-normalised here
  exactly as every password is before hashing, so "has the form" means the same thing in all three places and
  nothing but a genuine code can be guessed through the exempt path.
"""

from __future__ import annotations

import re
import secrets
import unicodedata
from datetime import UTC, datetime, timedelta

from paycheck.db.repositories.users import UserRecord

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_SYMBOLS = 20
GROUP = 5
_TRANSLATE = str.maketrans({"I": "1", "L": "1", "O": "0"})
_SYMBOL = "[0-9A-TV-Za-tv-z]"  # the Crockford alphabet plus I, L, O (read as 1, 1, 0), either case; never U
_GAP = r"[\s\-_.]*"  # what people put between the groups (ASCII: the text is NFKC-normalised first)
_CODE_FORM = re.compile(
    r"\s*" + _GAP.join(f"({_SYMBOL}{{{GROUP}}})" for _ in range(CODE_SYMBOLS // GROUP)) + r"\s*", re.ASCII
)
_MAX_INPUT = 64
_BINDING_LABEL = "paycheck-recovery-redeemed-v1"


def new_code() -> str:
    """A fresh recovery code, ``XXXXX-XXXXX-XXXXX-XXXXX`` (100 bits from the OS CSPRNG)."""
    body = "".join(secrets.choice(CROCKFORD) for _ in range(CODE_SYMBOLS))
    return "-".join(body[i:i + GROUP] for i in range(0, CODE_SYMBOLS, GROUP))


def canonical_code(text: str) -> str | None:
    """The canonical form of something typed as a recovery code, or ``None`` if it does not have the form of one:
    four groups of five symbols, upper or lower case, with or without separators *between the groups*.

    The text is NFKC-normalised first - the normalisation every password gets before it is hashed
    (:func:`paycheck.auth.passwords.normalise_password`) - so this one function defines "the form of a recovery
    code" for redemption, for the failure counters and for the password policy alike (module docstring)."""
    if len(text) > _MAX_INPUT:
        return None
    match = _CODE_FORM.fullmatch(unicodedata.normalize("NFKC", text))
    if match is None:
        return None
    return "-".join(group.upper().translate(_TRANSLATE) for group in match.groups())


def redeemed_secret(code: str, *, user_public_id: str, session_created_at: datetime) -> str:
    """What the stored hash covers once ``code`` was redeemed by the session created at ``session_created_at``."""
    moment = session_created_at.astimezone(UTC).isoformat(timespec="microseconds")
    return f"{code}\x00{_BINDING_LABEL}|{user_public_id}|{moment}"


def credential_expires_at(user: UserRecord, ttl: timedelta) -> datetime:
    return user.password_changed_at + ttl


def credential_expired(user: UserRecord, *, now: datetime, ttl: timedelta) -> bool:
    """Whether an administrator-issued credential (``must_change_password``) is past its lifetime."""
    return user.must_change_password and now >= credential_expires_at(user, ttl)
