"""Password hashing (Argon2id) and the password policy (NIST SP 800-63B rev. 4, s3.1.1.2).

Hashing
-------
* Argon2id (RFC 9106) through ``argon2-cffi`` with the parameters in ``Settings.password_hash``; the encoded
  hash carries its own parameters and a random 128-bit salt (ASVS 2.4.1, 2.4.2).
* :meth:`PasswordService.needs_rehash` lets the login flow transparently upgrade hashes when the configured
  parameters change (rehash-on-verify), so parameter increases reach every active account.
* :meth:`PasswordService.verify` with ``stored_hash=None`` verifies against a *dummy* hash computed with the
  current parameters, so an unknown username costs the same Argon2 work as a wrong password and response
  timing does not reveal whether an account exists (OWASP Authentication Cheat Sheet, "account enumeration").
* Comparison of the derived tag is performed inside libargon2 in constant time.

Policy (NIST SP 800-63B rev. 4)
-------------------------------
* Unicode accepted; the password is normalised to **NFKC** before every use (hashing, verification, signing-key
  wrapping) so that visually identical inputs typed on different keyboards/platforms are equal; length is
  counted in code points after normalisation (s3.1.1.2, "Unicode characters").
* Minimum length ``Settings.password_min_length`` (12 by default; the rev. 4 floor is 8 when the password is
  used with a second factor, which PayCheck always requires), maximum 1024 (ASVS 2.1.1/2.1.2; the maximum only
  bounds Argon2 input size).
* **No composition rules** (no "must contain a digit") and no periodic expiry (s3.1.1.2; ASVS 2.1.9/2.1.10).
* Blocklist: the bundled list of commonly used / breached passwords (``data/common_passwords.txt``), matched on
  the whole password and on its "core" (leetspeak undone, leading/trailing digits and symbols removed), plus
  context words - the service name, the organisation and the user's own username and display name (ASVS 2.1.7).
* Trivially predictable structure: a single repeated unit ("abcabcabcabc"), fewer than four distinct
  characters, or a run of a keyboard / alphabet / digit sequence.

Control characters are rejected because they cannot be typed reliably and are a common source of truncation
bugs in downstream systems; this is an input-validity rule, not a composition rule.
"""

from __future__ import annotations

import re
import secrets
import unicodedata
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from paycheck.config import Argon2Params
from paycheck.errors import ConfigurationError, ValidationFailed

PASSWORD_MAX_LENGTH = 1024
BLOCKLIST_PATH = Path(__file__).resolve().parent / "data" / "common_passwords.txt"

#: Context words that are always rejected inside a password (service, product team, client organisation).
SERVICE_CONTEXT_WORDS: tuple[str, ...] = ("paycheck", "harbourside", "sentinel")

_LEET_TO_I = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
                            "@": "a", "$": "s", "!": "i", "|": "l", "+": "t"})
_LEET_TO_L = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
                            "@": "a", "$": "s", "!": "i", "|": "l", "+": "t"})
_EDGE_NOISE = re.compile(r"^[\W\d_]+|[\W\d_]+$")
_REPEATED_UNIT = re.compile(r"(.+?)\1+", re.DOTALL)
_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiopasdfghjklzxcvbnm",
    "1234567890",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
    "qazwsxedcrfvtgbyhnujmikolp",
)


def normalise_password(password: str) -> str:
    """NFKC normalisation applied to every password before hashing, verification or key wrapping."""
    return unicodedata.normalize("NFKC", password)


@lru_cache(maxsize=4)
def load_blocklist(path: Path = BLOCKLIST_PATH) -> frozenset[str]:
    """Load the blocklist (comments and blank lines ignored). Missing data fails closed."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigurationError(detail="password blocklist data file is missing") from exc
    entries = set()
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            entries.add(normalise_password(line).casefold())
    if len(entries) < 100:
        raise ConfigurationError(detail="password blocklist is implausibly small")
    return frozenset(entries)


class PasswordPolicyViolation(ValidationFailed):
    """A new password does not meet the policy. ``reason`` is a stable code for logs/tests; never the password."""

    def __init__(self, reason: str, public_message: str) -> None:
        super().__init__(public_message, detail=f"password policy: {reason}")
        self.reason = reason


def _cores(text: str) -> set[str]:
    """Candidate "cores" of a casefolded password: edge noise stripped, then leetspeak undone."""
    stripped = _EDGE_NOISE.sub("", text)
    return {variant for variant in (text, stripped, stripped.translate(_LEET_TO_I), stripped.translate(_LEET_TO_L),
                                    text.translate(_LEET_TO_I), text.translate(_LEET_TO_L)) if variant}


def _is_sequence(text: str) -> bool:
    for seq in _SEQUENCES:
        doubled = seq + seq
        if text in doubled or text in doubled[::-1]:
            return True
    return False


def context_words(*values: str | None) -> set[str]:
    """Split user-specific context (username, display name) into words worth blocking (>= 4 characters)."""
    words: set[str] = set()
    for value in values:
        if not value:
            continue
        folded = normalise_password(value).casefold()
        if len(folded) >= 4:
            words.add(folded)
        for part in re.split(r"[\s._\-@]+", folded):
            if len(part) >= 4:
                words.add(part)
    return words


class PasswordPolicy:
    """Stateless policy checker (see module docstring)."""

    def __init__(self, *, min_length: int, blocklist: frozenset[str] | None = None,
                 service_words: Iterable[str] = SERVICE_CONTEXT_WORDS) -> None:
        if min_length < 8:
            raise ConfigurationError(detail="password minimum length below the NIST SP 800-63B floor of 8")
        self.min_length = min_length
        self._blocklist = blocklist if blocklist is not None else load_blocklist()
        self._service_words = frozenset(word.casefold() for word in service_words)

    def check(self, password: str, *, context: Iterable[str] = ()) -> None:
        """Raise :class:`PasswordPolicyViolation` if ``password`` is not acceptable as a *new* password."""
        normalised = normalise_password(password)
        length = len(normalised)
        if length < self.min_length:
            raise PasswordPolicyViolation(
                "too_short", f"The password must be at least {self.min_length} characters long."
            )
        if length > PASSWORD_MAX_LENGTH:
            raise PasswordPolicyViolation(
                "too_long", f"The password must be at most {PASSWORD_MAX_LENGTH} characters long."
            )
        if any(unicodedata.category(ch) == "Cc" for ch in normalised):
            raise PasswordPolicyViolation("control_character", "The password must not contain control characters.")
        folded = normalised.casefold()
        if len(set(folded)) < 4 or _REPEATED_UNIT.fullmatch(folded) or _is_sequence(folded):
            raise PasswordPolicyViolation(
                "predictable", "The password is too predictable (repeated or sequential characters)."
            )
        cores = _cores(folded)
        if cores & self._blocklist:
            raise PasswordPolicyViolation(
                "blocklisted", "The password is too common or appears in lists of breached passwords."
            )
        words = self._service_words | {word.casefold() for word in context if len(word) >= 4}
        if any(word in core for core in cores for word in words):
            raise PasswordPolicyViolation(
                "context", "The password must not contain the service name, your organisation or your username."
            )


class PasswordService:
    """Argon2id hashing + policy, configured from ``Settings``."""

    def __init__(self, params: Argon2Params, *, min_length: int, blocklist: frozenset[str] | None = None) -> None:
        self._hasher = PasswordHasher(
            time_cost=params.time_cost,
            memory_cost=params.memory_cost_kib,
            parallelism=params.parallelism,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )
        self.policy = PasswordPolicy(min_length=min_length, blocklist=blocklist)
        # Dummy hash with the *current* parameters: verifying against it costs exactly what a real
        # verification costs, which equalises timing for unknown / locked / inactive accounts.
        self._dummy_hash = self._hasher.hash(secrets.token_urlsafe(32))

    def hash(self, password: str) -> str:
        return self._hasher.hash(normalise_password(password))

    def verify(self, stored_hash: str | None, password: str) -> bool:
        """Constant-work verification. ``stored_hash=None`` runs the dummy verification and returns ``False``."""
        candidate = normalise_password(password)
        if stored_hash is None:
            self._verify(self._dummy_hash, candidate)
            return False
        return self._verify(stored_hash, candidate)

    def burn(self, password: str) -> None:
        """Spend one dummy verification (for code paths that must not consult the real hash)."""
        self._verify(self._dummy_hash, normalise_password(password))

    def _verify(self, stored_hash: str, candidate: str) -> bool:
        try:
            return self._hasher.verify(stored_hash, candidate)
        except VerifyMismatchError:
            return False
        except (VerificationError, InvalidHashError):
            # Corrupt or foreign hash: fail closed (never "accept on error").
            return False

    def needs_rehash(self, stored_hash: str) -> bool:
        try:
            return self._hasher.check_needs_rehash(stored_hash)
        except InvalidHashError:
            return True

    def check_policy(self, password: str, *, username: str | None = None, display_name: str | None = None) -> None:
        self.policy.check(password, context=context_words(username, display_name))
