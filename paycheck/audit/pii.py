"""PII guard for audit-event ``details`` (and ``object_id``).

The audit chain is append-only and hash-linked: a row can never be edited or deleted without the verifier
noticing. If personal data ever entered it, a UK GDPR Art. 17 erasure request (or the retention schedule,
Art. 5(1)(e)) could not be honoured without destroying the evidence. The guard therefore makes it
*mechanically impossible* to append personal data or secrets through :class:`~paycheck.audit.chain.ChainedAuditLog`:
``details`` may contain only identifiers, enumerations, counts, booleans, hashes and timestamps.

Rules (violations raise :class:`ValueError` - a programming error, never a user error)
------------------------------------------------------------------------------------
Structure
  * keys match ``^[a-z0-9_]{1,40}$``; at most 32 keys at the top level and in any nested object;
  * values are scalars (``str``, ``int``, ``bool``, ``None``), lists of scalars (at most 64 items) or objects
    of scalars - i.e. :data:`paycheck.interfaces.AuditValue`; floats are refused (canonical JSON forbids them).
Keys
  * deny-listed fragments anywhere in the key (``password``, ``secret``, ``token``, ``totp``, ``iban``,
    ``sort_code``, ``account_number``, ``phone``, ``email``, ``address``, ...) and deny-listed key *words*
    (``name``, ``pin``, ``otp``, ``acct``, ``note``, ``comment``, ``ip``, ...), so ``display_name``,
    ``contact_phone`` or ``csrf_token`` cannot be used as keys at all.
Strings
  * at most 200 characters of printable ASCII **without whitespace**: identifiers, enumerations, hashes and
    ISO-8601 timestamps never contain spaces, whereas names, addresses and free-text notes nearly always do;
  * rejected if they contain anything shaped like UK bank details (6-digit or ``12-34-56`` sort code, 8-digit
    account number, an IBAN by structure/length or MOD-97), a payment card number (13-19 digits, Luhn-valid),
    an e-mail address, a telephone number or a full IP address (an online identifier under UK GDPR; a network
    with a prefix of at most /24 for IPv4 or /64 for IPv6 - as written by
    :func:`paycheck.auth.network.network_label` - is accepted). UUIDs, lower-case hexadecimal digests (16-128 characters) and
    ISO-8601 timestamps are recognised first and exempted (they are pseudonymous identifiers, and microsecond
    timestamps would otherwise look like sort codes) - except that a lower-case IBAN with an all-digit BBAN, which
    is also valid hex, is still caught; an 8-digit run that is a calendar date ``YYYYMMDD`` (1970-2099, e.g. in a model id such as
    ``gb-20261125-1a2b3c``) is exempted from the account-number rule.
Integers are not pattern-checked: they are counts, ids and amounts in pence, and every key that could label
an account number as an integer is already deny-listed.

Residual risk: a single-token personal value (a surname alone, ``"Smith"``) under an innocuous key cannot be
recognised mechanically; the key deny-list, code review and the "ids/enums/counts/hashes only" contract in
docs/specs/API.md cover that gap.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from datetime import date
from typing import Any

from paycheck.banking import IBAN_LENGTHS, normalise_iban

MAX_KEYS = 32
MAX_LIST_ITEMS = 64
MAX_STRING_LENGTH = 200

_KEY = re.compile(r"[a-z0-9_]{1,40}")
_STRING = re.compile(r"[\x21-\x7e]{0,200}")
_DENY_FRAGMENTS = (
    "password", "passwd", "passphrase", "secret", "token", "credential", "totp", "cookie", "csrf",
    "private_key", "privatekey", "sort_code", "sortcode", "account_number", "accountnumber", "account_no",
    "account_name", "iban", "phone", "mobile", "email", "e_mail", "address", "postcode", "post_code", "birth",
    "passport", "national_insurance", "spoke_to", "username", "display_name", "full_name", "first_name",
    "last_name", "surname", "forename", "legal_name", "trading_name", "contact_name", "free_text",
)
_DENY_WORDS = frozenset(
    {"otp", "pin", "pwd", "pass", "name", "names", "acct", "bic", "swift", "tel", "telephone", "mail", "ip",
     "dob", "plaintext", "note", "notes", "comment", "comments", "narrative", "spoke"}
)

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# Digests produced by ``bytes.hex()`` are lower-case. Upper-case hex is *not* exempt: German and Belgian
# IBANs (``DE89370400440532013000``) consist solely of hex characters.
_HEX_DIGEST = re.compile(r"(?=[0-9a-f]*[a-f])[0-9a-f]{16,128}")
_ISO_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:\d{2})?)?"
)
_SORT_CODE = re.compile(r"(?<!\d)(?:\d{6}|\d{2}-\d{2}-\d{2})(?!\d)")
_EIGHT_DIGITS = re.compile(r"(?<!\d)(\d{8})(?!\d)")
_IBAN_CANDIDATE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}(?![A-Za-z0-9])")
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"(?<!\d)(?:\+\d{7,15}|00\d{7,15}|0\d{9,10})(?!\d)")
_CARD = re.compile(r"(?<!\d)\d{13,19}(?!\d)")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?:/(\d{1,3}))?(?![0-9A-Fa-f:])")
MAX_IPV4_NETWORK_PREFIX = 24
MAX_IPV6_NETWORK_PREFIX = 64


def _is_calendar_date(digits: str) -> bool:
    try:
        parsed = date(int(digits[:4]), int(digits[4:6]), int(digits[6:]))
    except ValueError:
        return False
    return 1970 <= parsed.year <= 2099


def _luhn_valid(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _looks_like_iban(candidate: str) -> bool:
    compact = candidate.upper()
    expected = IBAN_LENGTHS.get(compact[:2])
    if expected is not None and len(compact) == expected:
        return True
    return normalise_iban(compact) is not None


def _lowercase_numeric_iban(value: str) -> bool:
    """An IBAN with an all-digit BBAN written in lower case is also lower-case hex (``de8937...``). Requiring the
    registered length, an all-digit BBAN *and* valid MOD-97 check digits keeps random digests from matching."""
    expected = IBAN_LENGTHS.get(value[:2].upper())
    return expected == len(value) and value[2:].isdigit() and normalise_iban(value) is not None


def _contains_ip_address(value: str) -> bool:
    """A full IPv4/IPv6 address (or an over-specific network) anywhere in ``value``."""
    for match in _IPV4.finditer(value):
        try:
            ipaddress.IPv4Address(match.group(1))
        except ValueError:
            continue
        prefix = match.group(2)
        if prefix is None or int(prefix) > MAX_IPV4_NETWORK_PREFIX:
            return True
    for match in _IPV6.finditer(value):
        try:
            ipaddress.IPv6Address(match.group(1))
        except ValueError:
            continue  # e.g. key fingerprints "abcd:ef01:2345:6789" or clock times are not addresses
        prefix = match.group(2)
        if prefix is None or int(prefix) > MAX_IPV6_NETWORK_PREFIX:
            return True
    return False


def personal_data_finding(value: str) -> str | None:
    """Return a short reason if ``value`` looks like personal or bank data, else ``None``."""
    if _UUID.fullmatch(value) or _ISO_TIMESTAMP.fullmatch(value):
        return None
    if _HEX_DIGEST.fullmatch(value):
        return "IBAN-like value" if _lowercase_numeric_iban(value) else None
    if _SORT_CODE.search(value):
        return "sort-code-like value"
    for match in _EIGHT_DIGITS.finditer(value):
        if not _is_calendar_date(match.group(1)):
            return "account-number-like value"
    for match in _IBAN_CANDIDATE.finditer(value):
        if _looks_like_iban(match.group(0)):
            return "IBAN-like value"
    for match in _CARD.finditer(value):
        if _luhn_valid(match.group(0)):
            return "card-number-like value"
    if _EMAIL.search(value):
        return "e-mail-like value"
    if _PHONE.search(value):
        return "telephone-number-like value"
    if _contains_ip_address(value):
        return "IP-address-like value"
    return None


def _check_key(key: object, where: str) -> str:
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError(f"audit details: invalid key at {where} (must match ^[a-z0-9_]{{1,40}}$)")
    if any(fragment in key for fragment in _DENY_FRAGMENTS) or any(word in _DENY_WORDS for word in key.split("_")):
        raise ValueError(f"audit details: key {key!r} is deny-listed (personal data or secret)")
    return key


def check_string(value: str, where: str) -> str:
    if len(value) > MAX_STRING_LENGTH:
        raise ValueError(f"audit details: string at {where} exceeds {MAX_STRING_LENGTH} characters")
    if not _STRING.fullmatch(value):
        raise ValueError(f"audit details: string at {where} must be printable ASCII without whitespace")
    finding = personal_data_finding(value)
    if finding is not None:
        raise ValueError(f"audit details: {finding} at {where}")
    return value


def _check_scalar(value: object, where: str) -> str | int | bool | None:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return check_string(value, where)
    raise ValueError(f"audit details: unsupported value type {type(value).__name__} at {where}")


def validate_details(details: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate and copy ``details``; raise :class:`ValueError` on any violation (fail closed)."""
    if details is None:
        return {}
    if not isinstance(details, Mapping):
        raise ValueError("audit details must be a mapping")
    if len(details) > MAX_KEYS:
        raise ValueError(f"audit details: more than {MAX_KEYS} keys")
    clean: dict[str, Any] = {}
    for raw_key, value in details.items():
        key = _check_key(raw_key, "details")
        where = f"details.{key}"
        if isinstance(value, Mapping):
            if len(value) > MAX_KEYS:
                raise ValueError(f"audit details: more than {MAX_KEYS} keys at {where}")
            clean[key] = {
                _check_key(k, where): _check_scalar(v, f"{where}.{k}") for k, v in value.items()
            }
        elif isinstance(value, list | tuple):
            if len(value) > MAX_LIST_ITEMS:
                raise ValueError(f"audit details: more than {MAX_LIST_ITEMS} items at {where}")
            clean[key] = [_check_scalar(item, f"{where}[{i}]") for i, item in enumerate(value)]
        else:
            clean[key] = _check_scalar(value, where)
    return clean


def validate_object_id(object_id: str | None) -> str | None:
    """``object_id`` is part of the hashed payload too: identifiers only, same personal-data checks."""
    if object_id is None:
        return None
    if not isinstance(object_id, str) or len(object_id) > 64:
        raise ValueError("audit object_id must be a string of at most 64 characters")
    return check_string(object_id, "object_id")
