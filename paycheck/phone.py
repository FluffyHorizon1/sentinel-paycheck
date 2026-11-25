"""Telephone number normalisation (E.164) for out-of-band callback verification.

The callback control only works if the number dialled comes from the verified supplier ledger and not
from the (possibly fraudulent) invoice or email. Comparing numbers therefore needs one canonical form.
Scope: UK numbers in national or international format, plus generic ``+<country><number>`` numbers.

UK numbering (Ofcom National Telephone Numbering Plan): the national significant number (NSN, the digits
after the trunk prefix ``0``) is 9 or 10 digits and begins with 1, 2, 3, 5, 7, 8 or 9. Ranges 04 and 06
are unallocated - which matters here, because sort codes such as ``04-00-75`` (used by several UK
challenger banks) and grouped IBAN digits would otherwise be misread as phone numbers.
"""

from __future__ import annotations

import re

_UK_NATIONAL = re.compile(r"^0([1235789][0-9]{8,9})$")
_INTERNATIONAL = re.compile(r"^\+([1-9][0-9]{6,14})$")
_UK_NSN = re.compile(r"^[1235789][0-9]{8,9}$")
_CANDIDATE = re.compile(r"(?<![\w+])(?:\+44\s?\(0\)\s?|\+44\s?|0044\s?|0)(?:\d[\s\-]?){9,10}(?![\d\w])", re.ASCII)

# Spans that look like banking or tax identifiers are excluded before phone extraction.
_EXCLUSIONS = (
    re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b", re.ASCII),  # IBAN
    re.compile(r"(?<!\d)\d{2}[-\s]\d{2}[-\s]\d{2}(?!\d)", re.ASCII),  # sort code 12-34-56 / 12 34 56
    # Contiguous 8-digit account numbers only: a grouped "4+4" pattern would swallow London numbers
    # such as 020 7946 0958.
    re.compile(r"(?<!\d)\d{8}(?!\d)", re.ASCII),
    re.compile(r"\bGB\s?\d{3}\s?\d{4}\s?\d{2}(?:\s?\d{3})?\b", re.IGNORECASE | re.ASCII),  # GB VAT number
)


def normalise_phone(raw: str | None) -> str | None:
    """Return an E.164 string (``+441752123456``) or ``None`` when the input is not a plausible number."""
    if raw is None or not raw.isascii():
        return None
    text = raw.strip()[:64]
    text = text.replace("(0)", "")
    text = re.sub(r"[\s\-\.\(\)]", "", text)
    if text.startswith("00"):
        text = "+" + text[2:]
    if text.startswith("+"):
        if not _INTERNATIONAL.match(text):
            return None
        if text.startswith("+44"):
            national = text[3:]
            if national.startswith("0"):
                national = national[1:]
            return f"+44{national}" if _UK_NSN.match(national) else None
        return text
    match = _UK_NATIONAL.match(text)
    if match:
        return f"+44{match.group(1)}"
    return None


def _excluded_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for pattern in _EXCLUSIONS:
        spans.extend(m.span() for m in pattern.finditer(text))
    return spans


def find_phone_numbers(text: str, limit: int = 20) -> list[str]:
    """Extract distinct normalised UK-style phone numbers from free text (bounded).

    Candidates overlapping an IBAN, sort code, 8-digit account number or GB VAT number are ignored, so a
    bank-details block is never mistaken for a contact number (a false ``PHONE_MISMATCH`` signal).
    """
    window = text[:200_000]
    excluded = _excluded_spans(window)
    found: list[str] = []
    for match in _CANDIDATE.finditer(window):
        start, end = match.span()
        if any(start < ex_end and ex_start < end for ex_start, ex_end in excluded):
            continue
        number = normalise_phone(match.group(0))
        if number and number not in found:
            found.append(number)
            if len(found) >= limit:
                break
    return found


def mask_phone(e164: str) -> str:
    return e164[:3] + "*" * max(0, len(e164) - 6) + e164[-3:]
