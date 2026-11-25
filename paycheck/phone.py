"""Telephone number normalisation (E.164) for out-of-band callback verification.

The callback control only works if the number dialled comes from the verified supplier ledger and not
from the (possibly fraudulent) invoice or email. Comparing numbers therefore needs one canonical form.
Scope: UK numbers in national or international format, plus generic ``+<country><number>`` numbers.
"""

from __future__ import annotations

import re

_UK_NATIONAL = re.compile(r"^0(\d{9,10})$")
_INTERNATIONAL = re.compile(r"^\+([1-9]\d{6,14})$")
_CANDIDATE = re.compile(
    r"(?<![\w+])(?:\+44\s?\(0\)\s?|\+44\s?|0044\s?|0)(?:\d[\s\-]?){9,10}(?!\d)"
)


def normalise_phone(raw: str | None) -> str | None:
    """Return an E.164 string (``+441752123456``) or ``None`` when the input is not a plausible number."""
    if raw is None:
        return None
    text = raw.strip()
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
            return f"+44{national}" if 9 <= len(national) <= 10 else None
        return text
    match = _UK_NATIONAL.match(text)
    if match:
        return f"+44{match.group(1)}"
    return None


def find_phone_numbers(text: str, limit: int = 20) -> list[str]:
    """Extract distinct normalised UK-style phone numbers from free text (bounded)."""
    found: list[str] = []
    for match in _CANDIDATE.finditer(text[:200_000]):
        number = normalise_phone(match.group(0))
        if number and number not in found:
            found.append(number)
            if len(found) >= limit:
                break
    return found


def mask_phone(e164: str) -> str:
    return e164[:3] + "*" * max(0, len(e164) - 6) + e164[-3:]
