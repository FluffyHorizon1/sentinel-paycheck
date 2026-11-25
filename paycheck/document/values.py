"""Field value parsers: printed text -> normalised, validated values.

Every parser is a pure, total function of bounded input: it returns :class:`Parsed` or ``None`` and never
raises on arbitrary text (property-tested with Hypothesis in ``tests/document``). Parsers are *anchored*: the
value must begin at the start of the candidate text (after label punctuation), because the caller has
already positioned the text immediately after a label. Unanchored scanning is a separate, explicitly
lower-confidence path (:func:`scan_ibans`, :func:`scan_sort_codes`).

Normalisations reuse :mod:`paycheck.banking` and :mod:`paycheck.phone` so that the document parser, the
feature builder and the ledger share one definition of "the same payee".

OCR repair
----------
Tesseract confuses a small, well-known set of glyphs (``O/0``, ``I/l/1``, ``S/5``, ``B/8``...). With
``ocr=True`` the digit-only fields apply a *positional* repair (only inside tokens that are already mostly
digits, or inside IBAN positions whose class - letter or digit - is fixed by the ISO 13616 country format).
A repaired value is flagged (``repaired=True``) and the extractor lowers its confidence. For IBANs a repair
is accepted only if the ISO 7064 MOD 97-10 check then passes, which detects every single-character
substitution, so a repair cannot silently turn one valid IBAN into another.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, Inexact, InvalidOperation, localcontext
from typing import Final, Literal

from paycheck.banking import (
    IBAN_LENGTHS,
    gb_vat_checksum_valid,
    normalise_account_number,
    normalise_iban,
    normalise_sort_code,
    normalise_vat_number,
)
from paycheck.phone import find_phone_numbers, normalise_phone

Validation = Literal["valid", "invalid", "unchecked"]

MAX_INPUT_CHARS: Final = 160  # candidate texts are short; longer input is truncated before matching
DATE_MIN: Final = date(2000, 1, 1)
DATE_MAX: Final = date(2099, 12, 31)
MAX_AMOUNT_PENCE: Final = 100_000_000_000  # GBP 1bn: anything larger is a parsing error, not an invoice
_LEAD: Final = re.compile(r"^[\s:;#=\-.]*")  # label punctuation that may precede a value
_LEAD_AMOUNT: Final = re.compile(r"^[\s:;#=]*")  # a leading '-', '(' or '.' changes an amount's meaning


@dataclass(frozen=True, slots=True)
class Parsed:
    """A normalised value and the span of the candidate text it was read from."""

    value: str
    start: int
    end: int
    validation: Validation
    detail: str | None = None
    repaired: bool = False
    currency: str | None = None  # amounts only: ISO 4217 code implied by a symbol/code, if printed


def _lead(text: str, pattern: re.Pattern[str] = _LEAD) -> int:
    match = pattern.match(text)
    return match.end() if match else 0


# ---------------------------------------------------------------------------------------------------------------
# OCR confusion repair
# ---------------------------------------------------------------------------------------------------------------

_TO_DIGIT: Final = str.maketrans(
    {"O": "0", "o": "0", "D": "0", "Q": "0", "U": "0", "I": "1", "l": "1", "i": "1", "|": "1", "!": "1",
     "Z": "2", "z": "2", "S": "5", "s": "5", "$": "5", "\u00a7": "5", "B": "8", "G": "6", "b": "6", "g": "9", "q": "9"}
)
_TO_LETTER: Final = str.maketrans({"0": "O", "1": "I", "2": "Z", "5": "S", "6": "G", "8": "B", "4": "A", "7": "T"})


def repair_digits(token: str) -> str:
    """Map OCR letter confusions to digits inside a token that is already mostly digits (>= 60 %)."""
    if not token:
        return token
    digits = sum(ch.isdigit() for ch in token)
    alnum = sum(ch.isalnum() for ch in token)
    if alnum == 0 or digits / alnum < 0.6:
        return token
    return token.translate(_TO_DIGIT)


def _repair_tokens(text: str) -> str:
    return " ".join(repair_digits(tok) for tok in text.split(" "))


# ---------------------------------------------------------------------------------------------------------------
# Amounts
# ---------------------------------------------------------------------------------------------------------------

_CURRENCY_CODES: Final = {"\u00a3": "GBP", "GBP": "GBP", "\u20ac": "EUR", "EUR": "EUR", "$": "USD", "US$": "USD", "USD": "USD"}
_AMOUNT: Final = re.compile(
    r"""
    (?P<cur1>\u00a3|GBP|\u20ac|EUR|US\$|\$|USD)?[ ]?
    (?P<int>\d{1,3}(?:,\d{3})+|\d{1,12})
    (?:\.(?P<frac>\d{1,2}))?
    (?![\d,.]\d)(?!\d)
    (?:[ ]?(?P<cur2>GBP|EUR|USD))?
    (?![A-Za-z0-9])
    """,
    re.VERBOSE | re.ASCII | re.IGNORECASE,
)
# OCR frequently swaps ',' and '.': "1.312,50" / "1.312.50" -> the last separator is the decimal point.
_AMOUNT_OCR: Final = re.compile(
    r"(?P<cur1>\u00a3|GBP|\u20ac|EUR|\$)?[ ]?(?P<int>\d{1,3}(?:[.,]\d{3})*)[.,](?P<frac>\d{2})(?!\d)", re.ASCII | re.IGNORECASE
)


def parse_amount(text: str, *, ocr: bool = False) -> Parsed | None:
    """Parse ``<pound sign>1,312.50`` / ``GBP 1312.50`` / ``1,312.50`` into integer pence (a decimal string).

    Arithmetic is exact (``decimal`` with the ``Inexact`` trap set); binary floating point is never used, so
    ``0.1 + 0.2``-style representation errors cannot reach a payment amount (CWE-1339 insufficient precision).
    Negative amounts (credit notes) and zero are not payable totals and are rejected.
    """
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text, _LEAD_AMOUNT)
    if text[start : start + 1] in ("-", "(", "."):
        return None
    match = _AMOUNT.match(text, start)
    repaired = False
    if match is None and ocr:
        candidate = _repair_tokens(text)
        match = _AMOUNT_OCR.match(candidate, start)
        repaired = match is not None
        if match is None:
            match = _AMOUNT.match(candidate, start)
            repaired = match is not None
    if match is None:
        return None
    cur1, cur2 = match.group("cur1"), match.groupdict().get("cur2")
    codes = {_CURRENCY_CODES[c.upper()] for c in (cur1, cur2) if c}
    if len(codes) > 1:
        return None
    integer = re.sub(r"[.,]", "", match.group("int"))
    fraction = (match.group("frac") or "").ljust(2, "0")
    pence = _to_pence(integer, fraction)
    if pence is None:
        return None
    validation: Validation = "valid" if 0 < pence <= MAX_AMOUNT_PENCE else "invalid"
    detail = None if validation == "valid" else "out-of-range"
    if repaired:
        detail = "ocr-repaired" if detail is None else f"{detail}; ocr-repaired"
    return Parsed(str(pence), match.start(), match.end(), validation, detail, repaired, codes.pop() if codes else None)


def _to_pence(integer: str, fraction: str) -> int | None:
    try:
        with localcontext() as ctx:
            ctx.prec = 40
            ctx.traps[Inexact] = True
            pence = (Decimal(f"{integer}.{fraction}") * 100).to_integral_exact()
    except (InvalidOperation, Inexact):
        return None
    return int(pence)


# ---------------------------------------------------------------------------------------------------------------
# Dates (UK day-first)
# ---------------------------------------------------------------------------------------------------------------

_MONTHS: Final = {
    "jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3, "apr": 4, "april": 4, "may": 5,
    "jun": 6, "june": 6, "jul": 7, "july": 7, "aug": 8, "august": 8, "sep": 9, "sept": 9, "september": 9,
    "oct": 10, "october": 10, "nov": 11, "november": 11, "dec": 12, "december": 12,
}
_DATE_ISO: Final = re.compile(r"(\d{4})-(\d{1,2})-(\d{1,2})(?!\d)", re.ASCII)
_DATE_NUMERIC: Final = re.compile(r"(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{4}|\d{2})(?!\d)", re.ASCII)
_DATE_DAY_MONTH: Final = re.compile(
    r"(\d{1,2})(?:st|nd|rd|th)?[ \-]+(?:of[ ]+)?([A-Za-z]{3,9})\.?,?[ \-]+(\d{4}|\d{2})(?!\d)", re.ASCII | re.IGNORECASE
)
_DATE_MONTH_DAY: Final = re.compile(
    r"([A-Za-z]{3,9})\.?[ ]+(\d{1,2})(?:st|nd|rd|th)?,?[ ]+(\d{4})(?!\d)", re.ASCII | re.IGNORECASE
)


def _mkdate(year: int, month: int, day: int) -> date | None:
    if year < 100:
        year += 2000
    try:
        value = date(year, month, day)
    except ValueError:
        return None
    return value if DATE_MIN <= value <= DATE_MAX else None


def parse_date(text: str, *, ocr: bool = False) -> Parsed | None:
    """Parse ``01/04/2025``, ``1 April 2025``, ``01-Apr-2025``, ``2025-04-01`` (and close variants).

    Numeric dates are read **day-first** (UK convention, as the corpus specification requires). Two-digit years
    map to 20yy. Dates outside 2000-01-01..2099-12-31 are rejected as implausible for an invoice.
    """
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    candidates = [text]
    if ocr:
        repaired_text = _repair_tokens(text)
        if repaired_text != text:
            candidates.append(repaired_text)
    for attempt, candidate in enumerate(candidates):
        parsed = _parse_date_once(candidate, start)
        if parsed is not None:
            if attempt:
                return Parsed(parsed.value, parsed.start, parsed.end, parsed.validation, "ocr-repaired", True)
            return parsed
    return None


def _parse_date_once(text: str, start: int) -> Parsed | None:
    for pattern in (_DATE_ISO, _DATE_NUMERIC):
        match = pattern.match(text, start)
        if match:
            a, b, c = (int(g) for g in match.groups())
            value = _mkdate(a, b, c) if pattern is _DATE_ISO else _mkdate(c, b, a)
            if value is not None:
                return Parsed(value.isoformat(), match.start(), match.end(), "valid")
    match = _DATE_DAY_MONTH.match(text, start)
    if match:
        month = _MONTHS.get(match.group(2).lower())
        if month:
            value = _mkdate(int(match.group(3)), month, int(match.group(1)))
            if value is not None:
                return Parsed(value.isoformat(), match.start(), match.end(), "valid")
    match = _DATE_MONTH_DAY.match(text, start)
    if match:
        month = _MONTHS.get(match.group(1).lower())
        if month:
            value = _mkdate(int(match.group(3)), month, int(match.group(2)))
            if value is not None:
                return Parsed(value.isoformat(), match.start(), match.end(), "valid")
    return None


# ---------------------------------------------------------------------------------------------------------------
# UK bank details
# ---------------------------------------------------------------------------------------------------------------

_SORT_CODE: Final = re.compile(r"(\d{2})[ \-.]?(\d{2})[ \-.]?(\d{2})(?![\d])", re.ASCII)
_ACCOUNT: Final = re.compile(r"(\d{4}[ \-]\d{4}|\d{6,8})(?![\d])", re.ASCII)


def _digit_window(text: str, start: int, ocr: bool) -> tuple[str, bool]:
    if not ocr:
        return text, False
    repaired = text[:start] + _repair_tokens(text[start:])
    return repaired, repaired != text


def parse_sort_code(text: str, *, ocr: bool = False) -> Parsed | None:
    """``60-16-13`` / ``60 16 13`` / ``601613`` -> ``601613``.

    Validation is structural only (``format``): the Vocalink modulus tables needed for full sort-code/account
    checking are licensed data and are not available to this component.
    """
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    candidate, repaired = _digit_window(text, start, ocr)
    match = _SORT_CODE.match(candidate, start)
    if match is None:
        return None
    value = normalise_sort_code("".join(match.groups()))
    if value is None:  # pragma: no cover - the regex guarantees six digits
        return None
    return Parsed(value, match.start(), match.end(), "valid", "format; ocr-repaired" if repaired else "format", repaired)


def parse_account_number(text: str, *, ocr: bool = False) -> Parsed | None:
    """``31926819`` / ``3192 6819`` -> ``31926819``; 6/7-digit numbers are zero-padded (Pay.UK guidance)."""
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    candidate, repaired = _digit_window(text, start, ocr)
    match = _ACCOUNT.match(candidate, start)
    if match is None:
        return None
    value = normalise_account_number(match.group(1))
    if value is None:  # pragma: no cover - the regex guarantees 6-8 digits
        return None
    return Parsed(value, match.start(), match.end(), "valid", "format; ocr-repaired" if repaired else "format", repaired)


_IBAN_HEAD: Final = re.compile(r"([A-Z]{2})[ ]?(\d{2})", re.ASCII)
# OCR may split the head anywhere ("GBO 2MIDL..."): allow one space between any of its four characters.
_IBAN_HEAD_OCR: Final = re.compile(r"([A-Z0-9][ ]?[A-Z0-9])[ ]?([0-9A-Z][ ]?[0-9A-Z])", re.ASCII)
_GB_LAYOUT: Final = "LLDDLLLLDDDDDDDDDDDDDD"  # L = letter, D = digit (SWIFT IBAN registry, GB)


def _consume_bban(text: str, pos: int, wanted: int | None) -> tuple[str, int]:
    """Collect up to ``wanted`` alphanumerics from ``pos``, allowing single spaces/hyphens between groups.

    Without a registry length (``wanted is None``) only the printed 4-character grouping is followed, so
    trailing words ("BIC ...") are not swallowed into the BBAN.
    """
    out: list[str] = []
    end = pos
    i = pos
    group = 0
    limit = wanted if wanted is not None else 30
    while i < len(text) and len(out) < limit:
        ch = text[i]
        if ch.isascii() and ch.isalnum():
            out.append(ch)
            group += 1
            i += 1
            end = i
        elif ch in " -" and i + 1 < len(text) and text[i + 1].isascii() and text[i + 1].isalnum():
            if wanted is None and group not in (0, 4):
                break
            group = 0
            i += 1
        else:
            break
    return "".join(out), end


def parse_iban(text: str, *, ocr: bool = False) -> Parsed | None:
    """Parse a compact or 4-grouped IBAN; validate with ISO 7064 MOD 97-10 via :func:`normalise_iban`.

    A structurally plausible IBAN that fails the check digits is returned with ``validation="invalid"`` (on a
    text layer that is a strong tampering signal: an edited IBAN whose check digits were not recomputed).
    """
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    upper = text.upper()
    match = (_IBAN_HEAD_OCR if ocr else _IBAN_HEAD).match(upper, start)
    if match is None:
        return None
    country, check = match.group(1).replace(" ", ""), match.group(2).replace(" ", "")
    if ocr:
        country = country.translate(_TO_LETTER)
        check = check.translate(_TO_DIGIT)
        if not (country.isalpha() and check.isdigit()):
            return None
    elif not country.isalpha():  # pragma: no cover - regex guarantees letters
        return None
    wanted = IBAN_LENGTHS.get(country)
    bban, end = _consume_bban(upper, match.end(), None if wanted is None else wanted - 4)
    compact = f"{country}{check}{bban}"
    if wanted is not None and len(compact) != wanted:
        return None
    if not 15 <= len(compact) <= 34:
        return None
    normalised = normalise_iban(compact)
    if normalised is not None:
        repaired = compact != f"{match.group(1)}{match.group(2)}{bban}".replace(" ", "")
        detail = "mod97; ocr-repaired" if repaired else "mod97"
        return Parsed(normalised, match.start(), end, "valid", detail, repaired)
    if ocr and country == "GB":
        fixed = "".join(
            ch.translate(_TO_LETTER) if kind == "L" else ch.translate(_TO_DIGIT)
            for ch, kind in zip(compact, _GB_LAYOUT, strict=True)
        )
        normalised = normalise_iban(fixed)
        if normalised is not None:
            return Parsed(normalised, match.start(), end, "valid", "mod97; ocr-repaired", True)
    if wanted is not None and re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return Parsed(compact, match.start(), end, "invalid", "mod97")
    return None


_IBAN_SCAN: Final = re.compile(r"(?<![A-Z0-9])[A-Z]{2}[ ]?\d{2}[ ]?[A-Z0-9]{4}", re.ASCII)
_IBAN_SCAN_OCR: Final = re.compile(r"(?<![A-Z0-9])[A-Z0-9]{2}[ ]?[A-Z0-9]{2}[ ]?[A-Z0-9]{4}", re.ASCII)


def scan_ibans(text: str, *, ocr: bool = False, limit: int = 4) -> list[Parsed]:
    """Unanchored IBAN scan for the low-confidence fallback path (bounded)."""
    found: list[Parsed] = []
    text = text[: MAX_INPUT_CHARS * 4]
    pattern = _IBAN_SCAN_OCR if ocr else _IBAN_SCAN
    for match in pattern.finditer(text.upper() if ocr else text):
        parsed = parse_iban(text[match.start() :], ocr=ocr)
        if parsed is not None and parsed.validation == "valid":
            offset = match.start()
            found.append(
                Parsed(parsed.value, parsed.start + offset, parsed.end + offset, "valid", parsed.detail, parsed.repaired)
            )
            if len(found) >= limit:
                break
    return found


_SORT_SCAN: Final = re.compile(r"(?<![\d\-/.])(\d{2})-(\d{2})-(\d{2})(?![\d\-/.])", re.ASCII)


def scan_sort_codes(text: str, *, limit: int = 4) -> list[Parsed]:
    """Unanchored ``nn-nn-nn`` scan; triples that are also plausible ``dd-mm-yy`` dates are skipped."""
    found: list[Parsed] = []
    for match in _SORT_SCAN.finditer(text[: MAX_INPUT_CHARS * 4]):
        day, month, year = (int(g) for g in match.groups())
        if _mkdate(year, month, day) is not None:
            continue
        found.append(Parsed("".join(match.groups()), match.start(), match.end(), "valid", "format"))
        if len(found) >= limit:
            break
    return found


# ---------------------------------------------------------------------------------------------------------------
# Tax and company identifiers
# ---------------------------------------------------------------------------------------------------------------

_VAT: Final = re.compile(
    r"(GB[ ]?(?:GD|HA)\d{3}(?!\d)|(?:GB[ ]?)?\d{3}[ .\-]?\d{4}[ .\-]?\d{2}(?:[ .\-]?\d{3})?(?![\d]))", re.ASCII | re.IGNORECASE
)


def parse_vat_number(text: str, *, ocr: bool = False) -> Parsed | None:
    """GB VAT registration number -> ``GB#########``; ``valid`` only if the HMRC check digits pass."""
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    candidate, repaired = text, False
    if ocr:
        # Repair digits after the prefix only; an OCR'd "G8"/"6B"/"C8" prefix is read as "GB".
        head = text[start : start + 2].upper()
        prefix_len = 2 if head in {"GB", "G8", "6B", "C8", "CB", "68"} and not text[start : start + 3].isdigit() else 0
        body = _repair_tokens(text[start + prefix_len :])
        candidate = text[:start] + ("GB" if prefix_len else "") + body
        repaired = candidate != text
    match = _VAT.match(candidate, start)
    if match is None:
        return None
    normalised = normalise_vat_number(match.group(1))
    if normalised is None:
        return None
    detail = "checksum; ocr-repaired" if repaired else "checksum"
    validation: Validation = "valid" if gb_vat_checksum_valid(normalised) else "invalid"
    return Parsed(normalised, match.start(), match.end(), validation, detail, repaired)


_COMPANY: Final = re.compile(r"([A-Z]{2}\d{6}|\d{6,8})(?![A-Za-z\d])", re.ASCII)


def parse_company_number(text: str, *, ocr: bool = False) -> Parsed | None:
    """Companies House number: 8 digits (zero-padded) or a 2-letter prefix + 6 digits (``SC123456``)."""
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    upper = text.upper()
    match = _COMPANY.match(upper, start)
    if match is None and ocr:
        upper = upper[:start] + _repair_tokens(upper[start:])
        match = _COMPANY.match(upper, start)
    if match is None:
        return None
    raw = match.group(1)
    value = raw.zfill(8) if raw.isdigit() else raw
    return Parsed(value, match.start(), match.end(), "valid", "format")


# ---------------------------------------------------------------------------------------------------------------
# Identifiers and free text
# ---------------------------------------------------------------------------------------------------------------

_INVOICE_NUMBER: Final = re.compile(r"#?[ ]?([A-Za-z0-9](?:[A-Za-z0-9\-/_.]{0,38}[A-Za-z0-9])?)(?![A-Za-z0-9\-/_])", re.ASCII)


def parse_invoice_number(text: str, *, ocr: bool = False) -> Parsed | None:
    """A single-token reference containing at least one digit (``ACM-1043``, ``INV/2025/0042``)."""
    del ocr  # no safe repair exists for mixed alphanumeric references
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    match = _INVOICE_NUMBER.match(text, start)
    if match is None:
        return None
    value = match.group(1)
    if not any(ch.isdigit() for ch in value) or len(value) < 2:
        return None
    return Parsed(value, match.start(1), match.end(1), "unchecked")


_PHONE_LEAD: Final = re.compile(r"(\+?\d[\d \-().]{7,22}\d)", re.ASCII)


def parse_phone(text: str, *, ocr: bool = False) -> Parsed | None:
    """A phone number at the start of the text -> E.164 via :func:`paycheck.phone.normalise_phone`."""
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    candidate, repaired = _digit_window(text, start, ocr)
    match = _PHONE_LEAD.match(candidate, start)
    if match is None:
        return None
    raw = match.group(1)
    number = normalise_phone(raw)
    end = match.end()
    if number is None:
        found = find_phone_numbers(raw, limit=1)
        if not found:
            return None
        number = found[0]
    return Parsed(number, match.start(), end, "valid", "e164; ocr-repaired" if repaired else "e164", repaired)


def phone_numbers_in(text: str, *, limit: int) -> list[str]:
    """All UK-style numbers in a line of text, plus a leading international ``+cc`` number."""
    found = find_phone_numbers(text[:2000], limit=limit)
    for match in re.finditer(r"(?<![\w+])\+(?!44)[1-9][\d \-().]{6,20}\d", text[:2000]):
        number = normalise_phone(match.group(0))
        if number and number not in found and len(found) < limit:
            found.append(number)
    return found


_EMAIL: Final = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){1,8})"
    r"(?![A-Za-z0-9\-])",
    re.ASCII,
)


def scan_emails(text: str, *, limit: int = 4) -> list[Parsed]:
    found: list[Parsed] = []
    for match in _EMAIL.finditer(text[:2000]):
        local, _, domain = match.group(1).partition("@")
        if domain.startswith("-") or domain.endswith("-") or len(match.group(1)) > 254:
            continue
        value = f"{local}@{domain.lower()}"
        found.append(Parsed(value, match.start(1), match.end(1), "valid", "format"))
        if len(found) >= limit:
            break
    return found


_NAME_CHARS: Final = re.compile(r"[A-Za-z0-9 &'.,\-()/+]+", re.ASCII)


def parse_name(text: str, *, ocr: bool = False, max_chars: int = 140) -> Parsed | None:
    """Organisation/payee name: leading run of name characters, whitespace-collapsed, >= 2 letters."""
    del ocr
    text = text[:MAX_INPUT_CHARS]
    start = _lead(text)
    match = _NAME_CHARS.match(text, start)
    if match is None:
        return None
    value = " ".join(match.group(0).split()).strip(" ,.-/(")
    if len(value) > max_chars or sum(ch.isalpha() for ch in value) < 2:
        return None
    return Parsed(value, match.start(), match.start() + len(match.group(0).rstrip()), "unchecked")
