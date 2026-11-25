"""UK bulk-payment CSV with spreadsheet formula-injection neutralisation (CWE-1236, OWASP "CSV Injection").

Format (``paycheck-uk-bulk-csv-v1``): UTF-8 without BOM, CRLF line endings (RFC 4180), every field quoted, header
``payee_name,sort_code,account_number,amount,reference``; amount in pounds with two decimals. This is the
simple CSV that bank portals import for Faster Payments/Bacs bulk lists; the fixed-width Bacs **Standard 18**
format is out of scope.

Payee names (taken from mandates, which may originate from an attacker-supplied invoice) and references (invoice
numbers - attacker-controlled) are hostile input. Each cell is therefore:

1. NFKC-normalised (U+FF1D FULLWIDTH EQUALS SIGN becomes ``=``, so it cannot slip past step 3),
2. stripped of control and format characters (Unicode categories Cc and Cf: CR/LF/TAB, NUL, bidi overrides),
3. prefixed with ``'`` if it then starts - or starts after leading spaces - with ``=``, ``+``, ``-``, ``@``, TAB or
   CR, so spreadsheet applications treat it as text, never as a formula (DDE/HYPERLINK exfiltration);
4. bounded in length; references are reduced to the Bacs-safe character set ``A-Z 0-9 . / & -`` (18 characters).
"""

from __future__ import annotations

import csv
import io
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass

FILE_FORMAT = "paycheck-uk-bulk-csv-v1"
HEADER = ("payee_name", "sort_code", "account_number", "amount", "reference")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
MAX_NAME = 70
MAX_REFERENCE = 18
_REFERENCE_UNSAFE = re.compile(r"[^A-Z0-9 ./&-]")


def strip_controls(value: str) -> str:
    text = unicodedata.normalize("NFKC", value)
    return "".join(ch for ch in text if unicodedata.category(ch) not in ("Cc", "Cf"))


def neutralise(value: str) -> str:
    """Control characters removed; a leading formula trigger (also after spaces) is defused with ``'``."""
    text = strip_controls(value)
    if text.startswith(FORMULA_PREFIXES) or text.lstrip(" ").startswith(FORMULA_PREFIXES):
        return "'" + text
    return text


def safe_reference(raw: str | None, fallback: str) -> str:
    text = strip_controls(raw or "").upper()
    text = _REFERENCE_UNSAFE.sub("", text).strip()[:MAX_REFERENCE].strip()
    return neutralise(text or fallback[:MAX_REFERENCE])


@dataclass(frozen=True)
class PaymentLine:
    payee_name: str
    sort_code: str  # 6 digits
    account_number: str  # 8 digits
    amount_pence: int
    reference: str


def format_amount(pence: int) -> str:
    if pence <= 0:
        raise ValueError("payment amounts must be positive")
    pounds, rem = divmod(pence, 100)
    return f"{pounds}.{rem:02d}"


def render_csv(lines: Iterable[PaymentLine]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(HEADER)
    for line in lines:
        if not (line.sort_code.isascii() and line.sort_code.isdigit() and len(line.sort_code) == 6):
            raise ValueError("sort code must be 6 digits")
        if not (line.account_number.isascii() and line.account_number.isdigit() and len(line.account_number) == 8):
            raise ValueError("account number must be 8 digits")
        writer.writerow((
            neutralise(" ".join(strip_controls(line.payee_name).split())[:MAX_NAME]),
            line.sort_code,
            line.account_number,
            format_amount(line.amount_pence),
            safe_reference(line.reference, "PAYCHECK"),
        ))
    return buffer.getvalue().encode("utf-8")
