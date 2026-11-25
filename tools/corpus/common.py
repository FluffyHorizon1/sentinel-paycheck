"""Deterministic primitives shared by the corpus generator and the validator.

Everything that influences output bytes is derived from the CLI seed through :func:`derive_rng`, so a run is a
pure function of ``(seed, n, cached DKIM keys, pinned library versions)``. Rules that keep it that way:

* never iterate over a ``set``/``frozenset`` of strings when the order can reach the output (string hashing is
  randomised per process); sort first;
* never read the wall clock (UK civil time is computed here from the Summer Time Order 2002 rule, so the
  result does not even depend on the host's tz database);
* JSON is serialised with a fixed key order and ``ensure_ascii=False``.
"""

from __future__ import annotations

import hashlib
import json
import random
from collections.abc import Iterable
from datetime import UTC, date, datetime, time, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any

from paycheck.config import Settings

# ---------------------------------------------------------------------------------------------------
# Fixed parameters of the scenario (mirrors docs/specs/FIXTURES.md and paycheck.config defaults)
# ---------------------------------------------------------------------------------------------------

DEFAULT_SEED = 20261125
DEFAULT_N = 1000
WINDOW_START = date(2025, 4, 1)
WINDOW_END = date(2026, 9, 30)  # inclusive
HISTORY_START = date(2024, 4, 1)
FRAUD_PREVALENCE = 0.15  # chosen for statistical power; see README "Limitations"

_SETTINGS_FIELDS = Settings.model_fields
BOUNDARY_MTA: str = _SETTINGS_FIELDS["boundary_mta_hosts"].default[0]
HIGH_VALUE_THRESHOLD_PENCE: int = _SETTINGS_FIELDS["high_value_threshold_pence"].default
MAX_EML_BYTES: int = _SETTINGS_FIELDS["max_eml_bytes"].default
OCR_DPI: int = _SETTINGS_FIELDS["ocr_dpi"].default

CLIENT_NAME = "Harbourside Accountancy Ltd"
CLIENT_DOMAIN = "harbourside-accounts.example"
CLIENT_LEGACY_DOMAIN = "harbourside-legacy.example"  # old alias domain, forwarded without SRS
AP_ADDRESS = f"accounts.payable@{CLIENT_DOMAIN}"
CLIENT_ADDRESS_LINES = ("Accounts Payable", "Harbourside Accountancy Ltd", "3rd Floor, Quayside Chambers",
                        "21 Canons Way", "Bristol BS1 5XY")


# ---------------------------------------------------------------------------------------------------
# Seeded randomness
# ---------------------------------------------------------------------------------------------------


def derive_int(seed: int, *labels: object) -> int:
    """A 64-bit integer derived from ``seed`` and ``labels`` (SHA-256, so independent of call order)."""
    material = "\x1f".join([str(seed), *(str(label) for label in labels)]).encode("utf-8")
    return int.from_bytes(hashlib.sha256(material).digest()[:8], "big")


def derive_rng(seed: int, *labels: object) -> random.Random:
    """Independent ``random.Random`` stream for one purpose.

    Deriving a fresh stream per purpose (rather than sharing one generator) means adding a draw in one
    component never perturbs the values produced by another, which keeps regenerated corpora stable.
    """
    return random.Random(derive_int(seed, *labels))


def token(seed: int, *labels: object, length: int = 12, alphabet: str = "0123456789ABCDEF") -> str:
    """Deterministic opaque token (used for queue ids, Message-ID local parts, MIME boundaries)."""
    rng = derive_rng(seed, "token", *labels)
    return "".join(rng.choice(alphabet) for _ in range(length))


def weighted_choice(rng: random.Random, options: Iterable[tuple[Any, float]]) -> Any:
    """Pick one value from ``(value, weight)`` pairs."""
    pairs = list(options)
    total = sum(weight for _, weight in pairs)
    point = rng.random() * total
    for value, weight in pairs:
        point -= weight
        if point < 0:
            return value
    return pairs[-1][0]


def largest_remainder(total: int, weights: dict[str, float], minimum: int = 0) -> dict[str, int]:
    """Apportion ``total`` integer units across keys proportionally (Hamilton method), deterministically."""
    if total <= 0:
        return dict.fromkeys(weights, 0)
    keys = list(weights)
    weight_sum = sum(weights.values())
    raw = {k: total * weights[k] / weight_sum for k in keys}
    alloc = {k: max(minimum, int(raw[k])) for k in keys}
    remaining = total - sum(alloc.values())
    order = sorted(keys, key=lambda k: (-(raw[k] - int(raw[k])), keys.index(k)))
    i = 0
    while remaining > 0:
        alloc[order[i % len(order)]] += 1
        remaining -= 1
        i += 1
    while remaining < 0:  # minimums overshot: take back from the largest allocations
        k = max(keys, key=lambda key: (alloc[key], -keys.index(key)))
        alloc[k] -= 1
        remaining += 1
    return alloc


# ---------------------------------------------------------------------------------------------------
# UK civil time (Summer Time Order 2002: BST from 01:00 UTC on the last Sunday in March to 01:00 UTC on
# the last Sunday in October). Implemented explicitly so output never depends on the host tz database.
# ---------------------------------------------------------------------------------------------------

GMT = timezone(timedelta(0), "GMT")
BST = timezone(timedelta(hours=1), "BST")


def _last_sunday(year: int, month: int) -> date:
    first_next = date(year + (month == 12), month % 12 + 1, 1)
    day = first_next - timedelta(days=1)
    return day - timedelta(days=(day.weekday() - 6) % 7)


def _is_bst(instant_utc: datetime) -> bool:
    year = instant_utc.year
    start = datetime.combine(_last_sunday(year, 3), time(1, 0), UTC)
    end = datetime.combine(_last_sunday(year, 10), time(1, 0), UTC)
    return start <= instant_utc < end


def to_london(instant: datetime) -> datetime:
    """Convert an aware instant to Europe/London wall-clock time with the correct fixed offset."""
    if instant.tzinfo is None:
        raise ValueError("naive datetime")
    utc = instant.astimezone(UTC)
    return utc.astimezone(BST if _is_bst(utc) else GMT)


def london(day: date, wall: time) -> datetime:
    """Aware datetime for a Europe/London wall-clock time.

    Non-existent times (spring-forward gap) move forward one hour; ambiguous times (autumn fold) resolve to
    the first occurrence (BST), mirroring ``zoneinfo`` with ``fold=0``.
    """
    naive = datetime.combine(day, wall)
    as_bst = (naive - timedelta(hours=1)).replace(tzinfo=UTC)
    if _is_bst(as_bst):
        return as_bst.astimezone(BST)
    as_gmt = naive.replace(tzinfo=UTC)
    if not _is_bst(as_gmt):
        return as_gmt.astimezone(GMT)
    return as_gmt.astimezone(BST)  # inside the gap


def iso(instant: datetime) -> str:
    """ISO 8601 with seconds and numeric offset, e.g. ``2025-04-01T09:31:07+01:00``."""
    return instant.isoformat(timespec="seconds")


_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_MONTHS_LONG = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
                "October", "November", "December")


def rfc5322_date(instant: datetime, *, zone_comment: bool = False) -> str:
    """RFC 5322 section 3.3 date-time (locale-independent), e.g. ``Tue, 01 Apr 2025 09:31:07 +0100``."""
    offset = instant.utcoffset() or timedelta(0)
    minutes = int(offset.total_seconds() // 60)
    sign = "+" if minutes >= 0 else "-"
    minutes = abs(minutes)
    text = (f"{_DAYS[instant.weekday()]}, {instant.day:02d} {_MONTHS[instant.month - 1]} {instant.year} "
            f"{instant.hour:02d}:{instant.minute:02d}:{instant.second:02d} {sign}{minutes // 60:02d}{minutes % 60:02d}")
    if zone_comment and instant.tzname() in ("GMT", "BST"):
        text += f" ({instant.tzname()})"
    return text


def pdf_date(instant: datetime) -> str:
    """PDF date string (ISO 32000-1 section 7.9.4), e.g. ``D:20250401093107+01'00'``."""
    offset = instant.utcoffset() or timedelta(0)
    minutes = int(offset.total_seconds() // 60)
    sign = "+" if minutes >= 0 else "-"
    minutes = abs(minutes)
    return f"D:{instant:%Y%m%d%H%M%S}{sign}{minutes // 60:02d}'{minutes % 60:02d}'"


# England & Wales bank holidays (GOV.UK) for the history and corpus window.
BANK_HOLIDAYS: frozenset[date] = frozenset(
    date.fromisoformat(d)
    for d in (
        "2024-01-01", "2024-03-29", "2024-04-01", "2024-05-06", "2024-05-27", "2024-08-26", "2024-12-25",
        "2024-12-26", "2025-01-01", "2025-04-18", "2025-04-21", "2025-05-05", "2025-05-26", "2025-08-25",
        "2025-12-25", "2025-12-26", "2026-01-01", "2026-04-03", "2026-04-06", "2026-05-04", "2026-05-25",
        "2026-08-31", "2026-12-25", "2026-12-28",
    )
)


def is_working_day(day: date) -> bool:
    return day.weekday() < 5 and day not in BANK_HOLIDAYS


def next_working_day(day: date) -> date:
    while not is_working_day(day):
        day += timedelta(days=1)
    return day


def previous_working_day(day: date) -> date:
    while not is_working_day(day):
        day -= timedelta(days=1)
    return day


def add_working_days(day: date, count: int) -> date:
    step = 1 if count >= 0 else -1
    remaining = abs(count)
    while remaining:
        day += timedelta(days=step)
        if is_working_day(day):
            remaining -= 1
    return day


def daterange(start: date, end: date) -> Iterable[date]:
    """Inclusive date range."""
    day = start
    while day <= end:
        yield day
        day += timedelta(days=1)


# ---------------------------------------------------------------------------------------------------
# Money and date presentation (the variants listed in FIXTURES.md "Invoice document conventions")
# ---------------------------------------------------------------------------------------------------

AMOUNT_STYLES = ("pound", "gbp", "plain")
DATE_STYLES = ("dmy_slash", "long", "dmy_mon", "iso")
SORT_CODE_STYLES = ("hyphen", "space", "compact")


def round_half_up(value: Decimal) -> int:
    return int(value.quantize(Decimal(1), rounding=ROUND_HALF_UP))


def format_money(pence: int, style: str) -> str:
    """``£1,312.50`` (pound), ``GBP 1312.50`` (gbp) or ``1,312.50`` (plain)."""
    sign = "-" if pence < 0 else ""
    pounds, rem = divmod(abs(pence), 100)
    if style == "pound":
        return f"{sign}£{pounds:,}.{rem:02d}"
    if style == "gbp":
        return f"{sign}GBP {pounds}.{rem:02d}"
    if style == "plain":
        return f"{sign}{pounds:,}.{rem:02d}"
    raise ValueError(f"unknown amount style {style!r}")


def money_variants(pence: int) -> tuple[str, ...]:
    """Every textual rendering a template may use for ``pence`` (used by the validator)."""
    pounds, rem = divmod(pence, 100)
    return (f"£{pounds:,}.{rem:02d}", f"GBP {pounds}.{rem:02d}", f"{pounds:,}.{rem:02d}", f"{pounds}.{rem:02d}")


def format_date(day: date, style: str) -> str:
    """``01/04/2025`` (dmy_slash), ``1 April 2025`` (long), ``01-Apr-2025`` (dmy_mon), ``2025-04-01`` (iso)."""
    if style == "dmy_slash":
        return f"{day.day:02d}/{day.month:02d}/{day.year}"
    if style == "long":
        return f"{day.day} {_MONTHS_LONG[day.month - 1]} {day.year}"
    if style == "dmy_mon":
        return f"{day.day:02d}-{_MONTHS[day.month - 1]}-{day.year}"
    if style == "iso":
        return day.isoformat()
    raise ValueError(f"unknown date style {style!r}")


def date_variants(day: date) -> tuple[str, ...]:
    return tuple(format_date(day, style) for style in DATE_STYLES)


def format_sort_code(sort_code: str, style: str) -> str:
    if style == "hyphen":
        return f"{sort_code[0:2]}-{sort_code[2:4]}-{sort_code[4:6]}"
    if style == "space":
        return f"{sort_code[0:2]} {sort_code[2:4]} {sort_code[4:6]}"
    if style == "compact":
        return sort_code
    raise ValueError(f"unknown sort code style {style!r}")


def format_vat(vat: str, spaced: bool) -> str:
    """``GB980780684`` or HMRC's spaced presentation ``GB 980 7806 84``."""
    if not spaced or len(vat) != 11:
        return vat
    return f"{vat[:2]} {vat[2:5]} {vat[5:9]} {vat[9:]}"


def group4(text: str) -> str:
    return " ".join(text[i : i + 4] for i in range(0, len(text), 4))


# ---------------------------------------------------------------------------------------------------
# Serialisation and hashing
# ---------------------------------------------------------------------------------------------------


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump_json(obj: Any) -> str:
    """Pretty JSON with insertion-ordered keys, UTF-8 (no ASCII escaping) and a trailing newline."""
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def jsonl_line(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False) + "\n"


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def write_text(path: Path, text: str) -> None:
    write_bytes(path, text.encode("utf-8"))
