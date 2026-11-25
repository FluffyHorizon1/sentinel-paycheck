"""Pure helpers that turn a supplier's ledger history into behavioural statistics.

Everything here is deterministic and order-independent: :attr:`SupplierHistory.prior_invoices` is
documented as "most recent first", but no helper relies on that ordering (every statistic sorts or
aggregates), so a repository that returns rows in a different order cannot silently change a feature.
Property tests in ``tests/features/test_properties.py`` assert this permutation invariance.

Robust location and scale
-------------------------
Invoice amounts are heavy-tailed and contaminated by the very events we want to detect, so the amount
baseline uses the median and the median absolute deviation (MAD) rather than the mean and standard
deviation. ``1.4826 * MAD`` is a consistent estimator of the standard deviation under normality
(``1.4826 ~= 1 / Phi^-1(3/4)``) with a 50 % breakdown point (Rousseeuw & Croux, 1993, JASA 88(424);
Leys et al., 2013, J. Exp. Soc. Psychol. 49(4) recommend MAD-based outlier rules over SD-based ones;
Iglewicz & Hoaglin, 1993, "How to Detect and Handle Outliers" define the equivalent modified z-score).

A supplier that always bills the same amount has ``MAD = 0``; dividing by it would turn a one-penny
difference into an infinite z-score. The scale is therefore floored at ``max(5 % of |median|, GBP 1)``.
The floor applies whenever it exceeds ``1.4826 * MAD`` (not only at exactly zero), because a MAD of a
few pence is just as degenerate as a MAD of zero.
"""

from __future__ import annotations

import math
import re
import statistics
import unicodedata
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import pairwise

from paycheck.contracts import PriorInvoice

#: Minimum number of prior invoices before any history-relative statistic is computed.
MIN_PRIORS = 3
#: ``1 / Phi^-1(0.75)``: makes ``MAD`` a consistent estimator of sigma for Gaussian data.
MAD_CONSISTENCY = 1.4826
#: Relative and absolute floors (fraction of |median|, pence) for the robust scale.
MAD_FLOOR_FRACTION = 0.05
MAD_FLOOR_PENCE = 100.0
#: Robust z-scores are clipped to this magnitude (tree models only need the ordering beyond it).
AMOUNT_Z_CLIP = 10.0
#: Same-amount duplicate window: ``min(7 days, 0.5 x median billing interval)`` with >= 3 priors, else 3 days.
DUPLICATE_WINDOW_MAX = timedelta(days=7)
DUPLICATE_INTERVAL_FRACTION = 0.5
DUPLICATE_WINDOW_SHORT_HISTORY = timedelta(days=3)
#: Invoice-number jump rule: a forward jump larger than ``max(JUMP_FLOOR, JUMP_MULTIPLIER * median step)``.
JUMP_FLOOR = 100
JUMP_MULTIPLIER = 20
#: Upper bound on any day count (100 years); keeps every log-transformed feature bounded.
MAX_DAYS = 36500.0
#: Invoice numbers are stored as at most 64 characters (``invoice.invoice_number``), so parse no more.
MAX_INVOICE_NUMBER_CHARS = 64

_SECONDS_PER_DAY = 86400.0
_WHITESPACE = re.compile(r"\s+")
_DIGIT_RUN = re.compile(r"[0-9]+")
_BRACKETED = re.compile(r"\([^()]*\)|\[[^\[\]]*\]")
_URL = re.compile(r"(?:https?://|www\.)\S+")
_NON_WORD = re.compile(r"\W+")
# Tokens that describe a release or a legal entity rather than the producing software family.
_PRODUCER_STOPWORDS = frozenset(
    {
        "v",
        "ver",
        "version",
        "build",
        "release",
        "rev",
        "revision",
        "update",
        "edition",
        "bit",
        "for",
        "the",
        "and",
        "by",
        "copyright",
        "all",
        "rights",
        "reserved",
        "inc",
        "ltd",
        "llc",
        "gmbh",
        "co",
        "corp",
        "corporation",
        "nv",
        "bv",
        "ag",
        "plc",
        "sa",
        "limited",
    }
)


# ---------------------------------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------------------------------


def as_utc(moment: datetime) -> datetime:
    """Return ``moment`` as an aware UTC datetime; a naive value is interpreted as UTC.

    Ledger timestamps come from ``timestamptz`` columns and are always aware. PDF metadata dates may
    legitimately lack a UTC offset (ISO 32000-1 s7.9.4 leaves the relationship to UT "unknown"); UTC
    is the documented interpretation, and every rule that uses such dates has a tolerance of a day.
    """
    if moment.tzinfo is None or moment.utcoffset() is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def days_between(later: datetime, earlier: datetime) -> float:
    """Signed difference ``later - earlier`` in (fractional) days, both read via :func:`as_utc`."""
    return (as_utc(later) - as_utc(earlier)).total_seconds() / _SECONDS_PER_DAY


def clamp(value: float, low: float, high: float) -> float:
    return low if value < low else high if value > high else value


# ---------------------------------------------------------------------------------------------------
# Amount statistics
# ---------------------------------------------------------------------------------------------------


def robust_scale(amounts: Sequence[int]) -> tuple[float, float]:
    """Return ``(median, scale)`` with ``scale = max(1.4826 * MAD, 5 % of |median|, 100 pence)``."""
    median = float(statistics.median(amounts))
    mad = float(statistics.median(abs(a - median) for a in amounts))
    scale = max(MAD_CONSISTENCY * mad, MAD_FLOOR_FRACTION * abs(median), MAD_FLOOR_PENCE)
    return median, scale


def amount_robust_z(amount_pence: int | None, prior_amounts: Sequence[int]) -> float:
    """``(amount - median) / scale`` over prior amounts, clipped to +/-10; 0 with < 3 priors or no amount."""
    if amount_pence is None or len(prior_amounts) < MIN_PRIORS:
        return 0.0
    median, scale = robust_scale(prior_amounts)
    return clamp((amount_pence - median) / scale, -AMOUNT_Z_CLIP, AMOUNT_Z_CLIP)


# ---------------------------------------------------------------------------------------------------
# Billing cadence
# ---------------------------------------------------------------------------------------------------


def median_interval_days(prior_times: Sequence[datetime]) -> float | None:
    """Median gap in days between consecutive prior submissions (after sorting); ``None`` with < 3 priors.

    Sorting makes the statistic independent of the order in which the repository returns rows. Gaps are
    clamped to ``[0, 36500]``.
    """
    if len(prior_times) < MIN_PRIORS:
        return None
    times = sorted(as_utc(t) for t in prior_times)
    return float(statistics.median(clamp(days_between(b, a), 0.0, MAX_DAYS) for a, b in pairwise(times)))


def interval_ratio_log(submitted_at: datetime, prior_times: Sequence[datetime]) -> float:
    """``log((days since last prior + 1) / (median inter-invoice interval + 1))``; 0 with < 3 priors.

    Day counts are clamped to ``[0, 36500]`` (a prior "after" the current submission can only be a data
    error and counts as 0).
    """
    median_interval = median_interval_days(prior_times)
    if median_interval is None:
        return 0.0
    latest = max(as_utc(t) for t in prior_times)
    since_last = clamp(days_between(submitted_at, latest), 0.0, MAX_DAYS)
    return math.log((since_last + 1.0) / (median_interval + 1.0))


# ---------------------------------------------------------------------------------------------------
# Invoice numbers
# ---------------------------------------------------------------------------------------------------


def _strip_format_chars(text: str) -> str:
    # Unicode "Cf" characters (zero-width space/joiner, bidi controls) are invisible to an operator and
    # are a classic way to make two identifiers look equal while comparing unequal.
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def canonical_invoice_number(raw: str | None) -> str:
    """Case- and whitespace-insensitive form of an invoice number ('' when absent).

    NFKC folds compatibility characters (full-width digits, ligatures) onto their canonical forms,
    format characters are removed, all Unicode whitespace is removed and the result is case-folded.
    """
    if raw is None:
        return ""
    text = _strip_format_chars(unicodedata.normalize("NFKC", raw[: 4 * MAX_INVOICE_NUMBER_CHARS]))
    return _WHITESPACE.sub("", text).casefold()[:MAX_INVOICE_NUMBER_CHARS]


@dataclass(frozen=True, slots=True)
class InvoiceNumberShape:
    """Numbering pattern of an invoice number.

    ``skeleton`` is the canonical number with every maximal ASCII digit run replaced by ``#`` (the
    generalised *prefix*: ``ACM-1043`` -> ``acm-#``, ``INV/2025/0042`` -> ``inv/#/#``, ``000123`` -> ``#``).
    ``key`` holds the integer value of each digit run, left to right; keys of the same skeleton compare
    lexicographically, so ``INV-2026-0001`` correctly follows ``INV-2025-0042`` (year rollover) and
    leading zeros (``ACM-0042`` vs ``ACM-42``) never matter. Non-ASCII digits are deliberately *not*
    digits: an Arabic-Indic or other look-alike digit changes the skeleton and is flagged.
    """

    skeleton: str
    key: tuple[int, ...]


def invoice_number_shape(raw: str | None) -> InvoiceNumberShape | None:
    canonical = canonical_invoice_number(raw)
    if not canonical:
        return None
    return InvoiceNumberShape(
        skeleton=_DIGIT_RUN.sub("#", canonical),
        key=tuple(int(run) for run in _DIGIT_RUN.findall(canonical)),
    )


def _median_last_step(keys: Sequence[tuple[int, ...]]) -> float:
    """Median positive increment of the final digit run between consecutive sorted keys of one series."""
    steps = [b[-1] - a[-1] for a, b in pairwise(keys) if a[:-1] == b[:-1] and b[-1] > a[-1]]
    return float(statistics.median(steps)) if steps else 1.0


def invoice_number_anomaly(current: str | None, prior_numbers: Iterable[str | None]) -> bool:
    """True if the number breaks the supplier's numbering pattern or sequence (needs >= 3 numbered priors).

    Rules, evaluated against prior invoices that carry a number:

    1. *Pattern change*: the skeleton is not (one of) the most frequent prior skeleton(s).
    2. *Regression*: the key is <= the largest prior key of the same skeleton (repeats included).
    3. *Jump*: with all leading digit runs unchanged, the final run advances by more than
       ``max(100, 20 x median step)`` beyond the largest prior key.

    A forward change in a leading run (e.g. a new year) restarts the series and is not a jump. An
    invoice without a number scores 0 here: missing fields are an extraction-quality signal
    (``extraction_min_conf``) rather than a sequencing one.
    """
    shape = invoice_number_shape(current)
    priors = [s for s in (invoice_number_shape(p) for p in prior_numbers) if s is not None]
    if shape is None or len(priors) < MIN_PRIORS:
        return False
    counts = Counter(p.skeleton for p in priors)
    top = max(counts.values())
    if counts.get(shape.skeleton, 0) != top:
        return True
    if not shape.key:
        return False
    series = sorted(p.key for p in priors if p.skeleton == shape.skeleton)
    latest = series[-1]
    if shape.key <= latest:
        return True
    if shape.key[:-1] == latest[:-1]:
        limit = max(float(JUMP_FLOOR), JUMP_MULTIPLIER * _median_last_step(series))
        if shape.key[-1] - latest[-1] > limit:
            return True
    return False


def duplicate_suspect(
    invoice_number: str | None,
    amount_pence: int | None,
    submitted_at: datetime,
    priors: Sequence[PriorInvoice],
) -> bool:
    """Same invoice number (case/space-insensitive) as a prior, or the same amount recurring too soon.

    "Too soon" is :func:`duplicate_window`: ``min(7 days, 0.5 x median billing interval)`` once the
    supplier has >= 3 priors, otherwise 3 days. Scaling by the supplier's own cadence keeps a weekly
    fixed-fee supplier (same amount every 7 days, window 3.5 days) from being flagged every week, while a
    resubmission days after the original still is. The window is measured on submission timestamps
    (recorded by PayCheck, not printed by the sender) and is inclusive:
    ``0 <= submitted_at - prior.submitted_at <= window``.
    """
    canonical = canonical_invoice_number(invoice_number)
    if canonical and any(canonical_invoice_number(p.invoice_number) == canonical for p in priors):
        return True
    if amount_pence is None:
        return False
    window = duplicate_window([p.submitted_at for p in priors])
    now = as_utc(submitted_at)
    return any(
        prior.amount_pence == amount_pence and timedelta(0) <= now - as_utc(prior.submitted_at) <= window for prior in priors
    )


def duplicate_window(prior_times: Sequence[datetime]) -> timedelta:
    """``min(7 days, 0.5 x median interval)`` with >= 3 priors (0 for same-day batch billers), else 3 days."""
    median_interval = median_interval_days(prior_times)
    if median_interval is None:
        return DUPLICATE_WINDOW_SHORT_HISTORY
    return min(DUPLICATE_WINDOW_MAX, timedelta(days=DUPLICATE_INTERVAL_FRACTION * median_interval))


# ---------------------------------------------------------------------------------------------------
# PDF producer strings
# ---------------------------------------------------------------------------------------------------


def normalise_producer(raw: str | None) -> str | None:
    """Reduce a PDF ``/Producer`` string to its software family, or ``None`` if blank.

    Steps: drop the (R)/(C)/TM signs; NFKC + case-fold; drop format characters, bracketed segments
    (``(Build 22F66)``, ``(Windows)``, ``(AGPL-version)``) and URLs; split on non-word characters;
    drop every token containing a digit (versions, years, build ids such as ``m116``) and release or
    legal-entity words; de-duplicate and sort the remaining tokens. Examples::

        "LibreOffice 7.5" / "LibreOffice 7.6.2.1"                  -> "libreoffice"
        "Microsoft\u00ae Word for Microsoft 365" / "... Word 2019"  -> "microsoft word"
        "macOS Version 13.4 (Build 22F66) Quartz PDFContext"       -> "macos pdfcontext quartz"

    If nothing survives (e.g. a bare ``"1.0"``), the case-folded original is returned so that the value
    still compares meaningfully.
    """
    if raw is None:
        return None
    text = raw[:512]
    for symbol in ("\u00ae", "\u00a9", "\u2122"):  # before NFKC, which would turn the TM sign into "TM"
        text = text.replace(symbol, " ")
    text = _strip_format_chars(unicodedata.normalize("NFKC", text)).casefold().strip()
    if not text:
        return None
    reduced = _URL.sub(" ", _BRACKETED.sub(" ", text))
    tokens = {
        token
        for token in _NON_WORD.split(reduced)
        if token and not any(ch.isdigit() for ch in token) and token not in _PRODUCER_STOPWORDS
    }
    if not tokens:
        return _WHITESPACE.sub(" ", text)
    return " ".join(sorted(tokens))


def producer_changed(producer: str | None, known_producers: Iterable[str]) -> bool:
    """True if a producer is present, the supplier has known producers, and its family is not among them."""
    family = normalise_producer(producer)
    if family is None:
        return False
    known = {k for k in (normalise_producer(p) for p in known_producers) if k is not None}
    return bool(known) and family not in known
