"""Label-driven invoice field extraction over positioned words.

Pipeline (pure functions of the words; no I/O, so the whole extractor is unit-testable without a sandbox):

1. :func:`~paycheck.document.layout.build_lines` clusters words into lines.
2. Every line is matched against the label vocabulary (:data:`LABELS`: the ``docs/specs/FIXTURES.md`` table plus
   common synonyms) and against *blockers* - phrases such as "Sub Total" or "VAT @ 20%" that contain a label word
   but must never yield that field. Overlapping matches are resolved longest-first, so "Due Date" beats "Date"
   and "Sub Total" beats "Total".
3. For each label the value is read **to the right on the same line** (up to the next label; the first
   column gap after the label is skipped so tabular "label .... value" layouts work) or, failing that,
   **directly below** (first line whose words overlap the label horizontally).
4. Each candidate text is parsed and validated by the field's parser (:mod:`paycheck.document.values`).
5. A low-confidence unanchored scan adds unlabelled IBANs and ``nn-nn-nn`` sort codes.
6. Candidates are scored, the best per field is selected and an ambiguity penalty is applied when distinct
   values compete.

Confidence model
----------------
``confidence = label_strength x position x validation x word_confidence x ambiguity`` (each in 0..1):

* **label_strength** - prior that the phrase introduces this field: 1.0 for specific labels ("Sort Code",
  "Invoice Number"), ~0.8-0.95 for abbreviations ("A/C No", "Tel"), 0.6 for generic ones ("Date", "TOTAL"),
  0.4-0.5 for unlabelled fallback scans; 0.35 for the supplier-name heuristic.
* **position** - 1.0 for value-to-the-right, 0.9 for value-below.
* **validation** - 1.0 when a check passes (IBAN MOD 97-10, HMRC VAT check digits, calendar date, exact
  pence amount, sort-code/account structure), 0.9 when no check exists (references, names); for a failed check
  0.85 on a text layer (the text is exact, so the *printed* value is invalid - itself a fraud signal) but 0.45
  after OCR (a failed check most likely means a misread). OCR confusion repairs multiply by 0.9.
* **word_confidence** - geometric mean of the tesseract confidences of the words forming the value (1.0 for
  a text layer). The geometric mean is the length-normalised joint probability of independent per-word reads:
  unlike the product it does not penalise a six-group IBAN against a one-token sort code, and unlike the
  arithmetic mean a single near-zero word drags the value down.
* **ambiguity** - ``1 - 0.5 * s2/s1`` where ``s1`` is the best candidate's score and ``s2`` the best score of a
  candidate with a *different* normalised value. Two equally plausible, disagreeing readings halve the
  confidence; a weak dissenting reading costs little.

The product treats the factors as independent evidence (a naive-Bayes style approximation). It is a ranking
and triage signal, not a calibrated probability; ``docs/handoff/document.md`` reports its empirical accuracy
per confidence band. Post-selection corroboration (:func:`apply_corroboration`) halves the residual uncertainty
``1 - c`` of a sort code / account number that agree with a checksum-valid IBAN (MOD 97-10 detects all single
substitutions and adjacent transpositions, so agreement is strong independent evidence).
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Final, Literal

from paycheck.banking import BankDetails
from paycheck.contracts import BANK_FIELDS, ExtractedField, FieldName
from paycheck.document import values as vp
from paycheck.document.layout import Line, PageText, Source, build_lines, normalised_bbox
from paycheck.document.limits import MAX_PHONE_NUMBERS

F = FieldName
Box = tuple[float, float, float, float]
Parser = Callable[..., vp.Parsed | None]
Mask = dict[tuple[int, int], list[tuple[int, int]]]  # (page, line index) -> masked character spans

PARSERS: Final[dict[FieldName, Parser]] = {
    F.INVOICE_NUMBER: vp.parse_invoice_number,
    F.INVOICE_DATE: vp.parse_date,
    F.DUE_DATE: vp.parse_date,
    F.TOTAL_AMOUNT: vp.parse_amount,
    F.VAT_NUMBER: vp.parse_vat_number,
    F.SORT_CODE: vp.parse_sort_code,
    F.ACCOUNT_NUMBER: vp.parse_account_number,
    F.IBAN: vp.parse_iban,
    F.ACCOUNT_NAME: vp.parse_name,
    F.PHONE: vp.parse_phone,
    F.COMPANY_NUMBER: vp.parse_company_number,
}

MAX_RUNS: Final = 3  # a value may span up to three column runs (e.g. OCR'd "60  16  13")
POSITION_RIGHT: Final = 1.0
POSITION_BELOW: Final = 0.9
STRENGTH_SCAN_IBAN: Final = 0.5
STRENGTH_SCAN_SORT_CODE: Final = 0.4
STRENGTH_SUPPLIER_NAME: Final = 0.35
AMBIGUITY_WEIGHT: Final = 0.5


@dataclass(frozen=True, slots=True)
class LabelSpec:
    field: FieldName | None  # None marks a blocker: a phrase that must not yield any field
    pattern: re.Pattern[str]
    strength: float


def _label(name: FieldName | None, regex: str, strength: float = 1.0) -> LabelSpec:
    # Word boundary before the label; after it, forbid "alnum followed by alnum" (so "Tel" never matches inside
    # "Telford", while "Invoice #123" still matches "Invoice #"). Trailing ':' '#' '-' '=' belong to the label.
    wrapped = rf"(?<![A-Za-z0-9])(?:{regex})(?!(?<=[A-Za-z0-9])[A-Za-z0-9])[ ]*[:#\-=]?"
    return LabelSpec(name, re.compile(wrapped, re.IGNORECASE | re.ASCII), strength)


LABELS: Final[tuple[LabelSpec, ...]] = (
    # invoice number
    _label(F.INVOICE_NUMBER, r"invoice\s*(?:number|no\.?|num\.?|#)"),
    _label(F.INVOICE_NUMBER, r"inv\.?\s*(?:no\.?|number|#)", 0.9),
    _label(F.INVOICE_NUMBER, r"invoice\s*ref(?:erence)?\.?", 0.85),
    _label(F.INVOICE_NUMBER, r"our\s*ref(?:erence)?\.?", 0.8),
    # dates
    _label(F.INVOICE_DATE, r"invoice\s*date"),
    _label(F.INVOICE_DATE, r"date\s*of\s*issue"),
    _label(F.INVOICE_DATE, r"tax\s*point(?:\s*date)?", 0.95),
    _label(F.INVOICE_DATE, r"issue\s*date|date\s*issued", 0.9),
    _label(F.INVOICE_DATE, r"date", 0.6),
    _label(F.DUE_DATE, r"due\s*date|date\s*due"),
    _label(F.DUE_DATE, r"payment\s*due(?:\s*date)?", 0.9),
    _label(F.DUE_DATE, r"pay(?:able)?\s*by", 0.9),
    # amounts
    _label(F.TOTAL_AMOUNT, r"total\s*due|amount\s*due|balance\s*due|invoice\s*total"),
    _label(F.TOTAL_AMOUNT, r"total\s*payable|amount\s*payable|grand\s*total|balance\s*to\s*pay"),
    _label(F.TOTAL_AMOUNT, r"total\s*\(\s*(?:gbp|\u00a3)\s*\)|total\s*gbp", 0.95),
    _label(F.TOTAL_AMOUNT, r"total\s*inc(?:l|luding)?\.?\s*vat", 0.95),
    _label(F.TOTAL_AMOUNT, r"total", 0.6),
    # tax and company identifiers
    _label(F.VAT_NUMBER, r"vat\s*reg[a-z]*\.?\s*(?:no\.?|number|#)"),  # reg/regn/registration (and OCR truncations)
    _label(F.VAT_NUMBER, r"vat\s*(?:no\.?|number|#)", 0.95),
    _label(F.VAT_NUMBER, r"vat\s*reg[a-z]*\.?|vat\s*id", 0.85),
    _label(F.COMPANY_NUMBER, r"company\s*(?:reg[a-z]*\.?\s*)?(?:number|no\.?|#)"),
    _label(F.COMPANY_NUMBER, r"registered\s*in\s*england(?:\s*(?:and|&)\s*wales)?(?:\s*(?:no\.?|number))?", 0.95),
    _label(F.COMPANY_NUMBER, r"registered\s*(?:company\s*)?(?:number|no\.?)", 0.85),
    # bank details
    _label(F.SORT_CODE, r"(?:bank\s*)?sort[\s\-]*code"),
    _label(F.ACCOUNT_NUMBER, r"(?:bank\s*)?account\s*(?:number|no\.?|#)"),
    _label(F.ACCOUNT_NUMBER, r"acc(?:oun)?t?\.?\s*(?:no\.?|number|#)|a\s?[/|Il1]\s?c\s*(?:n[o0]\.?|number)", 0.9),
    _label(F.IBAN, r"iban(?:\s*(?:no\.?|number))?"),
    _label(F.ACCOUNT_NAME, r"(?:bank\s*)?account\s*name|name\s*of\s*account|account\s*holder(?:\s*name)?"),
    _label(F.ACCOUNT_NAME, r"payee(?:\s*name)?", 0.85),
    _label(F.ACCOUNT_NAME, r"beneficiary(?:\s*name)?(?!\s*(?:bank|address|iban|account|sort))", 0.8),
    # contact
    _label(F.PHONE, r"telephone"),
    _label(F.PHONE, r"tel\.?|phone", 0.95),
    _label(F.PHONE, r"call\s*us(?:\s*on)?", 0.9),
    _label(F.PHONE, r"mobile|mob\.", 0.8),
    _label(F.EMAIL, r"e-?mail(?:\s*address)?", 0.9),
    # blockers: contain label words but introduce something else
    _label(None, r"sub[\s\-]*total|net\s*total|total\s*net|net\s*amount"),
    _label(None, r"total\s*vat|vat\s*total|vat\s*amount|total\s*(?:ex|excl|excluding)\.?\s*vat|total\s*before\s*vat"),
    _label(None, r"vat\s*@?\s*\d{1,2}(?:\.\d)?\s*%|vat\s*\(\s*\d{1,2}(?:\.\d)?\s*%\s*\)|vat\s*rate"),
    _label(None, r"amount\s*paid|total\s*paid|paid\s*to\s*date|payments?\s*received"),
    _label(None, r"(?:customer|client|purchase\s*order|po|order|your|account)\s*(?:ref(?:erence)?|no\.?|number|#)"),
    _label(None, r"fax|bic|swift(?:\s*code)?|payment\s*terms|terms"),
    _label(None, r"beneficiary\s*bank|bank\s*(?:name|address)"),
)


@dataclass(frozen=True, slots=True)
class LabelHit:
    spec: LabelSpec
    start: int
    end: int  # includes trailing label punctuation

    @property
    def length(self) -> int:
        return self.end - self.start


def label_hits(text: str) -> list[LabelHit]:
    """All non-overlapping label matches in a line, longest (then strongest) first, returned in text order."""
    found = [
        LabelHit(spec, m.start(), m.end())
        for spec in LABELS
        for m in spec.pattern.finditer(text)
        if m.end() > m.start()
    ]
    found.sort(key=lambda h: (-len(text[h.start : h.end].rstrip(" :#-=")), -h.spec.strength, h.start))
    chosen: list[LabelHit] = []
    for hit in found:
        if all(hit.end <= c.start or hit.start >= c.end for c in chosen):
            chosen.append(hit)
    chosen.sort(key=lambda h: h.start)
    return chosen


# ---------------------------------------------------------------------------------------------------------------
# Candidates
# ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Candidate:
    field: FieldName
    value: str
    raw: str
    validation: vp.Validation
    detail: str | None
    repaired: bool
    currency: str | None
    page: int
    box: Box  # page units, top-left origin
    page_width: float
    page_height: float
    source: Source
    label_strength: float
    position: float
    word_confidence: float
    origin: str  # right | below | scan | heuristic | visual
    order: tuple[int, float, float]  # reading-order key (page, top, x0)
    skew: float = 0.0  # deskew angle of the page the box was found on (normalised_bbox rotates it back)
    label_box: Box | None = None  # box of the label that introduced the value (bank-block detection)

    @property
    def validation_factor(self) -> float:
        if self.validation == "valid":
            factor = 1.0
        elif self.validation == "unchecked":
            factor = 0.9
        else:
            factor = 0.85 if self.source == "text-layer" else 0.45
        return factor * (0.9 if self.repaired else 1.0)

    @property
    def score(self) -> float:
        return self.label_strength * self.position * self.validation_factor * self.word_confidence

    def key(self) -> str:
        """Identity used for the ambiguity penalty (names compare case- and space-insensitively)."""
        if self.field in (F.ACCOUNT_NAME, F.SUPPLIER_NAME):
            return " ".join(self.value.casefold().split())
        return self.value


def _geometric_mean(values: Iterable[float]) -> float:
    vals = [min(1.0, max(1e-4, v)) for v in values]
    if not vals:
        return 0.0
    return math.exp(sum(math.log(v) for v in vals) / len(vals))


def _make_candidate(
    line: Line,
    name: FieldName,
    parsed: vp.Parsed,
    base: int,
    strength: float,
    position: float,
    origin: str,
    label_box: Box | None = None,
) -> Candidate | None:
    start, end = base + parsed.start, base + parsed.end
    return _candidate_from_words(
        line, line.word_indices(start, end), name, parsed, line.text[start:end], strength, position, origin, label_box
    )


def _candidate_from_words(
    line: Line,
    indices: Sequence[int],
    name: FieldName,
    parsed: vp.Parsed,
    raw: str,
    strength: float,
    position: float,
    origin: str,
    label_box: Box | None = None,
) -> Candidate | None:
    if not indices:
        return None
    words = [line.words[i] for i in indices]
    box = line.bbox(indices)
    return Candidate(
        field=name,
        value=parsed.value,
        raw=raw,
        validation=parsed.validation,
        detail=parsed.detail,
        repaired=parsed.repaired,
        currency=parsed.currency,
        page=line.page,
        box=box,
        page_width=line.page_width,
        page_height=line.page_height,
        source=line.source,
        label_strength=strength,
        position=position,
        word_confidence=1.0 if line.source == "text-layer" else _geometric_mean(w.conf for w in words),
        origin=origin,
        order=(line.page, box[1], box[0]),
        skew=line.skew,
        label_box=label_box,
    )


def hit_box(line: Line, hit: LabelHit) -> Box | None:
    """Box of the words a label occupies on its line (``None`` if it covers no word)."""
    indices = line.word_indices(hit.start, hit.end)
    return line.bbox(indices) if indices else None


def _runs(line: Line, indices: list[int]) -> list[list[int]]:
    runs: list[list[int]] = []
    for i in indices:
        if runs and not line.big_gap_after(runs[-1][-1]):
            runs[-1].append(i)
        else:
            runs.append([i])
    return runs


def _right_texts(line: Line, hit: LabelHit, limit: int) -> list[tuple[str, int]]:
    """Candidate texts right of a label: its first column run, then the first two, then three runs."""
    indices = [i for i, (s, e) in enumerate(line.spans) if e > hit.end and s < limit]
    if not indices:
        return []
    runs = _runs(line, indices)
    start = max(hit.end, line.spans[runs[0][0]][0])
    texts: list[tuple[str, int]] = []
    for k in range(min(MAX_RUNS, len(runs))):
        end = min(limit, line.spans[runs[k][-1]][1])
        if end > start:
            texts.append((line.text[start:end], start))
    return texts


def _below_texts(lines: Sequence[Line], i: int, hit: LabelHit) -> list[tuple[Line, str, int]]:
    """Candidate texts in the first line below the label whose words overlap it horizontally."""
    line = lines[i]
    label_indices = line.word_indices(hit.start, hit.end)
    if not label_indices:
        return []
    x0, _, x1, bottom = line.bbox(label_indices)
    size = max(line.size, 1e-6)
    for j in range(i + 1, min(len(lines), i + 4)):
        below = lines[j]
        if below.page != line.page or below.top - bottom > 2.6 * size:
            break
        if below.top < bottom - 0.3 * size:
            continue
        overlapping = [k for k, w in enumerate(below.words) if w.x1 >= x0 - 0.5 * size and w.x0 <= x1 + 0.5 * size]
        if not overlapping:
            continue
        first = overlapping[0]
        run_indices = list(range(first, len(below.words)))
        runs = _runs(below, run_indices)
        start = below.spans[first][0]
        out: list[tuple[Line, str, int]] = []
        for k in range(min(MAX_RUNS, len(runs))):
            end = below.spans[runs[k][-1]][1]
            out.append((below, below.text[start:end], start))
        return out
    return []


def _parse(name: FieldName, text: str, source: Source) -> vp.Parsed | None:
    parser = PARSERS[name]
    parsed = parser(text, ocr=source == "ocr")
    if parsed is not None or source != "ocr":
        return parsed
    # OCR reads specks as one-character tokens between label and value ("Payment Due: 2 30/05/2025"):
    # retry once without a leading non-alphabetic token of at most two characters.
    stripped = text.lstrip()
    head, _, rest = stripped.partition(" ")
    if not rest or len(head) > 2 or head.isalpha():
        return None
    offset = len(text) - len(rest)
    retry = parser(rest, ocr=True)
    if retry is None:
        return None
    return vp.Parsed(retry.value, retry.start + offset, retry.end + offset, retry.validation, retry.detail, retry.repaired,
                     retry.currency)


def _overprints(line: Line, base: int, parsed: vp.Parsed) -> list[int]:
    """Words drawn on top of the value's words (>= 50 % horizontal overlap) that are not part of it.

    Genuine producers do not print different text on top of other text; an invoice editor that pastes new
    digits over old ones does (the old glyphs stay in the content stream under a white box or simply
    underneath). Each overprint becomes a competing candidate and is reported as ``overprinted-text``.
    """
    own = set(line.word_indices(base + parsed.start, base + parsed.end))
    if not own:
        return []
    x0 = min(line.words[i].x0 for i in own)
    x1 = max(line.words[i].x1 for i in own)
    hits: list[int] = []
    for k, word in enumerate(line.words):
        if k in own:
            continue
        overlap = min(x1, word.x1) - max(x0, word.x0)
        if overlap > 0.5 * min(x1 - x0, word.x1 - word.x0):
            hits.append(k)
    return hits


@dataclass(slots=True)
class CandidateSet:
    """All candidates per field, the lines they came from, and layout anomalies noticed on the way."""

    candidates: dict[FieldName, list[Candidate]]
    lines: list[list[Line]]
    overprinted: bool = False

    def __iter__(self):  # allows ``candidates, lines = find_candidates(...)``
        return iter((self.candidates, self.lines))


def find_candidates(pages: Sequence[PageText]) -> CandidateSet:
    """Every candidate value for every field, plus the lines (for downstream scans)."""
    candidates: dict[FieldName, list[Candidate]] = {}
    all_lines = [build_lines(page) for page in pages]
    result = CandidateSet(candidates, all_lines)

    def add(c: Candidate | None) -> None:
        if c is not None:
            candidates.setdefault(c.field, []).append(c)

    def add_with_overprints(
        src: Line, name: FieldName, parsed: vp.Parsed, base: int, strength: float, pos: float, origin: str,
        label: Box | None,
    ) -> None:
        add(_make_candidate(src, name, parsed, base, strength, pos, origin, label))
        if src.source != "text-layer":
            return  # OCR word boxes overlap as segmentation artefacts; overprinting is a text-layer notion
        over = _overprints(src, base, parsed)
        if over:
            result.overprinted = True
            text = " ".join(src.words[k].text for k in over)
            alt = _parse(name, text, src.source)
            if alt is not None:
                add(_candidate_from_words(src, over, name, alt, text[alt.start : alt.end], strength, pos, "overprint",
                                          label))

    for lines in all_lines:
        for i, line in enumerate(lines):
            hits = label_hits(line.text)
            for h, hit in enumerate(hits):
                name = hit.spec.field
                if name is None or name not in PARSERS:
                    continue
                limit = hits[h + 1].start if h + 1 < len(hits) else len(line.text)
                label = hit_box(line, hit)
                found = False
                for text, base in _right_texts(line, hit, limit):
                    parsed = _parse(name, text, line.source)
                    if parsed is not None:
                        add_with_overprints(line, name, parsed, base, hit.spec.strength, POSITION_RIGHT, "right", label)
                        found = True
                        break
                if found:
                    continue
                for below, text, base in _below_texts(lines, i, hit):
                    if label_hits(text) and label_hits(text)[0].start == 0:
                        break  # the cell below is itself a label
                    parsed = _parse(name, text, below.source)
                    if parsed is not None:
                        add_with_overprints(below, name, parsed, base, hit.spec.strength, POSITION_BELOW, "below", label)
                        break
            # unlabelled fallbacks
            for parsed in vp.scan_ibans(line.text, ocr=line.source == "ocr"):
                add(_make_candidate(line, F.IBAN, parsed, 0, STRENGTH_SCAN_IBAN, POSITION_RIGHT, "scan"))
            for parsed in vp.scan_emails(line.text):
                labelled = any(h.spec.field is F.EMAIL and h.end <= parsed.start for h in hits)
                add(_make_candidate(line, F.EMAIL, parsed, 0, 0.9 if labelled else 0.7, POSITION_RIGHT, "scan"))
    if F.SORT_CODE not in candidates:
        for lines in all_lines:
            for line in lines:
                for parsed in vp.scan_sort_codes(line.text):
                    add(_make_candidate(line, F.SORT_CODE, parsed, 0, STRENGTH_SCAN_SORT_CODE, POSITION_RIGHT, "scan"))
    _dedupe(candidates)
    return result


def _dedupe(candidates: dict[FieldName, list[Candidate]]) -> None:
    """The same value found by a label and by a scan at the same place counts once (keep the best)."""
    for name, items in candidates.items():
        best: dict[tuple[str, int, int, int], Candidate] = {}
        for c in items:
            k = (c.key(), c.page, round(c.box[0]), round(c.box[1]))
            if k not in best or c.score > best[k].score:
                best[k] = c
        candidates[name] = sorted(best.values(), key=lambda c: (-c.score, c.order))


# ---------------------------------------------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------------------------------------------


VisualCheck = Literal["verified", "override", "hidden-candidate", "unconfirmed", "skipped", "not-applicable"]


@dataclass(frozen=True, slots=True)
class Selection:
    best: Candidate
    confidence: float
    alternatives: tuple[Candidate, ...] = ()  # best candidate of each *other* distinct value, by score
    ambiguity: float = 0.0  # s2 / s1
    notes: tuple[str, ...] = field(default=())
    visual: VisualCheck = "not-applicable"  # outcome of paycheck.document.visual (ExtractedField.visual_check)


def _effective_scores(name: FieldName, items: Sequence[Candidate]) -> list[tuple[float, Candidate]]:
    scored = [(c.score, c) for c in items]
    if name is F.TOTAL_AMOUNT and scored:
        # Domain prior: the payable total is the largest amount introduced by a total label; this separates a
        # summary "TOTAL" from a line-item table's "Total" column header (whose value below is one line item).
        top = max(int(c.value) for c in items if c.value.isdigit()) if any(c.value.isdigit() for c in items) else None
        scored = [(s if (top is None or c.value == str(top)) else s * 0.8, c) for s, c in scored]
    scored.sort(key=lambda sc: (-sc[0], sc[1].order))
    return scored


def select(name: FieldName, items: Sequence[Candidate]) -> Selection | None:
    if not items:
        return None
    scored = _effective_scores(name, items)
    s1, best = scored[0]
    if s1 <= 0:
        return None
    alternatives: list[Candidate] = []
    seen = {best.key()}
    s2 = 0.0
    for s, c in scored[1:]:
        if c.key() in seen:
            continue
        seen.add(c.key())
        alternatives.append(c)
        s2 = max(s2, s)
    ratio = min(1.0, s2 / s1)
    confidence = max(0.0, min(1.0, s1 * (1.0 - AMBIGUITY_WEIGHT * ratio)))
    return Selection(best=best, confidence=confidence, alternatives=tuple(alternatives[:3]), ambiguity=ratio)


def select_all(candidates: dict[FieldName, list[Candidate]]) -> dict[FieldName, Selection]:
    out: dict[FieldName, Selection] = {}
    for name, items in candidates.items():
        chosen = select(name, items)
        if chosen is not None:
            out[name] = chosen
    return out


def _halve_uncertainty(confidence: float) -> float:
    return 1.0 - (1.0 - confidence) * 0.5


def apply_corroboration(selections: dict[FieldName, Selection]) -> tuple[dict[FieldName, Selection], bool | None]:
    """IBAN/domestic cross-check; returns updated selections and ``iban_consistent``."""
    sc, acct, iban = selections.get(F.SORT_CODE), selections.get(F.ACCOUNT_NUMBER), selections.get(F.IBAN)
    details = BankDetails.from_raw(
        sort_code=sc.best.value if sc else None,
        account_number=acct.best.value if acct else None,
        iban=iban.best.value if iban and iban.best.validation == "valid" else None,
    )
    consistent = details.iban_consistent_with_domestic()
    if consistent:
        for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN):
            sel = selections[name]
            if sel.visual == "unconfirmed":
                continue  # a value the rendering did not show stays eyes-on, whatever else agrees with it
            selections[name] = replace(
                sel, confidence=_halve_uncertainty(sel.confidence), notes=(*sel.notes, "iban-corroborated")
            )
    return selections, consistent


# ---------------------------------------------------------------------------------------------------------------
# Document-level heuristics
# ---------------------------------------------------------------------------------------------------------------

_NOT_A_NAME: Final = re.compile(
    r"^(?:tax\s+)?invoice\b|^(?:bill|invoice|ship|deliver)(?:ed)?\s+to\b|^statement\b|^credit\s+note\b|^page\b|^remittance\b",
    re.IGNORECASE,
)
_COMPANY_SUFFIX: Final = re.compile(r"\b(?:ltd|limited|llp|plc|lp|cic|inc)\.?\b", re.IGNORECASE)
_SUFFIX_AT_END: Final = re.compile(r"\b(?:ltd|limited|llp|plc|lp|cic)\.?$", re.IGNORECASE)
_TRADING_AS: Final = re.compile(r"^\s*([A-Za-z][A-Za-z '&.\-]{1,80}?)\s+(?:t/a|trading\s+as)\s+\S", re.IGNORECASE)
_BILL_TO: Final = re.compile(
    r"^(?:bill(?:ed)?\s+to|invoice\s+(?:to|address)|customer|client|sold\s+to|deliver(?:y)?\s+(?:to|address)|to)\b:?",
    re.IGNORECASE,
)
STRENGTH_LEGAL_NAME: Final = 0.5  # registered name stated beside the company number
STRENGTH_TRADING_AS: Final = 0.45  # "Jane Smith t/a Smith Plumbing" -> the person is the legal entity


def _legal_name(lines: Sequence[Line]) -> Candidate | None:
    """Registered name beside the company number (UK Companies (Trading Disclosures) Regulations 2008 put the
    registered name and number on business documents), else the legal person in "X t/a Y"."""
    for line in lines:
        for hit in label_hits(line.text):
            if hit.spec.field is not F.COMPANY_NUMBER:
                continue
            segment_start = max(line.text.rfind("|", 0, hit.start) + 1, 0)
            segment = line.text[segment_start : hit.start]
            stripped = segment.strip(" .,;:-")
            if not stripped:
                continue
            base = segment_start + segment.index(stripped)
            parsed = vp.parse_name(stripped)
            if parsed is not None and parsed.start == 0 and _SUFFIX_AT_END.search(parsed.value):
                return _make_candidate(line, F.SUPPLIER_NAME, parsed, base, STRENGTH_LEGAL_NAME, 1.0, "heuristic")
    for line in lines:
        match = _TRADING_AS.match(line.text)
        if match:
            parsed = vp.parse_name(match.group(1))
            if parsed is not None and parsed.start == 0:
                return _make_candidate(line, F.SUPPLIER_NAME, parsed, match.start(1), STRENGTH_TRADING_AS, 1.0, "heuristic")
    return None


def _bill_to_block(lines: Sequence[Line]) -> set[tuple[int, int]]:
    """(line index, word index) pairs belonging to a customer address block (label + up to 4 lines below)."""
    excluded: set[tuple[int, int]] = set()
    for i, line in enumerate(lines):
        for run in _runs(line, list(range(len(line.words)))):
            start, end = line.spans[run[0]][0], line.spans[run[-1]][1]
            if not _BILL_TO.match(line.text[start:end]):
                continue
            x0, _, x1, bottom = line.bbox(run)
            excluded.update((i, k) for k in run)
            for j in range(i + 1, min(len(lines), i + 5)):
                below = lines[j]
                if below.top - bottom > 4 * max(line.size, 1.0):
                    break
                excluded.update((j, k) for k, w in enumerate(below.words) if w.x1 >= x0 - 2 and w.x0 <= max(x1, x0 + 200))
    return excluded


def supplier_name(all_lines: Sequence[Sequence[Line]]) -> Candidate | None:
    """Deliberately weak heuristic for the issuer's name (confidence <= 0.5; never use it alone for matching).

    1. The registered (legal) name printed beside the company number, or the person in "X t/a Y".
    2. Otherwise the largest-type text near the top of page 1 that is neither a title, a label nor part of the
       customer's "Bill To" block (headers usually carry the *trading* name, so confidence is 0.35).
    """
    if not all_lines or not all_lines[0]:
        return None
    for lines in all_lines:
        legal = _legal_name(lines)
        if legal is not None:
            return legal
    first = all_lines[0]
    height = first[0].page_height
    excluded = _bill_to_block(first)
    best: tuple[float, Line, vp.Parsed, int] | None = None
    for i, line in enumerate(first):
        if line.top > 0.3 * height:
            break
        for run in _runs(line, list(range(len(line.words)))):  # columns: a title may share the baseline
            if any((i, k) in excluded for k in run):
                continue
            start, end = line.spans[run[0]][0], line.spans[run[-1]][1]
            text = line.text[start:end]
            if _NOT_A_NAME.search(text) or label_hits(text):
                continue
            parsed = vp.parse_name(text)
            if parsed is None or parsed.start != 0 or len(parsed.value) < 3:
                continue
            size = max(line.words[k].height for k in run)
            rank = size * (1.25 if _COMPANY_SUFFIX.search(parsed.value) else 1.0)
            if best is None or rank > best[0]:
                best = (rank, line, parsed, start)
    if best is None:
        return None
    _, line, parsed, base = best
    return _make_candidate(line, F.SUPPLIER_NAME, parsed, base, STRENGTH_SUPPLIER_NAME, 1.0, "heuristic")


def currency_candidate(selections: dict[FieldName, Selection], all_lines: Sequence[Sequence[Line]]) -> Candidate | None:
    """ISO 4217 code implied by the total's symbol/code, else by a currency marker anywhere (weaker)."""
    total = selections.get(F.TOTAL_AMOUNT)
    if total is not None and total.best.currency:
        return replace(total.best, field=F.CURRENCY, value=total.best.currency, validation="valid", detail="iso4217",
                       repaired=False, label_strength=total.confidence)
    for lines in all_lines:
        for line in lines:
            match = re.search(r"\u00a3|\bGBP\b", line.text)
            if match:
                indices = line.word_indices(match.start(), match.end())
                if indices:
                    box = line.bbox(indices)
                    return Candidate(F.CURRENCY, "GBP", match.group(0), "valid", "iso4217", False, "GBP", line.page, box,
                                     line.page_width, line.page_height, line.source, 0.5, 1.0, 1.0, "scan",
                                     (line.page, box[1], box[0]), skew=line.skew)
    # No marker printed at all: a UK sort code/account (or GB IBAN) is a sterling account, so the payable
    # currency is GBP. Reported as an inference (lower confidence, ``validation="unchecked"``).
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN):
        sel = selections.get(name)
        if sel is not None and (name is not F.IBAN or sel.best.value.startswith("GB")):
            return replace(sel.best, field=F.CURRENCY, value="GBP", raw="", validation="unchecked",
                           detail="inferred-from-uk-bank-details", repaired=False, currency="GBP", label_strength=0.6,
                           position=1.0, word_confidence=1.0, origin="inferred")
    return None


MAX_PHONE_WORDS: Final = 8  # longest word window searched for one number ("+44 (0) 117 496 0123" is five)


@dataclass(frozen=True, slots=True)
class PhoneHit:
    """One printed occurrence of a phone number, located for redaction (control C32)."""

    number: str  # E.164
    page: int
    bbox: Box  # normalised preview frame (see layout.normalised_bbox)


def _masked_text(line: Line, spans: Sequence[tuple[int, int]]) -> str:
    text = list(line.text)
    for start, end in spans:
        for k in range(max(0, start), min(len(text), end)):
            text[k] = " "
    return "".join(text)


def _phone_windows(line: Line, text: str, numbers: Sequence[str]) -> list[tuple[str, list[int]]]:
    """Smallest word windows of ``line`` whose (masked) text yields each of ``numbers``, every occurrence.

    Windows grow from one word upwards and never overlap, so a number printed twice on a line gives two windows.
    :func:`~paycheck.document.values.phone_numbers_in` decides on each window exactly as it did on the whole line
    (the shared finder in :mod:`paycheck.phone` reports numbers, not positions), so the boxes cannot drift from
    the numbers reported in ``ExtractionResult.phone_numbers``. A number no window reproduces (context-dependent
    match) is covered by the whole line instead.
    """
    wanted = set(numbers)
    used: set[int] = set()
    out: list[tuple[str, list[int]]] = []
    count = len(line.words)
    for length in range(1, min(MAX_PHONE_WORDS, count) + 1):
        for first in range(count - length + 1):
            window = list(range(first, first + length))
            if used.intersection(window):
                continue
            start, end = line.spans[first][0], line.spans[first + length - 1][1]
            number = next((n for n in vp.phone_numbers_in(text[start:end], limit=4) if n in wanted), None)
            if number is not None:
                out.append((number, window))
                used.update(window)
    located = {number for number, _ in out}
    out.extend((number, list(range(count))) for number in numbers if number not in located)
    return out


def phone_scan(all_lines: Sequence[Sequence[Line]], masked: Mask) -> tuple[list[str], list[PhoneHit]]:
    """Every phone number printed, ignoring character spans used by bank and tax fields.

    Returns the distinct numbers in reading order (at most :data:`MAX_PHONE_NUMBERS`, the contract's list) and
    *every* located occurrence, unbounded by that cap (each one is a redaction region).
    """
    found: list[str] = []
    hits: list[PhoneHit] = []
    for lines in all_lines:
        for n, line in enumerate(lines):
            text = _masked_text(line, masked.get((line.page, n), []))
            numbers = vp.phone_numbers_in(text, limit=MAX_PHONE_NUMBERS)
            if not numbers:
                continue
            for number in numbers:
                if number not in found and len(found) < MAX_PHONE_NUMBERS:
                    found.append(number)
            for number, window in _phone_windows(line, text, numbers):
                box = normalised_bbox(line.bbox(window), line.page_width, line.page_height, skew=line.skew)
                hits.append(PhoneHit(number, line.page, box))
    return found, hits


def phone_numbers(all_lines: Sequence[Sequence[Line]], masked: Mask) -> list[str]:
    """Every phone number printed, in reading order, ignoring character spans used by bank fields."""
    return phone_scan(all_lines, masked)[0]


# ---------------------------------------------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Extraction:
    fields: dict[FieldName, ExtractedField]
    selections: dict[FieldName, Selection]
    phone_numbers: tuple[str, ...]
    iban_consistent: bool | None
    vat_checksum_valid: bool | None
    warnings: tuple[str, ...]
    phone_hits: tuple[PhoneHit, ...] = ()  # every located phone number occurrence (redaction regions)


def to_field(selection: Selection) -> ExtractedField:
    c = selection.best
    detail = c.detail
    if selection.notes:
        detail = "; ".join(x for x in (detail, *selection.notes) if x)
    return ExtractedField(
        name=c.field,
        value=c.value,
        raw=c.raw,
        confidence=round(max(0.0, min(1.0, selection.confidence)), 4),
        source=c.source,
        validation=c.validation,
        validation_detail=detail[:200] if detail else None,
        page=c.page,
        bbox=normalised_bbox(c.box, c.page_width, c.page_height, skew=c.skew),
        visual_check=selection.visual,
    )


def mask_for(selections: Mapping[FieldName, Selection], all_lines: Sequence[Sequence[Line]]) -> Mask:
    """Character spans of bank and tax identifiers, per ``(page, line index)``: never read as phone numbers."""
    by_page = {lines[0].page: lines for lines in all_lines if lines}  # all_lines may cover a subset of pages
    masked: Mask = {}
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.VAT_NUMBER, F.COMPANY_NUMBER):
        sel = selections.get(name)
        if sel is None:
            continue
        for cand in (sel.best, *sel.alternatives):
            lines = by_page.get(cand.page, [])
            for n, line in enumerate(lines):
                pos = line.text.find(cand.raw)
                if pos >= 0 and abs(line.top - cand.box[1]) < max(line.size, 1.0):
                    masked.setdefault((cand.page, n), []).append((pos, pos + len(cand.raw)))
    return masked


def finalise(
    selections: dict[FieldName, Selection], all_lines: Sequence[Sequence[Line]], *, extra_warnings: Iterable[str] = ()
) -> Extraction:
    """Cross-field checks, derived fields and conversion to contract objects."""
    warnings: list[str] = list(extra_warnings)
    selections, iban_consistent = apply_corroboration(dict(selections))
    inv, due = selections.get(F.INVOICE_DATE), selections.get(F.DUE_DATE)
    if inv and due and due.best.value < inv.best.value:
        warnings.append("due-date-before-invoice-date")
        selections[F.DUE_DATE] = replace(due, confidence=due.confidence * 0.7)
    name = supplier_name(all_lines)
    if name is not None:
        selections[F.SUPPLIER_NAME] = Selection(best=name, confidence=name.score)
    currency = currency_candidate(selections, all_lines)
    if currency is not None:
        selections[F.CURRENCY] = Selection(best=currency, confidence=min(1.0, currency.score))
    phone_list, phone_hits = phone_scan(all_lines, mask_for(selections, all_lines))
    if F.PHONE not in selections and phone_list:
        # "first phone number printed": fall back to reading order when no phone label was found
        for lines in all_lines:
            hit = next((line for line in lines if phone_list[0] in vp.phone_numbers_in(line.text, limit=MAX_PHONE_NUMBERS)), None)
            if hit is not None:
                parsed = vp.Parsed(phone_list[0], 0, len(hit.text), "valid", "e164")
                cand = _make_candidate(hit, F.PHONE, parsed, 0, 0.5, 1.0, "scan")
                if cand is not None:
                    selections[F.PHONE] = Selection(best=cand, confidence=cand.score)
                break
    for bank_field in BANK_FIELDS:
        sel = selections.get(bank_field)
        if sel is not None and sel.alternatives and sel.ambiguity >= 0.5:
            warnings.append(f"multiple-values:{bank_field.value}")
    if not any(f in selections for f in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN)):
        warnings.append("no-bank-details-found")
    vat = selections.get(F.VAT_NUMBER)
    vat_valid = None if vat is None else vat.best.validation == "valid"
    fields = {name: to_field(sel) for name, sel in selections.items()}
    return Extraction(
        fields=fields,
        selections=selections,
        phone_numbers=tuple(phone_list),
        iban_consistent=iban_consistent,
        vat_checksum_valid=vat_valid,
        warnings=tuple(dict.fromkeys(warnings)),
        phone_hits=tuple(phone_hits),
    )


def extract(pages: Sequence[PageText], *, extra_warnings: Iterable[str] = ()) -> Extraction:
    """Convenience: candidates -> selection -> finalise (no visual verification)."""
    found = find_candidates(pages)
    notes = [*extra_warnings, *(["overprinted-text"] if found.overprinted else [])]
    return finalise(select_all(found.candidates), found.lines, extra_warnings=notes)
