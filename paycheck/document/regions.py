"""Sensitive regions: where confidential data is printed on each page preview (redaction control C32, threat T21).

The server paints these regions black in page previews unless the viewer holds an audited reveal
(``paycheck.ingest.redaction``). Redaction must not depend on which candidate won extraction - the workflow's
first design blacked out only the *selected* value, leaving a second IBAN, every phone number after the first and
an overlay invoice's other value readable - so the regions cover everything the sandbox *saw*:

1. **Candidates** - every candidate of a confidential field (sort code, account number, IBAN, account name,
   phone, e-mail; ``contracts.ENCRYPTED_FIELDS``), all alternatives and every origin: value right of or below a
   label, overprinted text, unlabelled scans and visual overrides. An override covers the area the cross-check
   read (:func:`paycheck.document.visual.crop_box`): the forged value a viewer sees can be wider than the
   text-layer box it was drawn over.
2. **Every phone number and e-mail address** on every page, labelled or not, text layer and OCR alike
   (:class:`~paycheck.document.extract.PhoneHit` locates each occurrence of the numbers in
   ``ExtractionResult.phone_numbers``), plus unlabelled IBAN-shaped values (MOD 97-10 valid), ``nn-nn-nn`` sort
   codes that are not dates, and 8-digit numbers printed on the same line as a sort code.
3. **Concealed text** - glyphs the visibility model dropped (white-out boxes, white-on-white, tiny text, text under
   images; :attr:`paycheck.document.textlayer.TextLayer.concealed`). The text layer is re-read *as it was before
   anything was hidden* (:func:`underlay`) and rules 1-2 applied, so an overlay invoice yields the boxes of both the
   hidden and the visible value. It also covers the model's blind spots (transparency and blend modes are not
   tracked): a value wrongly judged hidden is still redacted. Over-redacting white paper costs nothing.
4. **Bank blocks** - one padded ``bank_block`` region per recognisable bank-details block: labels of at least two
   distinct bank fields (sort code, account number, IBAN, account name) within :data:`BLOCK_GAP` line heights of
   each other and horizontally within :data:`BLOCK_REACH`, together with their value cells. It also hides details
   the parsers could not read (an OCR misread next to a recognised label).
5. **Content drawn without a text layer** - on text-layer pages, what images and annotation appearances add to the
   rendering is found by diffing renders and OCR'd (:mod:`paycheck.document.unaccounted`). Its words join the page's
   text-layer words in a *merged page* that rules 1, 2 and 4 are applied to, so bank details in a pasted image or an
   annotation are regions like printed ones. A region that is not read within the bounds, or whose ink is text the
   read cannot vouch for (turned, stylised), becomes one ``bank_block`` over the whole region.

Frames: text-layer boxes are points relative to the visible page (CropBox), OCR boxes pixels of the deskewed
bitmap; :func:`~paycheck.document.layout.normalised_bbox` maps both into the preview frame (0..1, top-left origin),
rotating OCR boxes back out of the deskewed frame. Regions are the tight boxes of the words; the workflow adds its
own padding (``max(4 px, 0.35 x box height)``), bank blocks carry :data:`BLOCK_PAD` in addition.

Bound: at most :data:`~paycheck.document.limits.MAX_SENSITIVE_REGIONS` (the contract's 500). Beyond it regions are
*merged*, never dropped - into one box per page and kind, then one box per page - and a union box covers each of
its members, so the bound can only cost over-redaction, never a visible detail (fail closed for confidentiality).

Not covered (documented in ``docs/handoff/document.md`` s11): details drawn as vector outlines; images inside
patterns, Type 3 glyph procedures or soft masks (not page objects); drawn content that OCR can neither read nor
recognise as text (isoluminant colours, handwriting, QR codes); turned text on pages OCR'd as a whole; an account name
printed without any label; hidden text on ``/Rotate``'d pages or pages whose text-layer geometry disagrees with the
rendering (their visible content is OCR'd and covered); and values an operator types.
"""

from __future__ import annotations

import re
import statistics
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Final, Literal

from paycheck.contracts import FieldName, SensitiveRegion
from paycheck.document import values as vp
from paycheck.document.extract import (
    Candidate,
    CandidateSet,
    LabelHit,
    PhoneHit,
    Selection,
    find_candidates,
    hit_box,
    label_hits,
    mask_for,
    phone_scan,
    select_all,
)
from paycheck.document.layout import Line, PageText, Word, normalised_bbox
from paycheck.document.limits import MAX_SENSITIVE_REGIONS
from paycheck.document.textlayer import TextLayer
from paycheck.document.visual import crop_box

F = FieldName
Box = tuple[float, float, float, float]
RegionKind = Literal["sort_code", "account_number", "iban", "account_name", "phone", "email", "bank_block"]

KINDS: Final[dict[FieldName, RegionKind]] = {
    F.SORT_CODE: "sort_code",
    F.ACCOUNT_NUMBER: "account_number",
    F.IBAN: "iban",
    F.ACCOUNT_NAME: "account_name",
    F.PHONE: "phone",
    F.EMAIL: "email",
}
BANK_LABEL_FIELDS: Final = frozenset({F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.ACCOUNT_NAME})
BANK_KINDS: Final = frozenset({"sort_code", "account_number", "iban", "account_name", "bank_block"})
SCAN_LIMIT: Final = 16  # matches per pattern and line
BLOCK_GAP: Final = 2.5  # line heights allowed between one block member and the next label (one line may intervene)
BLOCK_REACH: Final = 12.0  # line heights a label may sit beside a block (side-by-side labels in one row)
BLOCK_PAD: Final = 0.6  # line heights of padding on every side of a bank block (about the inter-line gap)
OVERLAY_FRACTION: Final = 0.3  # share of the smaller box: a visible word drawn over a concealed one
MIN_EXTENT: Final = 1e-4  # smallest normalised width/height of a region (0.1 px on a preview): never empty
_GRID: Final = 32.0  # spatial index cell, page units
_ACCOUNT_TOKEN: Final = re.compile(r"(?<![\d\-/.])(\d{8}|\d{4}[ \-]\d{4})(?![\d\-/.])", re.ASCII)


@dataclass(frozen=True, slots=True, order=True)
class Region:
    page: int
    kind: RegionKind
    bbox: Box  # normalised 0..1, top-left origin, preview frame


def _union(a: Box, b: Box) -> Box:
    return (min(a[0], b[0]), min(a[1], b[1]), max(a[2], b[2]), max(a[3], b[3]))


def _intersects(a: Box, b: Box) -> bool:
    return a[0] <= b[2] and b[0] <= a[2] and a[1] <= b[3] and b[1] <= a[3]


def candidate_box(cand: Candidate) -> Box:
    """Normalised region of a candidate; a visual override covers the area its visible value was read from."""
    box = crop_box(cand) if cand.origin == "visual" else cand.box
    return normalised_bbox(box, cand.page_width, cand.page_height, skew=cand.skew)


def _span_region(line: Line, start: int, end: int, kind: RegionKind) -> Region | None:
    indices = line.word_indices(start, end)
    if not indices:
        return None
    return Region(line.page, kind, normalised_bbox(line.bbox(indices), line.page_width, line.page_height, skew=line.skew))


# ---------------------------------------------------------------------------------------------------------------
# Rules 1 and 2: candidates, phone numbers, e-mail addresses and unlabelled bank-shaped values
# ---------------------------------------------------------------------------------------------------------------


def _scans(line: Line, sort_code_rows: Sequence[float]) -> Iterator[Region]:
    """Unlabelled confidential values on one line (beyond the extractor's own bounded fallback scans).

    Digits are matched on the line *as a reader takes it*: letters that look like digits inside mostly-digit tokens
    ("4O-44-55" with a letter O) count as digits (:func:`~paycheck.document.values.repair_digits`, which maps one
    character to one, so spans are kept), and IBANs are matched with the OCR repairs that MOD 97-10 must confirm.
    A typo, or a font that draws "0" for "O", must not leave a sort code readable (review finding R3-2).
    """
    text = line.text
    digits = " ".join(vp.repair_digits(token) for token in text.split(" "))
    found: list[Region | None] = []
    for parsed in vp.scan_ibans(text, ocr=True, limit=SCAN_LIMIT):
        found.append(_span_region(line, parsed.start, parsed.end, "iban"))
    sort_codes = vp.scan_sort_codes(digits, limit=SCAN_LIMIT)
    for parsed in sort_codes:
        found.append(_span_region(line, parsed.start, parsed.end, "sort_code"))
    if sort_codes or any(line.top <= row <= line.bottom for row in sort_code_rows):
        # "20-00-00 12345678": an account number printed beside a sort code needs no label to be one
        for match in list(_ACCOUNT_TOKEN.finditer(digits))[:SCAN_LIMIT]:
            found.append(_span_region(line, match.start(1), match.end(1), "account_number"))
    for parsed in vp.scan_emails(text, limit=SCAN_LIMIT):
        found.append(_span_region(line, parsed.start, parsed.end, "email"))
    yield from (region for region in found if region is not None)


def collect(found: CandidateSet, selections: Mapping[FieldName, Selection], phone_hits: Iterable[PhoneHit]) -> list[Region]:
    """Regions of one extraction pass (rules 1, 2 and 4) - ``selections`` adds values that are not raw candidates
    (visual overrides, the reading-order phone fallback)."""
    regions: list[Region] = []
    for name, kind in KINDS.items():
        candidates = list(found.candidates.get(name, ()))
        chosen = selections.get(name)
        if chosen is not None:
            candidates.extend((chosen.best, *chosen.alternatives))
        regions.extend(Region(c.page, kind, candidate_box(c)) for c in candidates)
    regions.extend(Region(hit.page, "phone", hit.bbox) for hit in phone_hits)
    sort_code_rows: dict[int, list[float]] = {}
    for cand in found.candidates.get(F.SORT_CODE, ()):
        sort_code_rows.setdefault(cand.page, []).append((cand.box[1] + cand.box[3]) / 2)
    for lines in found.lines:
        for line in lines:
            regions.extend(_scans(line, sort_code_rows.get(line.page, ())))
    regions.extend(bank_blocks(found))
    return regions


# ---------------------------------------------------------------------------------------------------------------
# Rule 4: bank-details blocks
# ---------------------------------------------------------------------------------------------------------------


@dataclass(slots=True)
class _Cluster:
    box: Box  # page units
    line: Line  # frame of the page (size, skew)
    fields: set[FieldName] = field(default_factory=set)
    sizes: list[float] = field(default_factory=list)


def _value_cell(line: Line, hit: LabelHit, limit: int) -> Box | None:
    """Box of the first column run right of a label and before the next label: its value cell, parsed or not."""
    indices = [i for i, (start, end) in enumerate(line.spans) if end > hit.end and start < limit]
    if not indices:
        return None
    run = [indices[0]]
    for i in indices[1:]:
        if line.big_gap_after(run[-1]):
            break
        run.append(i)
    return line.bbox(run)


def _clusters(members: Sequence[tuple[Box, FieldName, float, Line]]) -> list[_Cluster]:
    clusters: list[_Cluster] = []
    for box, name, size, line in sorted(members, key=lambda m: (m[0][1], m[0][0])):
        for cluster in clusters:
            scale = max(size, statistics.median(cluster.sizes))
            near = box[1] - cluster.box[3] <= BLOCK_GAP * scale
            beside = box[0] <= cluster.box[2] + BLOCK_REACH * scale and box[2] >= cluster.box[0] - BLOCK_REACH * scale
            if near and beside:
                cluster.box = _union(cluster.box, box)
                cluster.fields.add(name)
                cluster.sizes.append(size)
                break
        else:
            clusters.append(_Cluster(box, line, {name}, [size]))
    return clusters


def bank_blocks(found: CandidateSet) -> list[Region]:
    """One padded region per cluster of bank-field labels covering labels and value cells (rule 4)."""
    linked: dict[tuple[int, Box], list[Box]] = {}
    for kind_field in KINDS:
        for cand in found.candidates.get(kind_field, ()):
            if cand.label_box is not None:
                linked.setdefault((cand.page, cand.label_box), []).append(cand.box)
    regions: list[Region] = []
    for lines in found.lines:
        members: list[tuple[Box, FieldName, float, Line]] = []
        for line in lines:
            hits = label_hits(line.text)
            for h, hit in enumerate(hits):
                labelled = hit.spec.field
                if labelled is None or labelled not in BANK_LABEL_FIELDS:
                    continue
                label = hit_box(line, hit)
                if label is None:
                    continue
                box = label
                cell = _value_cell(line, hit, hits[h + 1].start if h + 1 < len(hits) else len(line.text))
                if cell is not None:
                    box = _union(box, cell)
                for value in linked.get((line.page, label), ()):  # values below the label, multi-run values
                    box = _union(box, value)
                members.append((box, labelled, max(line.size, 1e-6), line))
        for cluster in _clusters(members):
            if len(cluster.fields) < 2:
                continue  # a lone label is no recognisable block; its value is a region of its own
            pad = BLOCK_PAD * statistics.median(cluster.sizes)
            x0, top, x1, bottom = cluster.box
            frame = cluster.line
            box = normalised_bbox((x0 - pad, top - pad, x1 + pad, bottom + pad), frame.page_width, frame.page_height,
                                  skew=frame.skew)
            regions.append(Region(frame.page, "bank_block", box))
    return regions


# ---------------------------------------------------------------------------------------------------------------
# Rule 3: concealed text
# ---------------------------------------------------------------------------------------------------------------


def _cells(word: Word) -> Iterator[tuple[int, int]]:
    x0, top, x1, bottom = (max(-1e6, min(1e6, v)) for v in (word.x0, word.top, word.x1, word.bottom))
    for ix in range(int(x0 // _GRID), int(x1 // _GRID) + 1):
        for iy in range(int(top // _GRID), int(bottom // _GRID) + 1):
            yield ix, iy


def _drawn_over(visible: Word, concealed: Word) -> bool:
    w = min(visible.x1, concealed.x1) - max(visible.x0, concealed.x0)
    h = min(visible.bottom, concealed.bottom) - max(visible.top, concealed.top)
    if w <= 0 or h <= 0:
        return False
    smaller = min((visible.x1 - visible.x0) * visible.height, (concealed.x1 - concealed.x0) * concealed.height)
    return w * h >= OVERLAY_FRACTION * max(smaller, 1e-6)


def underlay(visible: Sequence[Word], concealed: Sequence[Word]) -> list[Word]:
    """The text layer as printed before anything was hidden: concealed words plus the visible words not drawn
    over them.

    A visible word covering a concealed one (>= :data:`OVERLAY_FRACTION` of the smaller box) is the replacement
    painted on top of a white-out; keeping both would interleave old and new glyphs into one garbled line, so it is
    left out here - the visible pass has reported it already. Labels and everything else stay, so a concealed value
    is read in its labelled context ("Account Name: <original name>").
    """
    grid: dict[tuple[int, int], list[Word]] = {}
    for word in concealed:
        for key in _cells(word):
            grid.setdefault(key, []).append(word)
    kept = [
        word for word in visible
        if not any(_drawn_over(word, other) for key in _cells(word) for other in grid.get(key, ()))
    ]
    return [*kept, *concealed]


def underlay_pages(layer: TextLayer, pages: Sequence[PageText], mapped: Iterable[int]) -> list[PageText]:
    """Text-layer pages to re-read with their concealed glyphs (rule 3); ``pages`` are those the visible pass read.

    Only pages whose text-layer frame matches the rendering (``mapped``: not ``/Rotate``'d, same visible size as
    PDFium's) qualify - elsewhere text-layer boxes cannot be placed on the preview. A page whose text layer the
    visible pass used and on which nothing was concealed is skipped (it would repeat that pass); a page that was
    OCR'd instead contributes its whole text layer, so a value the OCR missed is still covered.
    """
    out: list[PageText] = []
    for index in sorted(set(mapped)):
        if not 0 <= index < len(layer.pages):
            continue
        text_page = layer.pages[index]
        concealed = layer.concealed.get(index, ())
        if index < len(pages) and pages[index] is text_page and not concealed:
            continue
        words = underlay(text_page.words, concealed)
        if words:
            out.append(replace(text_page, words=tuple(words)))
    return out


def hidden_regions(pages: Sequence[PageText]) -> list[Region]:
    """Rules 1, 2 and 4 applied to underlay pages (rule 3); nothing here reaches the extracted fields."""
    if not pages:
        return []
    found = find_candidates(pages)
    selections = select_all(found.candidates)
    _, hits = phone_scan(found.lines, mask_for(selections, found.lines))
    return collect(found, selections, hits)


# ---------------------------------------------------------------------------------------------------------------
# De-duplication and the bound
# ---------------------------------------------------------------------------------------------------------------


def _widen(lo: float, hi: float) -> tuple[float, float]:
    if hi - lo >= MIN_EXTENT:
        return lo, hi
    mid = (lo + hi) / 2
    new_lo, new_hi = mid - MIN_EXTENT / 2, mid + MIN_EXTENT / 2
    if new_lo < 0.0:
        new_lo, new_hi = 0.0, MIN_EXTENT
    elif new_hi > 1.0:
        new_lo, new_hi = 1.0 - MIN_EXTENT, 1.0
    return min(lo, round(new_lo, 6)), max(hi, round(new_hi, 6))


def _non_empty(box: Box) -> Box:
    """The box, widened to at least :data:`MIN_EXTENT` each way (a zero-size glyph still gets a region)."""
    x0, x1 = _widen(box[0], box[2])
    y0, y1 = _widen(box[1], box[3])
    return (x0, y0, x1, y1)


def _merge_blocks(regions: Iterable[Region]) -> list[Region]:
    """Overlapping ``bank_block`` regions of a page (visible and underlay passes see the same block) become one."""
    out: list[Region] = []
    blocks: dict[int, list[Box]] = {}
    for region in regions:
        if region.kind == "bank_block":
            blocks.setdefault(region.page, []).append(region.bbox)
        else:
            out.append(region)
    for page, boxes in blocks.items():
        merged: list[Box] = []
        for box in sorted(boxes):
            while True:
                overlapping = next((k for k, other in enumerate(merged) if _intersects(box, other)), None)
                if overlapping is None:
                    break
                box = _union(box, merged.pop(overlapping))
            merged.append(box)
        out.extend(Region(page, "bank_block", box) for box in merged)
    return out


def _dominant_kind(group: Sequence[Region]) -> RegionKind:
    kinds = {region.kind for region in group}
    if kinds & BANK_KINDS:
        return "bank_block"
    return "phone" if "phone" in kinds else "email"


def _merge(
    regions: Sequence[Region], key: Callable[[Region], object], kind: Callable[[Sequence[Region]], RegionKind]
) -> list[Region]:
    groups: dict[object, list[Region]] = {}
    for region in regions:
        groups.setdefault(key(region), []).append(region)
    merged: list[Region] = []
    for group in groups.values():
        box = group[0].bbox
        for region in group[1:]:
            box = _union(box, region.bbox)
        merged.append(Region(group[0].page, kind(group), box))
    return sorted(merged)


def finalise_regions(
    regions: Iterable[Region], *, page_count: int, cap: int = MAX_SENSITIVE_REGIONS
) -> tuple[SensitiveRegion, ...]:
    """Contract objects: on-document pages only, non-empty, bank blocks merged, de-duplicated, sorted and bounded.

    Over ``cap``, regions are merged per page and kind, then per page (kind ``bank_block`` if any bank detail is in
    the union, else ``phone``, else ``email``); one region per page always fits (``page_count`` <= ``HARD_MAX_PAGES``
    < ``MAX_SENSITIVE_REGIONS``), so nothing is ever dropped. Raises ``ValueError`` if even that exceeds ``cap``.
    """
    kept = {Region(r.page, r.kind, _non_empty(r.bbox)) for r in regions if 0 <= r.page < page_count}
    ordered = sorted(set(_merge_blocks(kept)))
    if len(ordered) > cap:
        ordered = _merge(ordered, lambda r: (r.page, r.kind), lambda group: group[0].kind)
    if len(ordered) > cap:
        ordered = _merge(ordered, lambda r: r.page, _dominant_kind)
    if len(ordered) > cap:
        raise ValueError("sensitive regions cannot be bounded")
    return tuple(SensitiveRegion(page=r.page, bbox=r.bbox, kind=r.kind) for r in ordered)
