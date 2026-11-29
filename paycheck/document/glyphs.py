"""Do the glyphs a page draws say what its text layer says? (review finding R3-2)

Threat (CWE-451 UI misrepresentation; CWE-200 exposure): the text layer is what a font's ``/ToUnicode`` map (or
encoding) *claims* each glyph is, while a font program embedded in the document draws whatever shapes it contains.
A copy of DejaVu whose cmap sends "A".."J" to the digit glyphs shows "40-44-55 11223344" for the text
"EA-EE-FF BBCCDDEE". Nothing bank-shaped is in the text layer, so nothing was extracted, cross-checked (the visual
check looks only where the text layer locates a value) or redacted, and the "redacted" preview showed the details.

Which glyphs are read back: those of every font :func:`paycheck.document.textlayer.glyphs_vouched` cannot vouch
for - anything but a non-embedded standard text font with a consistent map, which PDFium draws from its own glyphs by
name. That includes CID/Identity-H fonts without glyph names, Type 3 fonts and lying maps alike: nothing about the
font program is trusted, only what it draws. Real-world invoices embed their fonts, so for them every line is read;
those generated in the standard fonts cost nothing.

1. **Detect** - every text-layer line holding such a word (with its labels, for context) is rendered at
   :data:`~paycheck.document.limits.GLYPH_CHECK_DPI` with the preview's flags. All lines of a document are read in one
   tesseract run (:func:`paycheck.document.ocr.ocr_regions`), first and last pages first, within
   :data:`~paycheck.document.limits.GLYPH_CHECK_MAX_PIXELS`.
2. **Compare** - the lines read go through the region rules (sort codes, account numbers, IBANs, phone numbers,
   e-mail addresses) and the extractor (totals behind a specific label). A value the text layer does not explain is
   suspicious: no text-layer region at that place, or for a total no equal text-layer total there. The text layer is
   read OCR-tolerantly here, so a genuine "4O" typed for "40" is the same thing.
3. **Confirm** - the suspicious lines are read again at two text heights (30 and 44 px, the visual check's
   confirmation sizes). The page's glyphs contradict its text layer only if both reads still show an unexplained
   value, so a low-resolution misread of a genuine value does not count.
4. **Act** - such a page is read from its rendering instead, as a page with hidden text is: its fields, regions and
   phone numbers come from what is drawn. Risk flag ``text-layer-visual-mismatch``; warnings
   ``text-layer-visual-mismatch:<field>`` (the kind of value shown) and ``hidden-text-layer-ignored``.

Fail closed: unvouched text that cannot be read within the bounds or the budget is reported as
``drawn-content-not-read`` (the drawn values cannot be located without reading them); tesseract failing or
missing is reported as ``visual-check-unavailable``. If the detection read saw unexplained confidential values but the
confirming reads cannot run, those values are painted (:attr:`GlyphCheck.painted`).
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Final

from paycheck.contracts import FieldName
from paycheck.document import ocr
from paycheck.document.extract import Candidate, find_candidates, mask_for, phone_scan, select_all
from paycheck.document.layout import PageText, Word, build_lines, normalised_bbox
from paycheck.document.limits import GLYPH_CHECK_DPI, GLYPH_CHECK_MAX_PIXELS, REGION_OCR_RESERVE_S
from paycheck.document.regions import KINDS, Region, collect
from paycheck.document.render import RenderError, render_gray

if TYPE_CHECKING:  # pragma: no cover
    import pypdfium2 as pdfium
    from PIL import Image

F = FieldName
Box = tuple[float, float, float, float]

NOT_READ: Final = "drawn-content-not-read"
UNAVAILABLE: Final = "visual-check-unavailable"
MISMATCH: Final = "text-layer-visual-mismatch"
IGNORED: Final = "hidden-text-layer-ignored"
VALUE_KINDS: Final = frozenset({"sort_code", "account_number", "iban", "phone", "email"})
FIELD_OF_KIND: Final[dict[str, FieldName]] = {kind: name for name, kind in KINDS.items()}
TOTAL_MIN_STRENGTH: Final = 0.9  # "Total Due", "Amount Due", ...: not a bare "Total" heading a line-item column
COVERED: Final = 0.5  # share of a shown value's box inside one text-layer region for the text layer to explain it
LINE_PAD: Final = 0.35  # line heights of margin around a line crop
CONFIRM_TEXT_PX: Final = (30, 44)  # rendered text heights of the two confirmation reads
MIN_CONFIRM_DPI: Final = 100
MAX_CONFIRM_DPI: Final = 600


@dataclass(frozen=True, slots=True)
class GlyphCheck:
    pages: tuple[int, ...] = ()  # pages whose glyphs contradict their text layer: read them from the rendering
    warnings: tuple[str, ...] = ()
    risk_flags: tuple[str, ...] = ()
    painted: tuple[Region, ...] = ()  # values seen unexplained that could not be confirmed either way (fail closed)


@dataclass(frozen=True, slots=True)
class _Line:
    page: int
    box: Box  # points, visible-page frame (that of the text layer and of PDFium's rendering)
    size: float  # median word height, points


def lines_to_read(page: PageText, unvouched: Sequence[Word]) -> list[_Line]:
    """The page's text-layer lines holding an unvouched word, padded by :data:`LINE_PAD` line heights."""
    out: list[_Line] = []
    for line in build_lines(page):
        x0, x1 = min(w.x0 for w in line.words), max(w.x1 for w in line.words)
        top, bottom = line.top, line.bottom
        if not any(top <= w.cy <= bottom and w.x1 >= x0 and w.x0 <= x1 for w in unvouched):
            continue
        pad = LINE_PAD * max(line.size, 1.0)
        box = (max(0.0, x0 - pad), max(0.0, top - pad), min(page.width, x1 + pad), min(page.height, bottom + pad))
        if box[2] - box[0] >= 1.0 and box[3] - box[1] >= 1.0:
            out.append(_Line(page.index, box, max(line.size, 1.0)))
    return out


def _render(doc: pdfium.PdfDocument, lines: Sequence[_Line], dpis: Sequence[float]) -> list[Image.Image | None]:
    """Each line rendered at its DPI with the preview's flags (``None``: PDFium could not render it)."""
    import pypdfium2 as pdfium

    out: list[Image.Image | None] = [None] * len(lines)
    by_page: dict[int, list[int]] = {}
    for k, line in enumerate(lines):
        by_page.setdefault(line.page, []).append(k)
    for index, members in by_page.items():
        page = doc[index]
        try:
            width, height = page.get_size()
            for k in members:
                x0, top, x1, bottom = lines[k].box
                margins = (x0, max(0.0, height - bottom), max(0.0, width - x1), top)
                try:
                    out[k] = render_gray(page, scale=dpis[k] / 72.0, crop=margins)
                except (pdfium.PdfiumError, RenderError, ValueError, OSError):
                    out[k] = None
        finally:
            page.close()
    return out


def _to_page(word: Word, line: _Line, crop: Image.Image) -> Word:
    x0, top, x1, bottom = line.box
    sx, sy = (x1 - x0) / max(crop.width, 1), (bottom - top) / max(crop.height, 1)
    return Word(word.text, x0 + word.x0 * sx, top + word.top * sy, x0 + word.x1 * sx, top + word.bottom * sy, word.conf)


def _read(doc: pdfium.PdfDocument, lines: Sequence[_Line], dpis: Sequence[float], *, deadline: float) -> dict[int, list[Word]]:
    """OCR ``lines`` in one tesseract run; page -> the words read, in the page frame. Raises ``OcrBudgetExceeded``
    (also when a line cannot be rendered: what it shows is then unknown), ``OcrFailed`` or ``OcrUnavailable``."""
    crops = _render(doc, lines, dpis)
    if any(crop is None for crop in crops):
        raise ocr.OcrBudgetExceeded("a line could not be rendered")
    images = [crop for crop in crops if crop is not None]
    words: dict[int, list[Word]] = {}
    for line, crop, read in zip(lines, images, ocr.ocr_regions(images, deadline=deadline, level=True), strict=True):
        words.setdefault(line.page, []).extend(_to_page(w, line, crop) for w in read)
    return words


def _regions_and_totals(page: PageText) -> tuple[list[Region], list[Candidate]]:
    found = find_candidates([page])
    selections = select_all(found.candidates)
    _, hits = phone_scan(found.lines, mask_for(selections, found.lines))
    totals = [c for c in found.candidates.get(F.TOTAL_AMOUNT, ())
              if c.label_strength >= TOTAL_MIN_STRENGTH and c.validation == "valid"]
    return collect(found, selections, hits), totals


def _overlap(a: Box, b: Box) -> float:
    w, h = min(a[2], b[2]) - max(a[0], b[0]), min(a[3], b[3]) - max(a[1], b[1])
    return w * h if w > 0 and h > 0 else 0.0


@dataclass(frozen=True, slots=True)
class Said:
    """What a text-layer page explains, read OCR-tolerantly (computed once per page)."""

    regions: tuple[Region, ...]
    totals: tuple[Candidate, ...]

    @classmethod
    def of(cls, text_layer: PageText) -> Said:
        regions, totals = _regions_and_totals(replace(text_layer, source="ocr"))
        return cls(tuple(regions), tuple(totals))


def unexplained(shown: PageText, said: Said) -> list[tuple[str, Box]]:
    """Values ``shown`` (words read from the rendering) that the text layer (``said``) does not explain."""
    seen_regions, seen_totals = _regions_and_totals(shown)
    out: list[tuple[str, Box]] = []
    for region in seen_regions:
        if region.kind not in VALUE_KINDS:
            continue
        area = max((region.bbox[2] - region.bbox[0]) * (region.bbox[3] - region.bbox[1]), 1e-12)
        if not any(_overlap(region.bbox, other.bbox) >= COVERED * area for other in said.regions):
            out.append((region.kind, region.bbox))
    for total in seen_totals:
        box = normalised_bbox(total.box, total.page_width, total.page_height)
        same = (normalised_bbox(t.box, t.page_width, t.page_height) for t in said.totals if t.value == total.value)
        if not any(_overlap(box, other) > 0 for other in same):
            out.append(("total_amount", box))
    return out


def _page_of(words: Iterable[Word], page: PageText) -> PageText:
    return replace(page, words=tuple(words), source="ocr", ocr_confidence=None)


def _order(pages: Iterable[int]) -> list[int]:
    """First and last pages first (where bank details are printed), then the others in order."""
    ordered = sorted(pages)
    if len(ordered) <= 2:
        return ordered
    return [ordered[0], ordered[-1], *ordered[1:-1]]


def check(
    doc: pdfium.PdfDocument,
    text_pages: Mapping[int, PageText],
    unvouched: Mapping[int, Sequence[Word]],
    *,
    deadline: float,
) -> GlyphCheck:
    """Read back the unvouched lines of ``text_pages``; the pages whose glyphs contradict their text layer."""
    pending = [index for index in _order(unvouched) if index in text_pages and unvouched[index]]
    if not pending:
        return GlyphCheck()
    cutoff = deadline - REGION_OCR_RESERVE_S
    scale = GLYPH_CHECK_DPI / 72.0
    lines: list[_Line] = []
    budget = float(GLYPH_CHECK_MAX_PIXELS)
    unread = False
    for index in pending:
        page_lines = lines_to_read(text_pages[index], unvouched[index])
        pixels = sum((ln.box[2] - ln.box[0]) * (ln.box[3] - ln.box[1]) * scale * scale for ln in page_lines)
        if pixels > budget:
            unread = True
            continue
        budget -= pixels
        lines.extend(page_lines)
    warnings: list[str] = [NOT_READ] if unread else []
    if not lines:
        return GlyphCheck(warnings=tuple(warnings))
    if not ocr.available():
        return GlyphCheck(warnings=(*warnings, UNAVAILABLE))
    if time.monotonic() > cutoff:
        return GlyphCheck(warnings=(*warnings, NOT_READ))
    try:
        detected = _read(doc, lines, [GLYPH_CHECK_DPI] * len(lines), deadline=cutoff)
    except (ocr.OcrBudgetExceeded, ocr.OcrTooManyWords):
        return GlyphCheck(warnings=(*warnings, NOT_READ))
    except (ocr.OcrFailed, ocr.OcrUnavailable):
        return GlyphCheck(warnings=(*warnings, UNAVAILABLE))
    said = {index: Said.of(text_pages[index]) for index in detected}
    suspicious: list[_Line] = []
    seen: list[Region] = []  # confidential values the detection read shows and the text layer does not explain
    for index, page_words in detected.items():
        page = text_pages[index]
        found = unexplained(_page_of(page_words, page), said[index])
        seen.extend(Region(index, kind, box) for kind, box in found if kind in VALUE_KINDS)  # type: ignore[arg-type]
        for line in lines:
            x0, top, x1, bottom = (line.box[0] / page.width, line.box[1] / page.height, line.box[2] / page.width,
                                   line.box[3] / page.height)
            if line.page == index and any(x0 <= (b[0] + b[2]) / 2 <= x1 and top <= (b[1] + b[3]) / 2 <= bottom
                                          for _, b in found):
                suspicious.append(line)
    if not suspicious:
        return GlyphCheck(warnings=tuple(warnings))
    confirmed: dict[int, set[str]] = {}
    reads: list[dict[int, set[str]]] = []
    try:
        for text_px in CONFIRM_TEXT_PX:
            dpis = [max(MIN_CONFIRM_DPI, min(MAX_CONFIRM_DPI, text_px * 72.0 / line.size)) for line in suspicious]
            words = _read(doc, suspicious, dpis, deadline=cutoff)
            kinds: dict[int, set[str]] = {}
            for index, page_words in words.items():
                found = unexplained(_page_of(page_words, text_pages[index]), said[index])
                if found:
                    kinds[index] = {kind for kind, _ in found}
            reads.append(kinds)
    except (ocr.OcrBudgetExceeded, ocr.OcrTooManyWords):  # not confirmed either way: paint what was seen
        return GlyphCheck(warnings=(*warnings, NOT_READ), painted=tuple(seen))
    except (ocr.OcrFailed, ocr.OcrUnavailable):
        return GlyphCheck(warnings=(*warnings, UNAVAILABLE), painted=tuple(seen))
    for index in reads[0]:
        if all(index in kinds for kinds in reads[1:]):
            confirmed[index] = set.union(*(kinds[index] for kinds in reads))
    if not confirmed:
        return GlyphCheck(warnings=tuple(warnings))
    fields = sorted({FIELD_OF_KIND.get(kind, F.TOTAL_AMOUNT).value for kinds in confirmed.values() for kind in kinds})
    warnings.extend([*(f"{MISMATCH}:{name}" for name in fields), IGNORED])
    return GlyphCheck(tuple(sorted(confirmed)), tuple(dict.fromkeys(warnings)), (MISMATCH,))
