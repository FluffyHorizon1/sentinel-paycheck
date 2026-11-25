"""Rendered content the text layer does not account for: images and annotation appearances on text-layer pages.

Threat (review finding N4; CWE-200 exposure of sensitive information, CWE-451 UI misrepresentation): a page with a
normal text layer is read from that layer, so whatever it *draws* without text - a pasted image of the bank-details
box (a common real-world invoice style), an annotation appearance stream - used to be neither OCR'd, nor extracted,
nor redacted. The "redacted" preview showed those bank details legibly (PRIV-01 bypassed), and a fraudster could put
new bank details only in an image while the text layer kept the genuine ones for the fraud checks to compare.

Detection: what the preview shows, minus what the page draws without images and annotations
---------------------------------------------------------------------------------------------
A text-layer page qualifies when PDFium lists an annotation or an image object anywhere in it (Form XObjects are
walked; inline images are image objects too). It is rendered twice in grey at the preview's own scale and with the
preview's flags: once as shown, once - on a second page handle - with every image object deactivated
(``FPDFPageObj_SetIsActive``) and annotations off. Pixels that differ by at least
:data:`~paycheck.document.limits.UNACCOUNTED_DIFF_THRESHOLD` grey levels are exactly the ink that images and
annotations add to what a viewer sees: after clipping, masks, transforms, blend modes and occlusion by later
content, and after PDFium's own decisions on annotations (flags, generated appearances, optional content, widgets -
see :mod:`paycheck.document.render`). Rotated, clipped or tiled images, images behind text and annotations whose
flags may or may not hide them therefore need no rules of their own: the preview is the oracle. The difference is
pooled into a :data:`~paycheck.document.limits.UNACCOUNTED_CELL_PT` grid, dilated by one cell and split into
8-connected components (run-length union-find; pure Pillow and Python, as the worker blocks numpy). Each component's
box is a region.

Reading
-------
Regions are rendered again at the OCR resolution (``ocr_dpi``) with the preview's flags and read like OCR'd pages
(:func:`paycheck.document.ocr.ocr_regions`: deskew, noise gate, ``--psm 3``, one tesseract start). They are read
smallest first, within these bounds (all in :mod:`paycheck.document.limits`):

* at most ``REGION_OCR_MAX_REGIONS`` regions;
* at most ``REGION_OCR_MAX_PIXELS`` per region and ``REGION_OCR_MAX_TOTAL_PIXELS`` in all;
* never within the last ``REGION_OCR_RESERVE_S`` of the budget.

A read is *doubtful* when the region's ink is text - at least ``MIN_GLYPHS`` glyph-like blobs (:func:`glyph_count`:
logos, photos, signatures and gradients have none) - that the read did not convincingly get (few confident
characters, or a mean word confidence under ``GOOD_READ``: upside-down text reads as confident-looking garbage). The
text is then probably turned (an image drawn at an angle, an appearance stream with a rotation), mirrored or
stylised. The region is read again turned to the angle that levels its lines, both ways up, and keeps the better
read. Whatever that read gets, OCR cannot vouch for the region, so it is also painted whole.

OCR words repeating the visible text-layer word under them (text printed over a background image) are dropped. The
rest join that page's text-layer words in a **merged page** (source ``ocr``, text-layer frame), so a text-layer
label pairs with a pasted value.

* **Extraction** - candidates of the merged pages that contain a region word are *region candidates*. A field the
  text layer does not yield is taken from them (``source="ocr"``). Otherwise they never outrank the text layer; for
  the bank fields and the total they join its selection as alternatives (ambiguity penalty,
  ``multiple-values:<f>``).
* **Visual cross-check** - a labelled region value of a money-moving field (an IBAN needs no label: MOD 97-10) that
  contradicts the text-layer value is re-read twice (:func:`paycheck.document.visual.corroborate`). If any read
  shows the text-layer value, the region read was a misread and is dropped. If two of three agree on another valid
  value, the page shows a sort code, account number, IBAN or total that the text layer does not say: warning
  ``text-layer-visual-mismatch:<f>`` and risk flag ``text-layer-visual-mismatch``.
* **Redaction** - the merged pages go through rules 1, 2 and 4 of :mod:`paycheck.document.regions`, so bank
  details, phone numbers and e-mail addresses in an image become sensitive regions and are painted in the redacted
  preview. Their phone numbers join ``phone_numbers``.

Fail closed (confidentiality)
-----------------------------
A region that is not read - beyond the bounds, out of time, or tesseract failing - is painted whole: a
``bank_block`` region (kinds are advisory; its content is unknown and may be bank details) with warning
``drawn-content-not-read`` (``visual-check-unavailable`` instead when tesseract failed or is missing). So is a
region whose read is doubtful (above), and a page whose objects cannot be walked or rendered within the bounds.
``page-text-truncated`` keeps its own meaning: a text layer cut at the word and character bounds. A region that is
read and holds nothing confidential (a logo) is left as it is.

Not covered: images inside patterns, Type 3 glyph procedures and soft-mask groups (not page objects); vector
outlines; content that is neither readable nor text-like to :func:`glyph_count` (isoluminant colours, handwriting,
QR codes); values in turned text are extracted only as far as the turned read and line building recover them.
"""

from __future__ import annotations

import re
import statistics
import time
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Final

from paycheck.contracts import BANK_FIELDS, FieldName
from paycheck.document import ocr, visual
from paycheck.document import values as vp
from paycheck.document.extract import (
    AMBIGUITY_WEIGHT,
    POSITION_RIGHT,
    STRENGTH_SCAN_SORT_CODE,
    Candidate,
    CandidateSet,
    Selection,
    _make_candidate,
    find_candidates,
    mask_for,
    phone_scan,
    select,
    select_all,
)
from paycheck.document.layout import PageText, Word, normalised_bbox, unrotate_box
from paycheck.document.limits import (
    MAX_WORDS_PER_PAGE,
    REGION_OCR_MAX_PIXELS,
    REGION_OCR_MAX_REGIONS,
    REGION_OCR_MAX_TOTAL_PIXELS,
    REGION_OCR_RESERVE_S,
    UNACCOUNTED_CELL_PT,
    UNACCOUNTED_DIFF_THRESHOLD,
    UNACCOUNTED_MAX_COMPONENTS,
    UNACCOUNTED_MAX_FORM_DEPTH,
    UNACCOUNTED_MAX_PAGE_OBJECTS,
)
from paycheck.document.regions import Region, collect
from paycheck.document.render import RenderError, preview_scale, render_gray

if TYPE_CHECKING:  # pragma: no cover
    import pypdfium2 as pdfium
    from PIL import Image

F = FieldName
Box = tuple[float, float, float, float]

WHOLE_PAGE: Final[Box] = (0.0, 0.0, 1.0, 1.0)
NOT_READ: Final = "drawn-content-not-read"  # drawn content painted whole unread: bounds, budget, OCR cannot vouch
UNAVAILABLE: Final = "visual-check-unavailable"  # a region painted unread because tesseract failed or is missing
MISMATCH: Final = "text-layer-visual-mismatch"
MAX_CELL_PX: Final = 16  # Image.reduce averages with rounding: one inked pixel still yields >= 1 up to ~22 px cells
MIN_REGION_PT: Final = 1.0  # a box narrower or lower than this cannot be rendered as a crop
REPEAT_COVER: Final = 0.5  # share of an OCR word lying on text-layer words before their texts are compared
# Doubtful read: ink with at least MIN_GLYPHS glyph-like blobs (text) of which the read got under UNREAD_FRACTION as
# confident characters, or got them at a mean word confidence under GOOD_READ (tesseract reads upside-down text as
# confident-looking garbage: mean 0.47 measured, against 0.9+ for clean upright text) - turned, mirrored, stylised or
# faint text, a barcode. Logos, photos, signatures and gradients have (next to) no glyph-like blobs and are left alone
# (measured: 0 each; text in any orientation 13-56, one line 13+).
MIN_GLYPHS: Final = 8
UNREAD_FRACTION: Final = 0.4
GOOD_READ: Final = 0.75
CONFIDENT_WORD: Final = 0.5
LEVEL_DEGREES: Final = 5.0  # within this of level the read was already deskewed: only the upside-down turn is tried
GLYPH_SIDE: Final = 400  # px, longest side of the thumbnail glyphs are counted on
# Region values that may contest a text-layer money field: labelled ones (an unlabelled nn-nn-nn may be a product
# code), any MOD 97-10-valid IBAN, totals behind a specific label (a bare "Total" heads line-item columns).
CONTEST_MIN_STRENGTH: Final[dict[FieldName, float]] = {
    F.SORT_CODE: 0.8, F.ACCOUNT_NUMBER: 0.8, F.IBAN: 0.0, F.TOTAL_AMOUNT: 0.9,
}
# Fields where another visible value is worth an ambiguity penalty next to the text layer's (the payee and the amount)
COMPETING_FIELDS: Final = BANK_FIELDS | {F.TOTAL_AMOUNT}
_RUN: Final = re.compile(rb"[^\x00]+")
_DIFF_LUT: Final = [0] * UNACCOUNTED_DIFF_THRESHOLD + [255] * (256 - UNACCOUNTED_DIFF_THRESHOLD)
_INK_LUT: Final = [255] * UNACCOUNTED_DIFF_THRESHOLD + [0] * (256 - UNACCOUNTED_DIFF_THRESHOLD)  # black = added ink
_ANY_LUT: Final = [0] + [255] * 255
_GRID: Final = 32.0  # spatial index cell for the repeat check, points


def _intersects(a: Box, b: Box) -> bool:
    return a[0] <= b[2] and b[0] <= a[2] and a[1] <= b[3] and b[1] <= a[3]


def _union(a: Box, b: Box) -> Box:
    return (min(a[0], b[0]), min(a[1], b[1]), max(a[2], b[2]), max(a[3], b[3]))


def merge_overlapping(boxes: Iterable[Box]) -> list[Box]:
    """Union every group of overlapping (or touching) boxes."""
    out: list[Box] = []
    for box in sorted(boxes):
        while True:
            hit = next((k for k, other in enumerate(out) if _intersects(other, box)), None)
            if hit is None:
                break
            box = _union(box, out.pop(hit))
        out.append(box)
    return sorted(out, key=lambda b: (b[1], b[0]))


# ---------------------------------------------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Detection:
    boxes: tuple[Box, ...]  # points, top-left origin, the page as PDFium renders it (the visible page)
    width: float
    height: float


def image_objects(page: pdfium.PdfPage) -> list[Any] | None:
    """Handles of every image object PDFium draws for the page, Form XObjects walked; ``None`` beyond the bounds
    (:data:`UNACCOUNTED_MAX_PAGE_OBJECTS` objects, :data:`UNACCOUNTED_MAX_FORM_DEPTH` levels) or if PDFium cannot
    list them - the caller then cannot vouch for the page and paints it whole."""
    import pypdfium2.raw as pdfium_c

    found: list[Any] = []
    visited = 0
    stack: list[tuple[Any, int]] = [(None, 0)]
    while stack:
        form, depth = stack.pop()
        count = pdfium_c.FPDFPage_CountObjects(page.raw) if form is None else pdfium_c.FPDFFormObj_CountObjects(form)
        if count < 0:
            return None
        for i in range(count):
            visited += 1
            if visited > UNACCOUNTED_MAX_PAGE_OBJECTS:
                return None
            obj = pdfium_c.FPDFPage_GetObject(page.raw, i) if form is None else pdfium_c.FPDFFormObj_GetObject(form, i)
            if not obj:
                return None
            kind = pdfium_c.FPDFPageObj_GetType(obj)
            if kind == pdfium_c.FPDF_PAGEOBJ_IMAGE:
                found.append(obj)
            elif kind == pdfium_c.FPDF_PAGEOBJ_FORM:
                if depth + 1 > UNACCOUNTED_MAX_FORM_DEPTH:
                    return None
                stack.append((obj, depth + 1))
    return found


def has_sources(doc: pdfium.PdfDocument, index: int) -> bool | None:
    """Whether the page has an annotation or an image object (``None``: cannot tell)."""
    import pypdfium2.raw as pdfium_c

    page = doc[index]
    try:
        annotations = pdfium_c.FPDFPage_GetAnnotCount(page.raw)
        if annotations != 0:
            return True if annotations > 0 else None
        images = image_objects(page)
        return None if images is None else bool(images)
    finally:
        page.close()


def components(grid: Image.Image) -> list[tuple[int, int, int, int]]:
    """Boxes ``[x0, y0, x1, y1)`` (cells) of the 8-connected components of ``grid``'s non-zero cells."""
    width, height = grid.size
    data = grid.tobytes()
    parent: list[int] = []
    runs: list[tuple[int, int, int]] = []  # (row, start, end) per run

    def find(i: int) -> int:
        root = i
        while parent[root] != root:
            root = parent[root]
        while parent[i] != root:
            parent[i], i = root, parent[i]
        return root

    previous: list[tuple[int, int, int]] = []  # (start, end, run id) of the row above
    for y in range(height):
        current: list[tuple[int, int, int]] = []
        j = 0
        base = y * width
        for match in _RUN.finditer(data, base, base + width):
            start, end = match.start() - base, match.end() - base
            run = len(parent)
            parent.append(run)
            runs.append((y, start, end))
            while j < len(previous) and previous[j][1] < start:
                j += 1
            k = j
            while k < len(previous) and previous[k][0] <= end:  # 8-connected: [start-1, end] meets the run above
                a, b = find(run), find(previous[k][2])
                if a != b:
                    parent[a] = b
                k += 1
            current.append((start, end, run))
        previous = current
    boxes: dict[int, list[int]] = {}
    for run, (y, start, end) in enumerate(runs):
        box = boxes.setdefault(find(run), [start, y, end, y + 1])
        box[0], box[1], box[2], box[3] = min(box[0], start), min(box[1], y), max(box[2], end), max(box[3], y + 1)
    return [(b[0], b[1], b[2], b[3]) for b in boxes.values()]


def detect(doc: pdfium.PdfDocument, index: int) -> Detection | None:
    """Where images and annotations change what the page's preview shows (see the module docstring).

    Empty when the page has neither; ``None`` when it cannot be checked within the bounds.
    """
    import pypdfium2.raw as pdfium_c
    from PIL import ImageChops, ImageFilter

    shown, bare = doc[index], doc[index]  # separate handles: deactivating objects on one never touches the other
    try:
        width, height = shown.get_size()
        annotations = pdfium_c.FPDFPage_GetAnnotCount(shown.raw)
        images = image_objects(bare)
        if images is None or annotations < 0:
            return None
        if not images and annotations == 0:
            return Detection((), width, height)
        scale = preview_scale(shown)
        full = render_gray(shown, scale=scale, draw_annots=True)
        for obj in images:
            if not pdfium_c.FPDFPageObj_SetIsActive(obj, False):
                return None
        without = render_gray(bare, scale=scale, draw_annots=False)
    finally:
        bare.close()
        shown.close()
    if full.size != without.size:
        return None
    mask = ImageChops.difference(full, without).point(_DIFF_LUT)
    cell = max(1, min(MAX_CELL_PX, round(UNACCOUNTED_CELL_PT * scale)))
    grid = (mask.reduce(cell) if cell > 1 else mask).point(_ANY_LUT).filter(ImageFilter.MaxFilter(3))
    cells = components(grid)
    if len(cells) > UNACCOUNTED_MAX_COMPONENTS:
        bbox = grid.getbbox()
        cells = [bbox] if bbox is not None else []
    unit = cell / scale
    boxes = [
        (max(0.0, x0 * unit), max(0.0, y0 * unit), min(width, x1 * unit), min(height, y1 * unit))
        for x0, y0, x1, y1 in cells
    ]
    usable = [b for b in boxes if b[2] - b[0] >= MIN_REGION_PT and b[3] - b[1] >= MIN_REGION_PT]
    return Detection(tuple(merge_overlapping(usable)), width, height)


# ---------------------------------------------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Item:
    page: int
    box: Box  # points, PDFium frame
    width: float
    height: float

    def region(self) -> Region:
        return Region(self.page, "bank_block", normalised_bbox(self.box, self.width, self.height))


@dataclass(frozen=True, slots=True)
class RegionScan:
    """What the text-layer pages draw beyond their text layer, read or painted."""

    merged: tuple[PageText, ...] = ()  # text-layer words + region words, one per page with region words
    region_words: Mapping[int, tuple[Word, ...]] = field(default_factory=dict)  # page -> words (text-layer frame)
    painted: tuple[Region, ...] = ()  # regions painted unread (fail closed)
    warnings: tuple[str, ...] = ()
    regions_read: int = 0

    @property
    def chars(self) -> int:
        return sum(len(w.text) for words in self.region_words.values() for w in words)


def _key(text: str) -> str:
    return "".join(ch for ch in text.casefold() if ch.isalnum())


def _cells(box: Box) -> Iterator[tuple[int, int]]:
    x0, top, x1, bottom = (max(-1e6, min(1e6, v)) for v in box)
    for ix in range(int(x0 // _GRID), int(x1 // _GRID) + 1):
        for iy in range(int(top // _GRID), int(bottom // _GRID) + 1):
            yield ix, iy


def _overlap(a: Word, b: Word) -> float:
    w = min(a.x1, b.x1) - max(a.x0, b.x0)
    h = min(a.bottom, b.bottom) - max(a.top, b.top)
    return w * h if w > 0 and h > 0 else 0.0


def repeats_text_layer(word: Word, index: Mapping[tuple[int, int], Sequence[Word]]) -> bool:
    """True if an OCR word lies on visible text-layer words with the same text (text over a background image).

    "Same" is strict - equal alphanumerics, or a piece of the words it lies on (tesseract splitting a word) - so
    anything that reads differently is kept as new content: a misread of the text layer is weeded out later by the
    corroborating reads, not here.
    """
    nearby = {id(w): w for key in _cells((word.x0, word.top, word.x1, word.bottom)) for w in index.get(key, ())}
    under = sorted((w for w in nearby.values() if _overlap(word, w) > 0), key=lambda w: w.x0)
    area = max((word.x1 - word.x0) * word.height, 1e-6)
    if not under or sum(_overlap(word, w) for w in under) < REPEAT_COVER * area:
        return False
    ocr_key, joined = _key(word.text), "".join(_key(w.text) for w in under)
    return not ocr_key or ocr_key == joined or (len(ocr_key) >= 2 and ocr_key in joined)


def _to_frame(word: Word, item: _Item, crop: Image.Image, page: PageText) -> Word:
    """A crop-pixel word in the text-layer frame (points, visible page; PDFium's and pdfplumber's sizes agree)."""
    x0, top, x1, bottom = item.box
    sx, sy = (x1 - x0) / max(crop.width, 1), (bottom - top) / max(crop.height, 1)
    fx, fy = page.width / item.width, page.height / item.height
    return Word(word.text, (x0 + word.x0 * sx) * fx, (top + word.top * sy) * fy, (x0 + word.x1 * sx) * fx,
                (top + word.bottom * sy) * fy, word.conf)


def _plan(items: Sequence[_Item], scale: float) -> tuple[list[_Item], list[_Item]]:
    """(read, painted): smallest regions first, within the count, per-region and total pixel bounds."""

    def pixels(item: _Item) -> float:
        return (item.box[2] - item.box[0]) * (item.box[3] - item.box[1]) * scale * scale

    read: list[_Item] = []
    painted: list[_Item] = []
    total = 0.0
    for item in sorted(items, key=lambda it: (pixels(it), it.page, it.box[1], it.box[0])):
        size = pixels(item)
        if len(read) < REGION_OCR_MAX_REGIONS and size <= REGION_OCR_MAX_PIXELS and total + size <= REGION_OCR_MAX_TOTAL_PIXELS:
            read.append(item)
            total += size
        else:
            painted.append(item)
    return read, painted


def glyph_count(gray: Image.Image) -> int:
    """Glyph-like ink blobs of a crop: components (on a thumbnail) of similar size - the median blob's longer side
    within 0.4x..2.5x, neither side beyond 2.5x - ignoring specks and blobs over a quarter of the area. Measured on
    the longer side, so it does not depend on how the text is turned."""
    small = gray.copy()
    small.thumbnail((GLYPH_SIDE, GLYPH_SIDE))
    mask = small.point(lambda v: 255 if v < 160 else 0)
    area = mask.width * mask.height
    sizes = [
        (max(b[2] - b[0], b[3] - b[1]), min(b[2] - b[0], b[3] - b[1]))
        for b in components(mask)
        if max(b[2] - b[0], b[3] - b[1]) >= 2 and (b[2] - b[0]) * (b[3] - b[1]) < 0.25 * area
    ]
    if not sizes:
        return 0
    median = sorted(longer for longer, _ in sizes)[len(sizes) // 2]
    return sum(1 for longer, shorter in sizes if 0.4 * median <= longer <= 2.5 * median and shorter <= 2.5 * median)


def _confident_chars(words: Iterable[Word]) -> int:
    return sum(len(w.text) for w in words if w.conf >= CONFIDENT_WORD)


def _read_score(words: Iterable[Word]) -> float:
    return sum(len(w.text) * w.conf for w in words)


def _unread(glyphs: int, words: Sequence[Word]) -> bool:
    """Text-like ink (``glyphs``) that ``words`` do not convincingly read."""
    if glyphs < MIN_GLYPHS:
        return False
    mean = statistics.fmean(w.conf for w in words) if words else 0.0
    return _confident_chars(words) < UNREAD_FRACTION * glyphs or mean < GOOD_READ


def _read_turned(
    images: Sequence[Image.Image], added: Sequence[Image.Image], words_per_item: list[list[Word]], *, deadline: float
) -> tuple[list[int], bool]:
    """Re-read regions whose added ink is text the level read did not get, turned to the angle that levels its lines.

    Such text can be turned (a pasted image drawn at an angle, an annotation appearance with a rotation) or not
    machine-readable at all; either way the read cannot vouch for it, so the caller paints these regions whole. Both
    ``a`` and ``a + 180`` (:func:`paycheck.document.ocr.estimate_orientation`, on the added ink) are read in one
    tesseract run, within ``REGION_OCR_MAX_TOTAL_PIXELS`` again, and the better read replaces the level one in
    ``words_per_item`` (boxes turned back, :func:`~paycheck.document.layout.unrotate_box`). Returns those regions
    and whether any of them stayed unread.
    """
    from PIL import Image as PILImage

    glyphs = {k: glyph_count(ink) for k, ink in enumerate(added)}
    turned = [k for k in glyphs if _unread(glyphs[k], words_per_item[k])]
    if not turned:
        return [], False
    jobs: list[tuple[int, float, Image.Image]] = []
    budget = REGION_OCR_MAX_TOTAL_PIXELS
    for k in turned:
        angle = ocr.estimate_orientation(added[k])
        level = min(angle, 180.0 - angle) <= LEVEL_DEGREES  # the level read covered this angle (it deskews)
        for a in ((angle + 180.0,) if level else (angle, angle + 180.0)):
            rotated = images[k].rotate(a, resample=PILImage.Resampling.BILINEAR, expand=True, fillcolor=255)
            if rotated.width * rotated.height <= budget:
                budget -= rotated.width * rotated.height
                jobs.append((k, a, rotated))
    try:
        reads = ocr.ocr_regions([rotated for _, _, rotated in jobs], deadline=deadline) if jobs else []
    except (ocr.OcrBudgetExceeded, ocr.OcrTooManyWords, ocr.OcrFailed, ocr.OcrUnavailable):
        return turned, True
    for (k, a, rotated), words in zip(jobs, reads, strict=True):
        if _read_score(words) > _read_score(words_per_item[k]):
            width, height = images[k].size
            back = [(w, unrotate_box((w.x0, w.top, w.x1, w.bottom), a, images[k].size, rotated.size)) for w in words]
            words_per_item[k] = [Word(w.text, max(0.0, b[0]), max(0.0, b[1]), min(width, b[2]), min(height, b[3]), w.conf)
                                 for w, b in back if min(width, b[2]) > max(0.0, b[0]) and min(height, b[3]) > max(0.0, b[1])]
    return turned, any(_unread(glyphs[k], words_per_item[k]) for k in turned)


def _render_crops(
    doc: pdfium.PdfDocument, items: Sequence[_Item], scale: float
) -> dict[int, tuple[Image.Image, Image.Image]]:
    """Per region (keyed by position in ``items``; missing: not renderable) its crop at the OCR scale with the
    preview's flags, and the ink images and annotations add to it - black where the crop differs from the same crop
    rendered without them, as in :func:`detect`. The read uses the crop; whether ink is text the read missed is
    judged on the added ink alone, so text-layer glyphs the crop's margin cuts through do not count."""
    import pypdfium2 as pdfium
    import pypdfium2.raw as pdfium_c
    from PIL import ImageChops

    crops: dict[int, tuple[Image.Image, Image.Image]] = {}
    by_page: dict[int, list[int]] = defaultdict(list)
    for k, item in enumerate(items):
        by_page[item.page].append(k)
    for page_index, members in by_page.items():
        shown, bare = doc[page_index], doc[page_index]
        try:
            images = image_objects(bare) or []
            for obj in images:
                pdfium_c.FPDFPageObj_SetIsActive(obj, False)
            for k in members:
                item = items[k]
                x0, top, x1, bottom = item.box
                margins = (x0, item.height - bottom, item.width - x1, top)
                try:
                    crop = render_gray(shown, scale=scale, crop=margins)
                    without = render_gray(bare, scale=scale, crop=margins, draw_annots=False)
                except (pdfium.PdfiumError, RenderError, ValueError, OSError):
                    continue
                added = ImageChops.difference(crop, without).point(_INK_LUT) if without.size == crop.size else crop
                crops[k] = (crop, added)
        finally:
            bare.close()
            shown.close()
    return crops


def scan(doc: pdfium.PdfDocument, text_pages: Mapping[int, PageText], *, ocr_dpi: int, deadline: float) -> RegionScan:
    """Detect, read and merge the unaccounted content of ``text_pages`` (index -> the text-layer page read)."""
    import pypdfium2 as pdfium

    painted: list[Region] = []
    warnings: list[str] = []
    found: list[_Item] = []
    cutoff = deadline - REGION_OCR_RESERVE_S
    for index in sorted(text_pages):
        if time.monotonic() > cutoff:
            if has_sources(doc, index) is not False:
                painted.append(Region(index, "bank_block", WHOLE_PAGE))
                warnings.append(NOT_READ)
            continue
        try:
            detection = detect(doc, index)
        except (pdfium.PdfiumError, RenderError, ValueError, OSError):
            detection = None
        if detection is None:  # it has images or annotations, but they cannot be located
            painted.append(Region(index, "bank_block", WHOLE_PAGE))
            warnings.append(NOT_READ)
            continue
        found.extend(_Item(index, box, detection.width, detection.height) for box in detection.boxes)
    scale = ocr_dpi / 72.0
    to_read, over = _plan(found, scale)
    if over:
        painted.extend(item.region() for item in over)
        warnings.append(NOT_READ)

    def unread(items: Iterable[_Item], warning: str) -> RegionScan:
        painted.extend(item.region() for item in items)
        warnings.append(warning)
        return RegionScan(painted=tuple(painted), warnings=tuple(dict.fromkeys(warnings)))

    if not to_read:
        return RegionScan(painted=tuple(painted), warnings=tuple(dict.fromkeys(warnings)))
    if not ocr.available():
        return unread(to_read, UNAVAILABLE)
    if time.monotonic() > cutoff:
        return unread(to_read, NOT_READ)
    crops = _render_crops(doc, to_read, scale)
    if len(crops) < len(to_read):  # a crop PDFium could not render
        painted.extend(item.region() for k, item in enumerate(to_read) if k not in crops)
        warnings.append(NOT_READ)
    readable = [to_read[k] for k in sorted(crops)]
    images = [crops[k][0] for k in sorted(crops)]
    added = [crops[k][1] for k in sorted(crops)]
    try:
        words_per_item = ocr.ocr_regions(images, deadline=cutoff)
    except (ocr.OcrBudgetExceeded, ocr.OcrTooManyWords):
        return unread(readable, NOT_READ)
    except (ocr.OcrFailed, ocr.OcrUnavailable):
        return unread(readable, UNAVAILABLE)
    turned, _ = _read_turned(images, added, words_per_item, deadline=cutoff)
    if turned:  # text the level read missed: OCR cannot vouch for it, so it is painted whole
        painted.extend(readable[k].region() for k in turned)
        warnings.append(NOT_READ)
    kept: dict[int, list[Word]] = defaultdict(list)
    layer_index: dict[int, dict[tuple[int, int], list[Word]]] = {}  # page -> its text-layer words by grid cell
    for item, image, read in zip(readable, images, words_per_item, strict=True):
        page = text_pages[item.page]
        cells = layer_index.get(item.page)
        if cells is None:
            cells = layer_index[item.page] = defaultdict(list)
            for w in page.words:
                for key in _cells((w.x0, w.top, w.x1, w.bottom)):
                    cells[key].append(w)
        for word in read:
            placed = _to_frame(word, item, image, page)
            if not repeats_text_layer(placed, cells):
                kept[item.page].append(placed)
    merged: list[PageText] = []
    region_words: dict[int, tuple[Word, ...]] = {}
    for page_index in sorted(kept):
        new = tuple(kept[page_index][:MAX_WORDS_PER_PAGE])
        if not new:
            continue
        page = text_pages[page_index]
        region_words[page_index] = new
        merged.append(replace(page, words=(*page.words, *new), source="ocr",
                              ocr_confidence=statistics.fmean(w.conf for w in new)))
    return RegionScan(tuple(merged), region_words, tuple(painted), tuple(dict.fromkeys(warnings)), len(readable))


# ---------------------------------------------------------------------------------------------------------------
# Extraction, the visual cross-check and redaction
# ---------------------------------------------------------------------------------------------------------------


def region_candidates(
    scan_result: RegionScan, main: CandidateSet
) -> tuple[dict[FieldName, list[Candidate]], CandidateSet | None]:
    """Candidates of the merged pages that contain a region word (and are not already a text-layer candidate), and
    the merged pages' own candidate set (for redaction).

    Unlabelled ``nn-nn-nn`` sort codes on region lines are added too: the extractor scans for them only when no sort
    code is labelled anywhere, but a text-layer label must not hide one printed in an image.
    """
    if not scan_result.merged:
        return {}, None
    found = find_candidates(scan_result.merged)
    centres = {page: [((w.x0 + w.x1) / 2, (w.top + w.bottom) / 2) for w in words]
               for page, words in scan_result.region_words.items()}

    def involves(c: Candidate) -> bool:
        x0, top, x1, bottom = c.box
        return any(x0 - 0.5 <= cx <= x1 + 0.5 and top - 0.5 <= cy <= bottom + 0.5 for cx, cy in centres.get(c.page, ()))

    def known(c: Candidate, pool: Iterable[Candidate]) -> bool:
        return any(o.key() == c.key() and o.page == c.page and _intersects(o.box, c.box) for o in pool)

    out: dict[FieldName, list[Candidate]] = {}
    for name, items in found.candidates.items():
        for cand in items:
            if involves(cand) and not known(cand, main.candidates.get(name, ())):
                out.setdefault(name, []).append(cand)
    for lines in found.lines:
        for line in lines:
            for parsed in vp.scan_sort_codes(line.text):
                scanned = _make_candidate(line, F.SORT_CODE, parsed, 0, STRENGTH_SCAN_SORT_CODE, POSITION_RIGHT, "scan")
                pool = (*main.candidates.get(F.SORT_CODE, ()), *out.get(F.SORT_CODE, ()))
                if scanned is not None and involves(scanned) and not known(scanned, pool):
                    out.setdefault(F.SORT_CODE, []).append(scanned)
    for items in out.values():
        items.sort(key=lambda c: (-c.score, c.order))
    return out, found


@dataclass(frozen=True, slots=True)
class Combined:
    selections: dict[FieldName, Selection]
    warnings: tuple[str, ...]
    risk_flags: tuple[str, ...]
    from_regions: frozenset[FieldName]  # fields whose value was read from a region


def _contests(name: FieldName, selection: Selection, cand: Candidate) -> bool:
    minimum = CONTEST_MIN_STRENGTH.get(name)
    return (minimum is not None and selection.best.source == "text-layer" and cand.validation == "valid"
            and cand.label_strength >= minimum)


def _with_alternatives(selection: Selection, others: Sequence[Candidate]) -> Selection:
    """``selection`` with region values as further alternatives: the ambiguity penalty of :func:`extract.select`."""
    best = max(selection.best.score, 1e-6)
    ratio = max(selection.ambiguity, min(1.0, max(c.score for c in others) / best))
    before, after = 1.0 - AMBIGUITY_WEIGHT * selection.ambiguity, 1.0 - AMBIGUITY_WEIGHT * ratio
    confidence = selection.confidence * after / before if before > 0 else selection.confidence
    return replace(selection, confidence=max(0.0, min(1.0, confidence)), alternatives=(*selection.alternatives, *others),
                   ambiguity=ratio)


def combine(
    doc: pdfium.PdfDocument,
    selections: Mapping[FieldName, Selection],
    region: Mapping[FieldName, Sequence[Candidate]],
    *,
    deadline: float,
) -> Combined:
    """Fold region candidates into the (visually checked) selections; contest money fields (module docstring)."""
    out = dict(selections)
    warnings: list[str] = []
    flags: list[str] = []
    taken: set[FieldName] = set()
    cutoff = deadline - REGION_OCR_RESERVE_S
    for name, items in region.items():
        selection = out.get(name)
        if selection is None:
            chosen = select(name, items)
            if chosen is not None:
                out[name] = chosen
                taken.add(name)
            continue
        if name not in COMPETING_FIELDS:
            continue  # e.g. a "Date:" on a received stamp: no reason to doubt the invoice's own (its region stays)
        seen = {selection.best.key(), *(alt.key() for alt in selection.alternatives)}
        others: list[Candidate] = []
        for cand in items:
            if cand.key() in seen:
                continue
            seen.add(cand.key())
            if _contests(name, selection, cand):
                verdict, value = visual.corroborate(doc, name, selection.best, cand, deadline=cutoff)
                if verdict == "same":
                    continue  # the region read was a misread of the text-layer value
                if verdict == "different":
                    if value is not None and value != cand.value:
                        cand = replace(cand, value=value)
                    warnings.append(f"{MISMATCH}:{name.value}")
                    flags.append(MISMATCH)
            others.append(cand)
        if others:
            out[name] = _with_alternatives(selection, others)
    return Combined(out, tuple(dict.fromkeys(warnings)), tuple(dict.fromkeys(flags)), frozenset(taken))


def merged_regions(scan_result: RegionScan, found: CandidateSet | None) -> tuple[list[Region], list[str]]:
    """Sensitive regions of the merged pages (rules 1, 2 and 4) plus every region painted unread, and the phone
    numbers the merged pages print (in reading order)."""
    regions = list(scan_result.painted)
    if found is None:
        return regions, []
    selections = select_all(found.candidates)
    numbers, hits = phone_scan(found.lines, mask_for(selections, found.lines))
    regions.extend(collect(found, selections, hits))
    return regions, numbers
