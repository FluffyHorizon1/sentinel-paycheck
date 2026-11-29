"""Text-layer extraction with pdfplumber (inside the sandbox): positioned words of *visible* glyphs per page.

Visibility model
----------------
A text layer can contain glyphs a viewer never shows, so that machine extraction reads something other than
what a human approves (CWE-451; the classic invoice-tampering tricks). Glyphs are examined in **content
order** - pdfminer's layout objects in the order the content streams paint them, with Form XObjects inlined and
streams appended by incremental updates last (ISO 32000-1 s8.2 painting model: later paint covers earlier
paint) - and dropped when they are:

* **occluded** - at least 60 % of the glyph box is covered by an opaque filled rectangle or unmasked image
  painted *later* (white-out box + retyped details, pasted screenshot). Rectangle occlusion only drops the
  glyphs: the replacement text painted on top stays in the text layer. Image occlusion marks the page for OCR,
  because what is visible there is pixels, not text;
* **low contrast** - the glyph colour is within 0.12 relative luminance of the background painted *before* it
  (the last opaque fill covering at least half of the glyph, else white paper). White-on-white is hidden;
  white-on-a-dark-band (a common header style) is not;
* **tiny** (< 2 pt) or **off-page**.

Every hidden glyph is dropped, but only hidden *letters and digits* count towards the page verdicts below:
punctuation cannot carry a bank detail or a label, and decorative separators ("=====") overflowing the page edge
are common in genuine documents (two corpus invoices).

Pages with low-contrast, tiny, off-page or image-occluded glyphs are reported in
:attr:`TextLayer.hidden_text_pages`; the worker then OCRs that page's *rendering* instead. Pages where text was
only removed from under later rectangles are reported in :attr:`TextLayer.occluded_pages` and keep their
(filtered) text layer. Both raise the ``hidden-text`` risk flag.

Not detectable from pdfminer's model: render mode 3 (invisible) text, clipping paths and transparency/blend
modes (``ExtGState`` ``ca``/``BM`` are not tracked, so a later fill is assumed opaque). The visual cross-check
(:mod:`paycheck.document.visual`) covers these by OCR'ing the rendered pixels under every money field.

Frame
-----
Coordinates are relative to the **visible page**: the CropBox clipped to the MediaBox (ISO 32000-1 s14.11.2 - page
contents are clipped to the crop box when displayed or printed). That is the area PDFium renders, so text-layer
boxes, the visual cross-check's crops and the previews share one frame, and a glyph outside the crop box is
*off-page* (hidden) instead of being read as if a viewer showed it. pdfplumber reports positions relative to the
MediaBox; for ``/Rotate``'d pages its CropBox is not mapped into the rotated frame (pdfplumber 0.11), so those
pages keep the MediaBox frame - their text layer is distrusted and the page is OCR'd from the rendering anyway.

Concealed glyphs
----------------
Glyphs the model drops are not discarded: they are grouped into words (:attr:`TextLayer.concealed`) so that
redaction (:mod:`paycheck.document.regions`, control C32) also covers what was printed but judged hidden - an
overlay invoice's original bank details, and anything a blind spot above (transparency) actually leaves visible.
They never reach field extraction. Glyphs entirely outside the visible page are not kept (nothing to redact).

Glyph shapes
------------
The text layer reports what a font's ``/ToUnicode`` map (or encoding) *says* a glyph is; the glyph drawn is whatever
the font program contains - an embedded font can draw "0" for every "A" (review finding R3-2). Visible words drawn
by a font whose shapes cannot be vouched for (:func:`glyphs_vouched`: anything but a non-embedded standard text font
with a consistent map) are reported in :attr:`TextLayer.unvouched`, and :mod:`paycheck.document.glyphs` reads them
back from the rendering. Every font the interpreter loads is examined - also fonts given as direct dictionaries,
which pdfminer does not cache - and a font *name* is vouched for only if every font of that name is.
"""

from __future__ import annotations

import io
import time
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from paycheck.document.layout import PageText, Word, normalise_word
from paycheck.document.limits import MAX_CHARS_PER_PAGE, MAX_WORDS_PER_PAGE

MIN_VISIBLE_FONT_SIZE: Final = 2.0  # points
MIN_CONTRAST: Final = 0.12  # relative luminance difference below which a glyph is invisible
OCCLUSION_FRACTION: Final = 0.6  # share of the glyph box a later opaque paint must cover
BACKGROUND_FRACTION: Final = 0.5  # share of the glyph box an earlier fill must cover to count as its background
MAX_PAINTS_PER_PAGE: Final = 5000  # more opaque paints than this: the page is treated as hidden (OCR it)
_GRID: Final = 32.0  # spatial index cell size, points


class TextLayerError(Exception):
    """pdfminer could not parse the document (malformed or encrypted)."""

    def __init__(self, message: str, *, password_required: bool = False) -> None:
        super().__init__(message)
        self.password_required = password_required


class BudgetExceeded(Exception):
    """The worker's time budget ran out."""


@dataclass(slots=True)
class TextLayer:
    pages: list[PageText] = field(default_factory=list)
    hidden_text_pages: set[int] = field(default_factory=set)  # OCR these pages' rendering
    occluded_pages: set[int] = field(default_factory=set)  # glyphs removed from under later opaque rectangles
    hidden_chars: int = 0
    occluded_chars: int = 0
    format_char_words: int = 0
    mixed_script_words: int = 0
    truncated_pages: set[int] = field(default_factory=set)
    page_count: int = 0
    rotated_pages: set[int] = field(default_factory=set)
    concealed: dict[int, tuple[Word, ...]] = field(default_factory=dict)  # page -> words of dropped glyphs
    # page -> visible words drawn by a font whose glyph shapes cannot be vouched for (see glyphs_vouched): what they
    # show is read back from the rendering (paycheck.document.glyphs)
    unvouched: dict[int, tuple[Word, ...]] = field(default_factory=dict)


# Text fonts PDFium draws from its own built-in glyphs when the document does not embed them (ISO 32000-1 s9.6.2.2).
STANDARD_TEXT_FONTS: Final = frozenset({
    "Helvetica", "Helvetica-Bold", "Helvetica-Oblique", "Helvetica-BoldOblique",
    "Times-Roman", "Times-Bold", "Times-Italic", "Times-BoldItalic",
    "Courier", "Courier-Bold", "Courier-Oblique", "Courier-BoldOblique",
})


def _embeds_program(spec: Any) -> bool:
    """Whether a font dictionary's own ``/FontDescriptor`` carries a font program (unknown counts as yes)."""
    from pdfminer.pdftypes import resolve1

    try:
        descriptor = resolve1(spec.get("FontDescriptor")) if isinstance(spec, dict) else None
    except Exception:  # hostile input: what cannot be resolved cannot be vouched for
        return True
    if descriptor is None:
        return False
    return not isinstance(descriptor, dict) or any(key in descriptor for key in ("FontFile", "FontFile2", "FontFile3"))


def glyphs_vouched(font: Any, spec: Any = None) -> bool:
    """Whether the glyphs ``font`` draws are the characters the text layer reports for them (review finding R3-2).

    True only for a non-embedded standard Type 1 text font: PDFium draws it with its own built-in glyphs, chosen by
    the glyph names of the font's encoding, and pdfminer reports the characters of those same names - unless a
    ``/ToUnicode`` map says otherwise, so every entry of one must agree with the encoding. Any embedded font program
    (its glyph shapes are the document's: a "0" can be drawn for "A"), a Type 3 font (glyphs are content streams), a
    CID or TrueType font, or a disagreeing ToUnicode map cannot be vouched for.

    Embedding is judged on the document's own font dictionary ``spec``: for a standard name pdfminer replaces the
    descriptor with its built-in metrics, but PDFium draws the embedded program (a "Helvetica" can carry any glyphs).
    """
    if type(font).__name__ != "PDFType1Font" or getattr(font, "basefont", None) not in STANDARD_TEXT_FONTS:
        return False  # PDFTrueTypeFont subclasses PDFType1Font, so the exact type is checked; the document's own
        # name is (pdfminer reports "Arial" as "Helvetica", but PDFium substitutes for it by other rules)
    if spec is None or _embeds_program(spec):
        return False
    unicode_map = getattr(font, "unicode_map", None)
    if unicode_map is None:
        return True
    mapping, encoding = getattr(unicode_map, "cid2unichr", None), getattr(font, "cid2unicode", None)
    if not isinstance(mapping, dict) or not isinstance(encoding, dict):
        return False
    return all(
        isinstance(text, str) and isinstance(encoding.get(cid), str)
        and unicodedata.normalize("NFKC", text) == unicodedata.normalize("NFKC", encoding[cid])
        for cid, text in mapping.items()
    )


# ---------------------------------------------------------------------------------------------------------------
# Colour and geometry helpers
# ---------------------------------------------------------------------------------------------------------------


def luminance(colour: object) -> float | None:
    """Approximate relative luminance (0 black .. 1 white) of a DeviceGray/RGB/CMYK colour, else ``None``."""
    if isinstance(colour, (int, float)) and not isinstance(colour, bool):
        values = [float(colour)]
    elif isinstance(colour, Sequence) and not isinstance(colour, (str, bytes)):
        try:
            values = [float(v) for v in colour]
        except (TypeError, ValueError):
            return None
    else:
        return None
    if not values or not all(0.0 <= v <= 1.0 for v in values):
        return None
    if len(values) == 1:
        return values[0]
    if len(values) == 3:
        r, g, b = values
    elif len(values) == 4:
        c, m, y, k = values
        r, g, b = (1 - c) * (1 - k), (1 - m) * (1 - k), (1 - y) * (1 - k)
    else:
        return None
    return 0.2126 * r + 0.7152 * g + 0.0722 * b  # ITU-R BT.709 weights


Box = tuple[float, float, float, float]


def _box(obj: dict[str, Any]) -> Box:
    return float(obj["x0"]), float(obj["top"]), float(obj["x1"]), float(obj["bottom"])


def _covered_fraction(glyph: Box, paint: Box) -> float:
    gx0, gt, gx1, gb = glyph
    area = max(gx1 - gx0, 1e-6) * max(gb - gt, 1e-6)
    w = min(gx1, paint[2]) - max(gx0, paint[0])
    h = min(gb, paint[3]) - max(gt, paint[1])
    return (w * h) / area if w > 0 and h > 0 else 0.0


@dataclass(frozen=True, slots=True)
class _Paint:
    seq: int
    box: Box
    luminance: float | None  # None for images (unknown pixels)
    image: bool


def _image_is_opaque(obj: dict[str, Any]) -> bool:
    if obj.get("imagemask"):
        return False  # stencil mask: paints only where its bits are set
    attrs = getattr(obj.get("stream"), "attrs", None)
    return not (isinstance(attrs, dict) and any(key in attrs for key in ("SMask", "Mask", "/SMask", "/Mask")))


class _PaintIndex:
    """Uniform-grid spatial index over opaque paints (bounded work per glyph)."""

    def __init__(self, paints: Iterable[_Paint]) -> None:
        self.cells: dict[tuple[int, int], list[_Paint]] = {}
        for paint in paints:
            for key in self._keys(paint.box):
                self.cells.setdefault(key, []).append(paint)

    @staticmethod
    def _keys(box: Box) -> Iterable[tuple[int, int]]:
        x0, top, x1, bottom = (max(-1e6, min(1e6, v)) for v in box)
        for ix in range(int(x0 // _GRID), int(x1 // _GRID) + 1):
            for iy in range(int(top // _GRID), int(bottom // _GRID) + 1):
                yield ix, iy

    def near(self, box: Box) -> list[_Paint]:
        seen: dict[int, _Paint] = {}
        for key in self._keys(box):
            for paint in self.cells.get(key, ()):
                seen[paint.seq] = paint
        return list(seen.values())


@dataclass(slots=True)
class Visibility:
    visible: list[dict[str, Any]] = field(default_factory=list)
    hidden: int = 0  # low contrast, tiny, off-page, under an image
    occluded: int = 0  # under a later opaque rectangle
    complex_page: bool = False
    concealed: list[dict[str, Any]] = field(default_factory=list)  # dropped glyphs that lie on the page


def _clip(box: Box, width: float, height: float) -> Box:
    return max(box[0], 0.0), max(box[1], 0.0), min(box[2], width), min(box[3], height)


def _off_page(box: Box, width: float, height: float) -> bool:
    return box[2] <= 0 or box[0] >= width or box[3] <= 0 or box[1] >= height


def visible_chars(
    objects: Sequence[dict[str, Any]], width: float, height: float, *, origin: tuple[float, float] = (0.0, 0.0)
) -> Visibility:
    """Apply the visibility model to pdfplumber layout objects given **in content order**.

    ``origin`` is the top-left corner of the visible page in the objects' coordinates (see "Frame" above); the
    returned char dicts are pdfplumber's own (unshifted).
    """
    ox, oy = origin

    def shifted(obj: dict[str, Any]) -> Box:
        x0, top, x1, bottom = _box(obj)
        return x0 - ox, top - oy, x1 - ox, bottom - oy

    verdict = Visibility()
    paints: list[_Paint] = []
    chars: list[tuple[int, dict[str, Any]]] = []
    for seq, obj in enumerate(objects):
        kind = obj.get("object_type")
        if kind == "char":
            chars.append((seq, obj))
        elif kind == "rect" and obj.get("fill"):
            paints.append(_Paint(seq, _clip(shifted(obj), width, height), luminance(obj.get("non_stroking_color")), False))
        elif kind == "image" and _image_is_opaque(obj):
            paints.append(_Paint(seq, _clip(shifted(obj), width, height), None, True))
    if len(paints) > MAX_PAINTS_PER_PAGE:
        verdict.complex_page = True
        verdict.hidden = len(chars)
        verdict.concealed = [char for _, char in chars if not _off_page(shifted(char), width, height)]
        return verdict
    index = _PaintIndex(p for p in paints if p.box[0] < p.box[2] and p.box[1] < p.box[3])
    for seq, char in chars:
        glyph = shifted(char)
        _, top, _, bottom = glyph
        counts = any(ch.isalnum() for ch in str(char.get("text", "")))  # see module docstring
        if _off_page(glyph, width, height):
            verdict.hidden += counts
            continue
        if float(char.get("size") or (bottom - top)) < MIN_VISIBLE_FONT_SIZE:
            verdict.hidden += counts
            verdict.concealed.append(char)
            continue
        near = index.near(glyph)
        later = [p for p in near if p.seq > seq and _covered_fraction(glyph, p.box) >= OCCLUSION_FRACTION]
        if later:
            if any(p.image for p in later):
                verdict.hidden += counts
            else:
                verdict.occluded += counts
            verdict.concealed.append(char)
            continue
        below = [p for p in near if p.seq < seq and _covered_fraction(glyph, p.box) >= BACKGROUND_FRACTION]
        background = max(below, key=lambda p: p.seq) if below else None
        if background is None or not background.image:
            bg = 1.0 if background is None or background.luminance is None else background.luminance
            fg = luminance(char.get("non_stroking_color"))
            if fg is not None and abs(fg - bg) < MIN_CONTRAST:
                verdict.hidden += counts
                verdict.concealed.append(char)
                continue
        verdict.visible.append(char)
    return verdict


# ---------------------------------------------------------------------------------------------------------------
# Reading the text layer
# ---------------------------------------------------------------------------------------------------------------


def read_text_layer(data: bytes, *, max_pages: int, deadline: float) -> TextLayer:
    import pdfplumber
    from pdfminer.pdfdocument import PDFEncryptionError, PDFPasswordIncorrect
    from pdfminer.pdfparser import PDFSyntaxError

    result = TextLayer()
    try:
        # password=None makes pdfminer try the *empty user password* (ISO 32000-1 s7.6.3.3), which opens
        # owner-password-only PDFs; documents that need a real password fail and are rejected.
        with pdfplumber.open(io.BytesIO(data), password=None, repair=False) as pdf:
            result.page_count = len(pdf.pages)
            vouched = _record_fonts(pdf.rsrcmgr)
            for index, page in enumerate(pdf.pages[:max_pages]):
                if time.monotonic() > deadline:
                    raise BudgetExceeded("text layer")
                if page.rotation % 360:
                    result.rotated_pages.add(index)
                result.pages.append(_page_words(page, index, result, vouched))
                page.close()
    except (PDFPasswordIncorrect, PDFEncryptionError) as exc:
        raise TextLayerError("encrypted", password_required=True) from exc
    except BudgetExceeded:
        raise
    except (PDFSyntaxError, ValueError, KeyError, TypeError, AttributeError, IndexError, AssertionError, RecursionError) as exc:
        raise TextLayerError(type(exc).__name__) from exc
    except Exception as exc:  # pdfplumber wraps pdfminer failures in its own PdfminerException
        if type(exc).__name__ == "PdfminerException":
            raise TextLayerError(type(exc).__name__) from exc
        raise
    return result


def _record_fonts(rsrcmgr: Any) -> dict[str, bool]:
    """Font name -> whether every font of that name loaded so far is vouched for (:func:`glyphs_vouched`).

    The interpreter loads each font of a page's (and its Form XObjects') resources through ``get_font``, direct
    dictionaries included, before any glyph of it is drawn; wrapping that one method of this document's resource
    manager therefore sees every font, unlike pdfminer's cache of indirect fonts.
    """
    vouched: dict[str, bool] = {}
    load = rsrcmgr.get_font

    def recording(objid: Any, spec: Any) -> Any:
        font = load(objid, spec)
        name = str(getattr(font, "fontname", ""))
        vouched[name] = vouched.get(name, True) and glyphs_vouched(font, spec)
        return font

    rsrcmgr.get_font = recording
    return vouched


def visible_frame(page: Any) -> Box:
    """The displayed area of a pdfplumber page in its own coordinates: CropBox clipped to the MediaBox."""
    m0, m1, m2, m3 = (float(v) for v in page.mediabox)
    if page.rotation % 360:
        return (m0, m1, m2, m3)  # see "Frame" in the module docstring
    c0, c1, c2, c3 = (float(v) for v in page.cropbox)
    x0, top, x1, bottom = max(m0, c0), max(m1, c1), min(m2, c2), min(m3, c3)
    if x1 - x0 < 1.0 or bottom - top < 1.0:
        return (m0, m1, m2, m3)  # degenerate crop box: the worker's render-size check decides
    return (x0, top, x1, bottom)


def _words(chars: list[dict[str, Any]], origin: tuple[float, float], index: int, result: TextLayer, *,
           findings: bool) -> list[Word]:
    """Group glyphs into normalised words in the visible-page frame (bounded)."""
    from pdfplumber.utils import extract_words

    ox, oy = origin
    raw_words = extract_words(chars, x_tolerance=1.5, y_tolerance=2, keep_blank_chars=False, use_text_flow=False)
    words: list[Word] = []
    for raw in raw_words:
        text, had_format, mixed = normalise_word(str(raw.get("text", "")))
        if not text:
            continue
        if findings:  # warnings describe the text a reader sees, not concealed glyphs
            result.format_char_words += had_format
            result.mixed_script_words += mixed
        if len(words) >= MAX_WORDS_PER_PAGE:
            if findings:
                result.truncated_pages.add(index)
            break
        words.append(Word(text, float(raw["x0"]) - ox, float(raw["top"]) - oy, float(raw["x1"]) - ox,
                          float(raw["bottom"]) - oy, 1.0))
    return words


def _page_words(page: Any, index: int, result: TextLayer, vouched: dict[str, bool] | None = None) -> PageText:
    x0, top, x1, bottom = visible_frame(page)
    width, height = x1 - x0, bottom - top
    objects = list(page.iter_layout_objects(page.layout._objs))  # content order, Form XObjects inlined
    verdict = visible_chars(objects, width, height, origin=(x0, top))
    if vouched is not None:  # the layout above loaded every font of the page
        drawn = [c for c in verdict.visible[:MAX_CHARS_PER_PAGE] if not vouched.get(str(c.get("fontname", "")), False)]
        unvouched = _words(drawn, (x0, top), index, result, findings=False) if drawn else []
        if unvouched:
            result.unvouched[index] = tuple(unvouched)
    if verdict.hidden or verdict.complex_page:
        result.hidden_text_pages.add(index)
        result.hidden_chars += verdict.hidden
    if verdict.occluded:
        result.occluded_pages.add(index)
        result.occluded_chars += verdict.occluded
    chars = verdict.visible
    if len(chars) > MAX_CHARS_PER_PAGE:
        result.truncated_pages.add(index)
        chars = chars[:MAX_CHARS_PER_PAGE]
    words = _words(chars, (x0, top), index, result, findings=True)
    if verdict.concealed:
        concealed = _words(verdict.concealed[:MAX_CHARS_PER_PAGE], (x0, top), index, result, findings=False)
        if concealed:
            result.concealed[index] = tuple(concealed)
    return PageText(index=index, width=width, height=height, words=tuple(words), source="text-layer")
