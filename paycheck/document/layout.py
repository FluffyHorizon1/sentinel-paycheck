"""Positioned words and lines: the common representation of text-layer (pdfplumber) and OCR (tesseract) output.

Coordinates are in page units with the origin at the **top-left** (pdfplumber ``top``/``bottom`` in points,
relative to the visible page - the CropBox; tesseract pixels of the possibly deskewed bitmap). :func:`normalised_bbox`
converts to the contract's 0..1 frame, again top-left origin, which is also the frame of the PNG previews the
console overlays boxes on and the server redacts (control C32); it rotates OCR boxes back out of the deskewed frame.

Text normalisation (applied to every word before matching)
-----------------------------------------------------------
* Unicode NFKC (UAX #15): folds full-width digits, ligatures (U+FB01 'fi') and compatibility forms to ASCII, so a
  document cannot evade a label or digit pattern by using presentation forms.
* All Unicode dash variants (U+2010..U+2015, U+2212, ...) become ``-`` (sort codes are often typeset with en
  dashes).
* Format and control characters (general categories ``Cf``/``Cc``: zero-width space/joiners, bidi overrides, BOM)
  are removed and *reported*: they are invisible when rendered, so their only purpose inside an invoice is to
  make extracted text differ from what a human sees (CWE-451 UI misrepresentation of critical information;
  Unicode TR #36 s2.2 "Bidirectional text spoofing").
* Words mixing Latin with Cyrillic/Greek letters are reported as confusable (UTS #39 mixed-script detection).
"""

from __future__ import annotations

import math
import statistics
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final, Literal

from paycheck.document.limits import MAX_WORD_CHARS

Source = Literal["text-layer", "ocr"]

_DASHES: Final = str.maketrans(dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d", "-"))
_SPACES: Final = frozenset("\u00a0\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000")


@dataclass(frozen=True, slots=True)
class TextFindings:
    """Document-level observations made while normalising text (reported as warnings)."""

    format_chars: int = 0
    mixed_script_words: int = 0


def _script(ch: str) -> str:
    try:
        return unicodedata.name(ch).split(" ", 1)[0]
    except ValueError:
        return "UNKNOWN"


def normalise_word(raw: str) -> tuple[str, bool, bool]:
    """Return ``(text, had_format_chars, mixed_script)`` for one extracted word."""
    text = unicodedata.normalize("NFKC", raw[: MAX_WORD_CHARS * 2])
    out: list[str] = []
    had_format = False
    scripts: set[str] = set()
    for ch in text:
        category = unicodedata.category(ch)
        if category in ("Cf", "Cc", "Co", "Cs"):
            had_format = had_format or ch not in "\t\n\r"
            continue
        if ch in _SPACES or category in ("Zl", "Zp"):
            out.append(" ")
            continue
        if not ch.isascii() and ch.isalpha():
            scripts.add(_script(ch))
        elif ch.isascii() and ch.isalpha():
            scripts.add("LATIN")
        out.append(ch)
    cleaned = "".join(out).translate(_DASHES).strip()[:MAX_WORD_CHARS]
    mixed = "LATIN" in scripts and bool(scripts & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"})
    return cleaned, had_format, mixed


@dataclass(frozen=True, slots=True)
class Word:
    text: str
    x0: float
    top: float
    x1: float
    bottom: float
    conf: float = 1.0  # 0..1; 1.0 for a text layer, tesseract word confidence / 100 for OCR

    @property
    def height(self) -> float:
        return max(self.bottom - self.top, 1e-6)

    @property
    def cy(self) -> float:
        return (self.top + self.bottom) / 2


@dataclass(frozen=True, slots=True)
class PageText:
    index: int
    width: float
    height: float
    words: tuple[Word, ...]
    source: Source
    ocr_confidence: float | None = None  # mean word confidence for OCR pages
    skew: float = 0.0  # degrees the bitmap was rotated (PIL convention) before OCR; boxes are in that frame


@dataclass(slots=True)
class Line:
    """Words sharing a baseline band, left to right, with their character spans in :attr:`text`."""

    page: int
    page_width: float
    page_height: float
    source: Source
    words: list[Word] = field(default_factory=list)
    text: str = ""
    spans: list[tuple[int, int]] = field(default_factory=list)
    size: float = 0.0  # median word height (font size proxy)
    char_width: float = 0.0  # median advance per character (column-gap scale for OCR'd capitals)
    skew: float = 0.0  # the page's deskew angle (see PageText.skew)

    @property
    def top(self) -> float:
        return min(w.top for w in self.words)

    @property
    def bottom(self) -> float:
        return max(w.bottom for w in self.words)

    def finalise(self) -> None:
        self.words.sort(key=lambda w: w.x0)
        parts: list[str] = []
        spans: list[tuple[int, int]] = []
        pos = 0
        for word in self.words:
            if parts:
                parts.append(" ")
                pos += 1
            parts.append(word.text)
            spans.append((pos, pos + len(word.text)))
            pos += len(word.text)
        self.text = "".join(parts)
        self.spans = spans
        self.size = statistics.median(w.height for w in self.words) if self.words else 0.0
        widths = [(w.x1 - w.x0) / len(w.text) for w in self.words if w.text]
        self.char_width = statistics.median(widths) if widths else 0.0

    def word_indices(self, start: int, end: int) -> list[int]:
        """Indices of words whose character span overlaps ``[start, end)``."""
        return [i for i, (s, e) in enumerate(self.spans) if s < end and e > start]

    def big_gap_after(self, index: int) -> bool:
        """True if the horizontal gap after word ``index`` separates columns rather than words.

        A word space is about 0.25-0.35 em; a column gap is at least about one em. The threshold is the larger
        of 1.1 x the line's median word height and 2 x its median character advance: OCR word boxes are tight
        around the ink, so an all-capitals word is only cap-height tall and height alone would misread
        ordinary spaces as column gaps.
        """
        if index + 1 >= len(self.words):
            return True
        gap = self.words[index + 1].x0 - self.words[index].x1
        return gap > max(1.1 * self.size, 2.0 * self.char_width, 1e-6)

    def bbox(self, indices: Sequence[int]) -> tuple[float, float, float, float]:
        chosen = [self.words[i] for i in indices]
        return (min(w.x0 for w in chosen), min(w.top for w in chosen), max(w.x1 for w in chosen), max(w.bottom for w in chosen))


def build_lines(page: PageText) -> list[Line]:
    """Cluster words into lines by vertical overlap with the line's running centre band.

    A word joins a line when its vertical extent overlaps the line's core band (running mean centre +/- half
    the running mean height) by at least half of the smaller height. Comparing against the running band rather
    than the union of extents prevents one tall word (a logo, a large total) from chaining adjacent lines.
    """
    ordered = sorted(page.words, key=lambda w: (w.cy, w.x0))
    lines: list[Line] = []
    centres: list[float] = []
    heights: list[float] = []
    counts: list[int] = []
    for word in ordered:
        placed = False
        for k in range(len(lines) - 1, max(-1, len(lines) - 5), -1):
            band_top = centres[k] - heights[k] / 2
            band_bottom = centres[k] + heights[k] / 2
            overlap = min(band_bottom, word.bottom) - max(band_top, word.top)
            if overlap >= 0.5 * min(word.height, heights[k]):
                lines[k].words.append(word)
                n = counts[k] + 1
                centres[k] += (word.cy - centres[k]) / n
                heights[k] += (word.height - heights[k]) / n
                counts[k] = n
                placed = True
                break
        if not placed:
            lines.append(Line(page=page.index, page_width=page.width, page_height=page.height, source=page.source,
                              words=[word], skew=page.skew))
            centres.append(word.cy)
            heights.append(word.height)
            counts.append(1)
    for line in lines:
        line.finalise()
    lines.sort(key=lambda ln: (ln.top, ln.words[0].x0))
    return lines


Box = tuple[float, float, float, float]


def unskew_box(box: Box, width: float, height: float, skew: float) -> Box:
    """The box, in the bitmap frame *before* deskewing, of a box found in a bitmap deskewed by ``skew`` degrees.

    :func:`paycheck.document.ocr.deskew` rotates the page bitmap with ``PIL.Image.rotate(skew)`` (counter-clockwise
    on screen, about the centre ``(w/2, h/2)``, same size), so OCR word boxes lie in the rotated frame while
    previews show the page as rendered. Each corner is rotated back - with ``(dx, dy)`` its offset from the centre
    and ``t = skew`` in radians, ``x = cx + dx cos t - dy sin t`` and ``y = cy + dx sin t + dy cos t`` (y pointing
    down; checked against Pillow's own rotation) - and the result is the axis-aligned box of the four corners, so
    it always *contains* the rotated original (never shrinks a region that must be redacted). At 5 degrees, the
    largest skew corrected, an A4 corner moves about 125 px at 200 DPI: without this, a box would miss its text.
    """
    if not skew or not math.isfinite(skew):
        return box
    t = math.radians(skew)
    cos_t, sin_t = math.cos(t), math.sin(t)
    cx, cy = width / 2, height / 2
    xs: list[float] = []
    ys: list[float] = []
    for x, y in ((box[0], box[1]), (box[2], box[1]), (box[0], box[3]), (box[2], box[3])):
        dx, dy = x - cx, y - cy
        xs.append(cx + dx * cos_t - dy * sin_t)
        ys.append(cy + dx * sin_t + dy * cos_t)
    return (min(xs), min(ys), max(xs), max(ys))


def unrotate_box(box: Box, angle: float, size: tuple[int, int], rotated_size: tuple[int, int]) -> Box:
    """The box, in an image's own frame, of a box found in ``image.rotate(angle, expand=True)``.

    Pillow keeps the image centre at the centre of the expanded canvas, so each corner maps back with the same
    rotation as :func:`unskew_box`, offsets taken from the canvas centre and added to the image centre (checked against
    Pillow for 30, 90, 150, 180, 270, -40 and 4 degrees: within 0.3 px). The result is the corners' axis-aligned box,
    which contains the rotated original.
    """
    t = math.radians(angle)
    cos_t, sin_t = math.cos(t), math.sin(t)
    (width, height), (rotated_width, rotated_height) = size, rotated_size
    xs: list[float] = []
    ys: list[float] = []
    for x, y in ((box[0], box[1]), (box[2], box[1]), (box[0], box[3]), (box[2], box[3])):
        dx, dy = x - rotated_width / 2, y - rotated_height / 2
        xs.append(width / 2 + dx * cos_t - dy * sin_t)
        ys.append(height / 2 + dx * sin_t + dy * cos_t)
    return (min(xs), min(ys), max(xs), max(ys))


def normalised_bbox(box: Box, width: float, height: float, *, skew: float = 0.0) -> Box:
    """Convert a top-left-origin page box to the contract's 0..1 frame (un-deskewed, clamped, ordered)."""
    if width <= 0 or height <= 0:
        return (0.0, 0.0, 1.0, 1.0)

    def clamp(v: float) -> float:
        return round(min(1.0, max(0.0, v)), 5)

    x0, y0, x1, y1 = unskew_box(box, width, height, skew)
    nx0, nx1 = sorted((clamp(x0 / width), clamp(x1 / width)))
    ny0, ny1 = sorted((clamp(y0 / height), clamp(y1 / height)))
    return (nx0, ny0, nx1, ny1)
