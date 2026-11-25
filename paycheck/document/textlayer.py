"""Text-layer extraction with pdfplumber (inside the sandbox): positioned words per page.

Hidden text
-----------
A text layer can contain characters a viewer never shows - white-on-white, sub-2pt glyphs, or glyphs outside
the visible page - so that machine extraction reads something other than what a human approves
(CWE-451; the classic "invisible text" invoice-tampering trick). Such words are dropped here and the page is
reported in :attr:`TextLayer.hidden_text_pages`; the worker then distrusts that page's text layer and OCRs
its *rendering* instead. Text drawn with render mode 3 (invisible) or covered by an opaque shape cannot be
detected from pdfplumber's character attributes; the visual cross-check (:mod:`paycheck.document.visual`)
catches those by OCR'ing the rendered pixels under every extracted bank detail.
"""

from __future__ import annotations

import io
import time
from collections.abc import Sequence
from dataclasses import dataclass, field

from paycheck.document.layout import PageText, Word, normalise_word
from paycheck.document.limits import MAX_CHARS_PER_PAGE, MAX_WORDS_PER_PAGE

MIN_VISIBLE_FONT_SIZE = 2.0  # points
_WHITE_THRESHOLD = 0.95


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
    hidden_text_pages: set[int] = field(default_factory=set)
    hidden_words: int = 0
    format_char_words: int = 0
    mixed_script_words: int = 0
    truncated_pages: set[int] = field(default_factory=set)
    page_count: int = 0
    rotated_pages: set[int] = field(default_factory=set)


def _is_white(colour: object) -> bool:
    if not isinstance(colour, Sequence) or isinstance(colour, (str, bytes)):
        return False
    try:
        values = [float(v) for v in colour]
    except (TypeError, ValueError):
        return False
    if len(values) == 1 or len(values) == 3:  # DeviceGray / DeviceRGB
        return all(v >= _WHITE_THRESHOLD for v in values)
    if len(values) == 4:  # DeviceCMYK: no ink
        return all(v <= 1 - _WHITE_THRESHOLD for v in values)
    return False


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
            for index, page in enumerate(pdf.pages[:max_pages]):
                if time.monotonic() > deadline:
                    raise BudgetExceeded("text layer")
                if page.rotation % 360:
                    result.rotated_pages.add(index)
                result.pages.append(_page_words(page, index, result))
                page.close()
    except (PDFPasswordIncorrect, PDFEncryptionError) as exc:
        raise TextLayerError("encrypted", password_required=True) from exc
    except BudgetExceeded:
        raise
    except (PDFSyntaxError, ValueError, KeyError, TypeError, AttributeError, IndexError, AssertionError, RecursionError) as exc:
        raise TextLayerError(type(exc).__name__) from exc
    return result


def _page_words(page: object, index: int, result: TextLayer) -> PageText:
    width = float(page.width)  # type: ignore[attr-defined]
    height = float(page.height)  # type: ignore[attr-defined]
    raw_words = page.extract_words(  # type: ignore[attr-defined]
        x_tolerance=1.5, y_tolerance=2, keep_blank_chars=False, use_text_flow=False, extra_attrs=["size", "non_stroking_color"]
    )
    words: list[Word] = []
    chars = 0
    for raw in raw_words:
        text, had_format, mixed = normalise_word(str(raw.get("text", "")))
        if not text:
            continue
        x0, x1, top, bottom = float(raw["x0"]), float(raw["x1"]), float(raw["top"]), float(raw["bottom"])
        size = float(raw.get("size") or (bottom - top))
        off_page = x1 <= 0 or x0 >= width or bottom <= 0 or top >= height
        if size < MIN_VISIBLE_FONT_SIZE or _is_white(raw.get("non_stroking_color")) or off_page:
            result.hidden_words += 1
            result.hidden_text_pages.add(index)
            continue
        result.format_char_words += had_format
        result.mixed_script_words += mixed
        chars += len(text)
        if len(words) >= MAX_WORDS_PER_PAGE or chars > MAX_CHARS_PER_PAGE:
            result.truncated_pages.add(index)
            break
        words.append(Word(text, x0, top, x1, bottom, 1.0))
    return PageText(index=index, width=width, height=height, words=tuple(words), source="text-layer")
