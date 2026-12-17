"""Tesseract OCR via pytesseract ``image_to_data`` (inside the sandbox only).

* Engine: LSTM only (``--oem 1``), English model, automatic page segmentation (``--psm 3``) for whole pages;
  pure-punctuation artefacts such as the "|" tesseract sometimes emits between columns are dropped. (On the
  synthetic scan suite psm 3 beat sparse-text psm 11 by ~5 points on bank fields.) The visual cross-check
  uses ``--psm 6`` on a strip of crops.
* Denoising: speckle and sensor noise make tesseract read "." or "'" inside digit groups. A light Gaussian
  blur (sigma 0.8 px at 200 DPI) pushes isolated speckles below tesseract's Otsu threshold while keeping stroke
  shape. On the synthetic noisy-scan suite it beat a 3x3 median filter on accuracy (bank fields 97.8 % vs
  95.6 %) at ~1/8 of the cost (~0.09 s vs ~0.7 s per A4 page). It runs only when the grey-level histogram
  indicates noise: more than 5 % of pixels in the 200..249 band (clean renders/scans: < 1 %).
* Tesseract runs as a child of the worker, so it inherits every sandbox restriction (rlimits, no-new-privs,
  network namespace, unprivileged uid). pytesseract's own timeout kills it when the worker's budget runs out;
  ``OMP_THREAD_LIMIT=1`` (set by the parent) stops it spawning one thread per core.
* Deskew: the skew angle is estimated by maximising the variance of the horizontal projection profile over
  -5..+5 degrees (coarse 1 degree, then 0.2 degree steps) on a downscaled ink mask - a standard document-image
  technique (Hull, "Document image skew detection: survey and annotated bibliography", 1998). Pure Pillow, so the
  sandbox needs neither numpy nor OpenCV for it.
"""

from __future__ import annotations

import contextlib
import math
import os
import re
import shutil
import statistics
import tempfile
import time
from collections.abc import Sequence
from functools import cache
from typing import TYPE_CHECKING, Any, Final

from paycheck.document.layout import PageText, Word, normalise_word, unskew_box
from paycheck.document.limits import MAX_WORDS_PER_PAGE, OCR_MAX_RENDER_PIXELS, SANDBOX_PATH

if TYPE_CHECKING:  # pragma: no cover
    from PIL import Image

PAGE_CONFIG: Final = "--oem 1 --psm 3"
NOISE_BAND_FRACTION: Final = 0.05
DENOISE_SIGMA: Final = 0.8
STRIP_CONFIG: Final = "--oem 1 --psm 6"
_ARTEFACTS: Final = frozenset("|_[]{}~`'\"")
_LEADING_NOISE: Final = re.compile(r"^[\-.'`,:;|]+")


class OcrUnavailable(Exception):
    """The tesseract binary is not installed / not on the sandbox PATH."""


class OcrFailed(Exception):
    """Tesseract returned an error."""


class OcrBudgetExceeded(Exception):
    """Not enough of the worker's time budget remains to OCR."""


class OcrTooManyWords(Exception):
    """A region sheet reached the word bound: some of its words may not have been read."""


@cache
def _engine() -> Any:
    import pytesseract

    binary = shutil.which("tesseract", path=SANDBOX_PATH)
    if binary is None:
        raise OcrUnavailable("tesseract not found")
    pytesseract.pytesseract.tesseract_cmd = binary
    return pytesseract


def available() -> bool:
    try:
        _engine()
    except OcrUnavailable:
        return False
    return True


def require() -> None:
    """Raise :class:`OcrUnavailable` unless tesseract and its English model can be used (#127).

    The parser service calls this before it accepts any document, so a mis-built image or a changed PATH stops the
    service instead of quietly turning off the visual check. The message names the missing part only.
    """
    engine = _engine()
    try:
        languages = engine.get_languages(config="")
    except Exception as exc:  # pytesseract wraps every engine error differently; any of them means unusable
        raise OcrUnavailable("tesseract did not list its language models") from exc
    if "eng" not in languages:
        raise OcrUnavailable("tesseract English model (eng) not installed")


def estimate_skew(gray: Image.Image, *, max_angle: float = 5.0) -> float:
    """Return the rotation (degrees, counter-clockwise) that best levels the text lines."""
    from PIL import Image as PILImage

    small = gray.copy()
    small.thumbnail((900, 900))
    ink = small.point(lambda v: 255 if v < 160 else 0)  # fixed ink threshold on 8-bit gray

    def score(angle: float) -> float:
        rotated = ink.rotate(angle, resample=PILImage.Resampling.NEAREST, expand=False, fillcolor=0)
        profile = list(rotated.resize((1, rotated.height), PILImage.Resampling.BOX).tobytes())
        return statistics.pvariance(profile) if len(profile) > 1 else 0.0

    best = max((float(a) for a in range(-int(max_angle), int(max_angle) + 1)), key=score)
    fine = [best + step / 5 for step in range(-5, 6)]
    return max(fine, key=score)


BACKGROUND_REDUCE: Final = 4  # background estimated on a 4x reduced image ...
BACKGROUND_WINDOW: Final = 9  # ... as the local maximum over 9 x 9 reduced pixels (~36 px: wider than any stroke)


def flatten_background(gray: Image.Image) -> Image.Image:
    """Lift a tinted background to white: every pixel moves up by ``255 - local background``.

    Tesseract binarises with one global (Otsu) threshold. A region cropped from a page - white margin, grey or coloured
    panel, dark text - has three levels, and the threshold can fall between paper and panel, turning the panel into a
    solid block: measured, no word read on black text over a 170-grey panel, which a person reads easily. The local
    background is the local maximum (text strokes are thinner than the window), so a panel becomes white, text keeps
    its contrast against it, and white paper is unchanged.
    """
    from PIL import Image as PILImage
    from PIL import ImageChops, ImageFilter

    if min(gray.size) < 2 * BACKGROUND_REDUCE:
        return gray
    background = gray.reduce(BACKGROUND_REDUCE).filter(ImageFilter.MaxFilter(BACKGROUND_WINDOW))
    background = background.resize(gray.size, PILImage.Resampling.BILINEAR)
    return ImageChops.add(gray, ImageChops.invert(background))


def estimate_orientation(gray: Image.Image) -> float:
    """The rotation (degrees, 0 <= a < 180, PIL convention, canvas expanded) that makes text lines horizontal.

    The deskew criterion (variance of the horizontal projection profile) over the half circle - 3 degree steps, then
    1 degree around the best - for content turned beyond :func:`deskew`'s +/-5 degrees: a pasted image drawn at an
    angle. Lines read the same way up at ``a`` and ``a + 180``, so callers try both.
    """
    from PIL import Image as PILImage

    small = gray.copy()
    small.thumbnail((400, 400))
    ink = small.point(lambda v: 255 if v < 160 else 0)

    def score(angle: float) -> float:
        rotated = ink.rotate(angle, resample=PILImage.Resampling.NEAREST, expand=True, fillcolor=0)
        profile = list(rotated.resize((1, rotated.height), PILImage.Resampling.BOX).tobytes())
        return statistics.pvariance(profile) if len(profile) > 1 else 0.0

    best = max((float(a) for a in range(0, 180, 3)), key=score)
    return max((best + step for step in (-2.0, -1.0, 0.0, 1.0, 2.0)), key=score) % 180.0


def deskew(gray: Image.Image) -> tuple[Image.Image, float]:
    from PIL import Image as PILImage

    angle = estimate_skew(gray)
    if abs(angle) < 0.3:
        return gray, 0.0
    return gray.rotate(angle, resample=PILImage.Resampling.BILINEAR, expand=False, fillcolor=255), angle


def _run(image: Image.Image, config: str, deadline: float) -> dict[str, list[Any]]:
    """Run tesseract on ``image`` via an uncompressed netpbm file in the (private) temp directory.

    pytesseract would otherwise PNG-encode every page (~0.3 s for an A4 page at 200 DPI); PGM/PPM writing is
    a memory copy. The file is removed afterwards; in the sandbox TMPDIR is the worker's private 0700 directory.
    """
    engine = _engine()
    remaining = deadline - time.monotonic()
    if remaining < 0.5:
        raise OcrBudgetExceeded("no time left for OCR")
    picture = image if image.mode in ("L", "RGB", "1") else image.convert("RGB")
    with tempfile.NamedTemporaryFile(prefix="ocr-", suffix=".pnm", delete=False) as handle:
        path = handle.name
        picture.save(handle, format="PPM")
    try:
        result: dict[str, list[Any]] = engine.image_to_data(
            path, lang="eng", config=config, output_type=engine.Output.DICT, timeout=max(0.5, deadline - time.monotonic())
        )
    except RuntimeError as exc:  # pytesseract raises RuntimeError("Tesseract process timeout")
        if "timeout" in str(exc).lower():
            raise OcrBudgetExceeded("tesseract timed out") from exc
        raise OcrFailed(type(exc).__name__) from exc
    except engine.TesseractError as exc:
        raise OcrFailed("tesseract error") from exc
    finally:
        with contextlib.suppress(OSError):
            os.unlink(path)
    return result


def _words(data: dict[str, list[Any]]) -> list[tuple[Word, bool, bool]]:
    out: list[tuple[Word, bool, bool]] = []
    for i, raw_text in enumerate(data.get("text", [])):
        try:
            conf = float(data["conf"][i])
            left, top = int(data["left"][i]), int(data["top"][i])
            width, height = int(data["width"][i]), int(data["height"][i])
        except (KeyError, IndexError, TypeError, ValueError):
            continue
        if conf < 0 or not str(raw_text).strip() or width <= 0 or height <= 0:
            continue
        text, had_format, mixed = normalise_word(str(raw_text))
        if not text or all(ch in _ARTEFACTS for ch in text):
            continue
        stripped = _LEADING_NOISE.sub("", text)
        if stripped.isalpha():  # "-in", ".Account": speckle glued to the front of a word
            text = stripped
        out.append((Word(text, left, top, left + width, top + height, min(1.0, conf / 100.0)), had_format, mixed))
        if len(out) >= MAX_WORDS_PER_PAGE:
            break
    return out


def is_noisy(gray: Image.Image) -> bool:
    histogram = gray.histogram()
    total = sum(histogram) or 1
    return sum(histogram[200:250]) / total > NOISE_BAND_FRACTION


def denoise(gray: Image.Image) -> Image.Image:
    from PIL import ImageFilter

    return gray.filter(ImageFilter.GaussianBlur(DENOISE_SIGMA)) if is_noisy(gray) else gray


def ocr_page(image: Image.Image, *, index: int, deadline: float) -> tuple[PageText, float]:
    """OCR one page bitmap; returns the words and the deskew angle applied.

    Word boxes stay in the deskewed frame (line clustering needs level text); the angle is kept on the page
    (:attr:`PageText.skew`) so every box can be rotated back into the preview frame when it is reported.
    """
    gray, angle = deskew(image.convert("L"))
    gray = denoise(gray)
    words = [w for w, _, _ in _words(_run(gray, PAGE_CONFIG, deadline))]
    mean = statistics.fmean(w.conf for w in words) if words else None
    page = PageText(index=index, width=gray.width, height=gray.height, words=tuple(words), source="ocr",
                    ocr_confidence=mean, skew=angle)
    return page, angle


LINE_CONFIG: Final = "--oem 1 --psm 7"


def ocr_line(image: Image.Image, *, deadline: float) -> tuple[str, float]:
    """OCR one single-line crop (``--psm 7``) with a white margin; returns text and geometric-mean confidence."""
    from PIL import Image as PILImage

    pad = 24
    canvas = PILImage.new("L", (image.width + 2 * pad, image.height + 2 * pad), 255)
    canvas.paste(image.convert("L"), (pad, pad))
    words = sorted((w for w, _, _ in _words(_run(canvas, LINE_CONFIG, deadline))), key=lambda w: w.x0)
    conf = math.exp(sum(math.log(max(w.conf, 1e-4)) for w in words) / len(words)) if words else 0.0
    return " ".join(w.text for w in words), conf


def ocr_crops(crops: Sequence[Image.Image], *, deadline: float) -> list[tuple[str, float]]:
    """OCR many small crops with one tesseract run by stacking them into a strip (one process start)."""
    from PIL import Image as PILImage

    if not crops:
        return []
    pad, gap = 16, 32
    width = max(c.width for c in crops) + 2 * pad
    height = sum(c.height for c in crops) + gap * (len(crops) - 1) + 2 * pad
    strip = PILImage.new("L", (width, height), 255)
    ranges: list[tuple[float, float]] = []
    y = pad
    for crop in crops:
        strip.paste(crop.convert("L"), (pad, y))
        ranges.append((y - gap / 2, y + crop.height + gap / 2))
        y += crop.height + gap
    found: list[list[Word]] = [[] for _ in crops]
    for word, _, _ in _words(_run(strip, STRIP_CONFIG, deadline)):
        for k, (lo, hi) in enumerate(ranges):
            if lo <= word.cy < hi:
                found[k].append(word)
                break
    results: list[tuple[str, float]] = []
    for words in found:
        words.sort(key=lambda w: w.x0)
        conf = math.exp(sum(math.log(max(w.conf, 1e-4)) for w in words) / len(words)) if words else 0.0
        results.append((" ".join(w.text for w in words), conf))
    return results


SHEET_PAD: Final = 24  # white margin around a stacked region sheet, px
SHEET_GAP: Final = 48  # white gap between stacked regions, px (words are assigned to a region by their centre)


def ocr_regions(crops: Sequence[Image.Image], *, deadline: float, level: bool = False) -> list[list[Word]]:
    """OCR rendered page regions exactly like OCR'd pages; the words of each crop in that crop's own pixel frame.

    Each crop has its background lifted to white (:func:`flatten_background`: a pasted panel is often tinted) and is
    deskewed and noise-gated on its own (:func:`deskew`, :func:`denoise` - a pasted scan can be skewed although the
    page is not); then the crops are stacked into sheets of at most ``OCR_MAX_RENDER_PIXELS`` and read
    with the page configuration (``--psm 3``): one tesseract start per sheet, where a page-sized canvas per region
    costs about twice as much (measured: 0.34 s vs 0.17 s for one bank-details image). A word belongs to the crop its
    centre lies in (crops are separated by :data:`SHEET_GAP`); boxes are rotated back out of the deskewed frame
    (``level=True`` skips the deskew for crops known to be level, such as text-layer lines)
    (:func:`~paycheck.document.layout.unskew_box`: the box always contains the rotated original) and clamped to it.
    """
    from PIL import Image as PILImage

    prepared: list[tuple[Image.Image, float]] = []
    for crop in crops:
        flat = flatten_background(crop.convert("L"))
        gray, angle = (flat, 0.0) if level else deskew(flat)
        prepared.append((denoise(gray), angle))
    def size(members: Sequence[int]) -> tuple[int, int]:
        return (max(prepared[k][0].width for k in members) + 2 * SHEET_PAD,
                sum(prepared[k][0].height for k in members) + SHEET_GAP * (len(members) - 1) + 2 * SHEET_PAD)

    sheets: list[list[int]] = []
    current: list[int] = []
    for k in range(len(prepared)):
        width, height = size([*current, k])
        if current and width * height > OCR_MAX_RENDER_PIXELS:
            sheets.append(current)
            current = [k]
        else:
            current.append(k)
    if current:
        sheets.append(current)
    found: list[list[Word]] = [[] for _ in crops]
    for members in sheets:
        sheet = PILImage.new("L", size(members), 255)
        tops: list[int] = []
        y = SHEET_PAD
        for k in members:
            sheet.paste(prepared[k][0], (SHEET_PAD, y))
            tops.append(y)
            y += prepared[k][0].height + SHEET_GAP
        read = _words(_run(sheet, PAGE_CONFIG, deadline))
        if len(read) >= MAX_WORDS_PER_PAGE:
            raise OcrTooManyWords("region sheet reached the word bound")
        for word, _, _ in read:
            for k, top in zip(members, tops, strict=True):
                gray, angle = prepared[k]
                if not top - SHEET_GAP / 2 <= word.cy < top + gray.height + SHEET_GAP / 2:
                    continue
                box = unskew_box((word.x0 - SHEET_PAD, word.top - top, word.x1 - SHEET_PAD, word.bottom - top),
                                 gray.width, gray.height, angle)
                x0, y0 = max(0.0, min(gray.width, box[0])), max(0.0, min(gray.height, box[1]))
                x1, y1 = max(0.0, min(gray.width, box[2])), max(0.0, min(gray.height, box[3]))
                if x1 > x0 and y1 > y0:
                    found[k].append(Word(word.text, x0, y0, x1, y1, word.conf))
                break
    return found
