"""PDFium rendering (inside the sandbox only): page bitmaps for OCR and bounded PNG previews.

PDFium (the engine in Chromium) is used for every *visual* product of the pipeline - previews, OCR input and the
crops of the visual cross-check - so what a reviewer sees in the console and what the parser verifies come
from one rendering engine. Rendering includes annotations (``draw_annots``) with their appearance streams, as a
PDF viewer shows them, because an overlay annotation is exactly how a tampered invoice can show different bank
details from its page content stream. The interactive form-fill environment (``init_forms``) is deliberately
*not* initialised: it is extra attack surface. Consequence, verified on the bundled PDFium (pypdfium2 5.14, PDFium
156.0.8076): ``/Widget`` appearances are **not** drawn (``FPDF_ANNOT`` alone skips widgets), and neither are the file's
``/Popup`` annotations; every other subtype with a normal appearance is (unknown subtypes and ``/Link`` included), as
are the appearances PDFium generates for Circle, Square, Ink, Text, FreeText and Highlight without ``/AP``;
``/Hidden`` and ``/NoView`` are honoured, ``/Invisible`` and ``/OC`` on annotations are not. Nothing here has to
encode that list: :mod:`paycheck.document.unaccounted` finds annotation ink by diffing renders made with these very
flags, so it follows whatever this PDFium draws.

Bounds: the render scale is reduced so that no bitmap exceeds a pixel budget, whatever page size a hostile
document declares (a /MediaBox of 14 400 x 14 400 pt at 200 DPI would otherwise be a 1.6-gigapixel bitmap).
"""

from __future__ import annotations

import io
import math
from typing import TYPE_CHECKING, Final

from paycheck.document.limits import (
    PREVIEW_DPI,
    PREVIEW_MAX_BYTES,
    PREVIEW_MAX_DIMENSION,
    PREVIEW_MAX_PIXELS,
)

if TYPE_CHECKING:  # pragma: no cover
    import pypdfium2 as pdfium
    from PIL import Image

POINTS_PER_INCH: Final = 72.0
# Palette sizes for previews that are too large as RGB. One slot is always left free so that redaction
# (paycheck.document.redact) can add pure black to the palette: Pillow cannot allocate a 257th colour, and painting
# with the nearest existing colour would leave a near-black box that is not the guaranteed solid fill.
PALETTE_SIZES: Final = (255, 63)


class RenderError(Exception):
    """Rendering failed or could not satisfy a bound (mapped to a worker exit code by the caller)."""


def scale_for(width_pt: float, height_pt: float, dpi: float, *, max_pixels: int, max_dimension: int | None = None) -> float:
    """PDFium scale factor for ``dpi``, reduced to respect a pixel budget and an optional longest side."""
    if width_pt <= 0 or height_pt <= 0 or not math.isfinite(width_pt * height_pt):
        raise RenderError("degenerate page size")
    scale = dpi / POINTS_PER_INCH
    pixels = width_pt * height_pt * scale * scale
    if pixels > max_pixels:
        scale *= math.sqrt(max_pixels / pixels)
    if max_dimension is not None:
        longest = max(width_pt, height_pt) * scale
        if longest > max_dimension:
            scale *= max_dimension / longest
    return max(scale, 1e-3)


def render_page(page: pdfium.PdfPage, *, dpi: float, max_pixels: int, grayscale: bool) -> Image.Image:
    width, height = page.get_size()
    scale = scale_for(width, height, dpi, max_pixels=max_pixels)
    bitmap = page.render(scale=scale, may_draw_forms=False, draw_annots=True, grayscale=grayscale)
    try:
        image = bitmap.to_pil()
        image.load()
        return image.convert("L" if grayscale else "RGB")
    finally:
        bitmap.close()


def preview_scale(page: pdfium.PdfPage) -> float:
    """The PDFium scale of the page's preview (one definition, shared with region detection)."""
    width, height = page.get_size()
    return scale_for(width, height, PREVIEW_DPI, max_pixels=PREVIEW_MAX_PIXELS, max_dimension=PREVIEW_MAX_DIMENSION)


def render_gray(
    page: pdfium.PdfPage, *, scale: float, draw_annots: bool = True, crop: tuple[float, float, float, float] = (0, 0, 0, 0)
) -> Image.Image:
    """A greyscale rendering with the preview's flags (forms environment off); ``crop`` = (left, bottom, right, top)
    margins in points. ``draw_annots=False`` is only for comparisons: it is not what anyone is shown."""
    bitmap = page.render(scale=scale, crop=crop, may_draw_forms=False, draw_annots=draw_annots, grayscale=True)
    try:
        image = bitmap.to_pil()
        image.load()
        return image.convert("L")
    finally:
        bitmap.close()


def preview_image_from_page(page: pdfium.PdfPage) -> tuple[bytes, Image.Image]:
    """The page's PNG preview and the exact image it encodes (see :func:`encode_preview_image`)."""
    bitmap = page.render(scale=preview_scale(page), may_draw_forms=False, draw_annots=True)
    try:
        image = bitmap.to_pil().convert("RGB")
    finally:
        bitmap.close()
    return encode_preview_image(image)


def preview_from_page(page: pdfium.PdfPage) -> bytes:
    return preview_image_from_page(page)[0]


def _png(image: Image.Image) -> bytes:
    buf = io.BytesIO()
    image.save(buf, format="PNG", optimize=False, compress_level=6)
    return buf.getvalue()


def encode_preview_image(image: Image.Image) -> tuple[bytes, Image.Image]:
    """PNG-encode a preview within :data:`PREVIEW_MAX_BYTES`, degrading gracefully (palette, then downscale).

    Returns the PNG and the image it encodes, at its final size and mode (RGB, or a palette of at most
    :data:`PALETTE_SIZES` colours). The redacted preview is painted on that very image, so both PNGs of a page have
    the same dimensions and the same pixels outside the redacted boxes. Pillow writes only IHDR/PLTE/(pHYs)/IDAT/IEND
    here - no text chunks - which the parent's PNG structure check relies on.
    """
    from PIL import Image as PILImage

    img = image.convert("RGB")
    longest = max(img.size)
    if longest > PREVIEW_MAX_DIMENSION or img.size[0] * img.size[1] > PREVIEW_MAX_PIXELS:
        factor = min(PREVIEW_MAX_DIMENSION / longest, math.sqrt(PREVIEW_MAX_PIXELS / (img.size[0] * img.size[1])))
        img = img.resize((max(1, int(img.size[0] * factor)), max(1, int(img.size[1] * factor))), PILImage.Resampling.LANCZOS)
    for attempt in range(5):
        candidate = img if attempt == 0 else img.quantize(colors=PALETTE_SIZES[0] if attempt == 1 else PALETTE_SIZES[1])
        blob = _png(candidate)
        if len(blob) <= PREVIEW_MAX_BYTES:
            return blob, candidate
        if attempt >= 2:
            img = img.resize((max(1, int(img.size[0] * 0.75)), max(1, int(img.size[1] * 0.75))), PILImage.Resampling.LANCZOS)
    raise RenderError("preview could not be encoded within the size bound")


def encode_preview(image: Image.Image) -> bytes:
    """:func:`encode_preview_image` without the image (kept for callers that only need the bytes)."""
    return encode_preview_image(image)[0]


def encode_exact(image: Image.Image) -> bytes | None:
    """PNG-encode ``image`` as it is - same size, same mode, no fallback - or ``None`` above :data:`PREVIEW_MAX_BYTES`."""
    blob = _png(image)
    return blob if len(blob) <= PREVIEW_MAX_BYTES else None
