"""PDFium rendering (inside the sandbox only): page bitmaps for OCR and bounded PNG previews.

PDFium (the engine in Chromium) is used for every *visual* product of the pipeline - previews, OCR input and the
crops of the visual cross-check - so what a reviewer sees in the console and what the parser verifies come
from one rendering engine. Rendering includes annotations (``draw_annots``) with their appearance streams, as a
PDF viewer shows them, because an overlay annotation is exactly how a tampered invoice can show different bank
details from its page content stream. The interactive form-fill environment (``init_forms``) is deliberately
*not* initialised: it is extra attack surface and widget appearance streams are already drawn as annotations.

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


def preview_from_page(page: pdfium.PdfPage) -> bytes:
    width, height = page.get_size()
    scale = scale_for(width, height, PREVIEW_DPI, max_pixels=PREVIEW_MAX_PIXELS, max_dimension=PREVIEW_MAX_DIMENSION)
    bitmap = page.render(scale=scale, may_draw_forms=False, draw_annots=True)
    try:
        image = bitmap.to_pil().convert("RGB")
    finally:
        bitmap.close()
    return encode_preview(image)


def encode_preview(image: Image.Image) -> bytes:
    """PNG-encode a preview within :data:`PREVIEW_MAX_BYTES`, degrading gracefully (palette, then downscale).

    Pillow writes only IHDR/PLTE/(pHYs)/IDAT/IEND here - no text chunks - which the parent's PNG structure
    check relies on.
    """
    from PIL import Image as PILImage

    img = image.convert("RGB")
    longest = max(img.size)
    if longest > PREVIEW_MAX_DIMENSION or img.size[0] * img.size[1] > PREVIEW_MAX_PIXELS:
        factor = min(PREVIEW_MAX_DIMENSION / longest, math.sqrt(PREVIEW_MAX_PIXELS / (img.size[0] * img.size[1])))
        img = img.resize((max(1, int(img.size[0] * factor)), max(1, int(img.size[1] * factor))), PILImage.Resampling.LANCZOS)
    for attempt in range(5):
        candidate = img if attempt == 0 else img.quantize(colors=256 if attempt == 1 else 64)
        buf = io.BytesIO()
        candidate.save(buf, format="PNG", optimize=False, compress_level=6)
        blob = buf.getvalue()
        if len(blob) <= PREVIEW_MAX_BYTES:
            return blob
        if attempt >= 2:
            img = img.resize((max(1, int(img.size[0] * 0.75)), max(1, int(img.size[1] * 0.75))), PILImage.Resampling.LANCZOS)
    raise RenderError("preview could not be encoded within the size bound")
