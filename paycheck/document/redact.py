"""Redacted page previews, rendered inside the sandbox (threat T21; controls C32 and C44).

Why in the sandbox: a preview is a bitmap rendered from a hostile document. Decoding it again in the API process -
the process that holds the key ring - to paint the redaction would put an image decoder (Pillow) back into the very
process the sandbox exists to keep it out of (C44; Pillow is deliberately absent from the API image). The worker
already knows every sensitive region, so it paints them itself on the bitmap it encodes, and the parent receives two
PNGs per page - ``page_images`` and ``redacted_page_images`` - which it only *walks* structurally
(:func:`paycheck.document.validate.check_png`, no inflating) and stores or serves as opaque bytes.

What is painted on page ``n``: the union of every ``ExtractionResult.sensitive_regions`` entry on ``n``
(:mod:`paycheck.document.regions`: every candidate, phone number, e-mail address, concealed value and bank block)
and the ``bbox`` of every located confidential field (:data:`REDACTED_FIELDS` - the fields encrypted at rest).

Geometry - the single definition, moved here from the workflow's first, server-side implementation
(``paycheck.ingest.redaction``), with identical semantics so stored boxes mean the same thing on both sides:

* boxes are normalised ``(x0, y0, x1, y1)`` in 0..1, top-left origin, in the preview's frame, so they apply to a
  preview of any size;
* each is padded on every side by ``max(PAD_MIN_PX, ceil(PAD_FRACTION x box height in pixels))`` - about a third
  of a line - to absorb glyph overhang, anti-aliasing and the small offsets between text-layer boxes and rendered ink;
* **fail closed**: a box that is not four finite numbers is unknown, so the whole page is painted
  (:data:`WHOLE_PAGE`); so is a located field whose page is known but whose box is missing.

Pixels: the boxes are painted (:data:`FILL`, solid black) on the *exact* image the preview PNG encodes - after any
downscale or palette reduction (:func:`paycheck.document.render.encode_preview_image`) - and re-encoded at the same
size and mode without any further fallback. Both PNGs of a page therefore have identical dimensions and every pixel
outside the padded boxes is unchanged. Palette previews always keep a free palette slot for black
(:data:`paycheck.document.render.PALETTE_SIZES`). Should the painted image not fit the per-preview bound (not
observed: flat black compresses better than what it replaces), the whole page is painted instead - the unredacted
pixels are never the fallback.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Final

from paycheck.contracts import ENCRYPTED_FIELDS, ExtractedField, FieldName, SensitiveRegion
from paycheck.document.render import RenderError, encode_exact

if TYPE_CHECKING:  # pragma: no cover
    from PIL import Image

Box = tuple[float, float, float, float]

# One definition of "confidential": every field encrypted at rest is also blacked out on the preview.
REDACTED_FIELDS: Final[frozenset[FieldName]] = ENCRYPTED_FIELDS
PAD_MIN_PX: Final = 4
PAD_FRACTION: Final = 0.35
WHOLE_PAGE: Final[Box] = (0.0, 0.0, 1.0, 1.0)
FILL: Final = (0, 0, 0)


def normalise_box(raw: Sequence[object] | None) -> Box:
    """A stored ``bbox`` as an ordered box clamped to the page; anything malformed becomes :data:`WHOLE_PAGE`."""
    if raw is None or len(raw) != 4:
        return WHOLE_PAGE
    try:
        values = [float(v) for v in raw]  # type: ignore[arg-type]  # validated just below
    except (TypeError, ValueError):
        return WHOLE_PAGE
    if not all(math.isfinite(v) for v in values):
        return WHOLE_PAGE
    x0, y0, x1, y1 = (min(1.0, max(0.0, v)) for v in values)
    left, right = sorted((x0, x1))
    top, bottom = sorted((y0, y1))
    return (left, top, right, bottom)


def pixel_rect(box: Box, width: int, height: int) -> tuple[int, int, int, int]:
    """The padded, inclusive pixel rectangle ``(left, top, right, bottom)`` covering ``box``."""
    x0, y0, x1, y1 = box
    pad = max(PAD_MIN_PX, math.ceil(PAD_FRACTION * (y1 - y0) * height))
    return (
        max(0, math.floor(x0 * width) - pad),
        max(0, math.floor(y0 * height) - pad),
        min(width - 1, math.ceil(x1 * width) + pad),
        min(height - 1, math.ceil(y1 * height) + pad),
    )


def page_boxes(regions: Iterable[SensitiveRegion], fields: Mapping[FieldName, ExtractedField], page: int) -> list[Box]:
    """Everything to paint on ``page``: its sensitive regions and its located confidential fields (sorted, unique)."""
    boxes = {normalise_box(region.bbox) for region in regions if region.page == page}
    for name, item in fields.items():
        if name in REDACTED_FIELDS and item.page == page:
            boxes.add(normalise_box(item.bbox))  # page known, box missing -> unknown -> whole page
    return sorted(boxes)


def redact_image(image: Image.Image, boxes: Iterable[Box]) -> Image.Image:
    """A copy of ``image`` (same size and mode where possible) with every box painted solid :data:`FILL`, padded."""
    from PIL import ImageDraw

    rects = [pixel_rect(box, image.width, image.height) for box in boxes]
    painted = image.copy() if image.mode in ("RGB", "P") else image.convert("RGB")
    try:
        draw = ImageDraw.Draw(painted)
        for rect in rects:
            draw.rectangle(rect, fill=FILL)  # a palette image gets black allocated in its free slot
    except ValueError:  # a palette with no free slot (not one of ours): paint in RGB - decoded pixels are the same
        painted = image.convert("RGB")
        draw = ImageDraw.Draw(painted)
        for rect in rects:
            draw.rectangle(rect, fill=FILL)
    return painted


def redacted_preview(image: Image.Image, boxes: Iterable[Box]) -> bytes:
    """The redacted PNG of the exact preview image ``image``: same dimensions, the whole page painted if need be."""
    blob = encode_exact(redact_image(image, boxes))
    if blob is None:
        blob = encode_exact(redact_image(image, [WHOLE_PAGE]))  # fail closed with the same geometry
    if blob is None:  # pragma: no cover - a single flat colour always fits the bound
        raise RenderError("redacted preview could not be encoded within the size bound")
    return blob
