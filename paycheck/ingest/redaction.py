"""Server-side redaction of page previews: confidential field regions painted black (threat T21; control C32).

Why server-side: a console overlay over the bank-detail boxes stops shoulder surfing, but not someone holding only
``invoice.read`` - the PNG bytes would still carry the details. ``GET /api/invoices/{id}/pages/{n}`` therefore serves,
by default, an image in which every *extracted* region of a confidential field (:data:`REDACTED_FIELDS`: the fields
that are encrypted at rest - sort code, account number, IBAN, account name, phone and e-mail) has been painted solid
black before encoding, so the pixels of those details are not in the response at all. The unredacted preview needs a
recent audited reveal (:mod:`paycheck.policy.pages`).

Geometry. Boxes are the extractor's normalised ``(x0, y0, x1, y1)`` in 0..1 with a top-left origin, in the frame of the
preview bitmap (:func:`paycheck.document.layout.normalised_bbox`), so they apply to a preview of any size. Each box is
padded on every side by ``max(PAD_MIN_PX, PAD_FRACTION x box height)`` - about a third of a line - to absorb glyph
overhang, anti-aliasing and the small offsets between text-layer coordinates and rendered ink. A box that is not four
finite numbers means the region is unknown, so the whole page is painted (fail closed).

Decoding sandbox output in the API process (T28, T33). The stored preview was rendered from a hostile document inside
the sandbox and checked when it came out (C44). Before Pillow decodes it here it is walked again with
:func:`paycheck.document.validate.check_png` (chunk CRCs, chunk allow-list, IHDR first, dimension bound), Pillow is
restricted to its PNG decoder and the pixel count is bounded before ``load()``. The result is encoded with the
sandbox's own bounded encoder (:func:`paycheck.document.render.encode_preview`) and re-checked; any failure is an
:class:`~paycheck.errors.IntegrityFailure` - the unredacted image is never served as a fallback.

Regions: the union of the extracted fields' boxes and the analysis' recorded ``sensitive_regions``
(:func:`recorded_regions` - every candidate, every phone number and e-mail address, the padded bank block).

Limitation (documented in ``docs/handoff/workflow.md``): only regions the sandbox *located* are redacted. Details it
never recognised (drawn as an image the OCR could not read, or in an unrecognised format) remain visible, and a
document analysed before regions were recorded is redacted with its field boxes only.
"""

from __future__ import annotations

import hashlib
import io
import math
from collections.abc import Iterable, Sequence
from typing import Final

from paycheck.contracts import ENCRYPTED_FIELDS, FieldName
from paycheck.document.limits import PREVIEW_MAX_PIXELS
from paycheck.document.render import RenderError, encode_preview
from paycheck.document.validate import check_png
from paycheck.errors import IntegrityFailure

Box = tuple[float, float, float, float]

# One definition of "confidential": every field encrypted at rest is also blacked out on the preview.
REDACTED_FIELDS: Final[frozenset[FieldName]] = ENCRYPTED_FIELDS
REDACTION_VERSION: Final = 1  # part of every cache key: bump when the geometry, padding or fill changes
PAD_MIN_PX: Final = 4
PAD_FRACTION: Final = 0.35
WHOLE_PAGE: Final[Box] = (0.0, 0.0, 1.0, 1.0)
FILL: Final = (0, 0, 0)
_MICRO: Final = 1_000_000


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


def canonical_boxes(raw_boxes: Iterable[Sequence[object] | None]) -> tuple[Box, ...]:
    """Normalised, de-duplicated and sorted, so that equal sets of regions give equal cache keys."""
    return tuple(sorted({normalise_box(raw) for raw in raw_boxes}))


def recorded_regions(raw: object, page: int) -> list[Sequence[object] | None]:
    """Boxes on ``page`` from the ``sensitive_regions`` recorded in a document analysis' evidence JSON.

    The recorded regions (:class:`paycheck.contracts.SensitiveRegion`) cover every candidate of every confidential
    field the sandbox saw, every phone number and e-mail address and a padded bank-details block, so they also
    cover values that lost extraction. Every recorded kind is confidential, so none is filtered out.

    * ``None`` - the document was analysed before regions were recorded: no boxes here, so the extracted field
      boxes alone apply (the behaviour before regions existed);
    * anything malformed fails closed: an entry whose page cannot be read is applied to *every* page as an unknown
      box (``None`` -> :data:`WHOLE_PAGE`); a malformed ``bbox`` becomes :data:`WHOLE_PAGE` in :func:`normalise_box`.
    """
    if raw is None:
        return []
    if not isinstance(raw, list):
        return [None]
    boxes: list[Sequence[object] | None] = []
    for entry in raw:
        entry_page = entry.get("page") if isinstance(entry, dict) else None
        if isinstance(entry_page, bool) or not isinstance(entry_page, int):
            boxes.append(None)
        elif entry_page == page:
            bbox = entry.get("bbox")
            boxes.append(bbox if isinstance(bbox, list | tuple) else None)
    return boxes


def redaction_key(page: int, boxes: Sequence[Box]) -> str:
    """Cache key of the redacted rendering of ``page`` (hex SHA-256 over version, page and boxes in micro-units)."""
    parts = ";".join(",".join(str(round(v * _MICRO)) for v in box) for box in sorted(boxes))
    return hashlib.sha256(f"paycheck-redaction-v{REDACTION_VERSION}|{page}|{parts}".encode("ascii")).hexdigest()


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


def redact_png(png: bytes, boxes: Sequence[Box]) -> bytes:
    """Return ``png`` with every box painted :data:`FILL` (padded), re-encoded within the preview bounds."""
    from PIL import Image, ImageDraw  # lazy: only preview requests need the decoder

    try:
        width, height = check_png(png)
    except ValueError as exc:
        raise IntegrityFailure(detail="stored page preview failed its PNG structure check") from exc
    if width * height > PREVIEW_MAX_PIXELS:
        raise IntegrityFailure(detail="stored page preview exceeds the pixel bound")
    try:
        with Image.open(io.BytesIO(png), formats=["PNG"]) as opened:
            if opened.size != (width, height):
                raise IntegrityFailure(detail="stored page preview header is inconsistent")
            opened.load()
            image = opened.convert("RGB")
    except (OSError, ValueError, Image.DecompressionBombError) as exc:
        raise IntegrityFailure(detail="stored page preview could not be decoded") from exc
    draw = ImageDraw.Draw(image)
    for box in boxes:
        draw.rectangle(pixel_rect(box, width, height), fill=FILL)
    try:
        blob = encode_preview(image)
        check_png(blob)
    except (RenderError, ValueError) as exc:
        raise IntegrityFailure(detail="redacted page preview could not be encoded within its bounds") from exc
    return blob
