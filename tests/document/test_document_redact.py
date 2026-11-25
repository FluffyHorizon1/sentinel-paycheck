"""Redacted previews painted inside the sandbox (controls C32/C44): geometry, pixels and the fail-closed rules.

The geometry (normalised boxes, ``max(4 px, 0.35 x height)`` padding, malformed box -> whole page) moved here from
the workflow's former ``paycheck.ingest.redaction``; it is pinned against an oracle written from that specification
(``factory.padded_rect``), not against the code under test.
"""

from __future__ import annotations

import io
import random
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest
from PIL import Image, ImageDraw

from paycheck.contracts import ExtractedField, FieldName, SensitiveRegion
from paycheck.document import render
from paycheck.document.redact import (
    PAD_FRACTION,
    PAD_MIN_PX,
    WHOLE_PAGE,
    normalise_box,
    page_boxes,
    pixel_rect,
    redact_image,
    redacted_preview,
)
from paycheck.document.render import PALETTE_SIZES, encode_preview_image

from .factory import padded_rect

pytestmark = pytest.mark.security
ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ((0.1, 0.2, 0.3, 0.4), (0.1, 0.2, 0.3, 0.4)),
        ([0.3, 0.4, 0.1, 0.2], (0.1, 0.2, 0.3, 0.4)),  # corners in any order
        ((-0.5, 0.2, 1.5, 0.4), (0.0, 0.2, 1.0, 0.4)),  # clamped to the page
        (None, WHOLE_PAGE),  # unknown -> the whole page (fail closed)
        ((0.1, 0.2, 0.3), WHOLE_PAGE),
        ((0.1, 0.2, 0.3, "x"), WHOLE_PAGE),
        ((0.1, 0.2, float("nan"), 0.4), WHOLE_PAGE),
        ((0.1, 0.2, float("inf"), 0.4), WHOLE_PAGE),
    ],
)
def test_normalise_box_fails_closed(raw, expected) -> None:
    assert normalise_box(raw) == expected


def test_pixel_rect_pads_every_side() -> None:
    assert (PAD_MIN_PX, PAD_FRACTION) == (4, 0.35)  # the stored-box contract shared with the workflow
    width, height = 910, 1287
    small = (0.5, 0.5, 0.6, 0.502)  # 2.6 px tall: the 4 px minimum applies; edges floor(643.5) and ceil(646.07)
    assert pixel_rect(small, width, height) == (455 - 4, 643 - 4, 546 + 4, 647 + 4)
    tall = (0.1, 0.2, 0.3, 0.3)  # 128.7 px tall: 0.35 x height = 46 px
    assert pixel_rect(tall, width, height) == (91 - 46, 257 - 46, 273 + 46, 387 + 46)
    assert pixel_rect(WHOLE_PAGE, width, height) == (0, 0, width - 1, height - 1)
    rng = random.Random(3)
    for _ in range(200):
        box = normalise_box([rng.random() for _ in range(4)])
        assert pixel_rect(box, width, height) == padded_rect(box, width, height)


def _field(name: FieldName, page: int | None, bbox) -> ExtractedField:
    return ExtractedField(name=name, value="x", raw="x", confidence=0.9, source="text-layer", page=page, bbox=bbox)


def test_page_boxes_are_regions_plus_located_confidential_fields() -> None:
    regions = [SensitiveRegion(page=0, bbox=(0.1, 0.1, 0.2, 0.12), kind="iban"),
               SensitiveRegion(page=1, bbox=(0.3, 0.3, 0.4, 0.32), kind="phone")]
    fields = {
        FieldName.SORT_CODE: _field(FieldName.SORT_CODE, 0, (0.5, 0.5, 0.6, 0.52)),
        FieldName.TOTAL_AMOUNT: _field(FieldName.TOTAL_AMOUNT, 0, (0.7, 0.7, 0.8, 0.72)),  # not confidential
        FieldName.EMAIL: _field(FieldName.EMAIL, 1, (0.1, 0.9, 0.3, 0.92)),  # another page
    }
    assert page_boxes(regions, fields, 0) == [(0.1, 0.1, 0.2, 0.12), (0.5, 0.5, 0.6, 0.52)]
    assert page_boxes(regions, fields, 1) == [(0.1, 0.9, 0.3, 0.92), (0.3, 0.3, 0.4, 0.32)]
    assert page_boxes(regions, fields, 2) == []
    lost = {FieldName.IBAN: _field(FieldName.IBAN, 0, None)}  # page known, box missing: unknown -> whole page
    assert page_boxes([], lost, 0) == [WHOLE_PAGE]
    assert page_boxes([], {FieldName.IBAN: _field(FieldName.IBAN, None, None)}, 0) == []  # not located at all


def _document_like(width: int = 400, height: int = 300, *, seed: int = 1) -> Image.Image:
    image = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(image)
    rng = random.Random(seed)
    for _ in range(300):  # "text": dark marks of varied colour all over the page
        x, y = rng.randrange(width - 12), rng.randrange(height - 8)
        ink = (rng.randrange(90), rng.randrange(90), rng.randrange(160))
        draw.rectangle((x, y, x + rng.randrange(2, 12), y + rng.randrange(2, 8)), fill=ink)
    return image


def _mask(size: tuple[int, int], boxes) -> np.ndarray:
    mask = Image.new("L", size, 0)
    draw = ImageDraw.Draw(mask)
    for box in boxes:
        draw.rectangle(padded_rect(box, *size), fill=255)
    return np.asarray(mask) > 0


def _check(before: Image.Image, after_png: bytes, boxes) -> Image.Image:
    after = Image.open(io.BytesIO(after_png))
    assert after.size == before.size
    mask = _mask(before.size, boxes)
    a, b = np.asarray(after.convert("RGB")), np.asarray(before.convert("RGB"))
    assert (a[mask] == 0).all()  # solid black, padding included
    assert (a[~mask] == b[~mask]).all()  # and nothing else changed
    return after


BOXES = [(0.1, 0.1, 0.4, 0.15), (0.6, 0.5, 0.9, 0.52), (0.0, 0.95, 0.2, 1.0)]


def test_rgb_preview_is_painted_in_place() -> None:
    blob, image = encode_preview_image(_document_like())
    assert image.mode == "RGB" and Image.open(io.BytesIO(blob)).size == image.size
    after = _check(image, redacted_preview(image, BOXES), BOXES)
    assert after.mode == "RGB"
    assert redacted_preview(image, []) == blob  # nothing to paint: the very same bytes


def test_palette_preview_keeps_its_palette_and_gains_black(monkeypatch) -> None:
    """Previews too large for RGB are palette-reduced; black is added in the slot the encoder keeps free."""
    noisy = Image.new("RGB", (256, 256))
    rng = random.Random(5)
    noisy.putdata([(rng.randint(120, 255), rng.randint(120, 255), rng.randint(120, 255)) for _ in range(256 * 256)])
    rgb_size = len(render._png(noisy))
    monkeypatch.setattr(render, "PREVIEW_MAX_BYTES", rgb_size - 1)  # RGB no longer fits: first palette attempt
    blob, image = encode_preview_image(noisy)
    assert image.mode == "P" and len(image.getpalette() or []) // 3 <= PALETTE_SIZES[0]
    assert Image.open(io.BytesIO(blob)).mode == "P"  # the returned image is the one the PNG encodes
    palette = image.getpalette() or []
    assert (0, 0, 0) not in {tuple(palette[k : k + 3]) for k in range(0, len(palette), 3)}  # no black to reuse
    monkeypatch.setattr(render, "PREVIEW_MAX_BYTES", 10 * rgb_size)
    after = _check(image, redacted_preview(image, BOXES), BOXES)
    assert after.mode == "P"


def test_foreign_full_palette_falls_back_to_rgb_painting() -> None:
    noisy = Image.new("RGB", (256, 256))
    rng = random.Random(9)
    noisy.putdata([(rng.randint(120, 255), rng.randint(120, 255), rng.randint(120, 255)) for _ in range(256 * 256)])
    full = noisy.quantize(colors=256)  # not from our encoder: no free palette slot
    assert len(full.getpalette() or []) // 3 == 256
    painted = redact_image(full, BOXES)
    assert painted.mode == "RGB" and painted.size == full.size
    buf = io.BytesIO()
    painted.save(buf, "PNG")
    _check(full, buf.getvalue(), BOXES)


def test_unencodable_redaction_paints_the_whole_page_not_the_original(monkeypatch) -> None:
    image = _document_like(seed=4)
    monkeypatch.setattr(render, "PREVIEW_MAX_BYTES", 2048)  # the painted page cannot fit; a flat page can
    after = Image.open(io.BytesIO(redacted_preview(image, BOXES)))
    assert after.size == image.size
    assert (np.asarray(after.convert("RGB")) == 0).all()


def test_parent_side_modules_never_import_an_image_decoder() -> None:
    """C44: the API process imports the sandbox client, the validator and the redaction geometry - never Pillow."""
    probe = ("import sys\n"
             "import paycheck.document, paycheck.document.sandbox, paycheck.document.validate\n"
             "import paycheck.document.redact, paycheck.document.service\n"
             "from paycheck.document.redact import normalise_box, pixel_rect, page_boxes\n"
             "print(sorted(m for m in sys.modules if m == 'PIL' or m.startswith('PIL.')))\n")
    result = subprocess.run([sys.executable, "-c", probe], cwd=ROOT, capture_output=True, text=True, timeout=60, check=True)
    assert result.stdout.strip() == "[]"
