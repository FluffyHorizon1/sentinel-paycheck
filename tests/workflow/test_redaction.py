"""Unit tests without a database: page-preview redaction geometry, fail-closed decoding and the private cache
(threat T21 / control C32; decoding of sandbox output T28/T33)."""

from __future__ import annotations

import io
import math
import os
import stat
import struct
import zlib

import pytest
from PIL import Image, ImageDraw

from paycheck.contracts import ENCRYPTED_FIELDS, FieldName
from paycheck.errors import IntegrityFailure
from paycheck.ingest.redaction import (
    PAD_MIN_PX,
    REDACTED_FIELDS,
    WHOLE_PAGE,
    canonical_boxes,
    normalise_box,
    pixel_rect,
    recorded_regions,
    redact_png,
    redaction_key,
)
from paycheck.ingest.storage import PageStore, sha256_hex

pytestmark = pytest.mark.security

INK = (90, 90, 90)


def _page(width: int = 400, height: int = 300) -> tuple[bytes, Image.Image]:
    """A white page with three grey "text" blocks; returns the PNG and the decoded original."""
    image = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(image)
    for left, top in ((40, 30), (40, 120), (220, 220)):
        draw.rectangle((left, top, left + 120, top + 14), fill=INK)
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue(), image


def _decode(png: bytes) -> Image.Image:
    with Image.open(io.BytesIO(png)) as opened:
        return opened.convert("RGB")


def _region(image: Image.Image, rect: tuple[int, int, int, int]) -> set[tuple[int, int, int]]:
    left, top, right, bottom = rect
    return {image.getpixel((x, y)) for x in range(left, right + 1) for y in range(top, bottom + 1)}


def test_confidential_set_is_every_encrypted_field():
    assert REDACTED_FIELDS == ENCRYPTED_FIELDS
    assert {FieldName.SORT_CODE, FieldName.ACCOUNT_NUMBER, FieldName.IBAN, FieldName.ACCOUNT_NAME, FieldName.PHONE,
            FieldName.EMAIL} == REDACTED_FIELDS


def test_boxes_are_painted_black_with_padding_and_nothing_else_changes():
    png, original = _page()
    box = (40 / 400, 30 / 300, 160 / 400, 44 / 300)  # exactly the first ink block
    redacted = _decode(redact_png(png, [box]))
    rect = pixel_rect(box, 400, 300)
    assert rect[0] <= 40 - PAD_MIN_PX and rect[1] <= 30 - PAD_MIN_PX and rect[2] >= 160 + PAD_MIN_PX
    assert _region(redacted, rect) == {(0, 0, 0)}  # every pixel of the padded box, not just the ink
    expected = original.copy()
    ImageDraw.Draw(expected).rectangle(rect, fill=(0, 0, 0))
    assert redacted.tobytes() == expected.tobytes()  # the other "text" is untouched
    assert INK in _region(redacted, (40, 120, 160, 134))


def test_padding_grows_with_the_line_height_and_is_clamped_to_the_page():
    tall = pixel_rect((0.5, 0.5, 0.6, 0.6), 1000, 1000)  # 100 px high -> 35 px padding
    assert tall == (500 - 35, 500 - 35, 600 + 35, 600 + 35)
    assert pixel_rect((0.0, 0.0, 1.0, 1.0), 300, 200) == (0, 0, 299, 199)
    edge = pixel_rect((0.99, 0.99, 1.0, 1.0), 300, 200)
    assert edge[2] == 299 and edge[3] == 199


@pytest.mark.parametrize("raw", [None, [0.1, 0.2, 0.3], [math.nan, 0.1, 0.2, 0.3], [0.1, math.inf, 0.2, 0.3],
                                 ["x", 0.1, 0.2, 0.3]])
def test_a_box_that_cannot_be_located_blacks_out_the_whole_page(raw):
    assert normalise_box(raw) == WHOLE_PAGE
    png, _ = _page()
    assert _region(_decode(redact_png(png, [normalise_box(raw)])), (0, 0, 399, 299)) == {(0, 0, 0)}


def test_boxes_are_clamped_ordered_and_keys_bind_the_region_set():
    assert normalise_box([0.6, 1.4, 0.2, -0.3]) == (0.2, 0.0, 0.6, 1.0)
    a, b = (0.1, 0.1, 0.2, 0.2), (0.3, 0.3, 0.4, 0.4)
    assert canonical_boxes([list(b), list(a), list(a)]) == (a, b)
    key = redaction_key(0, (a, b))
    assert len(key) == 64 and key == redaction_key(0, (b, a))
    assert key != redaction_key(1, (a, b)) and key != redaction_key(0, (a,))
    assert key != redaction_key(0, (a, (0.3, 0.3, 0.4, 0.400001)))


def test_recorded_regions_select_the_page_and_fail_closed_on_malformed_evidence():
    regions = [{"page": 0, "bbox": [0.1, 0.2, 0.3, 0.4], "kind": "iban"},
               {"page": 1, "bbox": [0.5, 0.5, 0.6, 0.6], "kind": "phone"},
               {"page": 0, "bbox": [0.7, 0.1, 0.9, 0.2], "kind": "bank_block"}]
    assert canonical_boxes(recorded_regions(regions, 0)) == ((0.1, 0.2, 0.3, 0.4), (0.7, 0.1, 0.9, 0.2))
    assert canonical_boxes(recorded_regions(regions, 1)) == ((0.5, 0.5, 0.6, 0.6),)
    assert recorded_regions(None, 0) == [] and recorded_regions([], 0) == []  # not recorded: field boxes alone
    for malformed in ({"page": 0}, [{"page": "0", "bbox": [0, 0, 1, 1]}], [{"page": True, "bbox": [0, 0, 1, 1]}],
                      ["iban"], [{"bbox": [0, 0, 1, 1]}]):
        assert canonical_boxes(recorded_regions(malformed, 5)) == (WHOLE_PAGE,), malformed  # unknown page: every page
    assert canonical_boxes(recorded_regions([{"page": 0, "bbox": "0,0,1,1"}], 0)) == (WHOLE_PAGE,)
    assert canonical_boxes(recorded_regions([{"page": 0, "bbox": [0.1, None, 0.2, 0.3]}], 0)) == (WHOLE_PAGE,)


def _png_with_chunk(ctype: bytes, body: bytes) -> bytes:
    png, _ = _page(20, 20)
    chunk = struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)
    return png[:33] + chunk + png[33:]  # after the signature and IHDR


def test_hostile_or_malformed_previews_fail_closed():
    with pytest.raises(IntegrityFailure):
        redact_png(b"GIF89a" + b"\x00" * 64, [WHOLE_PAGE])
    with pytest.raises(IntegrityFailure):  # text chunks are outside the preview allow-list
        redact_png(_png_with_chunk(b"tEXt", b"Comment\x00sort code 12-34-56"), [WHOLE_PAGE])
    big = io.BytesIO()
    Image.new("L", (1500, 8), 255).save(big, format="PNG")  # longer than any sandbox preview
    with pytest.raises(IntegrityFailure):
        redact_png(big.getvalue(), [WHOLE_PAGE])
    png, _ = _page()
    corrupted = bytearray(png)
    corrupted[-20] ^= 0xFF  # IDAT/IEND CRC no longer matches
    with pytest.raises(IntegrityFailure):
        redact_png(bytes(corrupted), [WHOLE_PAGE])


def test_redacted_cache_is_private_exclusive_keyed_and_purged_with_the_document(tmp_path):
    store = PageStore(tmp_path / "pages")
    png, _ = _page()
    sha = sha256_hex(b"document")
    store.save(sha, (png,))
    key = redaction_key(0, ((0.1, 0.1, 0.4, 0.15),))
    assert store.load_redacted(sha, 0, key) is None
    redacted = redact_png(png, [(0.1, 0.1, 0.4, 0.15)])
    assert store.save_redacted(sha, 0, key, redacted) is True
    assert store.save_redacted(sha, 0, key, png) is False  # exclusive create: the first rendering stays
    assert store.load_redacted(sha, 0, key) == redacted
    path = tmp_path / "pages" / sha / f"0.redacted-{key}.png"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with pytest.raises(ValueError):
        store.load_redacted(sha, 0, "../0")
    with pytest.raises(IntegrityFailure):
        store.save_redacted(sha, 1, key, b"not a png")
    assert store.delete(sha) and not path.exists()
