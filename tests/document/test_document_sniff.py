"""Magic-byte sniffing in the trusted parent (offset-0 signatures only; client MIME/filename never used)."""

from __future__ import annotations

import io

import pytest
from PIL import Image

from paycheck.contracts import MediaType
from paycheck.document import analyse_document, sniff_media_type
from paycheck.errors import PayloadTooLarge, UnsupportedMediaType

from .factory import png_header_only

pytestmark = pytest.mark.security


def _png() -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (4, 4), "white").save(out, format="PNG")
    return out.getvalue()


def _jpeg() -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (4, 4), "white").save(out, format="JPEG")
    return out.getvalue()


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"%PDF-1.7\n%%EOF", MediaType.PDF),
        (b"%PDF-1.4 minimal", MediaType.PDF),
        (b"%PDF-2.0\n", MediaType.PDF),
        (_png(), MediaType.PNG),
        (png_header_only(10, 10), MediaType.PNG),
        (_jpeg(), MediaType.JPEG),
    ],
)
def test_accepts_known_signatures_at_offset_zero(data: bytes, expected: MediaType) -> None:
    assert sniff_media_type(data, max_bytes=1 << 20) is expected


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<html><body>hi</body></html>",
        b"\n%PDF-1.7\n",  # a single leading byte is junk: Acrobat would open it, we refuse it
        b"<script>alert(1)</script>\n%PDF-1.7\n1 0 obj << >> endobj",  # HTML/PDF prefix polyglot
        b"PK\x03\x04" + b"\0" * 26 + b"%PDF-1.7",  # ZIP/PDF prefix polyglot
        b"%PDF-3.0\n",
        b"%PDF-1.x\n",
        b"%!PS-Adobe-3.0",
        b"GIF89a....",
        b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x0dIDAT",  # PNG signature without IHDR first
        b"\xff\xd8\xff\x00\x00\x10",  # SOI followed by an invalid marker
        b"\xff\xd8\xff\xe0\x00\x01",  # APP0 with an impossible segment length
        b"MZ\x90\x00",  # a Windows executable renamed to invoice.pdf
    ],
)
def test_rejects_everything_else(data: bytes) -> None:
    with pytest.raises(UnsupportedMediaType):
        sniff_media_type(data, max_bytes=1 << 20)


def test_size_is_checked_before_content() -> None:
    with pytest.raises(PayloadTooLarge):
        sniff_media_type(b"%PDF-1.7" + b"\0" * 100, max_bytes=50)
    with pytest.raises(PayloadTooLarge):
        sniff_media_type(b"not even a document" * 10, max_bytes=50)  # oversize wins over unknown type


def test_accepts_memoryview_and_bytearray() -> None:
    assert sniff_media_type(memoryview(b"%PDF-1.7\n"), max_bytes=100) is MediaType.PDF
    assert sniff_media_type(bytearray(b"%PDF-1.7\n"), max_bytes=100) is MediaType.PDF


def test_parent_rejects_polyglot_without_spawning_a_worker(doc_settings, monkeypatch) -> None:
    import paycheck.document.sandbox as sandbox

    def must_not_run(*args, **kwargs):  # pragma: no cover - failing path
        raise AssertionError("a worker was spawned for a rejected upload")

    monkeypatch.setattr(sandbox, "run_worker", must_not_run)
    with pytest.raises(UnsupportedMediaType):
        analyse_document(b"<html>" + b"%PDF-1.7\n" * 10, settings=doc_settings)
    with pytest.raises(PayloadTooLarge):
        analyse_document(b"%PDF-1.7" + b"\0" * (doc_settings.max_upload_bytes + 1), settings=doc_settings)
