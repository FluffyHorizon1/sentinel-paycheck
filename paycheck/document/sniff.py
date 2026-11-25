"""Strict magic-byte media-type detection (runs in the trusted parent, so it parses as little as possible).

The client-supplied ``Content-Type`` and filename are never consulted (CWE-434 unrestricted upload of file
with dangerous type; CWE-646 reliance on file name or extension). Only three signatures are accepted and each
must start at **offset 0**:

* PDF  - ``%PDF-1.d`` or ``%PDF-2.d`` (ISO 32000-1 s7.5.2 / ISO 32000-2). Readers such as Acrobat tolerate up
  to 1 KiB of leading junk; refusing that tolerance blocks PDF/HTML and PDF/ZIP *prefix* polyglots, i.e. files
  that a browser or archive tool would interpret as something else while a PDF reader still opens them.
* PNG  - the 8-byte signature followed by a 13-byte ``IHDR`` chunk header (ISO/IEC 15948 s5.2, s11.2.2).
* JPEG - SOI ``FFD8`` followed by a marker that may legally follow SOI (APPn, DQT, DHT, SOF0-2, DRI, COM) and a
  segment length >= 2 (ITU-T T.81 B.1.1).

Size is checked first so an oversized upload is rejected before any further work (CWE-400).
"""

from __future__ import annotations

import re
from typing import Final

from paycheck.contracts import MediaType
from paycheck.errors import PayloadTooLarge, UnsupportedMediaType

PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
_PNG_IHDR_HEADER: Final = b"\x00\x00\x00\x0dIHDR"
_PDF_HEADER: Final = re.compile(rb"%PDF-[12]\.[0-9]")
# Markers that may directly follow SOI in baseline/progressive JFIF, Exif and Adobe files.
_JPEG_AFTER_SOI: Final = frozenset({0xC0, 0xC1, 0xC2, 0xC4, 0xDB, 0xDD, 0xFE, *range(0xE0, 0xF0)})


def sniff_media_type(data: bytes | bytearray | memoryview, *, max_bytes: int) -> MediaType:
    """Return the media type implied by the leading bytes, or raise.

    Raises:
        PayloadTooLarge: ``len(data) > max_bytes``.
        UnsupportedMediaType: empty input or no accepted signature at offset 0.
    """
    size = len(data)
    if size > max_bytes:
        raise PayloadTooLarge(detail=f"upload of {size} bytes exceeds {max_bytes}")
    if size == 0:
        raise UnsupportedMediaType(detail="empty upload")
    head = bytes(data[:16])
    if _PDF_HEADER.match(head):
        return MediaType.PDF
    if head[:8] == PNG_SIGNATURE:
        if head[8:16] != _PNG_IHDR_HEADER:
            raise UnsupportedMediaType(detail="PNG signature without a leading IHDR chunk")
        return MediaType.PNG
    if head[:3] == b"\xff\xd8\xff" and len(head) >= 6 and head[3] in _JPEG_AFTER_SOI:
        if int.from_bytes(head[4:6], "big") < 2:
            raise UnsupportedMediaType(detail="JPEG segment length below 2")
        return MediaType.JPEG
    raise UnsupportedMediaType(detail="no accepted signature at offset 0")
