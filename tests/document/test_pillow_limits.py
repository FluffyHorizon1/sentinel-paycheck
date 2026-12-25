"""CVE-2026-137940: TIFF must not decode, and ImageMath must refuse, after the parser limit is installed."""

from __future__ import annotations

import base64
import io

import pytest
from PIL import Image, ImageMath, UnidentifiedImageError

from paycheck.document.pillow_limits import install_pillow_limits, restore_pillow_limits

# 1x1 mode-I TIFF (SampleFormat=2, BitsPerSample=32). Built once from Pillow 13; the test must not
# depend on the TIFF encoder still being registered.
_MODE_I_TIFF = base64.b64decode(
    "SUkqAAgAAAAKAAABBAABAAAAAQAAAAEBBAABAAAAAQAAAAIBAwABAAAAIAAAAAMBAwABAAAAAQAAAAYBAwABAAAAAQAA"
    "ABEBBAABAAAAhgAAABYBBAABAAAAAQAAABcBBAABAAAABAAAABwBAwABAAAAAQAAAFMBAwABAAAAAgAAAAAAAAAAAAAA"
)


@pytest.mark.security
def test_tiff_is_unregistered_and_imagemath_refuses() -> None:
    png = io.BytesIO()
    Image.new("RGB", (2, 2), "white").save(png, format="PNG")
    try:
        install_pillow_limits()
        install_pillow_limits()  # idempotent

        assert "TIFF" not in Image.OPEN
        assert "TIFF" not in Image.ID
        assert "TIFF" not in Image.MIME
        with pytest.raises(UnidentifiedImageError):
            Image.open(io.BytesIO(_MODE_I_TIFF))
        with pytest.raises(RuntimeError, match="CVE-2026-137940"):
            ImageMath.unsafe_eval("a+1", a=1)
        with pytest.raises(RuntimeError, match="CVE-2026-137940"):
            ImageMath.lambda_eval(lambda args: args["a"], a=1)

        with Image.open(io.BytesIO(png.getvalue()), formats=["PNG"]) as opened:
            assert opened.format == "PNG"
            assert opened.mode != "I"
    finally:
        restore_pillow_limits()
