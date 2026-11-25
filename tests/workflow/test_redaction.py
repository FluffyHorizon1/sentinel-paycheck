"""Unit tests without a database: the stored-bytes model of page previews (threat T21, controls C32 and C44).

Redacted previews are rendered inside the document sandbox; the API process only stores them next to the originals
(``<n>.redacted.png``, 0600, exclusive create) and serves the stored bytes. It never decodes an image, so these tests
build PNG bytes by hand and never import an image library.
"""

from __future__ import annotations

import os
import stat
import struct
import zlib

import pytest

from paycheck.errors import IntegrityFailure, NotFound
from paycheck.ingest.storage import PageStore, sha256_hex

pytestmark = pytest.mark.security

SHA = sha256_hex(b"document")


def _png(shade: int, width: int = 3, height: int = 2) -> bytes:
    """A valid greyscale PNG built with zlib alone (no image library in the API process, C44)."""
    def chunk(ctype: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)

    rows = b"".join(b"\x00" + bytes([shade]) * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


PAGE, OTHER, REDACTED, REDACTED_2 = _png(200), _png(180), _png(0), _png(1)


def test_redacted_previews_are_stored_privately_next_to_the_originals(tmp_path):
    store = PageStore(tmp_path / "pages")
    assert store.save(SHA, (PAGE, OTHER), redacted=(REDACTED, REDACTED_2)) == 4
    folder = tmp_path / "pages" / SHA
    assert sorted(os.listdir(folder)) == ["0.png", "0.redacted.png", "1.png", "1.redacted.png"]
    assert all(stat.S_IMODE(os.stat(folder / name).st_mode) == 0o600 for name in os.listdir(folder))
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700
    assert store.load(SHA, 1) == OTHER and store.load_redacted(SHA, 0) == REDACTED and store.load_redacted(SHA, 1) == REDACTED_2


def test_first_analysis_wins_and_a_document_stored_without_redacted_previews_gains_them_later(tmp_path):
    store = PageStore(tmp_path / "pages")
    store.save(SHA, (PAGE,))  # analysed before the sandbox rendered redacted previews
    with pytest.raises(NotFound, match="unavailable"):
        store.load_redacted(SHA, 0)
    assert store.save(SHA, (OTHER,), redacted=(REDACTED,)) == 1  # re-analysis: only the missing file is written
    assert store.load(SHA, 0) == PAGE and store.load_redacted(SHA, 0) == REDACTED
    assert store.save(SHA, (OTHER,), redacted=(REDACTED_2,)) == 0  # exclusive create: nothing is overwritten
    assert store.load_redacted(SHA, 0) == REDACTED


@pytest.mark.parametrize("redacted", [(REDACTED,), (REDACTED, REDACTED, REDACTED), (REDACTED, b"GIF89a-not-a-png"),
                                      (REDACTED, b"\x89PNG\r\n\x1a\n" + b"\x00" * (PageStore.MAX_PAGE_BYTES + 1))])
def test_redacted_previews_must_be_one_bounded_png_per_page_or_nothing_is_written(tmp_path, redacted):
    store = PageStore(tmp_path / "pages")
    with pytest.raises(IntegrityFailure):
        store.save(SHA, (PAGE, OTHER), redacted=redacted)
    assert not (tmp_path / "pages" / SHA).exists()


def test_the_redacted_view_never_falls_back_to_the_original(tmp_path):
    store = PageStore(tmp_path / "pages")
    store.save(SHA, (PAGE,))
    folder = tmp_path / "pages" / SHA
    with pytest.raises(NotFound):
        store.load_redacted(SHA, 0)
    os.symlink(folder / "0.png", folder / "0.redacted.png")  # a planted link to the unredacted page
    with pytest.raises(IntegrityFailure):
        store.load_redacted(SHA, 0)
    with pytest.raises(NotFound):
        store.load_redacted(SHA, -1)
    with pytest.raises(ValueError):
        store.load_redacted("../" + SHA, 0)


def test_retention_deletes_originals_and_redacted_previews_together(tmp_path):
    store = PageStore(tmp_path / "pages")
    store.save(SHA, (PAGE,), redacted=(REDACTED,))
    assert store.delete(SHA) and not (tmp_path / "pages" / SHA).exists()
    with pytest.raises(NotFound):
        store.load_redacted(SHA, 0)
