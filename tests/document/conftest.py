"""Fixtures for the document-parser tests (documents are generated in memory, never committed)."""

from __future__ import annotations

import io
import zlib
from collections.abc import Callable

import pytest

from paycheck.config import Settings, settings_for_tests

from .factory import InvoiceSpec, make_spec, raw_pdf, render_invoice, text_page_objects

BANK_LINES = ["Invoice No: HOS-1001", "Sort Code: 60-16-13", "Account No: 31926819", "Total Due: 100.00"]


@pytest.fixture
def doc_settings(tmp_path) -> Settings:
    return settings_for_tests(data_dir=tmp_path / "var")


@pytest.fixture(scope="session")
def text_corpus() -> list[tuple[InvoiceSpec, bytes]]:
    """64 text-layer invoices: cycles every FIXTURES.md label variant and value format, all four layouts."""
    return [(spec, render_invoice(spec)) for spec in (make_spec(seed) for seed in range(64))]


@pytest.fixture(scope="session")
def sample_invoice() -> tuple[InvoiceSpec, bytes]:
    spec = make_spec(3, include_all=True)
    return spec, render_invoice(spec)


@pytest.fixture(scope="session")
def flate_bomb_pdf() -> bytes:
    """A one-page PDF whose content stream inflates to 300 MiB of zeros (~300 KiB on disk)."""
    compressor = zlib.compressobj(9)
    chunk = b"\0" * (1 << 20)
    bomb = b"".join(compressor.compress(chunk) for _ in range(300)) + compressor.flush()
    objects = text_page_objects(BANK_LINES)
    objects[3] = b"<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(bomb) + bomb + b"\nendstream"
    return raw_pdf(objects)


@pytest.fixture(scope="session")
def pdf_with() -> Callable[..., bytes]:
    """Build a minimal one-page text PDF with extra catalog entries and extra objects (numbered from 6)."""

    def build(extra_catalog: bytes = b"", extra_objects: tuple[bytes, ...] = (), lines: list[str] | None = None) -> bytes:
        return raw_pdf(text_page_objects(lines or BANK_LINES, extra_catalog=extra_catalog) + list(extra_objects))

    return build


def pypdf_bytes(writer) -> bytes:
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()
