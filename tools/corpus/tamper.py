"""Post-issue PDF edits written as PDF incremental updates (ISO 32000-1 section 7.5.6).

``overlay_bank_details`` reproduces the commonest invoice-tampering workflow: open the genuine PDF in an
editor, paint an opaque white box over the payee details, type new ones on top and save. Editors save such
changes incrementally, so the original revision stays byte-for-byte inside the file (``%%EOF`` count, ``/Prev``
chain), the original glyphs remain in the content stream underneath the box, the ``/Producer`` of the new
revision names the editor and ``/ModDate`` moves forward. ``fill_form_fields`` is the benign counterpart: a
supplier completes a fillable field and saves, which also yields an incremental update.

pypdf note: in pypdf 6 incremental mode requires the reader as the first positional argument
(``PdfWriter(reader, incremental=True)``); ``clone_from=`` alone raises on the empty default file object.
"""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass
from datetime import datetime
from typing import cast

from pypdf import PdfReader, PdfWriter
from pypdf.generic import ArrayObject, ByteStringObject, DictionaryObject, NameObject, StreamObject, TextStringObject
from reportlab.pdfbase import pdfmetrics

from tools.corpus.common import pdf_date
from tools.corpus.invoice_pdf import FieldBox

_STANDARD_FONTS = {"Helvetica": "/Helvetica", "Times-Roman": "/Times-Roman", "Courier": "/Courier",
                   "Helvetica-Bold": "/Helvetica-Bold"}


@dataclass(frozen=True)
class Replacement:
    """Cover ``box`` with white and draw ``new_text`` at the same baseline (plus a small misregistration)."""

    box: FieldBox
    new_text: str
    font: str = "Helvetica"
    size_delta: float = 0.0
    dx: float = 0.0
    dy: float = 0.0


def _escape(text: str) -> bytes:
    raw = text.encode("cp1252")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def _overlay_ops(replacements: list[Replacement], font_names: dict[str, str]) -> bytes:
    ops = [b"q"]
    for rep in replacements:
        box = rep.box
        size = box.size + rep.size_delta
        new_width = pdfmetrics.stringWidth(rep.new_text, rep.font, size)
        width = max(box.width, new_width) + 3.0
        x0, y0 = box.x - 1.5, box.y - box.size * 0.28
        height = box.size * 1.22
        ops.append(f"1 1 1 rg {x0:.2f} {y0:.2f} {width:.2f} {height:.2f} re f".encode("ascii"))
        ops.append(b"0 0 0 rg BT")
        ops.append(f"/{font_names[rep.font]} {size:.2f} Tf {box.x + rep.dx:.2f} {box.y + rep.dy:.2f} Td".encode("ascii"))
        ops.append(b"(" + _escape(rep.new_text) + b") Tj ET")
    ops.append(b"Q")
    return b"\n".join(ops) + b"\n"


def _second_id(original_id: bytes, label: str) -> ByteStringObject:
    return ByteStringObject(hashlib.sha256(original_id + label.encode("utf-8")).digest()[:16])


def _apply_incremental_file_id(writer: PdfWriter, id_label: str) -> None:
    """Keep ID[0] and regenerate ID[1] (PDF 32000-1 14.4).

    pypdf 7.2 renamed the private ``PdfWriter._ID`` attribute to ``_file_identifiers``.
    There is no public setter that preserves a deterministic second identifier
    (``generate_file_identifiers`` uses random bytes), so this helper writes the
    7.2 name when present and otherwise the 7.1 name.
    """
    attr = "_file_identifiers" if hasattr(writer, "_file_identifiers") else "_ID"
    current = getattr(writer, attr, None)
    if current:
        setattr(writer, attr, ArrayObject([current[0], _second_id(bytes(current[0]), id_label)]))


def overlay_bank_details(pdf: bytes, replacements: list[Replacement], *, producer: str, modified: datetime,
                         id_label: str) -> bytes:
    """Return ``pdf`` plus one incremental update that overlays ``replacements`` on page 1."""
    reader = PdfReader(io.BytesIO(pdf))
    writer = PdfWriter(reader, incremental=True)
    page = writer.pages[0]
    resources = cast(DictionaryObject, page["/Resources"].get_object())
    fonts = cast(DictionaryObject, resources["/Font"].get_object()) if "/Font" in resources else DictionaryObject()
    font_names: dict[str, str] = {}
    for i, base in enumerate(sorted({r.font for r in replacements})):
        alias = f"FEd{i + 1}"
        font_names[base] = alias
        fonts[NameObject(f"/{alias}")] = writer._add_object(DictionaryObject({
            NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject(_STANDARD_FONTS[base]),
            NameObject("/Encoding"): NameObject("/WinAnsiEncoding")}))
    if "/Font" not in resources:
        resources[NameObject("/Font")] = fonts
    save, restore = StreamObject(), StreamObject()
    save.set_data(b"q\n")
    restore.set_data(b"Q\n" + _overlay_ops(replacements, font_names))
    contents = ArrayObject([writer._add_object(save)])
    existing = page.raw_get("/Contents")
    resolved = existing.get_object()
    if isinstance(resolved, ArrayObject):
        contents.extend(resolved)
    else:
        contents.append(existing)
    contents.append(writer._add_object(restore))
    page[NameObject("/Contents")] = contents
    writer.add_metadata({"/Producer": producer, "/ModDate": pdf_date(modified)})
    _apply_incremental_file_id(writer, id_label)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def fill_form_fields(pdf: bytes, values: dict[str, str], *, modified: datetime, id_label: str,
                     producer: str | None = None) -> bytes:
    """Benign incremental update that fills AcroForm text fields (producer kept unless given)."""
    reader = PdfReader(io.BytesIO(pdf))
    writer = PdfWriter(reader, incremental=True)
    writer.update_page_form_field_values(writer.pages[0], values, auto_regenerate=False)
    metadata: dict[str, object] = {"/ModDate": TextStringObject(pdf_date(modified))}
    if producer:
        metadata["/Producer"] = TextStringObject(producer)
    writer.add_metadata(metadata)
    _apply_incremental_file_id(writer, id_label)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def count_revisions(pdf: bytes) -> int:
    """Number of saved revisions (``%%EOF`` markers); 1 means no incremental update."""
    return pdf.count(b"%%EOF")


def original_revision(pdf: bytes) -> bytes:
    """Bytes of the first revision (up to and including the first ``%%EOF`` line)."""
    end = pdf.find(b"%%EOF")
    if end < 0:
        return pdf
    end += len(b"%%EOF")
    while end < len(pdf) and pdf[end : end + 1] in (b"\r", b"\n"):
        end += 1
    return pdf[:end]
