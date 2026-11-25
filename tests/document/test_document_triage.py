"""Static PDF triage (pdfid-style scan + bounded object walk), exercised in-process on hostile documents."""

from __future__ import annotations

import io
import time
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pypdf import PdfReader, PdfWriter

from paycheck.contracts import PdfTriage
from paycheck.document.triage import DecompressionBomb, parse_pdf_date, raw_scan, triage

from .conftest import BANK_LINES, pypdf_bytes
from .factory import make_spec, objstm_pdf, plain_invoice, render_invoice, with_annotation

pytestmark = pytest.mark.security


def _triage(data: bytes) -> PdfTriage:
    report = triage(data, deadline=time.monotonic() + 20)
    return PdfTriage(page_count=1, **report.fields)


def test_clean_invoice_has_no_risk_flags(sample_invoice) -> None:
    _, pdf = sample_invoice
    result = _triage(pdf)
    assert result.risk_flags == ()
    assert not result.active_content
    assert result.incremental_updates == 0
    assert result.producer == "Fictional Accounts 3.2"
    assert result.creation_date is not None and result.creation_date.tzinfo is not None
    assert result.keyword_counts["%%EOF"] == 1


@pytest.mark.parametrize("subtype", [
    "/Circle", "/Square", "/Polygon", "/PolyLine", "/Line", "/Ink", "/Text", "/FreeText", "/Stamp", "/Highlight",
    "/Underline", "/StrikeOut", "/Squiggly", "/Caret", "/FileAttachment", "/Sound", "/Screen", "/Redact", "/Watermark",
    "/3D", "/Bogus", None,
])
def test_every_annotation_that_can_draw_is_flagged(subtype: str | None) -> None:
    """``markup-annotations``: PDFium draws the appearance of any annotation but a /Popup or a /Widget (without a form
    environment) - unknown subtypes and a missing one included - so every such annotation is flagged (finding N4:
    the old list of five missed e.g. /Circle and /Polygon)."""
    assert "markup-annotations" in _triage(with_annotation(plain_invoice(), subtype)).risk_flags


@pytest.mark.parametrize(
    ("subtype", "appearance", "flagged"),
    [("/Link", False, False), ("/Link", True, True), ("/Popup", True, False), ("/Widget", True, False)],
)
def test_links_popups_and_widgets_are_not_markup(subtype: str, appearance: bool, flagged: bool) -> None:
    """A /Link is a hotspot unless it carries an appearance (then it draws, and is flagged); PDFium never draws a
    file's /Popup; a /Widget is a form field (flag ``acroform`` when the form is declared), not drawn in previews."""
    result = _triage(with_annotation(plain_invoice(), subtype, appearance=appearance))
    assert ("markup-annotations" in result.risk_flags) is flagged


def test_javascript_open_action(pdf_with) -> None:
    result = _triage(pdf_with(b" /OpenAction 6 0 R", (b"<< /S /JavaScript /JS (app.alert\\(1\\)) >>",)))
    assert result.has_javascript and result.has_open_action and result.active_content
    assert {"javascript", "open-action"} <= set(result.risk_flags)


def test_launch_action(pdf_with) -> None:
    result = _triage(pdf_with(b" /OpenAction 6 0 R", (b"<< /S /Launch /F (cmd.exe) >>",)))
    assert result.has_launch and result.active_content and "launch-action" in result.risk_flags


def test_embedded_file(pdf_with) -> None:
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf_with())))
    writer.add_attachment("remittance.exe", b"MZ" + b"\0" * 64)
    result = _triage(pypdf_bytes(writer))
    assert result.has_embedded_files and result.active_content and "embedded-file" in result.risk_flags


def test_additional_actions_uri_submitform_and_xfa(pdf_with) -> None:
    data = pdf_with(
        b" /AA << /WC 6 0 R >> /AcroForm << /XFA 7 0 R >>",
        (b"<< /S /URI /URI (http://198.51.100.7/pay) >>", b"<< /S /SubmitForm /F (http://198.51.100.7/) >>"),
    )
    result = _triage(data)
    assert result.has_additional_actions and result.has_acroform and result.has_xfa
    assert result.uri_action_count == 1
    assert {"additional-actions", "acroform", "xfa-form", "submit-form", "uri-actions"} <= set(result.risk_flags)


def test_hex_escaped_names_are_normalised_and_reported(pdf_with) -> None:
    data = pdf_with(b" /O#70enAction 6 0 R", (b"<< /S /J#61vaScript /J#53 (app.alert\\(1\\)) >>",))
    assert b"/JavaScript" not in data and b"/OpenAction" not in data  # a naive scanner sees nothing
    result = _triage(data)
    assert result.has_javascript and result.has_open_action
    assert "name-obfuscation" in result.risk_flags
    assert result.keyword_counts["/JavaScript#obfuscated"] == 1


def test_keys_hidden_in_object_streams_are_found_by_the_walk() -> None:
    data = objstm_pdf([b"<< /S /JavaScript /JS (app.alert\\(1\\)) >>"], lines=BANK_LINES)
    assert b"/JavaScript" not in data  # only inside the Flate-compressed object stream
    assert raw_scan(data).names.get("/JavaScript", 0) == 0
    result = _triage(data)
    assert result.has_javascript and result.object_streams >= 1


def test_incremental_update_made_with_pypdf(sample_invoice) -> None:
    _, pdf = sample_invoice
    writer = PdfWriter(io.BytesIO(pdf), incremental=True)
    writer.add_metadata({"/Producer": "Edited With Something Else"})
    edited = pypdf_bytes(writer)
    assert edited.startswith(pdf)  # an incremental update appends, it never rewrites
    result = _triage(edited)
    assert result.incremental_updates == 1
    assert "incremental-update" in result.risk_flags
    assert result.producer == "Edited With Something Else"


def test_linearized_second_eof_is_not_an_edit(pdf_with) -> None:
    base = pdf_with()
    # A linearized file legitimately carries a first-page xref section ending in its own startxref/%%EOF.
    linearized = base.replace(b"%PDF-1.7\n", b"%PDF-1.7\n1 0 obj << /Linearized 1 >> endobj\nstartxref\n0\n%%EOF\n", 1)
    assert _triage(linearized).incremental_updates == 0
    appended = b"\nxref\n0 1\n0000000000 65535 f \ntrailer << /Size 1 >>\nstartxref\n0\n%%EOF\n"
    assert _triage(base + appended).incremental_updates == 1


def test_encrypted_with_empty_user_password(sample_invoice) -> None:
    _, pdf = sample_invoice
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.encrypt(user_password="", owner_password="owner-only", algorithm="AES-128")
    report = triage(pypdf_bytes(writer), deadline=time.monotonic() + 20)
    assert report.fields["encrypted"] and "encrypted" in report.fields["risk_flags"]
    assert not report.password_required
    assert report.fields["producer"] is not None  # metadata readable after decrypting with the empty password


def test_encrypted_with_user_password_is_flagged_password_required(sample_invoice) -> None:
    _, pdf = sample_invoice
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.encrypt(user_password="s3cret", owner_password="owner", algorithm="AES-256")
    report = triage(pypdf_bytes(writer), deadline=time.monotonic() + 20)
    assert report.password_required and report.fields["encrypted"]


def test_flate_bomb_is_detected_with_bounded_work(flate_bomb_pdf) -> None:
    started = time.monotonic()
    with pytest.raises(DecompressionBomb):
        triage(flate_bomb_pdf, deadline=time.monotonic() + 20)
    assert time.monotonic() - started < 10  # stops at the 128 MiB cap, never inflates all 300 MiB


def test_deeply_nested_objects_do_not_crash(pdf_with) -> None:
    deep = b"[" * 50_000 + b"]" * 50_000
    nested_dict = b"<< /A " * 5_000 + b"null" + b" >>" * 5_000
    result = _triage(pdf_with(b" /Deep 6 0 R /Dict 7 0 R", (deep, nested_dict)))
    assert "object-walk-incomplete" in result.risk_flags or "deep-nesting" in result.risk_flags


def test_polyglot_markers(pdf_with) -> None:
    data = pdf_with() + b"PK\x05\x06" + b"\0" * 18
    result = _triage(data.replace(b"%\xe2\xe3\xcf\xd3", b"<script>x</script>", 1))
    assert {"zip-signature", "trailing-data-after-eof", "html-markup"} <= set(result.risk_flags)


def test_metadata_anomaly_moddate_before_creation(pdf_with) -> None:
    info = b"<< /Producer (Fictional Accounts) /CreationDate (D:20250401120000+01'00') /ModDate (D:20240101000000Z) >>"
    from .factory import raw_pdf, text_page_objects

    data = raw_pdf([*text_page_objects(BANK_LINES), info], info=6)
    result = _triage(data)
    assert "moddate-before-creationdate" in result.risk_flags
    assert result.creation_date == datetime(2025, 4, 1, 11, 0, tzinfo=UTC)


def test_many_objects_are_bounded(pdf_with) -> None:
    filler = tuple(b"<< /N %d >>" % i for i in range(12_000))
    result = _triage(pdf_with(b"", filler))
    assert "object-limit-reached" in result.risk_flags


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("D:20250401093100+01'00'", datetime(2025, 4, 1, 9, 31, tzinfo=timezone(timedelta(hours=1)))),
        ("D:20250401093100+01'00", datetime(2025, 4, 1, 9, 31, tzinfo=timezone(timedelta(hours=1)))),  # PDF 2.0 style
        ("D:20250401093100-05'30'", datetime(2025, 4, 1, 9, 31, tzinfo=timezone(-timedelta(hours=5, minutes=30)))),
        ("D:20250401093100Z", datetime(2025, 4, 1, 9, 31, tzinfo=UTC)),
        ("D:20250401093100Z00'00'", datetime(2025, 4, 1, 9, 31, tzinfo=UTC)),
        ("D:2025", datetime(2025, 1, 1, tzinfo=UTC)),
        ("20250401", datetime(2025, 4, 1, tzinfo=UTC)),  # prefix is optional in practice
        ("D:20250401093100", datetime(2025, 4, 1, 9, 31, tzinfo=UTC)),  # no offset -> UTC assumed
    ],
)
def test_pdf_dates(raw: str, expected: datetime) -> None:
    assert parse_pdf_date(raw) == expected


@pytest.mark.parametrize("raw", ["D:20251301", "D:20250431", "D:2025040125", "D:20250401093100+15'00'", "yesterday", "", None])
def test_pdf_dates_rejected(raw: str | None) -> None:
    assert parse_pdf_date(raw) is None


def test_triage_tolerates_garbage() -> None:
    report = triage(b"%PDF-1.7\n" + bytes(range(256)) * 50, deadline=time.monotonic() + 5)
    assert "object-walk-incomplete" in report.fields["risk_flags"]


def test_generated_invoices_are_clean_across_templates() -> None:
    for seed in range(4):
        assert _triage(render_invoice(make_spec(seed))).risk_flags == ()


def _bomb_payload(mib: int = 200) -> bytes:
    import zlib

    compressor = zlib.compressobj(9)
    chunk = b"\0" * (1 << 20)
    return b"".join(compressor.compress(chunk) for _ in range(mib)) + compressor.flush()


def test_bomb_in_an_object_no_xref_references_is_still_found(pdf_with) -> None:
    """The raw stream scan does not depend on pypdf indexing the object (PDFium's recovery would find it)."""
    payload = _bomb_payload()
    orphan = b"99 0 obj\n<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(payload) + payload + b"\nendstream\nendobj\n"
    base = pdf_with()
    data = base.replace(b"xref\n", orphan + b"xref\n", 1)  # offsets in the xref are now wrong: pypdf may give up
    with pytest.raises(DecompressionBomb):
        triage(data, deadline=time.monotonic() + 20)


def test_bomb_behind_a_filter_chain_is_found(pdf_with) -> None:
    payload = _bomb_payload(120).hex().encode() + b">"
    stream = b"<< /Filter [/ASCIIHexDecode /FlateDecode] /Length %d >>\nstream\n" % len(payload) + payload + b"\nendstream"
    with pytest.raises(DecompressionBomb):
        triage(pdf_with(b" /Bomb 6 0 R", (stream,)), deadline=time.monotonic() + 30)


def test_names_inside_stream_payloads_are_not_counted(pdf_with) -> None:
    """Binary/compressed payloads contain "/JS" by chance; only PDF syntax outside streams is counted."""
    from .factory import stream_obj

    payload = stream_obj(b"/Type /XObject /Subtype /Form /BBox [0 0 1 1]", b"q /JavaScript /AA /Launch Q", compress=False)
    result = _triage(pdf_with(b"", (payload,)))
    assert not result.has_javascript and not result.has_launch and not result.has_additional_actions
    assert result.risk_flags == ()
