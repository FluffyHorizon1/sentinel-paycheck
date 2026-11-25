"""Document-forensics features, including PDF producer normalisation and offset-less PDF dates."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from feature_factories import (
    LEDGER_PHONE,
    T0,
    context,
    extraction,
    features,
    field,
    history,
    triage,
    with_fields,
)

from paycheck.contracts import FieldName, MediaType
from paycheck.features.history import normalise_producer, producer_changed


def _doc(**kwargs) -> dict[str, float]:
    return features(extraction_result=extraction(**kwargs))


def test_raster_image_has_no_pdf_signals():
    values = _doc(pdf=None, media_type=MediaType.PNG, ocr_used=True)
    for name in ("pdf_active_content", "pdf_incremental_updates", "pdf_producer_changed", "pdf_metadata_anomaly"):
        assert values[name] == 0.0
    assert values["ocr_used"] == 1.0


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ({}, 0.0),
        ({"has_javascript": True}, 1.0),
        ({"has_launch": True}, 1.0),
        ({"has_embedded_files": True}, 1.0),
        ({"has_xfa": True}, 1.0),
        ({"has_rich_media": True}, 1.0),
        ({"has_open_action": True}, 0.0),  # an OpenAction alone (e.g. "fit page") is not active content
        ({"risk_flags": ("submit-form",)}, 1.0),  # SubmitForm can exfiltrate data
    ],
)
def test_pdf_active_content(flags, expected):
    assert _doc(pdf=triage(**flags))["pdf_active_content"] == expected


@pytest.mark.parametrize(("updates", "expected"), [(0, 0.0), (1, 1.0), (5, 5.0), (12, 5.0)])
def test_incremental_updates_capped(updates, expected):
    assert _doc(pdf=triage(incremental_updates=updates))["pdf_incremental_updates"] == expected


# --- producer ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("Xero", "Xero 2.1"),
        ("LibreOffice 7.5", "LibreOffice 7.6.2.1"),
        ("Skia/PDF m116", "Skia/PDF m120"),
        ("Microsoft\u00ae Word for Microsoft 365", "Microsoft\u00ae Word 2019"),
        ("macOS Version 13.4 (Build 22F66) Quartz PDFContext", "macOS Version 14.1 (Build 23B74) Quartz PDFContext"),
        ("iText\u00ae 7.1.15 \u00a92000-2021 iText Group NV (AGPL-version)", "iText\u00ae 7.2.0 \u00a92000-2022 iText Group NV"),
        ("GPL Ghostscript 10.01.2", "GPL Ghostscript 9.56"),
        ("pdfTeX-1.40.25", "pdfTeX-1.40.21"),
        ("QuickBooks PDF Generator v3.2", "QuickBooks PDF Generator v4"),
        ("Acrobat Distiller 10.1.8 (Windows)", "Acrobat Distiller 11.0 (Macintosh)"),
        ("Xe\u200bro", "XERO"),  # zero-width space and case
        ("Acme PDF\u2122 2.0", "Acme PDF 3.0"),  # the TM sign must not survive NFKC as the letters "TM"
    ],
)
def test_producer_versions_do_not_count_as_a_change(a, b):
    assert normalise_producer(a) == normalise_producer(b)
    assert not producer_changed(b, [a])


@pytest.mark.parametrize(
    ("known", "current"),
    [
        ("Xero", "iLovePDF"),
        ("Xero", "Adobe Acrobat Pro DC 23.1"),
        ("Microsoft Word 2019", "Microsoft Excel 2019"),
        ("QuickBooks PDF Generator", "PDF-XChange Editor 9.5"),
    ],
)
def test_producer_family_change_is_detected(known, current):
    assert producer_changed(current, [known])


def test_producer_edge_cases():
    assert normalise_producer(None) is None
    assert normalise_producer("   ") is None
    assert normalise_producer("1.0") == "1.0"  # nothing survives: fall back to the folded original
    assert not producer_changed(None, ["Xero"])
    assert not producer_changed("Xero", [])
    assert not producer_changed("Xero", ["", "  "])  # blank history entries are no history


def test_producer_feature_uses_history():
    changed = features(extraction_result=extraction(pdf=triage(producer="Nitro Pro 13")))
    same = features(extraction_result=extraction(pdf=triage(producer="Xero v7")))
    no_history = features(
        extraction_result=extraction(pdf=triage(producer="Nitro Pro 13")),
        supplier_history=history(known_pdf_producers=()),
    )
    no_producer = features(extraction_result=extraction(pdf=triage(producer=None)))
    assert changed["pdf_producer_changed"] == 1.0
    assert same["pdf_producer_changed"] == 0.0
    assert no_history["pdf_producer_changed"] == 0.0
    assert no_producer["pdf_producer_changed"] == 0.0


# --- metadata dates -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("created", "modified", "expected"),
    [
        (T0 - timedelta(hours=3), T0 - timedelta(hours=1), 0.0),  # same-day save
        (T0 - timedelta(days=30), T0 - timedelta(days=2), 1.0),  # edited weeks after issue
        (T0 - timedelta(hours=1), T0 - timedelta(hours=5), 1.0),  # modified before created
        (T0 + timedelta(days=3), T0 + timedelta(days=3), 1.0),  # created in the future
        (T0 + timedelta(hours=6), T0 + timedelta(hours=6), 0.0),  # within the 1-day tolerance
        (None, T0 + timedelta(days=5), 1.0),  # future ModDate with CreationDate stripped: still flagged
        (T0 + timedelta(days=5), None, 1.0),  # future CreationDate without ModDate
        (None, T0 + timedelta(hours=12), 0.0),  # within the 1-day tolerance
        (T0 - timedelta(days=400), None, 0.0),  # old creation, no modification
        (None, None, 0.0),
    ],
)
def test_pdf_metadata_anomaly(created, modified, expected):
    assert _doc(pdf=triage(creation_date=created, mod_date=modified))["pdf_metadata_anomaly"] == expected


def test_offset_less_pdf_dates_are_read_as_utc():
    naive_created = datetime(2025, 6, 10, 8, 0)
    naive_modified = datetime(2025, 6, 10, 9, 0)
    assert _doc(pdf=triage(creation_date=naive_created, mod_date=naive_modified))["pdf_metadata_anomaly"] == 0.0
    mixed = triage(creation_date=naive_created, mod_date=T0 + timedelta(days=4))
    assert _doc(pdf=mixed)["pdf_metadata_anomaly"] == 1.0


# --- visual mismatch ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ((), 0.0),
        (("hidden-text",), 1.0),
        (("overprinted-text",), 1.0),
        (("text-layer-visual-mismatch",), 1.0),
        (("incremental-update", "javascript", "jbig2"), 0.0),  # other risk flags are separate features
        (("uri-actions", "hidden-text"), 1.0),
    ],
)
def test_pdf_visual_mismatch(flags, expected):
    assert _doc(pdf=triage(risk_flags=flags))["pdf_visual_mismatch"] == expected


def test_visual_mismatch_is_zero_without_triage():
    assert _doc(pdf=None, media_type=MediaType.PNG)["pdf_visual_mismatch"] == 0.0


# --- invalid bank details -----------------------------------------------------------------------------------


def _bank(**fields: tuple[str, str]) -> dict[str, float]:
    """Default non-bank fields plus the given bank fields as ``name=(value, validation)``."""
    values = with_fields(sort_code=None, account_number=None)
    for name, (value, validation) in fields.items():
        values[FieldName(name)] = field(FieldName(name), value, validation=validation)
    return _doc(fields=values)


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({}, 0.0),  # nothing printed: nothing to be invalid
        ({"sort_code": ("601613", "valid"), "account_number": ("31926819", "valid")}, 0.0),
        ({"iban": ("GB29NWBK60161331926819", "valid")}, 0.0),
        ({"iban": ("DE89370400440532013000", "unchecked")}, 0.0),  # a valid foreign IBAN is an identity
        ({"sort_code": ("601613", "invalid"), "account_number": ("31926819", "valid")}, 1.0),  # flagged by the parser
        ({"sort_code": ("60-16-1", "unchecked"), "account_number": ("31926819", "unchecked")}, 1.0),  # 5-digit sort code
        ({"account_number": ("31926819", "unchecked")}, 1.0),  # an account number alone identifies nothing
        ({"iban": ("GB00NWBK60161331926819", "unchecked")}, 1.0),  # bad IBAN check digits
        (
            {"sort_code": ("601613", "valid"), "account_number": ("31926819", "valid"), "iban": ("GB00XXXX", "invalid")},
            1.0,
        ),  # a usable domestic pair does not excuse an invalid printed IBAN
    ],
)
def test_bank_details_invalid(fields, expected):
    assert _bank(**fields)["bank_details_invalid"] == expected


# --- extraction confidence and identifiers -----------------------------------------------------------


def test_extraction_min_conf_over_present_bank_fields_only():
    fields = with_fields(sort_code=None, account_number=None)
    assert _doc(fields=fields)["extraction_min_conf"] == 0.0
    fields = with_fields()
    fields[FieldName.SORT_CODE] = field(FieldName.SORT_CODE, "601613", confidence=0.9)
    fields[FieldName.ACCOUNT_NUMBER] = field(FieldName.ACCOUNT_NUMBER, "31926819", confidence=0.6)
    fields[FieldName.VAT_NUMBER] = field(FieldName.VAT_NUMBER, "GB980780684", confidence=0.1)  # not a bank field
    assert _doc(fields=fields)["extraction_min_conf"] == pytest.approx(0.6)
    iban_only = with_fields(sort_code=None, account_number=None)
    iban_only[FieldName.IBAN] = field(FieldName.IBAN, "GB29NWBK60161331926819", confidence=0.75)
    assert _doc(fields=iban_only)["extraction_min_conf"] == pytest.approx(0.75)


@pytest.mark.parametrize(("consistent", "expected"), [(None, 0.0), (True, 0.0), (False, 1.0)])
def test_iban_inconsistent(consistent, expected):
    assert _doc(iban_consistent=consistent)["iban_inconsistent"] == expected


@pytest.mark.parametrize(("valid", "expected"), [(None, 0.0), (True, 0.0), (False, 1.0)])
def test_vat_invalid(valid, expected):
    assert _doc(vat_checksum_valid=valid)["vat_invalid"] == expected


@pytest.mark.parametrize(
    ("invoice_vat", "ledger_vat", "expected"),
    [
        ("GB980780684", "GB980780684", 0.0),
        ("GB 980 7806 84", "GB980780684", 0.0),
        ("980780684", "GB980780684", 0.0),
        ("GB980780684001", "GB980780684", 0.0),  # branch suffix
        ("GB123456789", "GB980780684", 1.0),
        ("not-a-vat", "GB980780684", 1.0),
        (None, "GB980780684", 0.0),
        ("GB123456789", None, 0.0),
    ],
)
def test_vat_mismatch_ledger(invoice_vat, ledger_vat, expected):
    values = features(
        extraction_result=extraction(fields=with_fields(vat_number=invoice_vat)),
        supplier_history=history(ledger_vat_number=ledger_vat),
    )
    assert values["vat_mismatch_ledger"] == expected


@pytest.mark.parametrize(
    ("printed", "ledger", "expected"),
    [
        ((LEDGER_PHONE,), (LEDGER_PHONE,), 0.0),
        (("01752 000101",), (LEDGER_PHONE,), 0.0),  # national format of the same number
        (("+447700900123",), (LEDGER_PHONE,), 1.0),
        (("+447700900123", LEDGER_PHONE), (LEDGER_PHONE,), 0.0),  # one printed number is on file
        ((), (LEDGER_PHONE,), 0.0),
        (("+447700900123",), (), 0.0),
    ],
)
def test_phone_mismatch(printed, ledger, expected):
    values = features(
        extraction_result=extraction(phone_numbers=printed),
        supplier_history=history(ledger_phone_numbers=ledger),
    )
    assert values["phone_mismatch"] == expected


def test_phone_field_counts_as_printed_number():
    fields = with_fields(phone="+447700900123")
    values = features(extraction_result=extraction(fields=fields, phone_numbers=()))
    assert values["phone_mismatch"] == 1.0


def test_future_dates_are_judged_against_submission_time_not_wall_clock():
    pdf = triage(creation_date=T0 + timedelta(days=3), mod_date=T0 + timedelta(days=3))
    at_t0 = features(extraction_result=extraction(pdf=pdf))
    at_arrival = features(extraction_result=extraction(pdf=pdf), invoice_context=context(T0 + timedelta(days=3)))
    assert at_t0["pdf_metadata_anomaly"] == 1.0
    assert at_arrival["pdf_metadata_anomaly"] == 0.0
