"""Value parsers: unit cases and Hypothesis properties (round-trips over every printed format; totality)."""

from __future__ import annotations

from datetime import date, timedelta

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from paycheck.banking import build_gb_iban, format_iban, gb_vat_checksum_valid
from paycheck.document import values as vp

from .factory import format_amount, format_date, format_sort_code

PROPERTY = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])

# ---------------------------------------------------------------------------------------------------------------
# Amounts
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "pence", "currency"),
    [
        ("\u00a31,312.50", "131250", "GBP"),
        ("GBP 1312.50", "131250", "GBP"),
        ("1,312.50", "131250", None),
        (": \u00a3 1,312.50 GBP", "131250", "GBP"),
        ("1312.50 GBP", "131250", "GBP"),
        ("\u00a31,312", "131200", "GBP"),
        ("\u20ac99.99", "9999", "EUR"),
        ("12,345,678.90", "1234567890", None),
        ("0.01", "1", None),
    ],
)
def test_amount_formats(text: str, pence: str, currency: str | None) -> None:
    parsed = vp.parse_amount(text)
    assert parsed is not None and parsed.value == pence and parsed.currency == currency and parsed.validation == "valid"


@pytest.mark.parametrize(
    "text",
    [
        "-\u00a350.00",
        "(50.00)",
        ".50",
        "1,31,250.00",
        "1312.505",
        "2,50",
        "GBP \u20ac 10.00",
        "\u00a31,312.5O",
        "abc",
        "",
        "\u00a3",
    ],
)
def test_amount_rejections(text: str) -> None:
    assert vp.parse_amount(text) is None


def test_amount_zero_is_invalid_not_valid() -> None:
    parsed = vp.parse_amount("\u00a30.00")
    assert parsed is not None and parsed.validation == "invalid"


def test_amount_ocr_repairs_are_flagged() -> None:
    parsed = vp.parse_amount("\u00a31,312.5O", ocr=True)
    assert parsed is not None and parsed.value == "131250" and parsed.repaired
    swapped = vp.parse_amount("\u00a31.312,50", ocr=True)  # OCR swapped separators
    assert swapped is not None and swapped.value == "131250" and swapped.repaired


@PROPERTY
@given(pence=st.integers(min_value=1, max_value=99_999_999_999), style=st.sampled_from(["pound", "gbp_prefix", "plain"]))
def test_amount_round_trip_every_printed_format(pence: int, style: str) -> None:
    parsed = vp.parse_amount(format_amount(pence, style))
    assert parsed is not None
    assert parsed.value == str(pence)  # exact integer pence: no float rounding anywhere
    assert int(parsed.value) == pence


# ---------------------------------------------------------------------------------------------------------------
# Dates
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "iso"),
    [
        ("01/04/2025", "2025-04-01"),  # day-first (UK)
        ("1 April 2025", "2025-04-01"),
        ("01-Apr-2025", "2025-04-01"),
        ("2025-04-01", "2025-04-01"),
        ("1st April, 2025", "2025-04-01"),
        ("April 1, 2025", "2025-04-01"),
        ("01.04.2025", "2025-04-01"),
        ("1/4/25", "2025-04-01"),
        ("29/02/2024", "2024-02-29"),
    ],
)
def test_date_formats(text: str, iso: str) -> None:
    parsed = vp.parse_date(text)
    assert parsed is not None and parsed.value == iso


@pytest.mark.parametrize("text", ["31/02/2025", "29/02/2025", "13/13/2025", "01/04/1999", "01/04/2100", "Due", "30 days", ""])
def test_date_rejections(text: str) -> None:
    assert vp.parse_date(text) is None


@PROPERTY
@given(
    day=st.dates(min_value=date(2000, 1, 1), max_value=date(2099, 12, 31)),
    style=st.sampled_from(["dmy_slash", "d_month_y", "dd_mon_yyyy", "iso"]),
)
def test_date_round_trip_every_printed_format(day: date, style: str) -> None:
    parsed = vp.parse_date(format_date(day, style))
    assert parsed is not None and parsed.value == day.isoformat()


@PROPERTY
@given(day=st.dates(min_value=date(2000, 1, 13), max_value=date(2099, 12, 31)))
def test_numeric_dates_are_day_first(day: date) -> None:
    # 13..31 cannot be a month, so a month-first reading would fail: day-first must win every time.
    parsed = vp.parse_date(f"{day.day:02d}/{day.month:02d}/{day.year}")
    assert parsed is not None and parsed.value == day.isoformat()


# ---------------------------------------------------------------------------------------------------------------
# Sort codes, accounts, IBANs, VAT, company numbers, phones
# ---------------------------------------------------------------------------------------------------------------


@PROPERTY
@given(code=st.from_regex(r"\A[0-9]{6}\Z"), style=st.sampled_from(["dash", "space", "compact"]))
def test_sort_code_round_trip_every_printed_format(code: str, style: str) -> None:
    parsed = vp.parse_sort_code(format_sort_code(code, style))
    assert parsed is not None and parsed.value == code and parsed.validation == "valid"


@pytest.mark.parametrize("text", ["60-16-1", "60-16-1331", "6016133", "sixty", "60 16", ""])
def test_sort_code_rejections(text: str) -> None:
    assert vp.parse_sort_code(text) is None


def test_sort_code_accepts_typographic_dashes_after_normalisation() -> None:
    from paycheck.document.layout import normalise_word

    text, _, _ = normalise_word("60\u201316\u201413")
    parsed = vp.parse_sort_code(text)
    assert parsed is not None and parsed.value == "601613"


def test_account_numbers() -> None:
    assert vp.parse_account_number("31926819").value == "31926819"  # type: ignore[union-attr]
    assert vp.parse_account_number("3192 6819").value == "31926819"  # type: ignore[union-attr]
    assert vp.parse_account_number("319268").value == "00319268"  # type: ignore[union-attr]
    assert vp.parse_account_number("123456789") is None
    assert vp.parse_account_number("12345") is None


@PROPERTY
@given(
    bank=st.sampled_from(["NWBK", "BARC", "LOYD", "HBUK"]),
    sort_code=st.from_regex(r"\A[0-9]{6}\Z"),
    account=st.from_regex(r"\A[0-9]{8}\Z"),
    grouped=st.booleans(),
)
def test_iban_round_trip(bank: str, sort_code: str, account: str, grouped: bool) -> None:
    iban = build_gb_iban(bank, sort_code, account)
    parsed = vp.parse_iban((format_iban(iban) if grouped else iban) + " BIC NWBKGB2L")
    assert parsed is not None and parsed.value == iban and parsed.validation == "valid"


def test_iban_bad_check_digits_reported_invalid_on_text_layer() -> None:
    parsed = vp.parse_iban("GB28 NWBK 6016 1331 9268 19")
    assert parsed is not None and parsed.validation == "invalid" and parsed.value == "GB28NWBK60161331926819"


def test_iban_ocr_repair_requires_the_checksum() -> None:
    repaired = vp.parse_iban("G829 NW8K 6O16 1331 9268 19", ocr=True)
    assert repaired is not None and repaired.value == "GB29NWBK60161331926819" and repaired.repaired
    split = vp.parse_iban("GBO 2MIDL60934468185322", ocr=True)
    assert split is not None and split.value == "GB02MIDL60934468185322"
    # a misread that breaks MOD 97-10 is never "repaired" into validity
    broken = vp.parse_iban("GB29 NWBK 6016 1331 9268 18", ocr=True)
    assert broken is None or broken.validation == "invalid"


@pytest.mark.parametrize(
    ("text", "valid"), [("GB 980 7806 84", True), ("GB980780684", True), ("980 7806 84", True), ("GB 980 7806 85", False)]
)
def test_vat_numbers(text: str, valid: bool) -> None:
    parsed = vp.parse_vat_number(text)
    assert parsed is not None
    assert parsed.validation == ("valid" if valid else "invalid")
    assert gb_vat_checksum_valid(parsed.value) is valid


def test_company_numbers_are_zero_padded() -> None:
    assert vp.parse_company_number("8123456").value == "08123456"  # type: ignore[union-attr]
    assert vp.parse_company_number("SC123456").value == "SC123456"  # type: ignore[union-attr]
    assert vp.parse_company_number("123") is None


@pytest.mark.parametrize(
    ("text", "e164"),
    [("01632 960123", "+441632960123"), ("+44 (0)113 496 0123", "+441134960123"), ("020 7946 0123 Fax", "+442079460123")],
)
def test_phone_numbers(text: str, e164: str) -> None:
    parsed = vp.parse_phone(text)
    assert parsed is not None and parsed.value == e164


def test_unlabelled_sort_code_scan_skips_plausible_dates() -> None:
    found = [p.value for p in vp.scan_sort_codes("pay 60-16-13 by 01-04-25")]
    assert found == ["601613"]


# ---------------------------------------------------------------------------------------------------------------
# Totality: no parser ever raises, and every result is canonical
# ---------------------------------------------------------------------------------------------------------------

PARSERS = [vp.parse_amount, vp.parse_date, vp.parse_sort_code, vp.parse_account_number, vp.parse_iban, vp.parse_vat_number,
           vp.parse_company_number, vp.parse_invoice_number, vp.parse_phone, vp.parse_name]


@settings(max_examples=400, deadline=None)
@given(text=st.text(max_size=300), ocr=st.booleans())
def test_parsers_are_total_on_arbitrary_text(text: str, ocr: bool) -> None:
    for parser in PARSERS:
        parsed = parser(text, ocr=ocr)
        if parsed is not None:
            assert 0 <= parsed.start <= parsed.end <= len(text[: vp.MAX_INPUT_CHARS]) + 2
            assert parsed.value and len(parsed.value) <= 140
    vp.scan_ibans(text, ocr=ocr)
    vp.scan_sort_codes(text)
    vp.scan_emails(text)


def test_parsers_bound_their_input() -> None:
    hostile = "9" * 1_000_000
    for parser in PARSERS:
        parser(hostile)  # must return promptly (input is truncated to MAX_INPUT_CHARS)


def test_date_window_edges() -> None:
    assert vp.parse_date(vp.DATE_MIN.strftime("%d/%m/%Y")) is not None
    assert vp.parse_date((vp.DATE_MIN - timedelta(days=1)).strftime("%d/%m/%Y")) is None
