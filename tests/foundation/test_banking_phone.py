"""Unit and property tests for the shared identifier normalisers (paycheck.banking, paycheck.phone)."""

from __future__ import annotations

import string

import pytest
from hypothesis import given
from hypothesis import strategies as st

from paycheck import banking as b
from paycheck.phone import find_phone_numbers, mask_phone, normalise_phone

# ISO 13616 / ECBS published example IBANs (valid check digits).
VALID_IBANS = [
    "GB29NWBK60161331926819",
    "GB82WEST12345698765432",
    "DE89370400440532013000",
    "FR1420041010050500013M02606",
    "NL91ABNA0417164300",
    "IE29AIBK93115212345678",
]


@pytest.mark.parametrize("iban", VALID_IBANS)
def test_valid_ibans_normalise(iban):
    assert b.normalise_iban(b.format_iban(iban)) == iban
    assert b.normalise_iban(iban.lower()) == iban


@pytest.mark.parametrize("iban", ["GB28NWBK60161331926819", "GB29NWBK6016133192681", "XX00", "GB29 NWBK 6016 1331 9268 1X", ""])
def test_invalid_ibans_rejected(iban):
    assert b.normalise_iban(iban) is None


def test_gb_iban_round_trip_and_components():
    iban = b.build_gb_iban("SNTL", "040075", "12345678")
    assert b.normalise_iban(iban) == iban
    assert b.gb_iban_components(iban) == ("SNTL", "040075", "12345678")


@given(st.text(alphabet=string.ascii_uppercase, min_size=4, max_size=4), st.from_regex(r"[0-9]{6}", fullmatch=True),
       st.from_regex(r"[0-9]{8}", fullmatch=True))
def test_generated_gb_ibans_always_validate(bank, sort_code, account):
    iban = b.build_gb_iban(bank, sort_code, account)
    assert b.normalise_iban(iban) == iban


@given(st.from_regex(r"GB[0-9]{2}[A-Z]{4}[0-9]{14}", fullmatch=True))
def test_single_digit_corruption_detected(iban):
    """MOD 97-10 detects every single-character substitution (ISO 7064 property)."""
    if b.normalise_iban(iban) is None:
        return
    for i in range(4, len(iban)):
        if iban[i].isdigit():
            corrupted = iban[:i] + str((int(iban[i]) + 1) % 10) + iban[i + 1 :]
            assert b.normalise_iban(corrupted) is None


@pytest.mark.parametrize(("raw", "expected"), [("60-16-13", "601613"), ("60 16 13", "601613"), ("601613", "601613"),
                                                ("6016-13", "601613"), ("60-16-1", None), (None, None)])
def test_sort_codes(raw, expected):
    assert b.normalise_sort_code(raw) == expected


@pytest.mark.parametrize(("raw", "expected"), [("31926819", "31926819"), ("1234567", "01234567"), ("123456", "00123456"),
                                                ("12345", None), ("123456789", None)])
def test_account_numbers(raw, expected):
    assert b.normalise_account_number(raw) == expected


def test_vat_numbers():
    assert b.normalise_vat_number("GB 980 7806 84") == "GB980780684"
    assert b.normalise_vat_number("980780684001") == "GB980780684"
    assert b.gb_vat_checksum_valid("GB980780684")
    assert not b.gb_vat_checksum_valid("GB980780685")
    assert b.normalise_vat_number("GBGD001") == "GBGD001"
    assert b.normalise_vat_number("not a vat") is None


def test_bank_details_identity_is_presentation_independent():
    domestic = b.BankDetails.from_raw(sort_code="60-16-13", account_number="31926819")
    iban_only = b.BankDetails.from_raw(iban="GB29 NWBK 6016 1331 9268 19")
    assert domestic.canonical_account_key() == iban_only.canonical_account_key() == "GB:601613:31926819"
    assert domestic.same_account_as(iban_only)
    assert not domestic.same_account_as(b.BankDetails.from_raw(sort_code="601613", account_number="31926818"))
    assert not b.BankDetails().same_account_as(b.BankDetails())  # two empty payees are never "the same account"


def test_iban_inconsistency_detected():
    tampered = b.BankDetails.from_raw(sort_code="20-00-00", account_number="55779911", iban="GB29NWBK60161331926819")
    assert tampered.iban_consistent_with_domestic() is False
    assert b.BankDetails.from_raw(iban="GB29NWBK60161331926819").iban_consistent_with_domestic() is None


def test_bank_details_never_leak_through_repr_or_str():
    details = b.BankDetails.from_raw(sort_code="601613", account_number="31926819")
    assert "31926819" not in repr(details) and "31926819" not in str(details)
    assert "31926819" not in f"{details}"
    masked = details.masked()
    assert masked["account_number"] == "****6819" and masked["sort_code"] == "**-**-13"


@pytest.mark.parametrize(("raw", "expected"), [
    ("+44 (0)1752 600600", "+441752600600"), ("01752 600600", "+441752600600"), ("07700 900123", "+447700900123"),
    ("0044 20 7946 0958", "+442079460958"), ("+33 1 23 45 67 89", "+33123456789"),
    ("04007 512345", None),  # 04 is unallocated in the UK numbering plan
    ("0123", None), ("", None), (None, None),
])
def test_normalise_phone(raw, expected):
    assert normalise_phone(raw) == expected


def test_phone_extraction_ignores_bank_identifiers():
    text = (
        "Tel: 01632 960123  London office: 020 7946 0958\n"
        "Sort Code: 04-00-75 Account Number: 12345678\n"
        "IBAN: GB82 WEST 0400 7512 3456 78\n"
        "Sort code 08 92 99 account 6543 2109\n"
        "VAT Reg No: GB 980 7806 84\n"
    )
    assert find_phone_numbers(text) == ["+441632960123", "+442079460958"]


def test_phone_extraction_bounded_and_deduplicated():
    assert find_phone_numbers("Call 01632 960001 or 01632 960001 or +44 1632 960002") == ["+441632960001", "+441632960002"]
    assert len(find_phone_numbers(" ".join(f"01632 96{n:04d}" for n in range(100)), limit=5)) == 5


@given(st.text(max_size=2000))
def test_phone_extraction_never_raises(text):
    for number in find_phone_numbers(text):
        assert number.startswith("+") and normalise_phone(number) == number


def test_mask_phone():
    assert mask_phone("+441632960123") == "+44*******123"


@pytest.mark.security
@pytest.mark.parametrize("confusable", ["60-16-1\u0663", "\uff16\uff10\uff11\uff16\uff11\uff13", "60\u200b16 13"])
def test_unicode_digits_never_become_identifiers(confusable):
    """Arabic-Indic/fullwidth digits and zero-width characters fail closed (CWE-176)."""
    assert b.normalise_sort_code(confusable) is None


@pytest.mark.security
def test_case_mapping_cannot_create_a_valid_iban():
    assert b.normalise_iban("GB29NWBK60161331926819ß") is None
    assert b.normalise_vat_number("GB98078068٤") is None
    assert normalise_phone("01632 96012٣") is None
