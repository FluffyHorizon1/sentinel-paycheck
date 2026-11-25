"""Social-engineering lexicon: urgency saturation, bank-change detection, negation, PII-free output."""

from __future__ import annotations

import time

import pytest

from paycheck.provenance.language import (
    BANK_CHANGE_PHRASES,
    URGENCY_LEXICON,
    URGENCY_REASON_THRESHOLD,
    analyse_language,
)

BENIGN = (
    "Dear Accounts,\n\nPlease find attached invoice ACM-1043 for March. Payment terms are 30 days.\n"
    "Kind regards,\nJo Bloggs\nAcme Office Supplies Ltd\n\n"
    "This email and any attachments are confidential and intended solely for the addressee."
)


def test_benign_invoice_email_scores_low() -> None:
    findings = analyse_language("Invoice ACM-1043", BENIGN)
    assert findings.urgency_score < URGENCY_REASON_THRESHOLD
    assert not findings.bank_change


def test_pressure_cues_accumulate_and_saturate() -> None:
    one = analyse_language("", "This is urgent.").urgency_score
    two = analyse_language("", "This is urgent. Please keep this confidential.").urgency_score
    many = analyse_language(
        "URGENT",
        "Please process immediately and keep this confidential. I'm in a meeting so do not call, reply by email only. "
        "This must be done before close of business today or legal action will follow.",
    ).urgency_score
    assert 0 < one < two < many < 1.0
    assert two >= URGENCY_REASON_THRESHOLD and many > 0.9


def test_terms_are_canonical_lexicon_entries_only() -> None:
    secret_body = "Urgent: pay sort code 12-34-56 account 98765432 to Mr Smith at 1 High Street. Do not call."
    findings = analyse_language("Subject", secret_body)
    assert set(findings.urgency_terms) <= set(URGENCY_LEXICON)
    assert not any(ch.isdigit() for term in findings.urgency_terms for ch in term)
    assert all("~" in t or t in BANK_CHANGE_PHRASES for t in findings.bank_change_terms)


def test_longer_phrases_subsume_shorter() -> None:
    findings = analyse_language("", "This is strictly confidential.")
    assert findings.urgency_terms == ("strictly confidential",)


def test_normalisation_case_unicode_and_whitespace() -> None:
    assert "don't call" in analyse_language("", "Please DON\u2019T   CALL me").urgency_terms
    assert "urgent" in analyse_language("", "\uff35\uff32\uff27\uff25\uff2e\uff34").urgency_terms  # full-width


@pytest.mark.parametrize(
    "text",
    [
        "Please note our bank details have changed with effect from today.",
        "We have changed banks. Please use our new account details below.",
        "Our new sort code is shown on the attached invoice.",
        "Kindly update your records with our updated payment details.",
        "Please remit to our new IBAN going forward.",
        "Our account is under audit so please use an alternative account.",
        "Following our switch, the beneficiary details are different.",
    ],
)
def test_bank_change_detected(text: str) -> None:
    findings = analyse_language("", text)
    assert findings.bank_change and findings.bank_change_terms


@pytest.mark.parametrize(
    "text",
    [
        "We will never change our bank details by email. Always call us to confirm.",
        "Please note: we will never notify you of a change to our bank details by email alone. If you receive such "
        "a request, call us on the number you already hold before making any payment.",  # standard UK footer
        "Our bank details have not changed.",
        "The office is closed for the new year bank holiday.",
        "Please find attached the new invoice for your account.",
        "Pay by bank transfer within 30 days.",
        "We have moved to a new online banking portal for receipts.",
    ],
)
def test_bank_change_not_triggered(text: str) -> None:
    assert not analyse_language("", text).bank_change


@pytest.mark.parametrize(
    "text",
    [
        "We will never ask you to pay by gift card. Our bank details have changed, please update your records.",
        "Unfortunately we cannot use our old account any more, so please note our new bank details below.",
    ],
)
def test_negation_is_scoped_to_its_sentence_and_window(text: str) -> None:
    assert analyse_language("", text).bank_change


def test_subject_is_included() -> None:
    assert analyse_language("Change of bank details", "see attached").bank_change


def test_large_input_is_linear() -> None:
    text = ("urgent new bank details " * 2000 + "lorem ipsum dolor sit amet " * 8000)[: 256 * 1024]
    started = time.perf_counter()
    findings = analyse_language("", text)
    assert time.perf_counter() - started < 1.0
    assert findings.urgency_score <= 1.0 and len(findings.urgency_terms) <= 16
