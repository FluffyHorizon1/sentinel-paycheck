"""Unit tests without a database: CSV formula-injection neutralisation, canonical approval statements, the private
content store, masking/diff views and correction validation."""

from __future__ import annotations

import csv
import io
import json
import os
import stat
from datetime import UTC, datetime

import pytest

from paycheck.banking import BankDetails
from paycheck.contracts import FieldName
from paycheck.errors import IntegrityFailure, ValidationFailed
from paycheck.export.csvfile import PaymentLine, neutralise, render_csv, safe_reference
from paycheck.ingest.fields import normalise_correction
from paycheck.ingest.storage import ContentStore, PageStore, sha256_hex
from paycheck.policy.callback_statement import (
    CHECK_CODES,
    CallbackTerms,
    build_callback_statement,
    ciphertext_digest,
    parse_callback_statement,
)
from paycheck.policy.masking import display_field, mandate_diff
from paycheck.policy.statement import StatementTerms, build_statement, committed_callbacks, new_nonce, stored_nonce
from paycheck.policy.views import like_pattern


@pytest.mark.security
@pytest.mark.parametrize("hostile", ["=HYPERLINK(\"https://evil.example\",\"x\")", "+1+1", "-2+3", "@SUM(A1)",
                                     "\t=1", "\r=1", "  =cmd|' /C calc'!A0", "\uff1dSUM(A1)", "\u202e=1+1"])
def test_formula_triggers_are_neutralised(hostile):
    cleaned = neutralise(hostile)
    assert cleaned.startswith("'")
    assert not any(ord(ch) < 32 or ch == "‮" for ch in cleaned)


@pytest.mark.security
def test_csv_quotes_every_field_and_strips_controls():
    content = render_csv([PaymentLine(payee_name="=HYPERLINK(\"x\")\r\nINJECTED", sort_code="601613",
                                      account_number="31926819", amount_pence=131_250, reference="@ref;\"quote\"\n")])
    text = content.decode("utf-8")
    assert text.endswith("\r\n") and text.count("\r\n") == 2  # header + one row: the CR/LF in the name is gone
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[1][0].startswith("'=HYPERLINK") and "\n" not in rows[1][0]
    assert rows[1][4] == "REFQUOTE" and rows[1][3] == "1312.50"  # only Bacs-safe characters remain
    assert all(line.startswith('"') for line in text.strip().split("\r\n"))
    assert safe_reference("ASH-1043", "x") == "ASH-1043" and safe_reference("-5", "x") == "'-5"
    with pytest.raises(ValueError):
        render_csv([PaymentLine("A", "60161", "31926819", 1, "r")])


def _terms(**overrides):
    base = dict(invoice_public_id="11111111-1111-4111-8111-111111111111", stage=2, decision="APPROVE",
                supplier_public_id="22222222-2222-4222-8222-222222222222", amount_pence=131_250, currency="GBP",
                payee_mandate_public_id="33333333-3333-4333-8333-333333333333", payee_account_mac="ab" * 32,
                assessment_id=7, risk_score=60, acknowledged=("BANK_DETAILS_CHANGED", "AMOUNT_ANOMALY"),
                callbacks=("bb" * 32, "aa" * 32), approver_public_id="44444444-4444-4444-8444-444444444444",
                signed_at=datetime(2026, 11, 3, 10, 0, 0, 123456, tzinfo=UTC), nonce="0f" * 16)
    base.update(overrides)
    return StatementTerms(**base)


def test_statement_is_canonical_binds_every_term_and_keeps_its_nonce():
    statement = build_statement(_terms())
    body = json.loads(statement)
    assert body["acknowledged"] == ["AMOUNT_ANOMALY", "BANK_DETAILS_CHANGED"]  # sorted
    assert body["signed_at"] == "2026-11-03T10:00:00.123456+00:00" and body["v"] == 2
    assert body["callbacks"] == ["aa" * 32, "bb" * 32]  # version 2: the call-backs relied on, sorted
    assert stored_nonce(statement) == "0f" * 16 and committed_callbacks(statement) == ("aa" * 32, "bb" * 32)
    for change in ({"amount_pence": 131_251}, {"payee_account_mac": "cd" * 32}, {"supplier_public_id": None},
                   {"acknowledged": ()}, {"risk_score": 61}, {"stage": 1}, {"assessment_id": 8},
                   {"callbacks": ("aa" * 32,)}, {"callbacks": ("aa" * 32, "bb" * 32, "cc" * 32)}):
        assert build_statement(_terms(**change)) != statement
    assert build_statement(_terms(nonce=new_nonce())) != statement
    assert stored_nonce(b'{"v":2,"type":"other","nonce":"' + b"0" * 32 + b'"}') is None
    version1 = statement.replace(b'"v":2', b'"v":1')  # version 1 (no call-back commitment) is not accepted
    assert stored_nonce(version1) is None and committed_callbacks(version1) is None
    with pytest.raises(ValueError):
        build_statement(_terms(callbacks=("not-a-digest",)))
    unsorted = statement.replace(b'"aa' + b"a" * 62 + b'","bb', b'"bb' + b"b" * 62 + b'","aa')
    assert committed_callbacks(unsorted) is None


def _callback_terms(**overrides):
    base = dict(callback_public_id="55555555-5555-4555-8555-555555555555",
                invoice_public_id="11111111-1111-4111-8111-111111111111", outcome="CONFIRMED",
                supplier_public_id="22222222-2222-4222-8222-222222222222",
                payee_mandate_public_id="33333333-3333-4333-8333-333333333333", payee_account_mac="ab" * 32,
                amount_pence=131_250, currency="GBP", contact_public_id="66666666-6666-4666-8666-666666666666",
                contact_phone_mac="cd" * 32, checks=dict.fromkeys(CHECK_CODES, True),
                spoke_to_sha256=ciphertext_digest(b"spoke-to ciphertext"), notes_sha256=None,
                performer_public_id="44444444-4444-4444-8444-444444444444",
                performed_at=datetime(2026, 11, 3, 10, 5, 0, 654321, tzinfo=UTC), nonce="1e" * 16)
    base.update(overrides)
    return CallbackTerms(**base)


@pytest.mark.security
def test_callback_statement_is_canonical_and_binds_every_attested_fact():
    statement = build_callback_statement(_callback_terms())
    body = json.loads(statement)
    assert body["v"] == 1 and body["type"] == "paycheck.callback" and body["notes_sha256"] is None
    assert list(body["checks"]) == sorted(CHECK_CODES) and body["performed_at"] == "2026-11-03T10:05:00.654321+00:00"
    assert parse_callback_statement(statement)["nonce"] == "1e" * 16
    changes = ({"outcome": "DENIED"}, {"amount_pence": 131_251}, {"currency": "EUR"}, {"payee_account_mac": "ef" * 32},
               {"payee_mandate_public_id": "77777777-7777-4777-8777-777777777777"}, {"contact_phone_mac": "01" * 32},
               {"checks": {**dict.fromkeys(CHECK_CODES, True), "CONFIRMED_AMOUNT": False}},
               {"notes_sha256": ciphertext_digest(b"notes")}, {"spoke_to_sha256": ciphertext_digest(b"other")},
               {"performer_public_id": "88888888-8888-4888-8888-888888888888"}, {"nonce": new_nonce()},
               {"performed_at": datetime(2026, 11, 3, 10, 5, 0, 654322, tzinfo=UTC)})
    for change in changes:
        assert build_callback_statement(_callback_terms(**change)) != statement
    for bad in ({"checks": dict.fromkeys(CHECK_CODES[:5], True)}, {"outcome": "MAYBE"}, {"nonce": "0"},
                {"spoke_to_sha256": None}, {"payee_account_mac": "AB" * 32}):
        with pytest.raises(ValueError):
            build_callback_statement(_callback_terms(**bad))
    assert parse_callback_statement(statement.replace(b'"v":1', b'"v":2')) is None
    assert parse_callback_statement(b"not json") is None and parse_callback_statement(None) is None


@pytest.mark.security
def test_content_store_is_private_exclusive_and_verifies_on_read(tmp_path):
    store = ContentStore(tmp_path / "quarantine", max_bytes=1024)
    first = store.put(b"%PDF-1.7 invoice")
    again = store.put(b"%PDF-1.7 invoice")
    assert first.created and not again.created and first.sha256 == sha256_hex(b"%PDF-1.7 invoice")
    path = tmp_path / "quarantine" / first.sha256
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "quarantine").stat().st_mode) == 0o700
    assert [p.name for p in (tmp_path / "quarantine").iterdir()] == [first.sha256]  # no temporary files left
    os.chmod(path, 0o600)
    path.write_bytes(b"tampered")
    with pytest.raises(IntegrityFailure):
        store.get(first.sha256)
    with pytest.raises(ValueError):
        store.get("../../etc/passwd")
    link = tmp_path / "quarantine" / ("a" * 64)
    link.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(IntegrityFailure):
        store.get("a" * 64)  # O_NOFOLLOW: a planted symlink is never followed
    pages = PageStore(tmp_path / "pages")
    with pytest.raises(IntegrityFailure):
        pages.save("b" * 64, (b"not a png",))


def test_masking_and_character_diff():
    assert display_field(FieldName.SORT_CODE, "601613", revealed=False) == "**-**-13"
    assert display_field(FieldName.SORT_CODE, "601613", revealed=True) == "60-16-13"
    assert display_field(FieldName.ACCOUNT_NUMBER, "31926819", revealed=False) == "****6819"
    assert display_field(FieldName.PHONE, "+441632960101", revealed=False) == "+44*******101"
    assert display_field(FieldName.EMAIL, "accounts@example.com", revealed=False) == "a***@example.com"
    ledger = BankDetails.from_raw(sort_code="601613", account_number="31926819", account_name="ACME LTD")
    incoming = BankDetails.from_raw(sort_code="601613", account_number="31926899", account_name="Acme  Ltd")
    diff = mandate_diff(ledger, incoming, revealed=True, ledger_since=None)
    fields = {f.field: f for f in diff.fields}
    assert diff.changed and not fields["account_number"].equal and fields["account_name"].equal
    segments = fields["account_number"].segments
    assert "".join(s.ledger for s in segments) == "31926819" and "".join(s.incoming for s in segments) == "31926899"
    assert segments[0].op == "equal" and any(s.op != "equal" for s in segments)
    assert mandate_diff(ledger, ledger, revealed=False, ledger_since=None).changed is False


def test_correction_values_are_validated_server_side():
    assert normalise_correction(FieldName.SORT_CODE, "60-16-13") == ("601613", "valid")
    assert normalise_correction(FieldName.ACCOUNT_NUMBER, "926819") == ("00926819", "valid")
    assert normalise_correction(FieldName.TOTAL_AMOUNT, "131250") == ("131250", "valid")
    assert normalise_correction(FieldName.VAT_NUMBER, "GB 980 7806 84") == ("GB980780684", "valid")
    for name, value in ((FieldName.SORT_CODE, "60-16-1"), (FieldName.IBAN, "GB00NWBK60161331926819"),
                        (FieldName.TOTAL_AMOUNT, "1,312.50"), (FieldName.INVOICE_DATE, "31/12/2026"),
                        (FieldName.TOTAL_AMOUNT, "0"), (FieldName.PHONE, "12345")):
        with pytest.raises(ValidationFailed):
            normalise_correction(name, value)


def test_like_patterns_escape_wildcards():
    assert like_pattern("50%_off\\") == "%50\\%\\_off\\\\%"
    assert like_pattern("  ") is None
