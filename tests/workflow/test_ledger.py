"""Supplier ledger: encryption at rest, matching precedence, leakage-free history, mule-account signal."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from paycheck.banking import BankDetails
from paycheck.contracts import (
    AuthResult,
    DmarcOutcome,
    ExtractedField,
    ExtractionResult,
    FieldName,
    HeaderFindings,
    LookalikeMatch,
    MediaType,
    ProvenanceReport,
    SpfOutcome,
)
from paycheck.db.repositories import fetch_one
from paycheck.errors import IntegrityFailure
from paycheck.ledger import history_for, match_supplier, supplier_directory
from paycheck.ledger import repository as repo
from paycheck.ledger.matching import match_by_name, normalise_name
from paycheck.policy.activation import sign_import_activation
from tests.workflow.workflow_kit import ACME, FRAUD_BANK, NEW_BANK, seed_supplier

pytestmark = pytest.mark.db
T0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)


def _extraction(**values: str) -> ExtractionResult:
    fields = {FieldName(name): ExtractedField(name=FieldName(name), value=value, raw=value, confidence=0.9,
                                              source="text-layer") for name, value in values.items()}
    return ExtractionResult(file_sha256="0" * 64, media_type=MediaType.PDF, size_bytes=1, page_count=1, fields=fields,
                            parser_version="test")


def _provenance(*, matched: int | None, from_domain: str, lookalike_of: str | None = None) -> ProvenanceReport:
    lookalike = (LookalikeMatch(candidate_domain=from_domain, reference_domain=lookalike_of, edit_distance=1,
                                similarity=0.95, score=0.95) if lookalike_of else None)
    return ProvenanceReport(message_sha256="0" * 64, spf=SpfOutcome(result=AuthResult.PASS),
                            dmarc=DmarcOutcome(result=AuthResult.PASS), headers=HeaderFindings(from_domain=from_domain),
                            lookalike=lookalike, matched_supplier_id=matched, analysed_at=T0, analyser_version="test")


@pytest.fixture
def acme(db, owner_conn, keyring):
    return seed_supplier(db, owner_conn, keyring, activated_at=T0 - timedelta(days=400))


@pytest.fixture
def brockley(db, owner_conn, keyring):
    return seed_supplier(db, owner_conn, keyring, legal_name="Brockley Print Ltd", trading_name=None,
                         vat_number="GB123456782", company_number="09999999", domain="brockley-print.co.uk",
                         phone="+441134960999", sort_code="301234", account_number="44445555",
                         account_name="BROCKLEY PRINT LTD", activated_at=T0 - timedelta(days=400))


def test_bank_details_and_numbers_are_encrypted_and_bound_to_their_row(db, keyring, acme):
    with db.connection() as conn:
        raw = fetch_one(conn, "SELECT sort_code_ct, account_number_ct, account_bidx FROM bank_mandate WHERE mandate_id = %s",
                        (acme.mandate_id,))
        contact = fetch_one(conn, "SELECT phone_ct, phone_bidx FROM supplier_contact")
        mandate = repo.get_mandate(conn, acme.mandate_id)
    assert ACME["account_number"].encode() not in bytes(raw["account_number_ct"])
    assert ACME["phone"].encode() not in bytes(contact["phone_ct"])
    details = repo.decrypt_mandate(keyring, mandate)
    assert details.sort_code == ACME["sort_code"] and details.account_number == ACME["account_number"]
    # A ciphertext moved into another row/column fails authentication (AAD binds table, column and row id).
    swapped = repo.MandateRow(**{**mandate.__dict__, "sort_code_ct": mandate.account_number_ct})
    with pytest.raises(IntegrityFailure):
        repo.decrypt_mandate(keyring, swapped)


def test_match_precedence_and_lookalike_never_matches_by_domain(db, acme, brockley):
    with db.connection() as conn:
        assert match_supplier(conn, provenance=_provenance(matched=acme.supplier_id, from_domain=ACME["domain"]),
                              extraction=_extraction(vat_number="GB123456782")).method == "provenance"
        by_vat = match_supplier(conn, provenance=None, extraction=_extraction(vat_number="GB 980 7806 84"))
        assert (by_vat.supplier_id, by_vat.method) == (acme.supplier_id, "vat_number")
        by_company = match_supplier(conn, provenance=None, extraction=_extraction(company_number="9999999"))
        assert (by_company.supplier_id, by_company.method) == (brockley.supplier_id, "company_number")
        by_name = match_supplier(conn, provenance=None, extraction=_extraction(supplier_name="ASHCOMBE OFFICE SUPPLIES LIMITED"))
        assert by_name.supplier_id == acme.supplier_id and by_name.method == "name"
        # A cousin domain carries no identifiers: it must not be matched to the supplier it imitates.
        lookalike = _provenance(matched=None, from_domain="ashcombe-0ffice.co.uk", lookalike_of=ACME["domain"])
        assert match_supplier(conn, provenance=lookalike, extraction=_extraction(supplier_name="Ashcombe")) is None
        assert match_supplier(conn, provenance=lookalike, extraction=_extraction()) is None


def test_conservative_name_matching():
    candidates = [(1, normalise_name("Ashcombe Office Supplies Ltd")), (2, normalise_name("Ashcombe Office Services Ltd"))]
    assert match_by_name(candidates, "Ashcombe Office Supplies Limited") == 1
    assert match_by_name(candidates, "Ashcombe Office") is None  # ambiguous / too dissimilar
    assert match_by_name(candidates, "aven Shredding") is None
    assert match_by_name([(1, normalise_name("Pollen & Pine Plants Ltd"))], "Pollen and Pine Plants") == 1


def test_history_uses_only_rows_strictly_before_as_of(db, owner_conn, keyring, acme):
    as_of = T0
    for offset, amount in ((-10, 111_000), (0, 222_000), (5, 333_000)):
        owner_conn.execute(
            "INSERT INTO invoice (public_id, source, supplier_id, invoice_number, amount_pence, state, submitted_at, "
            "created_at) VALUES (gen_random_uuid(), 'HISTORICAL_IMPORT', %s, %s, %s, 'BATCHED', %s, %s)",
            (acme.supplier_id, f"ASH-9{offset + 50}", amount, as_of + timedelta(days=offset),
             as_of + timedelta(days=offset)))
    newer = BankDetails.from_raw(sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"],
                                 account_name="X")
    with db.transaction() as conn:
        repo.supersede_mandate(conn, acme.mandate_id, at=as_of + timedelta(days=1))
    with owner_conn.transaction():  # an ACTIVE mandate needs its signed activation (migration 0006)
        imported = repo.insert_mandate(owner_conn, keyring, supplier_id=acme.supplier_id, details=newer, status="ACTIVE",
                                       source="HISTORICAL_IMPORT", proposed_by=None, proposed_at=as_of + timedelta(days=1),
                                       activated_at=as_of + timedelta(days=1))
        sign_import_activation(owner_conn, keyring, imported, evidence={"import": "test"})
    with db.connection() as conn:
        history = history_for(conn, keyring, acme.supplier_id, as_of=as_of, incoming_payee=None)
        later = history_for(conn, keyring, acme.supplier_id, as_of=as_of + timedelta(days=2), incoming_payee=None)
    assert [p.amount_pence for p in history.prior_invoices] == [111_000]  # same-instant and future rows excluded
    assert history.active_mandate.account_number == ACME["account_number"]  # the mandate in force at as_of
    assert history.mandate_changes_180d == 0
    assert later.active_mandate.account_number == NEW_BANK["account_number"] and later.mandate_changes_180d == 1
    assert history.ledger_phone_numbers == (ACME["phone"],) and history.ledger_vat_number == ACME["vat_number"]


def test_mule_account_signal_counts_other_suppliers_mandates_of_any_status(db, owner_conn, keyring, acme, brockley):
    mule = BankDetails.from_raw(sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"])
    with db.transaction() as conn:
        proposed = repo.insert_mandate(conn, keyring, supplier_id=brockley.supplier_id, details=mule, status="PROPOSED",
                                       source="INVOICE", proposed_by=None, proposed_at=T0 - timedelta(days=3))
        repo.reject_mandate(conn, proposed.mandate_id)
    with db.connection() as conn:
        seen = history_for(conn, keyring, acme.supplier_id, as_of=T0, incoming_payee=mule)
        before = history_for(conn, keyring, acme.supplier_id, as_of=T0 - timedelta(days=4), incoming_payee=mule)
        own = history_for(conn, keyring, brockley.supplier_id, as_of=T0, incoming_payee=mule)
    assert seen.payee_seen_with_other_supplier and not before.payee_seen_with_other_supplier
    assert not own.payee_seen_with_other_supplier  # the supplier's own (rejected) proposal is not "another supplier"


def test_supplier_directory_has_domains_sender_addresses_and_unambiguous_names(db, acme, brockley):
    with db.transaction() as conn:
        repo.add_sender_address(conn, supplier_id=acme.supplier_id, address="ashcombe.accounts@gmail.com",
                                verified_by=None, verified_at=T0)
    with db.connection() as conn:
        directory = supplier_directory(conn)
        early = supplier_directory(conn, as_of=T0 - timedelta(days=500))
    assert directory.domains[ACME["domain"]] == acme.supplier_id
    assert directory.addresses["ashcombe.accounts@gmail.com"] == acme.supplier_id
    assert directory.names[ACME["legal_name"].casefold()] == acme.supplier_id
    assert early.domains == {} and early.names == {}  # nothing existed yet (replay fidelity)
