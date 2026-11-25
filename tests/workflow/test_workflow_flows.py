"""Service-level workflow flows against real PostgreSQL (all triggers active) and the real sandbox.

Covers: benign payment, held bank change verified by call-back with mandate activation, fraud denied on the
call-back, rules-only scoring, duplicate files, separation of duties, acknowledgement enforcement and field
correction invalidating approvals.
"""

from __future__ import annotations

import csv
import io
from datetime import timedelta

import pytest

from paycheck.api.schemas import CallbackChecklist
from paycheck.contracts import ApprovalDecision, CallbackOutcome, FieldName, InvoiceState, ReasonCode, Role
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.export.service import create_batch, download
from paycheck.ingest.service import ingest_invoice
from paycheck.ledger import repository as repo
from paycheck.policy import approvals, callbacks, corrections
from paycheck.policy.activation import activation_problems
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from tests.workflow.workflow_kit import (
    ACME,
    FRAUD_BANK,
    NEW_BANK,
    SHARED_ANALYSER,
    StubModel,
    create_user,
    invoice_pdf,
    monthly_history,
    seed_supplier,
)

pytestmark = pytest.mark.db

ALL_CHECKS = CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True, confirmed_sort_code=True,
                               confirmed_account_number=True, confirmed_account_name=True, confirmed_amount=True)


def _invoice(workflow, public_id):
    with workflow.database.connection() as conn:
        return get_invoice(conn, public_id)


def _approve(workflow, user, invoice_id, clock, *, stage, decision=ApprovalDecision.APPROVE, acknowledged=()):
    invoice = _invoice(workflow, invoice_id)
    approvals.approve(workflow, user.principal(), invoice_id, stage=stage, decision=decision, password=user.password,
                      totp_code=user.next_totp(clock), acknowledged=list(acknowledged), comment=None,
                      state_version=invoice.state_version)
    return _invoice(workflow, invoice_id)


def _required(workflow, invoice_id):
    from paycheck.policy.assessment import required_acknowledgements

    invoice = _invoice(workflow, invoice_id)
    with workflow.database.connection() as conn:
        return required_acknowledgements(conn, invoice.current_assessment_id)


def _actions(workflow, action):
    with workflow.database.connection() as conn:
        return [r["details"] for r in fetch_all(conn, "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' AS details "
                                                      "FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


@pytest.fixture
def ledger(db, owner_conn, keyring, clock):
    return seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))


def test_benign_invoice_is_paid_after_dual_control(workflow, ledger, clerk, approver, clock):
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf())
    assert result.state is InvoiceState.READY
    invoice = _invoice(workflow, result.invoice_public_id)
    assert invoice.supplier_id == ledger.supplier_id and invoice.payee_mandate_id == ledger.mandate_id
    assert invoice.amount_pence == 131_250 and not invoice.hold_required and not invoice.bank_details_changed
    with workflow.database.connection() as conn:
        scorer = fetch_one(conn, "SELECT scorer, ml_score FROM risk_assessment WHERE assessment_id = %s",
                           (invoice.current_assessment_id,))
    assert scorer["scorer"] == "rules-only" and scorer["ml_score"] is None

    assert _approve(workflow, clerk, result.invoice_public_id, clock, stage=1).state is InvoiceState.STAGE1_APPROVED
    done = _approve(workflow, approver, result.invoice_public_id, clock, stage=2,
                    acknowledged=_required(workflow, result.invoice_public_id))
    assert done.state is InvoiceState.AUTHORISED

    batch_id = create_batch(workflow, approver.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=2),
                            password=approver.password, totp_code=approver.next_totp(clock))
    assert _invoice(workflow, result.invoice_public_id).state is InvoiceState.BATCHED
    _, content = download(workflow, approver.principal(), batch_id)
    rows = list(csv.reader(io.StringIO(content.decode())))
    assert rows[1] == [ACME["account_name"], ACME["sort_code"], ACME["account_number"], "1312.50", "ASH-1043"]
    assert [d["item_count"] for d in _actions(workflow, "export.created")] == [1]
    assert len(_actions(workflow, "export.downloaded")) == 1


def test_bank_change_is_held_verified_by_callback_and_activates_the_new_mandate(workflow, ledger, clerk, clerk2, approver,
                                                                                 approver2, clock):
    clock.advance(hours=1)
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], invoice_number="ASH-1044"))
    assert result.state is InvoiceState.HELD
    invoice = _invoice(workflow, result.invoice_public_id)
    assert invoice.bank_details_changed and invoice.payee_mandate_id != ledger.mandate_id
    required = _required(workflow, result.invoice_public_id)
    assert ReasonCode.BANK_DETAILS_CHANGED in required

    with pytest.raises(StateConflict):  # a held invoice cannot be signed off before the call-back
        _approve(workflow, clerk, result.invoice_public_id, clock, stage=1)
    with pytest.raises(ValidationFailed):  # CONFIRMED needs every checklist item
        callbacks.record_callback(workflow, clerk2.principal(), result.invoice_public_id,
                                  contact_public_id=ledger.contact_public_id, outcome=CallbackOutcome.CONFIRMED,
                                  spoke_to="Jo Example", checklist=ALL_CHECKS.model_copy(update={"confirmed_amount": False}),
                                  notes=None, state_version=invoice.state_version)
    callbacks.record_callback(workflow, clerk2.principal(), result.invoice_public_id,
                              contact_public_id=ledger.contact_public_id, outcome=CallbackOutcome.CONFIRMED,
                              spoke_to="Jo Example", checklist=ALL_CHECKS, notes="Confirmed new account by phone",
                              state_version=invoice.state_version)
    once = _invoice(workflow, result.invoice_public_id)
    assert once.state is InvoiceState.HELD  # new payee: a second, independent confirmation is required (F4)
    with pytest.raises(SeparationOfDutiesViolation):  # the same person cannot confirm twice ...
        callbacks.record_callback(workflow, clerk2.principal(), result.invoice_public_id,
                                  contact_public_id=ledger.contact_public_id, outcome=CallbackOutcome.CONFIRMED,
                                  spoke_to="Jo Example", checklist=ALL_CHECKS, notes=None, state_version=once.state_version)
    with pytest.raises(SeparationOfDutiesViolation):  # ... and the uploader cannot confirm at all
        callbacks.record_callback(workflow, clerk.principal(), result.invoice_public_id,
                                  contact_public_id=ledger.contact_public_id, outcome=CallbackOutcome.CONFIRMED,
                                  spoke_to="Jo Example", checklist=ALL_CHECKS, notes=None, state_version=once.state_version)
    callbacks.record_callback(workflow, approver2.principal(), result.invoice_public_id,
                              contact_public_id=ledger.contact_public_id, outcome=CallbackOutcome.CONFIRMED,
                              spoke_to="Sam Example", checklist=ALL_CHECKS, notes=None, state_version=once.state_version)
    assert _invoice(workflow, result.invoice_public_id).state is InvoiceState.VERIFIED

    _approve(workflow, clerk, result.invoice_public_id, clock, stage=1)
    with pytest.raises(ValidationFailed):  # acknowledgement enforcement: BANK_DETAILS_CHANGED must be ticked
        _approve(workflow, approver, result.invoice_public_id, clock, stage=2, acknowledged=[])
    done = _approve(workflow, approver, result.invoice_public_id, clock, stage=2, acknowledged=required)
    assert done.state is InvoiceState.AUTHORISED
    with workflow.database.connection() as conn:
        mandates = {r["mandate_id"]: r for r in fetch_all(conn, "SELECT mandate_id, status, activated_by, source "
                                                               "FROM bank_mandate WHERE supplier_id = %s",
                                                         (ledger.supplier_id,))}
    assert mandates[ledger.mandate_id]["status"] == "SUPERSEDED"
    new = mandates[done.payee_mandate_id]
    assert new["status"] == "ACTIVE" and new["activated_by"] == approver.user_id and new["source"] == "INVOICE"
    with workflow.database.connection() as conn:  # the checker signed the activation (F1)
        assert activation_problems(conn, workflow, repo.get_mandate(conn, done.payee_mandate_id)) == []

    # The next invoice with the new details is no longer a bank change - but the mandate has never been paid yet, so
    # it is held as UNPROVEN_MANDATE (P-2) until the first payment has been made.
    clock.advance(days=1)
    follow = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], invoice_number="ASH-1045",
        total_pence=99_000))
    follow_row = _invoice(workflow, follow.invoice_public_id)
    assert not follow_row.bank_details_changed and follow_row.payee_mandate_id == done.payee_mandate_id
    assert follow_row.state is InvoiceState.HELD and ReasonCode.UNPROVEN_MANDATE in _required(workflow, follow.invoice_public_id)
    create_batch(workflow, approver.principal(), invoice_ids=[done.public_id],
                 payment_date=clock.now().date() + timedelta(days=2), password=approver.password,
                 totp_code=approver.next_totp(clock))
    clock.advance(days=1)
    proven = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], invoice_number="ASH-1046",
        total_pence=131_000))
    assert proven.state is InvoiceState.READY  # paid once: proven


def test_fraudulent_bank_change_denied_on_callback_rejects_invoice_and_mandate(workflow, ledger, clerk, clock):
    clock.advance(hours=2)
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
        account_name=FRAUD_BANK["account_name"], invoice_number="ASH-1050"))
    assert result.state is InvoiceState.HELD
    invoice = _invoice(workflow, result.invoice_public_id)
    callbacks.record_callback(workflow, clerk.principal(), result.invoice_public_id,
                              contact_public_id=ledger.contact_public_id, outcome=CallbackOutcome.DENIED,
                              spoke_to="Jo Example", checklist=ALL_CHECKS.model_copy(update={"confirmed_sort_code": False}),
                              notes=None, state_version=invoice.state_version)
    rejected = _invoice(workflow, result.invoice_public_id)
    assert rejected.state is InvoiceState.REJECTED
    with workflow.database.connection() as conn:
        status = fetch_one(conn, "SELECT status FROM bank_mandate WHERE mandate_id = %s", (invoice.payee_mandate_id,))
        active = fetch_one(conn, "SELECT status FROM bank_mandate WHERE mandate_id = %s", (ledger.mandate_id,))
    assert status["status"] == "REJECTED" and active["status"] == "ACTIVE"
    denied = _actions(workflow, "security.callback_denied")
    assert denied and denied[0]["severity"] == "critical" and denied[0]["mandate_rejected"] is True


def test_callback_must_use_a_number_on_file(workflow, ledger, db, owner_conn, keyring, clerk, clock):
    other = seed_supplier(db, owner_conn, keyring, legal_name="Brockley Print Ltd", trading_name=None,
                          vat_number="GB123456782", company_number="09999999", domain="brockley-print.co.uk",
                          phone="+441134960999", sort_code="301234", account_number="44445555",
                          account_name="BROCKLEY PRINT LTD")
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"], invoice_number="ASH-1051"))
    invoice = _invoice(workflow, result.invoice_public_id)
    with pytest.raises(ValidationFailed):  # another supplier's verified number is not "on file" for this one
        callbacks.record_callback(workflow, clerk.principal(), result.invoice_public_id,
                                  contact_public_id=other.contact_public_id, outcome=CallbackOutcome.CONFIRMED,
                                  spoke_to="Someone", checklist=ALL_CHECKS, notes=None, state_version=invoice.state_version)


@pytest.mark.security
def test_separation_of_duties_is_enforced_with_precise_errors(workflow, core, ledger, clerk, clerk2, approver, approver2,
                                                              clock):
    manager = create_user(core, "manager.isla", Role.FINANCE_CLERK, Role.FINANCE_APPROVER)
    # (1) the same approver cannot give both signatures
    first = ingest_invoice(workflow, clerk.principal(),
                            document=invoice_pdf(invoice_number="ASH-2001", seed=1, total_pence=120_100))
    _approve(workflow, approver, first.invoice_public_id, clock, stage=1)
    with pytest.raises(SeparationOfDutiesViolation, match="stage-1"):
        _approve(workflow, approver, first.invoice_public_id, clock, stage=2)
    # (2) the uploader cannot be the checker
    clock.advance(minutes=5)
    second = ingest_invoice(workflow, manager.principal(),
                            document=invoice_pdf(invoice_number="ASH-2002", seed=2, total_pence=120_200))
    _approve(workflow, clerk, second.invoice_public_id, clock, stage=1)
    with pytest.raises(SeparationOfDutiesViolation, match="uploaded"):
        _approve(workflow, manager, second.invoice_public_id, clock, stage=2)
    # (3) the call-back verifier cannot be the checker
    clock.advance(minutes=5)
    third = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        invoice_number="ASH-2003", sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], seed=3,
        total_pence=120_300))
    for caller in (approver2, clerk2):
        held = _invoice(workflow, third.invoice_public_id)
        callbacks.record_callback(workflow, caller.principal(), third.invoice_public_id,
                                  contact_public_id=ledger.contact_public_id, outcome=CallbackOutcome.CONFIRMED,
                                  spoke_to="Jo Example", checklist=ALL_CHECKS, notes=None, state_version=held.state_version)
    _approve(workflow, clerk, third.invoice_public_id, clock, stage=1)
    with pytest.raises(SeparationOfDutiesViolation, match="call-back"):
        _approve(workflow, approver2, third.invoice_public_id, clock, stage=2,
                 acknowledged=_required(workflow, third.invoice_public_id))
    reasons = [d["reason"] for d in _actions(workflow, "approval.denied")]
    assert reasons == ["same_approver", "uploader", "callback_verifier"]
    # A refused attempt consumed no TOTP time-step and changed nothing: a legitimate checker still succeeds.
    assert _approve(workflow, approver2, first.invoice_public_id, clock, stage=2,
                    acknowledged=_required(workflow, first.invoice_public_id)).state is InvoiceState.AUTHORISED


def test_ml_high_risk_requires_acknowledgement(core, db, owner_conn, keyring, clerk, approver, clock):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    workflow = WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER, model=StubModel(probability=0.9))
    result = ingest_invoice(workflow, clerk.principal(),
                            document=invoice_pdf(invoice_number="ASH-3001", seed=4, total_pence=120_400))
    invoice = _invoice(workflow, result.invoice_public_id)
    assert invoice.state is InvoiceState.HELD  # ml_score 90 >= the model's hold threshold 60
    with workflow.database.connection() as conn:
        row = fetch_one(conn, "SELECT scorer, ml_score, hold_threshold_applied, model_id FROM risk_assessment "
                              "WHERE assessment_id = %s", (invoice.current_assessment_id,))
    assert row["ml_score"] == 90 and row["model_id"] == "stub-model-1" and row["scorer"] == "python"
    assert ReasonCode.ML_HIGH_RISK in _required(workflow, result.invoice_public_id)


def test_field_correction_invalidates_approvals_and_rescoring_follows(workflow, ledger, clerk, approver, clock):
    result = ingest_invoice(workflow, clerk.principal(),
                            document=invoice_pdf(invoice_number="ASH-4001", seed=5, total_pence=120_500))
    stage1 = _approve(workflow, clerk, result.invoice_public_id, clock, stage=1)
    assert stage1.state is InvoiceState.STAGE1_APPROVED
    corrections.correct_field(workflow, clerk.principal(), result.invoice_public_id, FieldName.TOTAL_AMOUNT,
                              value="132000", reason="Total misread; confirmed against the PDF",
                              state_version=stage1.state_version)
    corrected = _invoice(workflow, result.invoice_public_id)
    assert corrected.amount_pence == 132_000 and corrected.state in (InvoiceState.READY, InvoiceState.HELD)
    assert corrected.current_assessment_id != stage1.current_assessment_id
    with workflow.database.connection() as conn:
        live = fetch_all(conn, "SELECT 1 FROM approval WHERE invoice_id = %s AND invalidated_at IS NULL",
                         (corrected.invoice_id,))
        field = fetch_one(conn, "SELECT source, confidence FROM extracted_field WHERE invoice_id = %s "
                                "AND field_name = 'total_amount'", (corrected.invoice_id,))
    assert live == [] and field["source"] == "operator" and field["confidence"] == 1.0
    assert [d["approvals_invalidated"] for d in _actions(workflow, "invoice.field.corrected")] == [1]
    with pytest.raises(StateConflict):  # the checker's screen is stale: state_version moved on
        approvals.approve(workflow, approver.principal(), result.invoice_public_id, stage=2,
                          decision=ApprovalDecision.APPROVE, password=approver.password,
                          totp_code=approver.next_totp(clock), acknowledged=[], comment=None,
                          state_version=stage1.state_version)


def test_byte_identical_upload_reuses_file_and_analysis_and_is_flagged_duplicate(workflow, ledger, clerk, clock):
    first = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-5001", seed=6))
    clock.advance(days=3)
    second = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-5001", seed=6))
    assert second.duplicate_of == (first.invoice_public_id,)
    assert second.state is InvoiceState.HELD  # R8: same invoice number already on the ledger
    with workflow.database.connection() as conn:
        files = fetch_one(conn, "SELECT count(*) AS n FROM stored_file")
        analyses = fetch_one(conn, "SELECT count(*) AS n FROM document_analysis")
    assert files["n"] == 1 and analyses["n"] == 1
    assert ReasonCode.DUPLICATE_INVOICE in _required(workflow, second.invoice_public_id)
