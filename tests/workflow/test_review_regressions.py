"""Regression tests for the independent security review: each confirmed PoC replayed, each must now fail to exploit.

* F1 (``test_unsigned_mandate_activation``) - one UPDATE with the application's database credentials made a mule
  mandate ACTIVE. Activation is now a signed act: the bare UPDATE fails at commit, a forged activation record with a
  well-formed statement but no valid signature is "no mandate" at ingestion (held, ``security.signature_invalid``)
  and a tampered activation makes the export refuse the batch;
* F2 consumer (``test_planted_signing_key``) - an approval signed with a key planted for an approver (even with a
  fake certificate) no longer verifies, is shown as invalid and blocks the export;
* F3 / P-2 (``test_manual_mandate_single_clerk``) - a mandate activated on the supplier page is unproven until paid
  once: its first invoice is held (``UNPROVEN_MANDATE``) for two independent call-backs;
* F4 (``test_single_clerk_callback``) - the uploader cannot confirm the call-back, and a payee-changing invoice needs
  two confirmations by different people - in Python and, independently, in SQL;
* F5 (``test_corrector_is_checker``) - whoever corrected the bank details is the mandate's proposer and cannot give
  stage 2 (Python and ``approval_sod_guard``);
* F8 - the account name is masked in default views; F9 - an e-mail vouches only for a document it carried.
"""

from __future__ import annotations

import hashlib
import os
from datetime import timedelta

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.rows import dict_row

from paycheck.api.schemas import CallbackChecklist, MandateProposalRequest
from paycheck.auth.signing import APPROVAL_DOMAIN
from paycheck.contracts import ApprovalDecision, CallbackOutcome, FieldName, InvoiceState, ReasonCode, Role
from paycheck.crypto import signing as crypto_signing
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import IntegrityFailure, SeparationOfDutiesViolation, StateConflict
from paycheck.export.service import create_batch
from paycheck.ingest.service import ingest_invoice
from paycheck.ledger import repository as repo
from paycheck.policy import activation, approvals, callbacks, corrections, suppliers
from paycheck.policy.assessment import required_acknowledgements
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from paycheck.policy.records import approvals_for, callbacks_for, live_approval
from paycheck.policy.statement import build_statement, new_nonce
from paycheck.policy.verification import approval_valid, payment_problems, statement_terms
from paycheck.policy.views import invoice_detail
from paycheck.provenance import analyse_message
from tests.workflow.workflow_kit import (
    ACME,
    FRAUD_BANK,
    SHARED_ANALYSER,
    create_user,
    invoice_pdf,
    monthly_history,
    plain_email,
    seed_supplier,
)

pytestmark = [pytest.mark.db, pytest.mark.security]

ALL = CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True, confirmed_sort_code=True,
                        confirmed_account_number=True, confirmed_account_name=True, confirmed_amount=True)


@pytest.fixture
def ledger(db, owner_conn, keyring, clock):
    return seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))


def _inv(workflow, public_id):
    with workflow.database.connection() as conn:
        return get_invoice(conn, public_id)


def _actions(workflow, action):
    with workflow.database.connection() as conn:
        return [r["d"] for r in fetch_all(conn, "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' AS d "
                                                "FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


def _call_back(workflow, user, invoice_id, contact_id, clock):
    callbacks.record_callback(workflow, user.principal(), invoice_id, contact_public_id=contact_id,
                              outcome=CallbackOutcome.CONFIRMED, spoke_to="Jo Example", checklist=ALL, notes=None,
                              state_version=_inv(workflow, invoice_id).state_version, password=user.password,
                              totp_code=user.next_totp(clock))


def _sign(workflow, user, invoice_id, clock, stage):
    invoice = _inv(workflow, invoice_id)
    with workflow.database.connection() as conn:
        acknowledged = required_acknowledgements(conn, invoice.current_assessment_id) if stage == 2 else []
    approvals.approve(workflow, user.principal(), invoice_id, stage=stage, decision=ApprovalDecision.APPROVE,
                      password=user.password, totp_code=user.next_totp(clock), acknowledged=acknowledged, comment=None,
                      state_version=invoice.state_version)


def _pay_all(workflow, user, clock):
    return create_batch(workflow, user.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=1),
                        password=user.password, totp_code=user.next_totp(clock))


def _propose_mule(workflow, clerk, ledger):
    suppliers.propose_mandate(workflow, clerk.principal(), ledger.public_id, MandateProposalRequest(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
        account_name="ASHCOMBE OFFICE SUPPLIES LTD", evidence="Letter on headed paper, checked by phone"))
    with workflow.database.connection() as conn:
        row = fetch_one(conn, "SELECT mandate_id FROM bank_mandate WHERE supplier_id = %s AND status = 'PROPOSED'",
                        (ledger.supplier_id,))
        assert row is not None
        return repo.get_mandate(conn, int(row["mandate_id"]))


def _app(database):
    """A connection with the application role's credentials - all the attacker has in F1/F2/F4/F5. Autocommit, so
    each ``transaction()`` block is a real transaction and deferred constraints fire at its end."""
    conn = psycopg.connect(database.app_dsn, row_factory=dict_row, autocommit=True)
    conn.execute("SET search_path = paycheck, pg_temp")
    return conn


def _live_key(app, user_id):
    return app.execute("SELECT signing_key_id FROM user_signing_key WHERE user_id = %s AND revoked_at IS NULL",
                       (user_id,)).fetchone()["signing_key_id"]


# ------------------------------------------------------------------------------------------------------------ F1
def test_f1_the_app_role_cannot_activate_a_mandate_without_a_signed_activation(workflow, db, database, clerk, approver,
                                                                               clock, ledger):
    _propose_mule(workflow, clerk, ledger)
    when = clock.now() + timedelta(minutes=5)
    with (_app(database) as app, pytest.raises(psycopg.errors.CheckViolation, match="signed activation"),
          app.transaction()):  # the PoC's UPDATE pair, verbatim; refused when the transaction commits
        app.execute("UPDATE bank_mandate SET status = 'SUPERSEDED', superseded_at = %s WHERE mandate_id = %s",
                    (when, ledger.mandate_id))
        app.execute("UPDATE bank_mandate SET status = 'ACTIVE', activated_at = %s, activated_by = %s "
                    "WHERE supplier_id = %s AND status = 'PROPOSED'", (when, approver.user_id, ledger.supplier_id))
    with _app(database) as app:
        with pytest.raises(psycopg.errors.InsufficientPrivilege), app.transaction():  # records are append-only
            app.execute("UPDATE mandate_activation SET signature = %s WHERE mandate_id = %s",
                        (os.urandom(64), ledger.mandate_id))
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="owner role"), app.transaction():
            statement = b'{"import":"forged by the application role"}'
            mule = app.execute("SELECT mandate_id FROM bank_mandate WHERE status = 'PROPOSED'").fetchone()["mandate_id"]
            app.execute("INSERT INTO mandate_activation (mandate_id, import_key_id, statement, statement_sha256, "
                        "signature, activated_at) VALUES (%s, 'k1', %s, %s, %s, %s)",
                        (mule, statement, hashlib.sha256(statement).digest(), os.urandom(64), when))
    with db.connection() as conn:
        assert repo.active_mandate(conn, ledger.supplier_id).mandate_id == ledger.mandate_id


def test_f1_a_forged_activation_record_is_no_mandate_at_ingestion(workflow, db, database, clerk, clerk2, approver,
                                                                   clock, ledger):
    mule = _propose_mule(workflow, clerk, ledger)
    when = clock.now() + timedelta(minutes=5)
    with db.connection() as conn:
        supplier = repo.get_supplier(conn, ledger.supplier_id)
    # Everything an attacker can build is right - only the signature is not the approver's.
    statement = activation.build_statement(mandate=mule, supplier_public_id=supplier.public_id, proposer=clerk.public_id,
                                           activator=approver.public_id, evidence={"callbacks": []}, activated_at=when,
                                           nonce=new_nonce())
    forged = crypto_signing.sign(Ed25519PrivateKey.generate(), activation.ACTIVATION_DOMAIN, statement)
    with _app(database) as app, app.transaction():
        app.execute("INSERT INTO mandate_activation (mandate_id, activator_id, signing_key_id, statement, "
                    "statement_sha256, signature, activated_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (mule.mandate_id, approver.user_id, _live_key(app, approver.user_id), statement,
                     hashlib.sha256(statement).digest(), forged, when))
        app.execute("UPDATE bank_mandate SET status = 'SUPERSEDED', superseded_at = %s WHERE mandate_id = %s",
                    (when, ledger.mandate_id))
        app.execute("UPDATE bank_mandate SET status = 'ACTIVE', activated_at = %s, activated_by = %s "
                    "WHERE mandate_id = %s", (when, approver.user_id, mule.mandate_id))
    clock.advance(hours=2)
    up = ingest_invoice(workflow, clerk2.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"], invoice_number="ASH-8888"))
    invoice = _inv(workflow, up.invoice_public_id)
    assert up.state is InvoiceState.HELD and invoice.hold_required and invoice.bank_details_changed
    assert invoice.payee_mandate_id != mule.mandate_id  # a fresh proposal to verify, never the forged mandate
    event = _actions(workflow, "security.signature_invalid")[0]
    assert event["stage"] == "ingestion" and event["problems"] == ["activation_signature"]
    with db.connection() as conn:
        detail = invoice_detail(conn, workflow, clerk2.principal(), invoice)
        stored = repo.get_mandate(conn, mule.mandate_id)
        assert activation.activation_problems(conn, workflow, stored) == ["activation_signature"]
    assert detail.mandate_diff.ledger is None  # never shown as the trusted side of the diff
    assert detail.callbacks_required == 2 and detail.callbacks_confirmed == 0


def test_f1_export_refuses_a_payee_whose_activation_was_tampered_with(workflow, owner_conn, clerk, approver, clock,
                                                                      ledger):
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-8801", seed=81))
    _sign(workflow, clerk, up.invoice_public_id, clock, 1)
    _sign(workflow, approver, up.invoice_public_id, clock, 2)
    # Beyond the app role: the table owner switches the immutability guard off to rewrite the signature.
    owner_conn.execute("ALTER TABLE mandate_activation DISABLE TRIGGER mandate_activation_guard")
    try:
        owner_conn.execute("UPDATE mandate_activation SET signature = %s WHERE mandate_id = %s",
                           (os.urandom(64), ledger.mandate_id))
    finally:
        owner_conn.execute("ALTER TABLE mandate_activation ENABLE TRIGGER mandate_activation_guard")
    with pytest.raises(IntegrityFailure):
        _pay_all(workflow, approver, clock)
    event = _actions(workflow, "security.signature_invalid")[-1]
    assert event["stage"] == "export" and "activation_signature" in event["problems"]
    assert _inv(workflow, up.invoice_public_id).state is InvoiceState.AUTHORISED  # nothing was paid


# ------------------------------------------------------------------------------------------------------------ F2
def test_f2_an_approval_signed_with_a_planted_key_does_not_verify(workflow, db, database, clerk, approver, approver2,
                                                                  clock, ledger):
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-6601", seed=66))
    _sign(workflow, clerk, up.invoice_public_id, clock, 1)
    invoice = _inv(workflow, up.invoice_public_id)
    with db.connection() as conn:
        required = tuple(sorted(c.value for c in required_acknowledgements(conn, invoice.current_assessment_id)))
    attacker = Ed25519PrivateKey.generate()
    signed_at = clock.now() + timedelta(minutes=7)
    with _app(database) as app, app.transaction():
        app.execute("UPDATE user_signing_key SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL",
                    (approver.user_id,))
        planted = app.execute(  # a live key needs a certificate (0011): the attacker can only make one up
            "INSERT INTO user_signing_key (user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, wrap_key_id, "
            "certificate, cert_key_id, created_at) VALUES (%s, %s, %s, %s, 'argon2id$v=19$m=8,t=1,p=1', 'x', %s, %s, %s) "
            "RETURNING signing_key_id",
            (approver.user_id, crypto_signing.public_key_bytes(attacker), b"\0" * 60, b"\0" * 16, os.urandom(64),
             workflow.keyring.active_key_id, clock.now()),
        ).fetchone()["signing_key_id"]
        statement = build_statement(statement_terms(app, invoice, stage=2, decision="APPROVE",
                                                    assessment_id=invoice.current_assessment_id, acknowledged=required,
                                                    callbacks=(), approver_id=approver.user_id, signed_at=signed_at,
                                                    nonce=new_nonce()))
        approval_id = app.execute(
            "INSERT INTO approval (invoice_id, stage, decision, approver_id, signing_key_id, assessment_id, statement, "
            "statement_sha256, signature, signed_at) VALUES (%s, 2, 'APPROVE', %s, %s, %s, %s, %s, %s, %s) "
            "RETURNING approval_id",
            (invoice.invoice_id, approver.user_id, planted, invoice.current_assessment_id, statement,
             hashlib.sha256(statement).digest(), crypto_signing.sign(attacker, APPROVAL_DOMAIN, statement), signed_at),
        ).fetchone()["approval_id"]
        for code in required:
            app.execute("INSERT INTO approval_acknowledgement (approval_id, reason_code) VALUES (%s, %s)",
                        (approval_id, code))
        app.execute("UPDATE invoice SET state = 'AUTHORISED', state_version = state_version + 1 WHERE invoice_id = %s",
                    (invoice.invoice_id,))
    invoice = _inv(workflow, up.invoice_public_id)
    assert invoice.state is InvoiceState.AUTHORISED
    with db.connection() as conn:
        stage2 = live_approval(approvals_for(conn, invoice.invoice_id), 2)
        loaded = callbacks_for(conn, workflow, invoice.invoice_id)
        assert stage2 is not None and not approval_valid(conn, workflow, invoice, stage2, loaded)
        assert "signature_invalid" in payment_problems(conn, workflow, invoice, approvals_for(conn, invoice.invoice_id),
                                                       loaded)
        shown = invoice_detail(conn, workflow, approver2.principal(), invoice).approvals
    assert [(a.stage, a.signature_valid, a.key_fingerprint) for a in shown if a.stage == 2] == [(2, False, "uncertified")]
    with pytest.raises(IntegrityFailure):  # the honest approver's routine "pay everything authorised" run
        _pay_all(workflow, approver2, clock)
    assert "signature_invalid" in _actions(workflow, "security.signature_invalid")[-1]["problems"]
    assert _inv(workflow, up.invoice_public_id).state is InvoiceState.AUTHORISED


# ------------------------------------------------------------------------------------------------------------ F3
def test_f3_a_supplier_page_mandate_is_unproven_until_its_first_payment(workflow, clerk, approver, clock, ledger):
    mule = _propose_mule(workflow, clerk, ledger)
    suppliers.activate_mandate(workflow, approver.principal(), ledger.public_id, mule.public_id,
                               password=approver.password, totp_code=approver.next_totp(clock))
    clock.advance(hours=1)
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"], invoice_number="ASH-9101"))
    invoice = _inv(workflow, up.invoice_public_id)
    assert up.state is InvoiceState.HELD and invoice.hold_required and not invoice.bank_details_changed
    with workflow.database.connection() as conn:
        assert ReasonCode.UNPROVEN_MANDATE in required_acknowledgements(conn, invoice.current_assessment_id)
        assert activation.activation_problems(conn, workflow, repo.get_mandate(conn, mule.mandate_id)) == []
        assert invoice_detail(conn, workflow, clerk.principal(), invoice).callbacks_required == 2


# ------------------------------------------------------------------------------------------------------------ F4
def test_f4_one_clerk_cannot_attest_their_own_payment_to_new_details(workflow, database, clerk, clerk2, clock, ledger):
    clock.advance(hours=1)
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
        account_name=FRAUD_BANK["account_name"], invoice_number="ASH-7777"))
    assert up.state is InvoiceState.HELD
    with pytest.raises(SeparationOfDutiesViolation, match="uploaded"):
        _call_back(workflow, clerk, up.invoice_public_id, ledger.contact_public_id, clock)
    assert _actions(workflow, "callback.denied") == [{"reason": "uploader"}]
    invoice = _inv(workflow, up.invoice_public_id)
    with _app(database) as app, pytest.raises(psycopg.errors.CheckViolation, match="uploader"), app.transaction():
        app.execute("INSERT INTO callback_verification (invoice_id, mandate_id, contact_id, amount_pence, performed_by, "
                    "outcome, spoke_to_ct) SELECT %s, %s, contact_id, %s, %s, 'CONFIRMED', '\\x00'::bytea "
                    "FROM supplier_contact WHERE supplier_id = %s LIMIT 1",
                    (invoice.invoice_id, invoice.payee_mandate_id, invoice.amount_pence, clerk.user_id,
                     invoice.supplier_id))
    _call_back(workflow, clerk2, up.invoice_public_id, ledger.contact_public_id, clock)  # one honest confirmation
    once = _inv(workflow, up.invoice_public_id)
    assert once.state is InvoiceState.HELD  # a payee change needs a second, independent confirmation
    with workflow.database.connection() as conn:
        detail = invoice_detail(conn, workflow, clerk.principal(), once)
    assert (detail.callbacks_required, detail.callbacks_confirmed) == (2, 1)
    with pytest.raises(StateConflict):
        _sign(workflow, clerk, up.invoice_public_id, clock, 1)
    with _app(database) as app, pytest.raises(psycopg.errors.CheckViolation, match="call-back"), app.transaction():
        app.execute("UPDATE invoice SET state = 'VERIFIED', state_version = state_version + 1 WHERE invoice_id = %s",
                    (once.invoice_id,))
    assert _inv(workflow, up.invoice_public_id).state is InvoiceState.HELD


# ------------------------------------------------------------------------------------------------------------ F5
def test_f5_the_corrector_of_the_bank_details_cannot_be_the_checker(workflow, core, database, clerk, clerk2, approver,
                                                                    clock, ledger):
    mixed = create_user(core, "mixed.mo", Role.FINANCE_CLERK, Role.FINANCE_APPROVER)
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-9001"))
    assert up.state is InvoiceState.READY
    for field, value in ((FieldName.SORT_CODE, FRAUD_BANK["sort_code"]),
                         (FieldName.ACCOUNT_NUMBER, FRAUD_BANK["account_number"])):
        corrections.correct_field(workflow, mixed.principal(), up.invoice_public_id, field, value=value,
                                  reason="OCR misread the bank details",
                                  state_version=_inv(workflow, up.invoice_public_id).state_version)
    invoice = _inv(workflow, up.invoice_public_id)
    assert invoice.state is InvoiceState.HELD and invoice.payee_mandate_id != ledger.mandate_id
    with workflow.database.connection() as conn:
        proposed = fetch_one(conn, "SELECT proposed_by FROM bank_mandate WHERE mandate_id = %s",
                             (invoice.payee_mandate_id,))
        actors = {r["actor_user_id"] for r in fetch_all(conn, "SELECT actor_user_id FROM audit_event "
                                                              "WHERE action = 'mandate.proposed'")}
    assert proposed["proposed_by"] == mixed.user_id and actors == {mixed.user_id}
    for caller in (clerk2, approver):
        _call_back(workflow, caller, up.invoice_public_id, ledger.contact_public_id, clock)
    _sign(workflow, clerk, up.invoice_public_id, clock, 1)
    with pytest.raises(SeparationOfDutiesViolation, match="corrected"):
        _sign(workflow, mixed, up.invoice_public_id, clock, 2)
    assert _actions(workflow, "approval.denied")[-1]["reason"] == "corrector"
    invoice = _inv(workflow, up.invoice_public_id)
    with _app(database) as app, pytest.raises(psycopg.errors.CheckViolation, match="corrected"), app.transaction():
        statement = b'{"stage":2,"forged":"by the application role"}'
        app.execute("INSERT INTO approval (invoice_id, stage, decision, approver_id, signing_key_id, assessment_id, "
                    "statement, statement_sha256, signature) VALUES (%s, 2, 'APPROVE', %s, %s, %s, %s, %s, %s)",
                    (invoice.invoice_id, mixed.user_id, _live_key(app, mixed.user_id), invoice.current_assessment_id,
                     statement, hashlib.sha256(statement).digest(), os.urandom(64)))
    assert _inv(workflow, up.invoice_public_id).state is InvoiceState.STAGE1_APPROVED


# ------------------------------------------------------------------------------------------------------------ F8
def test_f8_the_account_name_is_masked_unless_revealed(workflow, clerk, ledger):
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-8101", seed=82))
    with workflow.database.connection() as conn:
        detail = invoice_detail(conn, workflow, clerk.principal(), _inv(workflow, up.invoice_public_id))
    name = next(f for f in detail.fields if f.name is FieldName.ACCOUNT_NAME)
    assert name.value == "A******* O***** S******* L**"
    assert detail.mandate_diff.ledger.account_name == detail.mandate_diff.incoming.account_name == name.value
    assert ACME["account_name"] not in detail.model_dump_json()


# ------------------------------------------------------------------------------------------------------------ F9
@pytest.mark.parametrize(("attached", "ignored"), [("other", True), ("document", False), ("unknown", False)])
def test_f9_an_email_vouches_only_for_its_own_attachment(core, db, clerk, clock, ledger, attached, ignored):
    document = invoice_pdf(invoice_number=f"ASH-91{len(attached)}", seed=90 + len(attached))
    listed = {"other": (hashlib.sha256(b"another file").hexdigest(),),
              "document": (hashlib.sha256(document).hexdigest(),), "unknown": ()}[attached]

    def analyser(raw, **kwargs):
        return analyse_message(raw, **kwargs).model_copy(update={"attachment_sha256": listed})

    workflow = WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER, message_analyser=analyser)
    up = ingest_invoice(workflow, clerk.principal(), document=document,
                        email=plain_email(from_address=f"accounts@{ACME['domain']}", sent=clock.now()))
    assessment_id = _inv(workflow, up.invoice_public_id).current_assessment_id
    with db.connection() as conn:
        codes = {r["reason_code"] for r in fetch_all(conn, "SELECT reason_code FROM assessment_reason "
                                                           "WHERE assessment_id = %s", (assessment_id,))}
        email_missing = fetch_one(conn, "SELECT value FROM assessment_feature WHERE assessment_id = %s "
                                        "AND feature_name = 'email_missing'", (assessment_id,))["value"]
    assert (ReasonCode.DOCUMENT_NOT_IN_EMAIL.value in codes) is ignored
    assert email_missing == (1.0 if ignored else 0.0)  # features built without the unrelated e-mail
    if ignored:
        assert _actions(workflow, "invoice.analysed")[-1]["supplier_match"] != "provenance"
