"""Security review round 2, phase 2 regressions: N3 (ghost supplier, verified call-back numbers), N5 (DENIED on a
never-paid ACTIVE payee), C (sign-offs by a since-revoked key), E (forced-state alert) and G (first-payment
cooling-off). Each test states the attack or failure mode it pins down.
"""

from __future__ import annotations

import hashlib
import os
from datetime import timedelta

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.api.schemas import CallbackChecklist, MandateProposalRequest, SupplierCreateRequest
from paycheck.auth.hooks import registered_signing_key_revocation_listeners
from paycheck.contracts import ApprovalDecision, CallbackOutcome, InvoiceState, Role
from paycheck.db.repositories import fetch_all
from paycheck.errors import IntegrityFailure, SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.export.service import create_batch
from paycheck.ingest.service import ingest_invoice
from paycheck.ledger import repository as repo
from paycheck.policy import approvals, callbacks, contacts, suppliers
from paycheck.policy.acknowledgements import stage2_acknowledgements
from paycheck.policy.activation import activation_problems
from paycheck.policy.contact_statement import build_contact_statement, contact_problems, contact_terms
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from paycheck.policy.records import callbacks_for
from paycheck.policy.revocation import on_signing_key_revoked
from paycheck.policy.statement import new_nonce
from paycheck.policy.views import invoice_detail, reveal_view
from tests.workflow.workflow_kit import (
    ACME,
    FRAUD_BANK,
    SHARED_ANALYSER,
    add_verified_number,
    create_user,
    invoice_pdf,
    monthly_history,
    seed_supplier,
)

pytestmark = [pytest.mark.db, pytest.mark.security]

ALL = CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True, confirmed_sort_code=True,
                        confirmed_account_number=True, confirmed_account_name=True, confirmed_amount=True)
NONE_CONFIRMED = CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True,
                                   confirmed_sort_code=False, confirmed_account_number=False,
                                   confirmed_account_name=False, confirmed_amount=False)
GHOST = {"legal_name": "Kestrel Facilities Ltd", "vat_number": "GB123456782", "phone": "+441134960777"}


@pytest.fixture
def clerk3(core):
    return create_user(core, "clerk.cleo", Role.FINANCE_CLERK)


@pytest.fixture
def mallory(core):
    return create_user(core, "clerk.mallory", Role.FINANCE_CLERK)


@pytest.fixture
def approver3(core):
    return create_user(core, "approver.cai", Role.FINANCE_APPROVER)


# ------------------------------------------------------------------------------------------------------------ helpers
def _inv(workflow, public_id):
    with workflow.database.connection() as conn:
        return get_invoice(conn, public_id)


def _events(workflow, action):
    with workflow.database.connection() as conn:
        return [r["d"] for r in fetch_all(conn, "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' AS d "
                                                "FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


def _app(database):
    """The application role's credentials - all the attacker holds."""
    conn = psycopg.connect(database.app_dsn, row_factory=dict_row, autocommit=True)
    conn.execute("SET search_path = paycheck, pg_temp")
    return conn


def _call_back(workflow, user, invoice_id, contact_id, clock, *, outcome=CallbackOutcome.CONFIRMED, checklist=ALL):
    callbacks.record_callback(workflow, user.principal(), invoice_id, contact_public_id=contact_id, outcome=outcome,
                              spoke_to="Jo Example", checklist=checklist, notes=None,
                              state_version=_inv(workflow, invoice_id).state_version, password=user.password,
                              totp_code=user.next_totp(clock))


def _sign(workflow, user, invoice_id, clock, stage, *, decision=ApprovalDecision.APPROVE):
    invoice = _inv(workflow, invoice_id)
    with workflow.database.connection() as conn:
        acknowledged = stage2_acknowledgements(conn, workflow, invoice) if stage == 2 else []
    approvals.approve(workflow, user.principal(), invoice_id, stage=stage, decision=decision, password=user.password,
                      totp_code=user.next_totp(clock), acknowledged=acknowledged, comment=None,
                      state_version=invoice.state_version)


def _pay_all(workflow, user, clock, ids=()):
    return create_batch(workflow, user.principal(), invoice_ids=list(ids),
                        payment_date=clock.now().date() + timedelta(days=1), password=user.password,
                        totp_code=user.next_totp(clock))


def _verify(workflow, verifier, supplier, number, clock, note="Directory listing"):
    contacts.verify_contact(workflow, verifier.principal(), supplier.public_id, number.public_id,
                            source="PUBLIC_DIRECTORY", source_note=note, password=verifier.password,
                            totp_code=verifier.next_totp(clock))


def _ghost_supplier(workflow, creator, activator, clock):
    """The ghost-supplier set-up of one malicious clerk: a supplier whose call-back number is the clerk's own phone and
    whose bank account is the clerk's mule, activated from the supplier page by a deceived approver."""
    supplier = suppliers.create_supplier(workflow, creator.principal(), SupplierCreateRequest(
        legal_name=GHOST["legal_name"], vat_number=GHOST["vat_number"], domains=["kestrel-facilities.co.uk"],
        callback_label="Accounts", callback_phone=GHOST["phone"], callback_source="OFFICIAL_WEBSITE",
        callback_source_note="kestrel-facilities.co.uk/contact"))
    suppliers.propose_mandate(workflow, creator.principal(), supplier.public_id, MandateProposalRequest(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
        account_name=FRAUD_BANK["account_name"], evidence="New supplier onboarding form, bank letter attached"))
    with workflow.database.connection() as conn:
        mandate = repo.mandates_for(conn, supplier.supplier_id)[0]
        number = repo.all_contacts(conn, supplier.supplier_id)[0]
    suppliers.activate_mandate(workflow, activator.principal(), supplier.public_id, mandate.public_id,
                               password=activator.password, totp_code=activator.next_totp(clock))
    clock.advance(minutes=10)  # the supplier's history is strictly before the invoice
    return supplier, number


def _ghost_invoice(workflow, uploader, *, seed=71, total=482_000):
    return ingest_invoice(workflow, uploader.principal(), document=invoice_pdf(
        supplier_name=GHOST["legal_name"], vat_number=GHOST["vat_number"], company_number=None, phone="0113 496 0777",
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
        account_name=FRAUD_BANK["account_name"], invoice_number=f"KF-{seed}", total_pence=total, seed=seed))


# ===================================================================================================== N3: ghost supplier
def test_n3_one_clerk_cannot_pay_a_ghost_supplier_through_deceived_colleagues(workflow, mallory, clerk2, clerk3,
                                                                              approver, approver2, clock):
    """Before N3 the clerk's own number became a "verified" call-back number at creation: honest colleagues dialled
    it, the clerk (or an accomplice) answered "yes, that is our account", and the payment went out. Now nobody can
    dial it until another person - a finance approver - has independently verified it."""
    supplier, number = _ghost_supplier(workflow, mallory, approver, clock)
    assert number.status == "PENDING_VERIFICATION" and number.proposed_by == mallory.user_id
    upload = _ghost_invoice(workflow, mallory)
    assert upload.state is InvoiceState.HELD  # P-2: the supplier-page mandate has never been paid
    for colleague in (clerk2, clerk3, approver2):  # honest, deceived: they dial the only number on file
        with pytest.raises(ValidationFailed, match="not been independently verified"):
            _call_back(workflow, colleague, upload.invoice_public_id, number.public_id, clock)
    with pytest.raises(SeparationOfDutiesViolation):  # the proposer can never verify it (nor can any clerk)
        contacts.verify_contact(workflow, mallory.principal(), supplier.public_id, number.public_id,
                                source="PUBLIC_DIRECTORY", source_note="I promise", password=mallory.password,
                                totp_code=mallory.next_totp(clock))
    assert _events(workflow, "supplier.contact.verification_denied")[-1]["reason"] == "proposer"
    with pytest.raises(StateConflict):  # nothing to sign off and nothing to pay
        _sign(workflow, mallory, upload.invoice_public_id, clock, 1)
    with pytest.raises(StateConflict, match="No authorised invoices"):
        _pay_all(workflow, approver2, clock)
    with workflow.database.connection() as conn:
        detail = invoice_detail(conn, workflow, approver2.principal(), _inv(workflow, upload.invoice_public_id))
        revealed, _ = reveal_view(conn, workflow, _inv(workflow, upload.invoice_public_id), purpose="callback")
    assert [(c.status, c.signature_valid) for c in detail.callback_contacts] == [("PENDING_VERIFICATION", False)]
    assert revealed.callback_contacts == []  # the console has no number to show for the call
    assert _inv(workflow, upload.invoice_public_id).state is InvoiceState.HELD


def test_n3_minimum_people_is_five_for_a_new_number(workflow, mallory, clerk2, clerk3, approver2, approver3, clock):
    """The minimum-people argument (ADR-011, round 3): with every overlap the rules permit, paying through a newly
    added call-back number needs five distinct people - the maker (creator, proposer of number and mandate, uploader,
    stage 1), an approver who activates the mandate, verifies the number and gives stage 2, a second approver who
    verifies the number, and two confirmers. Every cheaper overlap is refused."""
    supplier, number = _ghost_supplier(workflow, mallory, approver2, clock)
    _verify(workflow, approver2, supplier, number, clock, "Directory listing (deceived)")
    with pytest.raises(SeparationOfDutiesViolation):  # one approver cannot give both verifications
        _verify(workflow, approver2, supplier, number, clock)
    assert _events(workflow, "supplier.contact.verification_denied")[-1]["reason"] == "repeat_verifier"
    _verify(workflow, approver3, supplier, number, clock, "Companies House filing (deceived)")
    invoice_id = _ghost_invoice(workflow, mallory).invoice_public_id
    for overlap, reason in ((mallory, "uploader"), (approver2, "number_proposer_or_verifier"),
                            (approver3, "number_proposer_or_verifier")):
        with pytest.raises(SeparationOfDutiesViolation):
            _call_back(workflow, overlap, invoice_id, number.public_id, clock)
        assert _events(workflow, "callback.denied")[-1]["reason"] == reason
    _call_back(workflow, clerk2, invoice_id, number.public_id, clock)
    with pytest.raises(SeparationOfDutiesViolation):  # one person cannot be both confirmers
        _call_back(workflow, clerk2, invoice_id, number.public_id, clock)
    _call_back(workflow, clerk3, invoice_id, number.public_id, clock)
    _sign(workflow, mallory, invoice_id, clock, 1)
    with pytest.raises(SeparationOfDutiesViolation):  # a confirmer cannot be the checker (and a clerk cannot sign 2)
        _sign(workflow, clerk2, invoice_id, clock, 2)
    _sign(workflow, approver2, invoice_id, clock, 2)  # a verifier may check: it confirmed nothing (no exclusion, ADR-011)
    assert _inv(workflow, invoice_id).state is InvoiceState.AUTHORISED
    with workflow.database.connection() as conn:
        actors = {r["actor_user_id"] for r in fetch_all(
            conn, "SELECT actor_user_id FROM audit_event WHERE actor_user_id IS NOT NULL AND action IN "
                  "('supplier.created', 'supplier.contact.verified', 'mandate.activated', 'callback.recorded', "
                  "'approval.signed', 'invoice.uploaded')")}
    assert actors == {mallory.user_id, approver2.user_id, approver3.user_id, clerk2.user_id, clerk3.user_id}


def test_n3_the_supplier_creator_the_number_proposer_and_the_payee_proposer_never_confirm(
        workflow, db, owner_conn, keyring, mallory, clerk, clerk2, clerk3, approver, approver2, approver3, clock):
    supplier, number = _ghost_supplier(workflow, mallory, approver, clock)
    _verify(workflow, approver2, supplier, number, clock)
    _verify(workflow, approver3, supplier, number, clock)
    ghost_invoice = _ghost_invoice(workflow, clerk2).invoice_public_id  # uploaded by someone else this time
    with pytest.raises(SeparationOfDutiesViolation):
        _call_back(workflow, mallory, ghost_invoice, number.public_id, clock)
    assert _events(workflow, "callback.denied")[-1]["reason"] == "supplier_creator"
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    extra = add_verified_number(workflow, ledger.public_id, clerk3, (approver2, approver3), clock,
                                phone="+441632960303")
    suppliers.propose_mandate(workflow, clerk.principal(), ledger.public_id, MandateProposalRequest(
        sort_code="20-11-33", account_number="44556677", account_name=ACME["account_name"],
        evidence="Bank letter on headed paper"))
    with db.connection() as conn:
        proposal = next(m for m in repo.mandates_for(conn, ledger.supplier_id) if m.status == "PROPOSED")
    suppliers.activate_mandate(workflow, approver.principal(), ledger.public_id, proposal.public_id,
                               password=approver.password, totp_code=approver.next_totp(clock))
    clock.advance(minutes=10)
    invoice_id = ingest_invoice(workflow, clerk2.principal(), document=invoice_pdf(
        sort_code="201133", account_number="44556677", invoice_number="ASH-8800", seed=88)).invoice_public_id
    for user, contact_id, reason in ((clerk, ledger.contact_public_id, "mandate_proposer"),
                                     (clerk3, extra, "number_proposer_or_verifier"),
                                     (approver2, extra, "number_proposer_or_verifier"),  # the first verifier too
                                     (approver3, extra, "number_proposer_or_verifier")):
        with pytest.raises(SeparationOfDutiesViolation):
            _call_back(workflow, user, invoice_id, contact_id, clock)
        assert _events(workflow, "callback.denied")[-1]["reason"] == reason
    _call_back(workflow, clerk3, invoice_id, ledger.contact_public_id, clock)  # the same people, another number: fine
    with db.connection() as conn:
        counted = callbacks_for(conn, workflow, _inv(workflow, invoice_id).invoice_id)
    assert [c.signature_valid and c.number_valid for c in counted] == [True]


@pytest.mark.parametrize("plant", ["forged_pair", "forged_single", "no_record"])
def test_n3_a_number_planted_in_the_database_is_unusable(plant, workflow, db, database, owner_conn, keyring, clerk,
                                                         clerk2, approver, approver2, clock):
    """With the application's database credentials an attacker can write a "VERIFIED" number for a real supplier
    (pending row, verification records with garbage signatures by two real approvers, verified_at) - the database
    cannot check Ed25519. Or one record only, the row claiming it needs one (``verifications_required`` is the
    inserter's to choose; the configured minimum is not). The workflow re-verifies: the number is shown
    signature_valid false, never revealed, refused for a call-back (with an alert) and its forged confirmations never
    count. A row from before migration 0014 (or planted with triggers off) VERIFIED without any record likewise."""
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    upload = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"], invoice_number="ASH-5150"))
    assert upload.state is InvoiceState.HELD
    with _app(database) as app:
        planted = app.execute(
            "INSERT INTO supplier_contact (supplier_id, label, phone_ct, phone_bidx, source, source_note_ct, proposed_by, "
            "verifications_required) VALUES (%s, 'Accounts (new)', %s, %s, 'OTHER', %s, %s, %s) "
            "RETURNING contact_id, public_id::text AS id",
            (ledger.supplier_id, os.urandom(60), os.urandom(32), os.urandom(60), clerk2.user_id,
             1 if plant == "forged_single" else 2)).fetchone()
        if plant != "no_record":
            row = repo.contact_by_id(app, planted["contact_id"])
            signers = (approver,) if plant == "forged_single" else (approver, approver2)
            for offset, signer in enumerate(signers):
                at = clock.now() + timedelta(seconds=offset)
                statement = build_contact_statement(contact_terms(
                    app, row, verified_source="PUBLIC_DIRECTORY", verified_note_ct=None, verifier=signer.public_id,
                    verified_at=at, nonce=new_nonce()))
                key = app.execute("SELECT signing_key_id FROM user_signing_key WHERE user_id = %s "
                                  "AND revoked_at IS NULL", (signer.user_id,)).fetchone()["signing_key_id"]
                app.execute("INSERT INTO contact_verification (contact_id, verifier_id, signing_key_id, source, "
                            "source_note_ct, statement, statement_sha256, signature, verified_at) VALUES (%s, %s, %s, "
                            "'PUBLIC_DIRECTORY', %s, %s, %s, %s, %s)",
                            (row.contact_id, signer.user_id, key, os.urandom(60), statement,
                             hashlib.sha256(statement).digest(), os.urandom(64), at))
            app.execute("UPDATE supplier_contact SET verified_at = %s, verified_by = %s WHERE contact_id = %s",
                        (at, signers[-1].user_id, row.contact_id))
    if plant == "no_record":
        owner_conn.execute("ALTER TABLE supplier_contact DISABLE TRIGGER supplier_contact_guard")
        try:
            owner_conn.execute("UPDATE supplier_contact SET verified_at = %s WHERE contact_id = %s",
                               (clock.now(), planted["contact_id"]))
        finally:
            owner_conn.execute("ALTER TABLE supplier_contact ENABLE TRIGGER supplier_contact_guard")
    with db.connection() as conn:
        number = repo.contact_by_id(conn, planted["contact_id"])
        problems = contact_problems(conn, workflow, number)
        assert number.status == "VERIFIED" and problems
        if plant == "forged_single":
            assert "contact_verifications_missing" in problems  # the row's "needs 1" does not lower the minimum
        invoice = _inv(workflow, upload.invoice_public_id)
        detail = invoice_detail(conn, workflow, clerk2.principal(), invoice)
        revealed, _ = reveal_view(conn, workflow, invoice, purpose="callback")
    shown = {c.id: c for c in detail.callback_contacts}[planted["id"]]
    assert shown.status == "VERIFIED" and shown.signature_valid is False and shown.phone_masked == "unreadable"
    assert [c.id for c in revealed.callback_contacts] == [ledger.contact_public_id]
    with pytest.raises(ValidationFailed):
        _call_back(workflow, clerk2, upload.invoice_public_id, planted["id"], clock)
    alert = _events(workflow, "security.signature_invalid")[-1]
    assert alert["stage"] == "contact" and alert["severity"] == "critical" and alert["problems"]


# ======================================================================================== N5: DENIED, never-paid payee
def test_n5_denied_rejects_the_never_paid_active_mandate_and_pulls_back_its_invoices(
        workflow, db, owner_conn, keyring, clerk, clerk2, clerk3, approver, approver2, clock):
    """Port of the reviewer's PoC (/tmp/review/test_r2_p2_denied.py). A clerk proposes a mule account from the
    supplier page, a deceived approver activates it; its first payment is held (P-2) and the genuine supplier, phoned
    on the verified number, denies it. Before: only that invoice was rejected - the mule stayed the supplier's ACTIVE,
    verified mandate, the genuine supplier's next invoice looked like the bank change, and other invoices already
    signed off for the mule went on. Now the never-paid mandate is rejected with the denial, the previous mandate is not
    restored, and every other unpaid invoice paying it is pulled back."""
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    suppliers.propose_mandate(workflow, clerk.principal(), ledger.public_id, MandateProposalRequest(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
        account_name=ACME["account_name"], evidence="Change letter on headed paper"))
    with db.connection() as conn:
        mule = next(m for m in repo.mandates_for(conn, ledger.supplier_id) if m.status == "PROPOSED")
    suppliers.activate_mandate(workflow, approver.principal(), ledger.public_id, mule.public_id,
                               password=approver.password, totp_code=approver.next_totp(clock))
    clock.advance(hours=1)
    mule_pdf = {"sort_code": FRAUD_BANK["sort_code"], "account_number": FRAUD_BANK["account_number"]}
    signed_off = ingest_invoice(workflow, clerk.principal(),
                                document=invoice_pdf(**mule_pdf, invoice_number="ASH-9100", seed=91)).invoice_public_id
    _call_back(workflow, clerk2, signed_off, ledger.contact_public_id, clock)  # deceived: "yes, our new account"
    _call_back(workflow, approver2, signed_off, ledger.contact_public_id, clock)
    _sign(workflow, clerk, signed_off, clock, 1)
    _sign(workflow, approver, signed_off, clock, 2)
    held = ingest_invoice(workflow, clerk.principal(),
                          document=invoice_pdf(**mule_pdf, invoice_number="ASH-9102", seed=92)).invoice_public_id
    _call_back(workflow, clerk2, held, ledger.contact_public_id, clock)
    denied = ingest_invoice(workflow, clerk.principal(),
                            document=invoice_pdf(**mule_pdf, invoice_number="ASH-9101", seed=93)).invoice_public_id
    assert {_inv(workflow, i).state for i in (signed_off, held, denied)} == {
        InvoiceState.AUTHORISED, InvoiceState.HELD}
    _call_back(workflow, clerk3, denied, ledger.contact_public_id, clock, outcome=CallbackOutcome.DENIED,
               checklist=NONE_CONFIRMED)
    with db.connection() as conn:
        mandate = repo.get_mandate(conn, mule.mandate_id)
        active = repo.active_mandate(conn, ledger.supplier_id)
        live = [c for c in callbacks_for(conn, workflow, _inv(workflow, held).invoice_id) if c.live]
    assert mandate.status == "REJECTED" and active is None  # no automatic restoration of the previous mandate
    assert _inv(workflow, denied).state is InvoiceState.REJECTED
    assert _inv(workflow, signed_off).state is InvoiceState.REJECTED  # AUTHORISED for the mule: pulled back
    pulled = _inv(workflow, held)
    assert pulled.state is InvoiceState.HELD and live == []  # its confirmation for the mule is void
    alert = _events(workflow, "security.callback_denied")[-1]
    assert alert["mandate_rejected"] and alert["mandate_status"] == "ACTIVE"
    assert alert["invoices_held"] == 1 and alert["invoices_rejected"] == 1 and alert["severity"] == "critical"
    assert _events(workflow, "mandate.rejected")[-1]["previous_status"] == "ACTIVE"
    assert {e["cause"] for e in _events(workflow, "invoice.state.changed")[-3:]} >= {"payee_mandate_rejected"}
    with pytest.raises(StateConflict, match="rejected"):  # no call-back to a rejected payee
        _call_back(workflow, approver2, held, ledger.contact_public_id, clock)
    with pytest.raises(StateConflict, match="No authorised invoices"):
        _pay_all(workflow, approver2, clock)
    # The genuine supplier's next invoice is a bank-details change to be verified, not "the" change; the mule's next
    # invoice proposes the mule account again (held for two call-backs) - and its blind index still feeds R7.
    clock.advance(hours=1)
    genuine = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-9300", seed=94))
    retry = ingest_invoice(workflow, clerk.principal(),
                           document=invoice_pdf(**mule_pdf, invoice_number="ASH-9103", seed=95))
    assert genuine.state is InvoiceState.HELD and _inv(workflow, genuine.invoice_public_id).bank_details_changed
    assert retry.state is InvoiceState.HELD and _inv(workflow, retry.invoice_public_id).payee_mandate_id != mule.mandate_id
    with db.connection() as conn:
        assert repo.account_used_by_other_supplier(conn, mule.account_bidx, -1)


# ====================================================================================== C: revoked signing keys
def _verified_bank_change(workflow, ledger, clerk, confirmers, clock, *, seed=61):
    invoice_id = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
        invoice_number=f"ASH-6{seed}", seed=seed)).invoice_public_id
    for user in confirmers:
        _call_back(workflow, user, invoice_id, ledger.contact_public_id, clock)
    assert _inv(workflow, invoice_id).state is InvoiceState.VERIFIED
    return invoice_id


def _revoke_bypassing_hooks(database, user):
    """Revoke a key directly in SQL: the revocation hook does not run (e.g. an administration process without a
    workflow context) - rule (1) must protect on its own."""
    with _app(database) as app:
        app.execute("UPDATE user_signing_key SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL",
                    (user.user_id,))


def test_c_sign_offs_by_a_since_revoked_key_do_not_count_until_paid(workflow, db, database, owner_conn, keyring, clerk,
                                                                     clerk2, approver, approver2, clock):
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    verified = _verified_bank_change(workflow, ledger, clerk, (clerk2, approver2), clock)
    authorised = _verified_bank_change(workflow, ledger, clerk, (clerk2, approver2), clock, seed=62)
    _sign(workflow, clerk, authorised, clock, 1)
    _sign(workflow, approver, authorised, clock, 2)
    _revoke_bypassing_hooks(database, clerk2)
    with db.connection() as conn:
        detail = invoice_detail(conn, workflow, approver.principal(), _inv(workflow, verified))
    assert detail.callbacks_confirmed == 1 and [c.signature_valid for c in detail.callbacks] == [False, True]
    with pytest.raises(StateConflict):  # stage 1 refuses, and alerts: VERIFIED is no longer supported
        _sign(workflow, clerk, verified, clock, 1)
    alert = _events(workflow, "security.signature_invalid")[-1]
    assert alert["stage"] == "approval" and alert["approval_stage"] == 1
    assert {"callback_missing", "callback_key_revoked"} <= set(alert["problems"])
    with pytest.raises(IntegrityFailure):  # export: the committed call-back no longer counts
        _pay_all(workflow, approver, clock)
    refused = _events(workflow, "security.signature_invalid")[-1]
    assert refused["stage"] == "export" and "callback_key_revoked" in refused["problems"]
    assert refused["severity"] == "critical"


def test_c_revoking_a_key_restates_the_invoices_it_signed_for(workflow, core, db, owner_conn, keyring, clerk, clerk2,
                                                              clerk3, approver, approver2, clock):
    """The security core's revocation hook runs the workflow listener inside the revoking transaction."""
    assert on_signing_key_revoked in registered_signing_key_revocation_listeners()
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    verified = _verified_bank_change(workflow, ledger, clerk, (clerk2, approver2), clock)
    maker_signed = _verified_bank_change(workflow, ledger, clerk, (clerk3, approver2), clock, seed=63)
    _sign(workflow, clerk, maker_signed, clock, 1)
    authorised = _verified_bank_change(workflow, ledger, clerk, (clerk3, approver2), clock, seed=64)
    _sign(workflow, clerk3, authorised, clock, 1)
    _sign(workflow, approver, authorised, clock, 2)
    with core.database.transaction() as conn:  # an MFA reset of clerk2 (and, separately, of clerk)
        core.signing.revoke(conn, clerk2.user_id, now=clock.now(), reason="mfa_reset")
    assert _inv(workflow, verified).state is InvoiceState.HELD  # one independent confirmation left of two
    with core.database.transaction() as conn:
        core.signing.revoke(conn, clerk.user_id, now=clock.now(), reason="mfa_reset")
    after = _inv(workflow, maker_signed)
    assert after.state is InvoiceState.VERIFIED  # its maker's stage 1 is void; the call-backs still stand
    assert _inv(workflow, authorised).state is InvoiceState.AUTHORISED  # clerk signed nothing on it
    with core.database.transaction() as conn:
        core.signing.revoke(conn, approver.user_id, now=clock.now(), reason="deactivated")
    assert _inv(workflow, authorised).state is InvoiceState.REJECTED  # its checker's signature no longer counts
    invalidated = _events(workflow, "approval.invalidated") + _events(workflow, "callback.invalidated")
    assert invalidated and {e["cause"] for e in invalidated} == {"signer_key_revoked"}
    assert any(e["cause"] == "signer_key_revoked" for e in _events(workflow, "invoice.state.changed"))


def test_c_a_failing_listener_aborts_the_revocation(workflow, core, db, owner_conn, keyring, clerk, clerk2, approver2,
                                                    clock, monkeypatch):
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    verified = _verified_bank_change(workflow, ledger, clerk, (clerk2, approver2), clock)

    def broken(*args, **kwargs):
        raise RuntimeError("listener failed")

    monkeypatch.setattr("paycheck.policy.revocation.restate", broken)
    with pytest.raises(RuntimeError), core.database.transaction() as conn:
        core.signing.revoke(conn, clerk2.user_id, now=clock.now(), reason="mfa_reset")
    with db.connection() as conn:
        assert core.signing.active_key(conn, clerk2.user_id) is not None  # fail closed: the key stays live
    assert _inv(workflow, verified).state is InvoiceState.VERIFIED


def test_c_an_activation_that_happened_is_exempt(workflow, db, database, owner_conn, keyring, clerk, clerk2, approver,
                                                 approver2, clock):
    """A mandate activated by stage 2 stays verified when a confirmer's key is revoked afterwards - its activation is
    judged as of that stage 2 (revoking a key must not turn the supplier's verified account into "no mandate") - while
    the unpaid invoice itself is no longer payable on that confirmation."""
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    invoice_id = _verified_bank_change(workflow, ledger, clerk, (clerk2, approver2), clock)
    _sign(workflow, clerk, invoice_id, clock, 1)
    _sign(workflow, approver, invoice_id, clock, 2)
    _revoke_bypassing_hooks(database, clerk2)
    with db.connection() as conn:
        active = repo.active_mandate(conn, ledger.supplier_id)
        assert active.mandate_id == _inv(workflow, invoice_id).payee_mandate_id
        assert activation_problems(conn, workflow, active) == []
    with pytest.raises(IntegrityFailure):
        _pay_all(workflow, approver, clock)
    assert "callback_key_revoked" in _events(workflow, "security.signature_invalid")[-1]["problems"]


# ======================================================================================= E: forced-state alert
def test_e_a_forced_state_is_refused_and_alerted(workflow, db, database, owner_conn, keyring, clerk, clerk2, approver,
                                                 clock):
    """With database credentials an invoice can be moved to VERIFIED (or STAGE1_APPROVED) without the evidence the
    state claims. Stage 1 / stage 2 refuse it - and now also raise a critical alert, once per attempt."""
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    invoice_id = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"], invoice_number="ASH-7300",
        seed=73)).invoice_public_id
    _call_back(workflow, clerk2, invoice_id, ledger.contact_public_id, clock)
    owner_conn.execute("ALTER TABLE invoice DISABLE TRIGGER USER")
    try:
        owner_conn.execute("UPDATE invoice SET state = 'VERIFIED', state_version = state_version + 1 "
                           "WHERE public_id = %s::uuid", (invoice_id,))
    finally:
        owner_conn.execute("ALTER TABLE invoice ENABLE TRIGGER USER")
    before = len(_events(workflow, "security.signature_invalid"))
    with pytest.raises(StateConflict):
        _sign(workflow, clerk, invoice_id, clock, 1)
    alerts = _events(workflow, "security.signature_invalid")[before:]
    assert len(alerts) == 1 and alerts[0]["stage"] == "approval" and alerts[0]["severity"] == "critical"
    assert alerts[0]["approval_stage"] == 1 and "callback_missing" in alerts[0]["problems"]
    assert _inv(workflow, invoice_id).state is InvoiceState.VERIFIED  # refused: nothing signed, nothing moved


# ================================================================================= G: first-payment cooling-off
def test_g_a_new_payee_is_paid_only_after_the_cooling_off(core, db, owner_conn, keyring, clerk, clerk2, approver,
                                                          approver2, clock):
    workflow = WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER,
                                         settings=core.settings.model_copy(update={"new_payee_cooling_off_hours": 24}))
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    invoice_id = _verified_bank_change(workflow, ledger, clerk, (clerk2, approver2), clock)
    _sign(workflow, clerk, invoice_id, clock, 1)
    _sign(workflow, approver, invoice_id, clock, 2)  # activates the new bank details now
    with pytest.raises(StateConflict, match="cooling-off"):
        _pay_all(workflow, approver, clock, ids=[invoice_id])
    with pytest.raises(StateConflict, match="No authorised invoices"):  # skipped in the routine payment run
        _pay_all(workflow, approver, clock)
    clock.advance(hours=24)
    assert _pay_all(workflow, approver, clock)
    assert _inv(workflow, invoice_id).state is InvoiceState.BATCHED
