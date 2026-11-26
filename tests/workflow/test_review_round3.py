"""Security review round 3 regressions (R3-1): one dishonest FINANCE_APPROVER plus an outside fraudster must no
longer be able to pay a mule through honest colleagues' call-backs.

The attack (reviewer's PoC, /tmp/review/test_r3_lone_verifier.py): an honest clerk proposes the fraudster's "new
direct line" taken from a compromised supplier mailbox; the dishonest approver "verifies" it alone and retires the
genuine number; two honest clerks dial the only verified number and the fraudster confirms; honest stage 1, the
dishonest approver gives stage 2; paid. Now a number needs two independent verifiers, every verifier is excluded
from confirming, and a payee change right after a call-back-number change carries CALLBACK_NUMBER_RECENTLY_CHANGED.

Also here: the stream-B round-3 policy floor (a known sender whose DMARC policy could not be fetched is held) and
residual R26 (the ``paycheck`` CLI registers the workflow's revocation listener before it revokes a signing key).
"""

from __future__ import annotations

import inspect
import json
from datetime import timedelta

import pytest

from paycheck.api.schemas import CallbackChecklist, ContactProposalRequest
from paycheck.cli import EXIT_OK, CliContext, build_registry, main
from paycheck.contracts import ApprovalDecision, CallbackOutcome, InvoiceState, ReasonCode, Role
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import ConfigurationError, SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.export.service import create_batch
from paycheck.ingest.service import ingest_invoice
from paycheck.ledger import repository as repo
from paycheck.policy import approvals, callbacks, contacts, revocation
from paycheck.policy.acknowledgements import stage2_acknowledgements
from paycheck.policy.assessment import assessment_reason_codes, required_acknowledgements
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from paycheck.policy.views import invoice_detail, reveal_view
from paycheck.provenance.dns import FixtureResolver
from tests.workflow.workflow_kit import (
    ACME,
    FRAUD_BANK,
    NEW_BANK,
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
NEW_LINE = "+441632960999"
RECENT = ReasonCode.CALLBACK_NUMBER_RECENTLY_CHANGED


@pytest.fixture
def clerk3(core):
    return create_user(core, "clerk.cleo", Role.FINANCE_CLERK)


@pytest.fixture
def ledger(db, owner_conn, keyring, clock):
    return seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))


def _inv(workflow, public_id):
    with workflow.database.connection() as conn:
        return get_invoice(conn, public_id)


def _events(workflow, action):
    with workflow.database.connection() as conn:
        return [r["d"] for r in fetch_all(conn, "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' AS d "
                                                "FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


def _call_back(workflow, user, invoice_id, contact_id, clock):
    callbacks.record_callback(workflow, user.principal(), invoice_id, contact_public_id=contact_id,
                              outcome=CallbackOutcome.CONFIRMED, spoke_to="Jo Example", checklist=ALL, notes=None,
                              state_version=_inv(workflow, invoice_id).state_version, password=user.password,
                              totp_code=user.next_totp(clock))


def _sign(workflow, user, invoice_id, clock, stage, *, acknowledged=None):
    invoice = _inv(workflow, invoice_id)
    if acknowledged is None:
        with workflow.database.connection() as conn:
            acknowledged = stage2_acknowledgements(conn, workflow, invoice) if stage == 2 else []
    approvals.approve(workflow, user.principal(), invoice_id, stage=stage, decision=ApprovalDecision.APPROVE,
                      password=user.password, totp_code=user.next_totp(clock), acknowledged=acknowledged, comment=None,
                      state_version=invoice.state_version)


def _propose(workflow, user, ledger):
    return contacts.propose_contact(workflow, user.principal(), ledger.public_id, ContactProposalRequest(
        label="Accounts - direct line", phone=NEW_LINE, source="PRIOR_VERIFIED_CORRESPONDENCE",
        source_note="E-mail from the supplier's accounts team"))


def _verify(workflow, user, ledger, number, clock):
    contacts.verify_contact(workflow, user.principal(), ledger.public_id, number.public_id, source="OFFICIAL_WEBSITE",
                            source_note="Contact page, accounts direct line", password=user.password,
                            totp_code=user.next_totp(clock))


def _bec_invoice(workflow, clerk, *, seed=77):
    return ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
        account_name=FRAUD_BANK["account_name"], invoice_number=f"ASH-77{seed}", seed=seed))


def _contact(workflow, public_id):
    with workflow.database.connection() as conn:
        return repo.contact_by_public_id(conn, public_id)


def test_r3_one_dishonest_approver_is_no_longer_enough(workflow, ledger, clerk, clerk2, clerk3, approver, clock):
    """The reviewer's PoC, ported: it now fails at the single verification."""
    number = _propose(workflow, clerk, ledger)  # honest clerk, fraudster's number
    _verify(workflow, approver, ledger, number, clock)  # the one dishonest insider
    assert _contact(workflow, number.public_id).status == "PENDING_VERIFICATION"  # one of two verifications
    contacts.retire_contact(workflow, approver.principal(), ledger.public_id, ledger.contact_public_id,
                            reason="Supplier confirmed the old switchboard is closed")
    retired = _events(workflow, "supplier.contact.retired")[-1]
    assert retired["last_verified"] is True  # the supplier can no longer be called back - a security event
    assert _events(workflow, "security.callback_number_retired")[-1] == {
        "contact_id": ledger.contact_public_id, "severity": "critical"}
    clock.advance(minutes=10)
    upload = _bec_invoice(workflow, clerk)
    assert upload.state is InvoiceState.HELD
    with workflow.database.connection() as conn:
        invoice = _inv(workflow, upload.invoice_public_id)
        assert RECENT.value in assessment_reason_codes(conn, invoice.current_assessment_id)
        assert RECENT in required_acknowledgements(conn, invoice.current_assessment_id)
        revealed, _ = reveal_view(conn, workflow, invoice, purpose="callback")
    assert revealed.callback_contacts == []  # nothing the honest colleagues could dial
    for colleague in (clerk2, clerk3):
        with pytest.raises(ValidationFailed):
            _call_back(workflow, colleague, upload.invoice_public_id, number.public_id, clock)
    with pytest.raises(StateConflict):
        _sign(workflow, clerk, upload.invoice_public_id, clock, 1)
    assert _inv(workflow, upload.invoice_public_id).state is InvoiceState.HELD


def test_r3_a_number_becomes_dialable_with_its_second_independent_verification(workflow, ledger, clerk, clerk2,
                                                                                approver, approver2, clock):
    number = _propose(workflow, clerk, ledger)
    _verify(workflow, approver, ledger, number, clock)
    with workflow.database.connection() as conn:
        pending = {c.id: c for c in invoice_detail(conn, workflow, clerk2.principal(), _inv(
            workflow, _bec_invoice(workflow, clerk2, seed=11).invoice_public_id)).callback_contacts}[number.public_id]
    assert pending.status == "PENDING_VERIFICATION" and not pending.signature_valid and pending.verified_by is None
    assert [v.id for v in pending.verifiers] == [approver.public_id] and pending.verifications_required == 2
    first = _events(workflow, "supplier.contact.verified")[-1]
    assert (first["verifications"], first["verifications_required"], first["complete"]) == (1, 2, False)
    with pytest.raises(SeparationOfDutiesViolation):
        _verify(workflow, approver, ledger, number, clock)
    assert _events(workflow, "supplier.contact.verification_denied")[-1]["reason"] == "repeat_verifier"
    _verify(workflow, approver2, ledger, number, clock)
    verified = _contact(workflow, number.public_id)
    assert verified.status == "VERIFIED" and verified.verified_by == approver2.user_id
    second = _events(workflow, "supplier.contact.verified")[-1]
    assert (second["verifications"], second["complete"]) == (2, True)
    with workflow.database.connection() as conn:
        detail = invoice_detail(conn, workflow, clerk2.principal(), _inv(
            workflow, _bec_invoice(workflow, clerk, seed=12).invoice_public_id))
    view = {c.id: c for c in detail.callback_contacts}[number.public_id]
    assert view.signature_valid and [v.id for v in view.verifiers] == [approver.public_id, approver2.public_id]


def test_r3_two_colluding_approvers_still_succeed(workflow, ledger, clerk, clerk2, clerk3, approver, approver2, clock):
    """The property, stated honestly: two dishonest insiders (both verifiers; one also retires the genuine number and
    gives stage 2) plus the fraudster can still pay a mule through honest colleagues. One is no longer enough - and the
    checker had to acknowledge CALLBACK_NUMBER_RECENTLY_CHANGED, so the sequence is on the record."""
    dishonest = {approver.user_id, approver2.user_id}
    number = _propose(workflow, clerk, ledger)
    _verify(workflow, approver, ledger, number, clock)
    _verify(workflow, approver2, ledger, number, clock)
    contacts.retire_contact(workflow, approver.principal(), ledger.public_id, ledger.contact_public_id,
                            reason="Supplier closed the old switchboard")
    assert _events(workflow, "supplier.contact.retired")[-1]["last_verified"] is False  # a verified one remains
    clock.advance(minutes=10)
    invoice_id = _bec_invoice(workflow, clerk).invoice_public_id
    _call_back(workflow, clerk2, invoice_id, number.public_id, clock)  # the fraudster answers
    _call_back(workflow, clerk3, invoice_id, number.public_id, clock)
    _sign(workflow, clerk, invoice_id, clock, 1)
    with workflow.database.connection() as conn:
        acknowledged = stage2_acknowledgements(conn, workflow, _inv(workflow, invoice_id))
    assert RECENT in acknowledged
    _sign(workflow, approver, invoice_id, clock, 2, acknowledged=acknowledged)
    assert create_batch(workflow, approver.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=1),
                        password=approver.password, totp_code=approver.next_totp(clock))
    assert _inv(workflow, invoice_id).state is InvoiceState.BATCHED
    with workflow.database.connection() as conn:
        actors = {r["actor_user_id"] for r in fetch_all(
            conn, "SELECT DISTINCT actor_user_id FROM audit_event WHERE actor_user_id IS NOT NULL AND action IN "
                  "('supplier.contact.proposed', 'supplier.contact.verified', 'supplier.contact.retired', "
                  "'callback.recorded', 'approval.signed', 'invoice.uploaded', 'export.created')")}
    assert actors - {clerk.user_id, clerk2.user_id, clerk3.user_id} == dishonest


def test_r3_a_recent_number_change_must_be_acknowledged_at_stage_2(workflow, ledger, clerk, clerk2, clerk3, approver,
                                                                    approver2, clock):
    """At analysis (number changed before the upload) and re-derived at stage 2 (changed after the analysis)."""
    # Changed after the analysis: the invoice's assessment does not know it, stage 2 does.
    invoice_id = _bec_invoice(workflow, clerk, seed=21).invoice_public_id
    with workflow.database.connection() as conn:
        assert RECENT not in required_acknowledgements(conn, _inv(workflow, invoice_id).current_assessment_id)
    _call_back(workflow, clerk2, invoice_id, ledger.contact_public_id, clock)
    _call_back(workflow, clerk3, invoice_id, ledger.contact_public_id, clock)
    _sign(workflow, clerk, invoice_id, clock, 1)
    _propose(workflow, clerk2, ledger)  # "please call our new number" - after the analysis
    with workflow.database.connection() as conn:
        invoice = _inv(workflow, invoice_id)
        required = stage2_acknowledgements(conn, workflow, invoice)
        shown = invoice_detail(conn, workflow, approver.principal(), invoice).required_acknowledgements
    assert RECENT in required and RECENT in shown
    without = [code for code in required if code is not RECENT]
    with pytest.raises(ValidationFailed, match="acknowledged"):
        _sign(workflow, approver, invoice_id, clock, 2, acknowledged=without)
    _sign(workflow, approver, invoice_id, clock, 2, acknowledged=required)
    assert _inv(workflow, invoice_id).state is InvoiceState.AUTHORISED
    assert create_batch(workflow, approver.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=1),
                        password=approver.password, totp_code=approver.next_totp(clock))  # export re-derives: fine
    # Changed before the upload: the next payee change carries the reason from its analysis on (a policy floor, not a
    # model feature). (The account just paid is no longer a payee change - "paid before".)
    later = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], invoice_number="ASH-7722",
        seed=22))
    with workflow.database.connection() as conn:
        assert RECENT.value in assessment_reason_codes(conn, _inv(workflow, later.invoice_public_id).current_assessment_id)


def test_r3_no_reason_without_a_payee_change_or_outside_the_window(workflow, ledger, clerk, clock):
    _propose(workflow, clerk, ledger)
    routine = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-3100", seed=31))
    with workflow.database.connection() as conn:
        assert RECENT.value not in assessment_reason_codes(conn, _inv(workflow, routine.invoice_public_id)
                                                          .current_assessment_id)  # same bank details: no hold
    clock.advance(days=31)
    old_change = _bec_invoice(workflow, clerk, seed=32)
    with workflow.database.connection() as conn:
        assert RECENT.value not in assessment_reason_codes(conn, _inv(workflow, old_change.invoice_public_id)
                                                          .current_assessment_id)


def test_r3_imported_numbers_need_no_user_verification(workflow, ledger, clerk, clerk2, clock):
    with workflow.database.connection() as conn:
        invoice = _inv(workflow, _bec_invoice(workflow, clerk, seed=41).invoice_public_id)
        view = {c.id: c for c in invoice_detail(conn, workflow, clerk2.principal(), invoice).callback_contacts}[
            ledger.contact_public_id]
    assert view.status == "VERIFIED" and view.signature_valid and view.source == "HISTORICAL_IMPORT"
    assert view.verifiers == [] and view.verifications_required == 0
    _call_back(workflow, clerk2, invoice.public_id, ledger.contact_public_id, clock)  # dialable as before


def test_r3_production_refuses_a_single_verifier(settings):
    with pytest.raises(ConfigurationError) as info:
        settings.model_copy(update={"callback_number_verifiers_required": 1}).validate_for_production()
    assert "callback_number_verifiers_required" in (info.value.detail or "")


# ------------------------------------------------------------------------------------- stream B: DMARC temperror
SUBDOMAIN = f"billing.{ACME['domain']}"
REJECT_ZONE = {f"_dmarc.{ACME['domain']}": {"TXT": ["v=DMARC1; p=reject"]}}


def _emailed(context, clerk, clock, *, sender, seed):
    # A different message each time: the evidence of a byte-identical e-mail is stored once, at its first arrival.
    upload = ingest_invoice(context, clerk.principal(), document=invoice_pdf(invoice_number=f"ASH-51{seed}", seed=seed),
                            email=plain_email(from_address=sender, body=f"Invoice ASH-51{seed} is attached.",
                                              sent=clock.now()))
    invoice = _inv(context, upload.invoice_public_id)
    with context.database.connection() as conn:
        codes = assessment_reason_codes(conn, invoice.current_assessment_id)
        acknowledge = required_acknowledgements(conn, invoice.current_assessment_id)
        findings = set(fetch_one(conn, "SELECT evidence FROM email_authentication WHERE message_id = %s",
                                 (invoice.message_id,))["evidence"]["reason_codes"])
        assessed_hold = fetch_one(conn, "SELECT hold_required FROM risk_assessment WHERE assessment_id = %s",
                                  (invoice.current_assessment_id,))["hold_required"]
    return invoice, codes, acknowledge, findings, assessed_hold


def test_r3_a_known_sender_whose_dmarc_policy_cannot_be_fetched_is_held(core, ledger, clerk, clerk2, clock):
    """Stream B, round 3: a spoof from a supplier subdomain whose ``_dmarc`` lookup fails matched the supplier and got
    DKIM_MISSING + DMARC_TEMPERROR instead of DMARC_FAIL, so R3 (DMARC fail + known sender) never held it. Policy floor:
    a known sender that DMARC could not judge is held for a call-back - no acknowledgement, no model feature."""
    temperror, fail = ReasonCode.DMARC_TEMPERROR, ReasonCode.DMARC_FAIL
    flaky = WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER,
                                      resolver=FixtureResolver(REJECT_ZONE, servfail=[f"_dmarc.{SUBDOMAIN}"]))
    invoice, codes, acknowledge, findings, assessed_hold = _emailed(flaky, clerk, clock, sender=f"accounts@{SUBDOMAIN}",
                                                                   seed=51)
    assert {temperror.value, ReasonCode.DKIM_MISSING.value} <= findings and fail.value not in findings
    assert invoice.supplier_id == ledger.supplier_id  # the spoofed From still names the known supplier
    assert invoice.state is InvoiceState.HELD and invoice.hold_required and assessed_hold
    assert temperror.value in codes and fail.value not in codes and temperror not in acknowledge
    _call_back(flaky, clerk2, invoice.public_id, ledger.contact_public_id, clock)  # one call-back settles it
    assert _inv(flaky, invoice.public_id).state is InvoiceState.VERIFIED

    # Controls. With the policy reachable the same spoof is a DMARC fail (rule R3, acknowledgement required) ...
    healthy = WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER, resolver=FixtureResolver(REJECT_ZONE))
    invoice, codes, acknowledge, findings, _ = _emailed(healthy, clerk, clock, sender=f"accounts@{SUBDOMAIN}", seed=52)
    assert invoice.state is InvoiceState.HELD and fail.value in codes and temperror.value not in codes | findings
    assert fail in acknowledge
    # ... and a temporary error for a sender that is no known supplier adds no hold: the floor is about known senders.
    unknown = WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER, resolver=FixtureResolver(
        REJECT_ZONE, servfail=["_dmarc.parcel-forwarding.example"]))
    invoice, codes, _, findings, assessed_hold = _emailed(unknown, clerk, clock,
                                                         sender="accounts@parcel-forwarding.example", seed=53)
    assert temperror.value in findings and temperror.value not in codes and not assessed_hold


# --------------------------------------------------------------------- R26: revocations made by the paycheck CLI
@pytest.mark.parametrize("order", ["supplier-last", "supplier-first"])
def test_r3_a_second_mailbox_in_from_no_longer_steps_around_the_dmarc_rule(core, ledger, clerk, clerk2, clock, order):
    """Integration review, round 3: a From with two mailboxes is a DMARC *permanent error* (RFC 7489 6.6.1). Provenance
    reports DMARC_FAIL, but the frozen feature ``dmarc_fail`` is "result == fail", so R3 never fired and the invoice
    went straight to READY - whichever mailbox the analyser took as the sender. Policy floor: held, and the checker
    must acknowledge DMARC_FAIL, exactly as under R3."""
    fail = ReasonCode.DMARC_FAIL
    context = WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER, resolver=FixtureResolver(REJECT_ZONE))
    supplier, other = f"accounts@{ACME['domain']}", "billing@parcel-forwarding.example"
    sender = f"{other}, {supplier}" if order == "supplier-last" else f"{supplier}, {other}"
    invoice, codes, acknowledge, findings, assessed_hold = _emailed(context, clerk, clock, sender=sender,
                                                                   seed=61 if order == "supplier-last" else 62)
    assert fail.value in findings  # provenance already called it a failure ...
    assert invoice.supplier_id == ledger.supplier_id  # ... for an invoice that names the known supplier
    assert invoice.state is InvoiceState.HELD and invoice.hold_required and assessed_hold
    assert fail.value in codes and fail in acknowledge
    _call_back(context, clerk2, invoice.public_id, ledger.contact_public_id, clock)  # one call-back settles it
    assert _inv(context, invoice.public_id).state is InvoiceState.VERIFIED


def test_r26_a_cli_password_reset_invalidates_what_the_revoked_key_signed(workflow, settings, ledger, clerk, clerk2,
                                                                          clerk3, clock, monkeypatch, capsys):
    """Residual R26: ``paycheck user reset-password`` revokes the user's signing key in a process that had no workflow
    context, so the revocation listener found nothing to run and the key's sign-offs were merely refused later. The
    command now builds the context first: the listener runs inside the CLI's revoking transaction."""
    invoice_id = _bec_invoice(workflow, clerk).invoice_public_id
    _call_back(workflow, clerk2, invoice_id, ledger.contact_public_id, clock)
    _call_back(workflow, clerk3, invoice_id, ledger.contact_public_id, clock)
    assert _inv(workflow, invoice_id).state is InvoiceState.VERIFIED
    monkeypatch.setattr(revocation, "_contexts", {})  # the CLI is a process of its own: nothing registered there
    assert main(["user", "reset-password", "--username", clerk2.username],
                context=CliContext(settings_factory=lambda: settings)) == EXIT_OK
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["username"] == clerk2.username
    assert _inv(workflow, invoice_id).state is InvoiceState.HELD  # one independent confirmation left of two
    assert _events(workflow, "callback.invalidated")[-1]["cause"] == "signer_key_revoked"
    assert _events(workflow, "auth.signing_key.revoked")[-1]["reason"] == "password_reset"


def test_r26_cli_commands_that_revoke_a_key_register_the_listener_first():
    """A tripwire for new commands: a CLI handler that calls an API which revokes signing keys calls
    ``ctx.workflow()`` before it. (``replay`` re-keys its simulated users through a workflow context of its own.)"""
    revoking = (".reset_password", ".reset_mfa(", ".deactivate(", "signing.revoke(", ".change_password(")
    found = []
    for path, command in build_registry()._commands.items():
        source = inspect.getsource(command.handler)
        calls = [source.index(name) for name in revoking if name in source]
        if calls:
            found.append(" ".join(path))
            assert "ctx.workflow()" in source and source.index("ctx.workflow()") < min(calls), path
    assert found == ["user reset-password"]  # a new revoking command: add it here, with ctx.workflow() first
