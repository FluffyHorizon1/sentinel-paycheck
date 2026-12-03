"""Corpus-B replay finding: the final Friday's batch failed with ``STATE_CONFLICT`` and one invoice stayed AUTHORISED.

Root cause (a simulation bug, not an export race): an invoice authorised to the supplier's mandate was overtaken by a
later, genuine bank change of the same supplier, whose stage 2 activated the new mandate - superseding the one the
first invoice pays - before the Friday payment run. Export pays ACTIVE mandates only, so that invoice is not payable
and stays AUTHORISED (handoff limitation 9); on a Friday with nothing else ready, the simulator - which counted every
AUTHORISED invoice as pending - asked for a batch of nothing and recorded ``batch:STATE_CONFLICT``. The export behaved
as designed (it never pays a superseded mandate); the simulator now counts only payable invoices.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from paycheck.api.schemas import MandateProposalRequest
from paycheck.contracts import ApprovalDecision, InvoiceState
from paycheck.errors import StateConflict
from paycheck.export.service import create_batch
from paycheck.ingest.service import ingest_invoice
from paycheck.ledger import repository as repo
from paycheck.policy import approvals, suppliers
from paycheck.policy.assessment import required_acknowledgements
from paycheck.policy.invoice_state import get_invoice
from paycheck.replay import simulate as simulate_mod
from paycheck.replay.simulate import Simulator, SimUser
from tests.workflow.workflow_kit import invoice_pdf, monthly_history, seed_supplier

pytestmark = pytest.mark.db


def _sim_user(user) -> SimUser:
    return SimUser(username=user.username, user_id=user.user_id, public_id=user.public_id,
                   display_name=user.display_name, roles=frozenset(user.roles), password=user.password,
                   totp_secret=user.totp_secret, last_step=user.last_step)


def _sign(workflow, user, invoice_id, clock, stage):
    with workflow.database.connection() as conn:
        invoice = get_invoice(conn, invoice_id)
        acknowledged = required_acknowledgements(conn, invoice.current_assessment_id) if stage == 2 else []
    approvals.approve(workflow, user.principal(), invoice_id, stage=stage, decision=ApprovalDecision.APPROVE,
                      password=user.password, totp_code=user.next_totp(clock), acknowledged=acknowledged, comment=None,
                      state_version=invoice.state_version)


def test_a_superseded_payee_strands_its_invoice_and_the_simulated_batch_is_skipped(workflow, db, owner_conn, keyring,
                                                                                    clerk, clerk2, approver, approver2,
                                                                                    clock):
    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    routine = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-1350", seed=135))
    assert routine.state is InvoiceState.READY
    _sign(workflow, clerk, routine.invoice_public_id, clock, 1)
    _sign(workflow, approver, routine.invoice_public_id, clock, 2)
    # The supplier's genuine bank change is activated before the payment run (here from the supplier page).
    suppliers.propose_mandate(workflow, clerk2.principal(), ledger.public_id, MandateProposalRequest(
        sort_code="20-98-76", account_number="55667788", account_name="ASHCOMBE OFFICE SUPPLIES LTD",
        evidence="Bank letter checked by phone to the number on file"))
    with db.connection() as conn:
        proposal = next(m for m in repo.mandates_for(conn, ledger.supplier_id) if m.status == "PROPOSED")
    suppliers.activate_mandate(workflow, approver2.principal(), ledger.public_id, proposal.public_id,
                               password=approver2.password, totp_code=approver2.next_totp(clock))
    with db.connection() as conn:
        stranded = get_invoice(conn, routine.invoice_public_id)
        assert stranded.state is InvoiceState.AUTHORISED
        assert repo.get_mandate(conn, stranded.payee_mandate_id).status == "SUPERSEDED"
    with pytest.raises(StateConflict, match="No authorised invoices"):  # export: never pays a superseded mandate
        create_batch(workflow, approver.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=3),
                     password=approver.password, totp_code=approver.next_totp(clock))

    simulator = Simulator(workflow, clock, [_sim_user(u) for u in (clerk, clerk2, approver)], rows=[])
    simulator._batch(0)
    assert dict(simulator.summary.errors) == {} and simulator.summary.batches == 0  # was {"batch:STATE_CONFLICT": 1}


def test_a_refused_payment_run_is_counted_and_not_recorded_as_created(workflow, db, owner_conn, keyring, clerk,
                                                                     clerk2, approver, clock, monkeypatch) -> None:
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    routine = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-1360", seed=136))
    assert routine.state is InvoiceState.READY
    _sign(workflow, clerk, routine.invoice_public_id, clock, 1)
    _sign(workflow, approver, routine.invoice_public_id, clock, 2)

    def refuse(*args, **kwargs):
        raise StateConflict("The payment run was refused.", detail="empty batch")

    monkeypatch.setattr(simulate_mod, "create_batch", refuse)
    simulator = Simulator(workflow, clock, [_sim_user(u) for u in (clerk, clerk2, approver)], rows=[])
    simulator._batch(0)
    assert simulator.summary.batches == 0 and simulator.summary.errors["batch:STATE_CONFLICT"] == 1


def test_the_finance_manager_can_make_call_backs_but_never_uploads_or_approves(workflow, clerk, clerk2, approver,
                                                                              clock):
    """Final corpus-B replay: three invoices stayed HELD with ``callback:no_independent_clerk``. A payee change needs
    two confirmers, neither the uploader nor the proposer of the payee mandate, so three clerks are one person short
    when a second invoice to a newly proposed mandate is uploaded by another clerk. Anyone who holds the clerk role
    (the seeded finance manager) may make a call-back; the pools for uploading and approving are unchanged, so the
    system's decisions at analysis are not affected."""
    from paycheck.contracts import Role

    manager = SimUser(username="manager.isla", user_id=10_001, public_id="00000000-0000-4000-8000-000000000001",
                      display_name="Isla Grant", roles=frozenset({Role.FINANCE_APPROVER, Role.FINANCE_CLERK}),
                      password="unused", totp_secret="unused")
    auditor = SimUser(username="auditor.grace", user_id=10_002, public_id="00000000-0000-4000-8000-000000000002",
                      display_name="Grace Lindqvist", roles=frozenset({Role.SECURITY_AUDITOR}), password="unused",
                      totp_secret="unused")
    users = [_sim_user(clerk), _sim_user(clerk2), manager, _sim_user(approver), auditor]
    simulator = Simulator(workflow, clock, users, rows=[])
    assert [u.username for u in simulator.clerks] == [clerk.username, clerk2.username]
    assert [u.username for u in simulator.approvers] == [approver.username]
    assert [u.username for u in simulator.callers] == [clerk.username, clerk2.username, "manager.isla"]
