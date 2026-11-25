"""Abuse cases: approval/export races, post-approval tampering with triggers disabled, statement rebinding."""

from __future__ import annotations

import threading
from datetime import timedelta

import pytest

from paycheck.contracts import ApprovalDecision, InvoiceState, Role
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import IntegrityFailure, PayCheckError, StateConflict
from paycheck.export.service import create_batch
from paycheck.ingest.service import ingest_invoice
from paycheck.policy import approvals
from paycheck.policy.invoice_state import get_invoice
from paycheck.policy.records import approvals_for, callbacks_for
from paycheck.policy.verification import approval_valid, payment_problems
from tests.workflow.workflow_kit import create_user, invoice_pdf, monthly_history, seed_supplier

pytestmark = [pytest.mark.db, pytest.mark.security]


def _invoice(workflow, public_id):
    with workflow.database.connection() as conn:
        return get_invoice(conn, public_id)


def _stage(workflow, user, invoice_id, clock, stage, state_version=None):
    invoice = _invoice(workflow, invoice_id)
    approvals.approve(workflow, user.principal(), invoice_id, stage=stage, decision=ApprovalDecision.APPROVE,
                      password=user.password, totp_code=user.next_totp(clock), acknowledged=[], comment=None,
                      state_version=invoice.state_version if state_version is None else state_version)


@pytest.fixture
def authorised(workflow, db, owner_conn, keyring, clerk, approver, clock):
    """Two AUTHORISED invoices of a supplier with a clean history."""
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    ids = []
    for k, amount in enumerate((111_100, 122_200)):
        clock.advance(minutes=10)
        result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number=f"ASH-70{k}",
                                                                                  total_pence=amount, seed=70 + k))
        assert result.state is InvoiceState.READY
        _stage(workflow, clerk, result.invoice_public_id, clock, 1)
        _stage(workflow, approver, result.invoice_public_id, clock, 2)
        ids.append(result.invoice_public_id)
    return ids


def _run_concurrently(*jobs):
    results: list[object] = [None] * len(jobs)
    barrier = threading.Barrier(len(jobs))

    def run(index, job):
        barrier.wait()
        try:
            results[index] = job()
        except PayCheckError as exc:
            results[index] = exc

    threads = [threading.Thread(target=run, args=(i, job)) for i, job in enumerate(jobs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    return results


def test_two_concurrent_stage2_approvals_exactly_one_succeeds(workflow, db, owner_conn, keyring, clerk, approver,
                                                              approver2, clock):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-6001", seed=61))
    _stage(workflow, clerk, result.invoice_public_id, clock, 1)
    version = _invoice(workflow, result.invoice_public_id).state_version
    codes = {u.username: u.next_totp(clock) for u in (approver, approver2)}

    def attempt(user):
        return lambda: approvals.approve(workflow, user.principal(), result.invoice_public_id, stage=2,
                                         decision=ApprovalDecision.APPROVE, password=user.password,
                                         totp_code=codes[user.username], acknowledged=[], comment=None,
                                         state_version=version)

    outcomes = _run_concurrently(attempt(approver), attempt(approver2))
    assert sorted(type(o).__name__ for o in outcomes) == ["NoneType", "StateConflict"]
    invoice = _invoice(workflow, result.invoice_public_id)
    assert invoice.state is InvoiceState.AUTHORISED
    with workflow.database.connection() as conn:
        live = [a for a in approvals_for(conn, invoice.invoice_id) if a.live and a.stage == 2]
    assert len(live) == 1


def test_double_export_pays_each_invoice_exactly_once(workflow, authorised, core, approver, clock):
    approver_b = create_user(core, "approver.bob", Role.FINANCE_APPROVER)
    payment_date = clock.now().date() + timedelta(days=1)
    codes = {approver.username: approver.next_totp(clock), approver_b.username: approver_b.next_totp(clock)}

    def attempt(user):
        return lambda: create_batch(workflow, user.principal(), invoice_ids=[], payment_date=payment_date,
                                    password=user.password, totp_code=codes[user.username])

    outcomes = _run_concurrently(attempt(approver), attempt(approver_b))
    succeeded = [o for o in outcomes if isinstance(o, str)]
    assert len(succeeded) == 1 and isinstance(next(o for o in outcomes if not isinstance(o, str)), StateConflict)
    with workflow.database.connection() as conn:
        items = fetch_all(conn, "SELECT invoice_id, count(*) AS n FROM payment_batch_item GROUP BY invoice_id")
        batches = fetch_one(conn, "SELECT count(*) AS n FROM payment_batch")
    assert batches["n"] == 1 and len(items) == 2 and all(r["n"] == 1 for r in items)


def test_post_approval_amount_tampering_with_triggers_disabled_is_refused_at_export(workflow, authorised, owner_conn,
                                                                                   approver, clock):
    tampered = authorised[0]
    owner_conn.execute("ALTER TABLE invoice DISABLE TRIGGER invoice_guard")
    try:
        owner_conn.execute("UPDATE invoice SET amount_pence = amount_pence + 900000 WHERE public_id = %s::uuid", (tampered,))
    finally:
        owner_conn.execute("ALTER TABLE invoice ENABLE TRIGGER invoice_guard")
    invoice = _invoice(workflow, tampered)
    with workflow.database.connection() as conn:
        loaded = callbacks_for(conn, workflow, invoice.invoice_id)
        signatures = [approval_valid(conn, workflow, invoice, a, loaded) for a in approvals_for(conn, invoice.invoice_id)]
        problems = payment_problems(conn, workflow, invoice, approvals_for(conn, invoice.invoice_id), loaded)
    assert signatures == [False, False]  # the signature still verifies, but the statement no longer matches
    assert "statement_mismatch" in problems

    with pytest.raises(IntegrityFailure):
        create_batch(workflow, approver.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=1),
                     password=approver.password, totp_code=approver.next_totp(clock))
    with workflow.database.connection() as conn:
        events = fetch_all(conn, "SELECT object_id, convert_from(payload, 'UTF8')::jsonb -> 'details' AS details "
                                 "FROM audit_event WHERE action = 'security.signature_invalid'")
        batches = fetch_one(conn, "SELECT count(*) AS n FROM payment_batch")
    assert [e["object_id"] for e in events] == [tampered]
    assert "statement_mismatch" in events[0]["details"]["problems"]
    assert batches["n"] == 0  # the whole batch was refused, including the untampered invoice
    assert _invoice(workflow, authorised[1]).state is InvoiceState.AUTHORISED


def test_payee_swap_by_superuser_is_detected(workflow, authorised, owner_conn, db, keyring, approver, clock):
    other = seed_supplier(db, owner_conn, keyring, legal_name="Corvid Couriers Ltd", trading_name=None,
                          vat_number="GB123456782", company_number="07777777", domain="corvid-couriers.co.uk",
                          phone="+441134960555", sort_code="402020", account_number="70707070",
                          account_name="CORVID COURIERS LTD")
    owner_conn.execute("ALTER TABLE invoice DISABLE TRIGGER invoice_guard")
    try:
        owner_conn.execute("UPDATE invoice SET payee_mandate_id = %s WHERE public_id = %s::uuid",
                           (other.mandate_id, authorised[1]))
    finally:
        owner_conn.execute("ALTER TABLE invoice ENABLE TRIGGER invoice_guard")
    with pytest.raises(IntegrityFailure):
        create_batch(workflow, approver.principal(), invoice_ids=[authorised[1]],
                     payment_date=clock.now().date() + timedelta(days=1), password=approver.password,
                     totp_code=approver.next_totp(clock))


def test_forged_signature_bytes_are_detected(workflow, authorised, owner_conn):
    owner_conn.execute("ALTER TABLE approval DISABLE TRIGGER approval_guard")
    try:
        owner_conn.execute("UPDATE approval SET signature = decode(repeat('00', 64), 'hex') WHERE stage = 2 AND "
                           "invoice_id = (SELECT invoice_id FROM invoice WHERE public_id = %s::uuid)", (authorised[0],))
    finally:
        owner_conn.execute("ALTER TABLE approval ENABLE TRIGGER approval_guard")
    invoice = _invoice(workflow, authorised[0])
    with workflow.database.connection() as conn:
        problems = payment_problems(conn, workflow, invoice, approvals_for(conn, invoice.invoice_id), [])
    assert "signature_invalid" in problems
