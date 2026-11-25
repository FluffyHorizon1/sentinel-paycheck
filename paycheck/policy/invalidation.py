"""Pulling not-yet-paid invoices back to the state their remaining authentic evidence supports (security review round
2: N5 - a payee mandate rejected after a DENIED call-back; C - a signer's key revoked).

Both events take evidence away from invoices that are already further along: nothing confirmed or signed for a
rejected payee means anything any more (N5), and a sign-off by a since-revoked key no longer counts (C). Rather than
leave those invoices in a state nothing supports - to be refused, and alarmed about, at stage 2 or at export - the
event's own transaction, under each invoice's row lock:

1. invalidates the evidence concerned (``approval.invalidated`` / ``callback.invalidated`` with its ``cause``;
   PII-free), and
2. moves the invoice, by legal transitions only (DB-1), to the furthest state its remaining live, authentic and
   counting evidence supports (:func:`restate`):

   ===================  ==========================================================================================
   AUTHORISED           stays if both approvals still verify and count and the call-backs suffice; otherwise
                        REJECTED (the only way back from AUTHORISED)
   STAGE1_APPROVED      stays if its stage-1 approval still verifies and counts and the call-backs suffice; otherwise
                        that approval is invalidated and the invoice returns to HELD - then on to VERIFIED if the
                        call-backs still suffice - or to READY when it needs none
   VERIFIED             stays if the call-backs suffice, else HELD
   READY                HELD if it now needs call-backs it does not have
   HELD                 HELD (``state_version`` bumped, so open screens refresh)
   ===================  ==========================================================================================

Invoices that are BATCHED (paid), REJECTED, RECEIVED or ANALYSIS_FAILED are never touched.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any

import psycopg

from paycheck.contracts import InvoiceState
from paycheck.db.repositories import fetch_all
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow, lock_invoice_by_id, transition
from paycheck.policy.records import approvals_for, callbacks_for, callbacks_required, live_approval
from paycheck.policy.verification import approval_valid, callback_evidence_problems

_UNTOUCHED = frozenset({InvoiceState.BATCHED, InvoiceState.REJECTED, InvoiceState.RECEIVED,
                        InvoiceState.ANALYSIS_FAILED})


def invalidate_approvals(conn: psycopg.Connection[Any], events: AuditEvents, invoice: InvoiceRow,
                         approval_ids: Iterable[int] | None, *, cause: str, actor_user_id: int | None,
                         at: datetime) -> int:
    """Invalidate the given live approvals of ``invoice`` (all of them when ``approval_ids`` is ``None``)."""
    ids = None if approval_ids is None else sorted(set(approval_ids))
    if ids is not None and not ids:
        return 0
    rows = fetch_all(
        conn,
        "UPDATE approval SET invalidated_at = %(at)s, invalidation_reason = %(cause)s WHERE invoice_id = %(i)s "
        "AND invalidated_at IS NULL AND (%(all)s OR approval_id = ANY(%(ids)s)) "
        "RETURNING public_id::text AS public_id, stage",
        {"at": at, "cause": cause, "i": invoice.invoice_id, "all": ids is None, "ids": ids or []},
    )
    for row in rows:
        events.add("approval.invalidated", actor_user_id=actor_user_id, object_type="invoice",
                   object_id=invoice.public_id,
                   details={"approval_id": str(row["public_id"]), "stage": int(row["stage"]), "cause": cause})
    return len(rows)


def invalidate_callbacks(conn: psycopg.Connection[Any], events: AuditEvents, invoice: InvoiceRow,
                         callback_ids: Iterable[int] | None, *, cause: str, actor_user_id: int | None,
                         at: datetime) -> int:
    """Invalidate the given live call-backs of ``invoice`` (all of them when ``callback_ids`` is ``None``)."""
    ids = None if callback_ids is None else sorted(set(callback_ids))
    if ids is not None and not ids:
        return 0
    rows = fetch_all(
        conn,
        "UPDATE callback_verification SET invalidated_at = %(at)s WHERE invoice_id = %(i)s AND invalidated_at IS NULL "
        "AND (%(all)s OR callback_id = ANY(%(ids)s)) RETURNING public_id::text AS public_id",
        {"at": at, "i": invoice.invoice_id, "all": ids is None, "ids": ids or []},
    )
    for row in rows:
        events.add("callback.invalidated", actor_user_id=actor_user_id, object_type="invoice",
                   object_id=invoice.public_id, details={"callback_id": str(row["public_id"]), "cause": cause})
    return len(rows)


def restate(conn: psycopg.Connection[Any], context: WorkflowContext, events: AuditEvents, invoice: InvoiceRow, *,
            cause: str, actor_user_id: int | None) -> InvoiceRow:
    """Move a *locked* invoice to the state its remaining evidence supports (table in the module docstring)."""
    if invoice.state in _UNTOUCHED:
        return invoice
    approvals = approvals_for(conn, invoice.invoice_id)
    callbacks = callbacks_for(conn, context, invoice.invoice_id)
    required = callbacks_required(conn, context.keyring, invoice_id=invoice.invoice_id,
                                  mandate_id=invoice.payee_mandate_id, assessment_id=invoice.current_assessment_id,
                                  hold_required=invoice.hold_required)
    calls_ok = not callback_evidence_problems(callbacks, invoice, required=required)

    def holds(approval: Any) -> bool:
        return approval is not None and approval_valid(conn, context, invoice, approval, callbacks)

    def to(target: InvoiceState, current: InvoiceRow, *, hold: bool | None = None) -> InvoiceRow:
        return transition(conn, events, current, target, actor_user_id=actor_user_id, cause=cause, hold_required=hold)

    stage1, stage2 = live_approval(approvals, 1), live_approval(approvals, 2)
    state = invoice.state
    if state is InvoiceState.AUTHORISED:
        if holds(stage1) and holds(stage2) and calls_ok:
            return invoice
        rejected = to(InvoiceState.REJECTED, invoice)
        events.add("invoice.rejected", actor_user_id=actor_user_id, object_type="invoice", object_id=invoice.public_id,
                   details={"cause": cause, "from_state": state.value})
        return rejected
    if state is InvoiceState.STAGE1_APPROVED:
        if holds(stage1) and calls_ok:
            return invoice
        if stage1 is not None:
            invalidate_approvals(conn, events, invoice, [stage1.approval_id], cause=cause, actor_user_id=actor_user_id,
                                 at=context.clock.now())
        if required == 0 and not invoice.hold_required:
            return to(InvoiceState.READY, invoice)
        held = to(InvoiceState.HELD, invoice, hold=True)
        return to(InvoiceState.VERIFIED, held) if calls_ok and required > 0 else held
    if state is InvoiceState.VERIFIED:
        return invoice if calls_ok else to(InvoiceState.HELD, invoice, hold=True)
    if state is InvoiceState.READY:
        return invoice if calls_ok else to(InvoiceState.HELD, invoice, hold=True)
    return to(InvoiceState.HELD, invoice, hold=True)  # HELD: refresh


def pull_back_payee_invoices(conn: psycopg.Connection[Any], context: WorkflowContext, events: AuditEvents,
                             invoices: Iterable[InvoiceRow], *, actor_user_id: int | None,
                             cause: str) -> tuple[int, int]:
    """N5: all the evidence of the given (locked) invoices refers to a payee that has just been rejected - invalidate it
    and pull each invoice back: AUTHORISED -> REJECTED, every other open state -> HELD (a call-back to a rejected payee
    is refused, so the invoice stays blocked until its bank details are corrected or it is rejected). Returns
    (invoices held, invoices rejected)."""
    held = rejected = 0
    at = context.clock.now()
    for invoice in invoices:
        if invoice.state in _UNTOUCHED:
            continue
        invalidate_callbacks(conn, events, invoice, None, cause=cause, actor_user_id=actor_user_id, at=at)
        invalidate_approvals(conn, events, invoice, None, cause=cause, actor_user_id=actor_user_id, at=at)
        current = lock_invoice_by_id(conn, invoice.invoice_id)
        if current.state is InvoiceState.AUTHORISED:
            transition(conn, events, current, InvoiceState.REJECTED, actor_user_id=actor_user_id, cause=cause)
            events.add("invoice.rejected", actor_user_id=actor_user_id, object_type="invoice",
                       object_id=current.public_id, details={"cause": cause, "from_state": "AUTHORISED"})
            rejected += 1
        else:
            transition(conn, events, current, InvoiceState.HELD, actor_user_id=actor_user_id, cause=cause,
                       hold_required=True)
            held += 1
    return held, rejected
