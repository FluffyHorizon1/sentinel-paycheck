"""The reasons the stage-2 checker must acknowledge, re-derived when they sign (DB-10; security review round 3, R3-1).

An assessment records at analysis which of its reasons need an explicit acknowledgement
(:func:`paycheck.policy.assessment.required_acknowledgements`). One of them depends on what happens *after* the
analysis: ``CALLBACK_NUMBER_RECENTLY_CHANGED`` - a payee change (P-1/P-2) for a supplier whose call-back numbers
changed within ``callback_number_change_window_days`` before the upload, the e-mail compromise sequence "call our
new number" followed by new bank details. A number proposed, verified or retired between the upload and the sign-off
is the same sequence in another order, so :func:`stage2_acknowledgements` re-derives it up to the moment of the
sign-off: stage 2 refuses to sign without it, the views list it, and export re-checks it as of the stage-2 signature
(``acknowledgement_missing``). The acknowledged codes are inside the signed approval statement, as before.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import psycopg

from paycheck.contracts import ReasonCode
from paycheck.ledger import repository as repo
from paycheck.policy.assessment import required_acknowledgements
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow
from paycheck.policy.records import payee_changing


def number_change_hold(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow, *,
                       until: datetime) -> bool:
    """A payee-changing invoice whose supplier's call-back numbers changed from ``window`` days before the upload up
    to ``until`` (R3-1)."""
    days = context.settings.callback_number_change_window_days
    if days <= 0 or invoice.supplier_id is None or invoice.payee_mandate_id is None:
        return False
    if not repo.callback_numbers_changed(conn, invoice.supplier_id, since=invoice.submitted_at - timedelta(days=days),
                                         until=until):
        return False
    return payee_changing(conn, context.keyring, invoice_id=invoice.invoice_id, mandate_id=invoice.payee_mandate_id,
                          assessment_id=invoice.current_assessment_id)


def stage2_acknowledgements(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow, *,
                            until: datetime | None = None) -> list[ReasonCode]:
    """What a stage-2 approval of ``invoice`` signed at ``until`` (default: now) must acknowledge."""
    codes = set(required_acknowledgements(conn, invoice.current_assessment_id))
    if number_change_hold(conn, context, invoice, until=until or context.clock.now()):
        codes.add(ReasonCode.CALLBACK_NUMBER_RECENTLY_CHANGED)
    return sorted(codes, key=lambda code: code.value)
