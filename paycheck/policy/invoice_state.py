"""Invoice rows, row locking and state transitions - the concurrency backbone of every workflow service.

Every state-changing service follows the same pattern (threat T16, control C29):

1. ``lock_invoice`` - ``SELECT ... FOR UPDATE`` on the invoice row inside the business transaction, so concurrent
   approvals, call-backs, corrections and exports of the same invoice serialise;
2. ``expect_version`` - the client's ``state_version`` must equal the locked row's (optimistic concurrency token
   from ``InvoiceDetail``); a stale value is ``409 STATE_CONFLICT``, never a silent overwrite;
3. ``transition`` - checks the move against :data:`paycheck.contracts.INVOICE_TRANSITIONS` in Python (precise
   error) and applies it with ``state_version = state_version + 1`` guarded by ``WHERE state_version = <locked>``;
   the ``invoice_guard`` trigger re-checks the transition table and the +1 rule independently (DB-1).

Historical imports (``source = HISTORICAL_IMPORT``) are ledger baseline, not workflow objects: they are invisible
here (``404``), which also keeps them out of every API response (T23/C34).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any

import psycopg
from psycopg import sql

from paycheck.contracts import INVOICE_TRANSITIONS, InvoiceState
from paycheck.db.repositories import execute, fetch_all, fetch_one
from paycheck.errors import NotFound, StateConflict
from paycheck.policy.audit_events import AuditEvents

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
REJECTABLE_STATES = frozenset(
    {InvoiceState.ANALYSIS_FAILED, InvoiceState.READY, InvoiceState.HELD, InvoiceState.VERIFIED,
     InvoiceState.STAGE1_APPROVED, InvoiceState.AUTHORISED}
)


@dataclass(frozen=True)
class InvoiceRow:
    invoice_id: int
    public_id: str
    source: str
    supplier_id: int | None
    file_id: int | None
    message_id: int | None
    invoice_number: str | None
    invoice_date: date | None
    due_date: date | None
    currency: str
    amount_pence: int | None
    payee_mandate_id: int | None
    bank_details_changed: bool
    document_producer: str | None
    state: InvoiceState
    state_version: int
    hold_required: bool
    risk_score: int | None
    risk_band: str | None
    current_assessment_id: int | None
    uploaded_by: int | None
    submitted_at: datetime
    created_at: datetime


_COLUMNS = sql.SQL(
    "i.invoice_id, i.public_id::text AS public_id, i.source, i.supplier_id, i.file_id, i.message_id, i.invoice_number, "
    "i.invoice_date, i.due_date, i.currency, i.amount_pence, i.payee_mandate_id, i.bank_details_changed, "
    "i.document_producer, i.state, i.state_version, i.hold_required, i.risk_score, i.risk_band, "
    "i.current_assessment_id, i.uploaded_by, i.submitted_at, i.created_at"
)
_BY_PUBLIC_ID = sql.SQL("SELECT {c} FROM invoice i WHERE i.public_id = %s::uuid AND i.source = 'UPLOAD'").format(c=_COLUMNS)
_BY_PUBLIC_ID_LOCK = sql.SQL(
    "SELECT {c} FROM invoice i WHERE i.public_id = %s::uuid AND i.source = 'UPLOAD' FOR UPDATE"
).format(c=_COLUMNS)
_BY_ID = sql.SQL("SELECT {c} FROM invoice i WHERE i.invoice_id = %s").format(c=_COLUMNS)
_BY_ID_LOCK = sql.SQL("SELECT {c} FROM invoice i WHERE i.invoice_id = %s FOR UPDATE").format(c=_COLUMNS)
_PAYING_LOCK = sql.SQL(
    "SELECT {c} FROM invoice i WHERE i.payee_mandate_id = %s AND i.source = 'UPLOAD' "
    "AND i.state NOT IN ('BATCHED', 'REJECTED') ORDER BY i.invoice_id FOR UPDATE"
).format(c=_COLUMNS)
_BY_IDS_LOCK = sql.SQL(
    "SELECT {c} FROM invoice i WHERE i.invoice_id = ANY(%s) AND i.source = 'UPLOAD' "
    "AND i.state NOT IN ('BATCHED', 'REJECTED') ORDER BY i.invoice_id FOR UPDATE"
).format(c=_COLUMNS)


def invoice_from_row(row: dict[str, Any]) -> InvoiceRow:
    return InvoiceRow(
        invoice_id=int(row["invoice_id"]),
        public_id=str(row["public_id"]),
        source=row["source"],
        supplier_id=row["supplier_id"],
        file_id=row["file_id"],
        message_id=row["message_id"],
        invoice_number=row["invoice_number"],
        invoice_date=row["invoice_date"],
        due_date=row["due_date"],
        currency=str(row["currency"]).strip(),
        amount_pence=row["amount_pence"],
        payee_mandate_id=row["payee_mandate_id"],
        bank_details_changed=bool(row["bank_details_changed"]),
        document_producer=row["document_producer"],
        state=InvoiceState(row["state"]),
        state_version=int(row["state_version"]),
        hold_required=bool(row["hold_required"]),
        risk_score=row["risk_score"],
        risk_band=row["risk_band"],
        current_assessment_id=row["current_assessment_id"],
        uploaded_by=row["uploaded_by"],
        submitted_at=row["submitted_at"],
        created_at=row["created_at"],
    )


def valid_public_id(public_id: str) -> bool:
    return isinstance(public_id, str) and UUID_RE.fullmatch(public_id) is not None


def get_invoice(conn: psycopg.Connection[Any], public_id: str) -> InvoiceRow:
    """An uploaded invoice by public id; malformed and unknown ids are both :class:`NotFound` (no oracle)."""
    if not valid_public_id(public_id):
        raise NotFound()
    row = fetch_one(conn, _BY_PUBLIC_ID, (public_id,))
    if row is None:
        raise NotFound()
    return invoice_from_row(row)


def lock_invoice(conn: psycopg.Connection[Any], public_id: str) -> InvoiceRow:
    if not valid_public_id(public_id):
        raise NotFound()
    row = fetch_one(conn, _BY_PUBLIC_ID_LOCK, (public_id,))
    if row is None:
        raise NotFound()
    return invoice_from_row(row)


def lock_invoice_by_id(conn: psycopg.Connection[Any], invoice_id: int) -> InvoiceRow:
    row = fetch_one(conn, _BY_ID_LOCK, (invoice_id,))
    if row is None:
        raise NotFound()
    return invoice_from_row(row)


def lock_invoices_paying(conn: psycopg.Connection[Any], mandate_id: int) -> list[InvoiceRow]:
    """Every uploaded, not yet paid (or rejected) invoice paying ``mandate_id``, locked in ``invoice_id`` order."""
    return [invoice_from_row(r) for r in fetch_all(conn, _PAYING_LOCK, (mandate_id,))]


def lock_open_invoices(conn: psycopg.Connection[Any], invoice_ids: list[int]) -> list[InvoiceRow]:
    """The not yet paid (or rejected) uploaded invoices among ``invoice_ids``, locked in ``invoice_id`` order."""
    return [invoice_from_row(r) for r in fetch_all(conn, _BY_IDS_LOCK, (sorted(set(invoice_ids)),))] if invoice_ids else []


def get_invoice_by_id(conn: psycopg.Connection[Any], invoice_id: int) -> InvoiceRow:
    row = fetch_one(conn, _BY_ID, (invoice_id,))
    if row is None:
        raise NotFound()
    return invoice_from_row(row)


def expect_version(invoice: InvoiceRow, state_version: int) -> None:
    if invoice.state_version != state_version:
        raise StateConflict(detail=f"stale state_version {state_version} (current {invoice.state_version})")


def expect_state(invoice: InvoiceRow, *allowed: InvoiceState, message: str | None = None) -> None:
    if invoice.state not in allowed:
        raise StateConflict(message, detail=f"state {invoice.state.value} not in {sorted(s.value for s in allowed)}")


def check_transition(source: InvoiceState, target: InvoiceState) -> None:
    if (source, target) not in INVOICE_TRANSITIONS:
        raise StateConflict(detail=f"illegal transition {source.value} -> {target.value}")


def transition(
    conn: psycopg.Connection[Any],
    events: AuditEvents,
    invoice: InvoiceRow,
    target: InvoiceState,
    *,
    actor_user_id: int | None,
    cause: str,
    hold_required: bool | None = None,
    occurred_at: datetime | None = None,
) -> InvoiceRow:
    """Move a *locked* invoice to ``target`` (``hold_required`` may change only together with a transition, DB-1).

    The ``invoice.state.changed`` event is queued on ``events``; the caller flushes it last in the transaction.
    """
    check_transition(invoice.state, target)
    hold = invoice.hold_required if hold_required is None else hold_required
    changed = execute(
        conn,
        "UPDATE invoice SET state = %s, state_version = state_version + 1, hold_required = %s "
        "WHERE invoice_id = %s AND state_version = %s",
        (target.value, hold, invoice.invoice_id, invoice.state_version),
    )
    if changed != 1:
        raise StateConflict(detail="invoice changed concurrently")
    events.add(
        "invoice.state.changed",
        actor_user_id=actor_user_id,
        object_type="invoice",
        object_id=invoice.public_id,
        details={"from_state": invoice.state.value, "to_state": target.value,
                 "state_version": invoice.state_version + 1, "cause": cause, "hold_required": hold},
        occurred_at=occurred_at,
    )
    return lock_invoice_by_id(conn, invoice.invoice_id)
