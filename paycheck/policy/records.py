"""Approval and call-back records (read side), the call-back requirement and the user references shown next to them.

Call-back requirement (security review F4; policies P-1/P-2; threats T03, T41): an invoice whose payment would change
who is paid - its payee is a PROPOSED mandate (P-1) or an ACTIVE mandate that has never been paid (P-2,
``UNPROVEN_MANDATE``) - needs **two** CONFIRMED call-backs by two different users, neither of them the uploader; any
other held invoice needs one, not by the uploader. :func:`callbacks_required` and :func:`confirming_users` are the
Python side; ``invoice_callback_guard`` / ``callback_sod_guard`` / ``approval_sod_guard`` (migration 0007) re-derive
the same rule from the same facts in SQL.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg

from paycheck.api.schemas import UserRef
from paycheck.db.repositories import fetch_all, fetch_one

CHECK_CODES: tuple[str, ...] = (
    "USED_NUMBER_ON_FILE",
    "IGNORED_INVOICE_CONTACT_DETAILS",
    "CONFIRMED_SORT_CODE",
    "CONFIRMED_ACCOUNT_NUMBER",
    "CONFIRMED_ACCOUNT_NAME",
    "CONFIRMED_AMOUNT",
)
CHECKLIST_KEYS: dict[str, str] = {code: code.lower() for code in CHECK_CODES}  # API checklist field per DB code


@dataclass(frozen=True)
class ApprovalRow:
    approval_id: int
    public_id: str
    invoice_id: int
    stage: int
    decision: str
    approver_id: int
    signing_key_id: int
    assessment_id: int
    statement: bytes
    statement_sha256: bytes
    signature: bytes
    signed_at: datetime
    invalidated_at: datetime | None
    acknowledged: tuple[str, ...]

    @property
    def live(self) -> bool:
        return self.invalidated_at is None


@dataclass(frozen=True)
class CallbackRow:
    callback_id: int
    public_id: str
    invoice_id: int
    mandate_id: int
    contact_id: int
    amount_pence: int
    performed_by: int
    performed_at: datetime
    outcome: str
    invalidated_at: datetime | None
    checks: dict[str, bool]
    contact_valid: bool = True  # a current verified call-back number of the invoice's supplier
    contact_was_valid: bool = True  # ... and it was one (not yet retired) when the call was made

    @property
    def live(self) -> bool:
        return self.invalidated_at is None

    @property
    def fully_checked(self) -> bool:
        return all(self.checks.get(code, False) for code in CHECK_CODES)


def approvals_for(conn: psycopg.Connection[Any], invoice_id: int, *, for_update: bool = False) -> list[ApprovalRow]:
    query = (
        "SELECT a.approval_id, a.public_id::text AS public_id, a.invoice_id, a.stage, a.decision, a.approver_id, "
        "a.signing_key_id, a.assessment_id, a.statement, a.statement_sha256, a.signature, a.signed_at, a.invalidated_at "
        "FROM approval a WHERE a.invoice_id = %s ORDER BY a.signed_at, a.approval_id FOR UPDATE"
        if for_update else
        "SELECT a.approval_id, a.public_id::text AS public_id, a.invoice_id, a.stage, a.decision, a.approver_id, "
        "a.signing_key_id, a.assessment_id, a.statement, a.statement_sha256, a.signature, a.signed_at, a.invalidated_at "
        "FROM approval a WHERE a.invoice_id = %s ORDER BY a.signed_at, a.approval_id"
    )
    rows = fetch_all(conn, query, (invoice_id,))
    acks: dict[int, list[str]] = {}
    if rows:
        for ack in fetch_all(conn, "SELECT approval_id, reason_code FROM approval_acknowledgement WHERE approval_id = ANY(%s) "
                                   "ORDER BY reason_code", ([int(r["approval_id"]) for r in rows],)):
            acks.setdefault(int(ack["approval_id"]), []).append(str(ack["reason_code"]))
    return [
        ApprovalRow(
            approval_id=int(r["approval_id"]),
            public_id=str(r["public_id"]),
            invoice_id=int(r["invoice_id"]),
            stage=int(r["stage"]),
            decision=r["decision"],
            approver_id=int(r["approver_id"]),
            signing_key_id=int(r["signing_key_id"]),
            assessment_id=int(r["assessment_id"]),
            statement=bytes(r["statement"]),
            statement_sha256=bytes(r["statement_sha256"]),
            signature=bytes(r["signature"]),
            signed_at=r["signed_at"],
            invalidated_at=r["invalidated_at"],
            acknowledged=tuple(acks.get(int(r["approval_id"]), [])),
        )
        for r in rows
    ]


def live_approval(approvals: Iterable[ApprovalRow], stage: int) -> ApprovalRow | None:
    for approval in approvals:
        if approval.stage == stage and approval.live and approval.decision == "APPROVE":
            return approval
    return None


def callbacks_for(conn: psycopg.Connection[Any], invoice_id: int) -> list[CallbackRow]:
    rows = fetch_all(
        conn,
        "SELECT cv.callback_id, cv.public_id::text AS public_id, cv.invoice_id, cv.mandate_id, cv.contact_id, "
        "cv.amount_pence, cv.performed_by, cv.performed_at, cv.outcome, cv.invalidated_at, "
        "(sc.supplier_id = i.supplier_id AND sc.is_callback_number AND sc.retired_at IS NULL) AS contact_valid, "
        "(sc.supplier_id = i.supplier_id AND sc.is_callback_number "
        " AND (sc.retired_at IS NULL OR sc.retired_at > cv.performed_at)) AS contact_was_valid "
        "FROM callback_verification cv JOIN invoice i ON i.invoice_id = cv.invoice_id "
        "JOIN supplier_contact sc ON sc.contact_id = cv.contact_id "
        "WHERE cv.invoice_id = %s ORDER BY cv.performed_at, cv.callback_id",
        (invoice_id,),
    )
    checks: dict[int, dict[str, bool]] = {}
    if rows:
        for check in fetch_all(conn, "SELECT callback_id, check_code, passed FROM callback_check WHERE callback_id = ANY(%s)",
                               ([int(r["callback_id"]) for r in rows],)):
            checks.setdefault(int(check["callback_id"]), {})[str(check["check_code"])] = bool(check["passed"])
    return [
        CallbackRow(
            callback_id=int(r["callback_id"]),
            public_id=str(r["public_id"]),
            invoice_id=int(r["invoice_id"]),
            mandate_id=int(r["mandate_id"]),
            contact_id=int(r["contact_id"]),
            amount_pence=int(r["amount_pence"]),
            performed_by=int(r["performed_by"]),
            performed_at=r["performed_at"],
            outcome=r["outcome"],
            invalidated_at=r["invalidated_at"],
            checks=checks.get(int(r["callback_id"]), {}),
            contact_valid=bool(r["contact_valid"]),
            contact_was_valid=bool(r["contact_was_valid"]),
        )
        for r in rows
    ]


def confirmed_callback(callbacks: Iterable[CallbackRow], *, mandate_id: int | None,
                       amount_pence: int | None) -> CallbackRow | None:
    """Python mirror of ``confirmed_callback_by``: live, CONFIRMED, all six checks, same mandate and amount."""
    found = None
    for callback in callbacks:
        if (callback.live and callback.outcome == "CONFIRMED" and callback.fully_checked and callback.contact_valid
                and callback.mandate_id == mandate_id and callback.amount_pence == amount_pence):
            found = callback
    return found


def confirming_users(callbacks: Iterable[CallbackRow], *, mandate_id: int | None, amount_pence: int | None,
                     uploader: int | None, as_made: bool = False) -> set[int]:
    """Distinct users whose live, fully checked CONFIRMED call-back verifies this payee and amount - the uploader's
    never counts (mirror of ``confirmed_callback_users`` minus the uploader, migration 0007).

    By default the number called must still be a current call-back number, exactly as the transition guard checks.
    ``as_made=True`` is for re-verifying an invoice that was already authorised (export, activation evidence): the
    number must have been the supplier's call-back number when the call was made - a number retired since does not
    undo a confirmation the controls relied on (it would otherwise strand the payment behind a false tampering
    alarm)."""
    return {c.performed_by for c in callbacks
            if c.live and c.outcome == "CONFIRMED" and c.fully_checked
            and (c.contact_was_valid if as_made else c.contact_valid)
            and c.mandate_id == mandate_id and c.amount_pence == amount_pence and c.performed_by != uploader}


def payee_changing(conn: psycopg.Connection[Any], *, invoice_id: int, mandate_id: int | None,
                   assessment_id: int | None) -> bool:
    """P-1/P-2: the payee is a PROPOSED mandate, an ACTIVE mandate never paid before (another BATCHED invoice or batch
    item; historical imports count as paid), or the assessment recorded ``UNPROVEN_MANDATE`` at analysis."""
    if mandate_id is None:
        return False
    row = fetch_one(
        conn,
        "SELECT EXISTS (SELECT 1 FROM bank_mandate m WHERE m.mandate_id = %(m)s AND m.status = 'PROPOSED') "
        "OR (NOT EXISTS (SELECT 1 FROM invoice i WHERE i.payee_mandate_id = %(m)s AND i.state = 'BATCHED' "
        "                AND i.invoice_id <> %(i)s) "
        "    AND NOT EXISTS (SELECT 1 FROM payment_batch_item b WHERE b.mandate_id = %(m)s AND b.invoice_id <> %(i)s)) "
        "OR EXISTS (SELECT 1 FROM assessment_reason r WHERE r.assessment_id = %(a)s AND r.reason_code = 'UNPROVEN_MANDATE') "
        "AS changing",
        {"m": mandate_id, "i": invoice_id, "a": assessment_id},
    )
    return bool(row and row["changing"])


def callbacks_required(conn: psycopg.Connection[Any], *, invoice_id: int, mandate_id: int | None,
                       assessment_id: int | None, hold_required: bool) -> int:
    """2 for a payee-changing invoice, 1 for any other held invoice, else 0 (see the module docstring)."""
    if payee_changing(conn, invoice_id=invoice_id, mandate_id=mandate_id, assessment_id=assessment_id):
        return 2
    return 1 if hold_required else 0


# Fields that decide whom the invoice pays or how much (supplier identity, bank details, amount, currency): their
# corrector may not give stage 2 (finding F5; ``approval_sod_guard`` lists the same names).
TERM_FIELDS: tuple[str, ...] = ("sort_code", "account_number", "iban", "account_name", "total_amount", "currency",
                                "supplier_name", "vat_number", "company_number")


def term_correctors(conn: psycopg.Connection[Any], invoice_id: int) -> frozenset[int]:
    """Users who corrected a payment-term field of the invoice (:data:`TERM_FIELDS`)."""
    rows = fetch_all(conn, "SELECT DISTINCT corrected_by FROM field_correction WHERE invoice_id = %s "
                           "AND field_name = ANY(%s)", (invoice_id, list(TERM_FIELDS)))
    return frozenset(int(r["corrected_by"]) for r in rows)


def user_refs(conn: psycopg.Connection[Any], user_ids: Iterable[int | None]) -> dict[int, UserRef]:
    ids = sorted({uid for uid in user_ids if uid is not None})
    if not ids:
        return {}
    rows = fetch_all(conn, "SELECT user_id, public_id::text AS public_id, display_name FROM app_user WHERE user_id = ANY(%s)",
                     (ids,))
    return {int(r["user_id"]): UserRef(id=str(r["public_id"]), display_name=str(r["display_name"])) for r in rows}


def user_has_role(conn: psycopg.Connection[Any], user_id: int, role: str) -> bool:
    rows = fetch_all(
        conn,
        "SELECT 1 FROM user_role ur JOIN app_user u ON u.user_id = ur.user_id "
        "WHERE ur.user_id = %s AND ur.role_code = %s AND u.is_active",
        (user_id, role),
    )
    return bool(rows)
