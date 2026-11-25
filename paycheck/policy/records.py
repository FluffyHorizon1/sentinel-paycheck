"""Approval and call-back records (read side) and the user references shown next to them."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg

from paycheck.api.schemas import UserRef
from paycheck.db.repositories import fetch_all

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
        "cv.amount_pence, cv.performed_by, cv.performed_at, cv.outcome, cv.invalidated_at "
        "FROM callback_verification cv WHERE cv.invoice_id = %s ORDER BY cv.performed_at, cv.callback_id",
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
        )
        for r in rows
    ]


def confirmed_callback(callbacks: Iterable[CallbackRow], *, mandate_id: int | None,
                       amount_pence: int | None) -> CallbackRow | None:
    """Python mirror of ``confirmed_callback_by``: live, CONFIRMED, all six checks, same mandate and amount."""
    found = None
    for callback in callbacks:
        if (callback.live and callback.outcome == "CONFIRMED" and callback.fully_checked
                and callback.mandate_id == mandate_id and callback.amount_pence == amount_pence):
            found = callback
    return found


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
