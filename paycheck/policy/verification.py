"""Re-verification of signed approvals against the *current* database state (threat T10/C20, T16, T17).

Two independent checks per approval:

1. **Signature** - Ed25519 over ``b"PAYCHECK-APPROVAL-V1\\x00" + statement``, accepted only if the key belongs to the
   approver and was valid when they signed, as certified by the key ring
   (:func:`paycheck.policy.signatures.user_signature_valid`; finding F2 - a key row planted for an approver with the
   application's credentials no longer verifies);
2. **Statement rebuild** - the expected statement is rebuilt from the current invoice, supplier, payee mandate,
   assessment, acknowledgement and approval rows (only the random nonce is taken from the stored bytes) and
   compared byte for byte (constant time). A superuser who edits the amount, payee, supplier or acknowledgements
   after sign-off - even with every trigger disabled - produces a mismatch, because they cannot re-sign without
   the approver's password-wrapped private key (C15).

:func:`payment_problems` adds the dual-control and call-back conditions of DB-2/DB-3/DB-10 (two independent
call-backs for a payee-changing invoice, checker neither a confirmer nor a corrector of the terms - F4/F5) and the
payee mandate's signed activation (F1) in Python, so the payment export refuses a batch even if those triggers had
been bypassed when the invoice was authorised.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import psycopg

from paycheck.auth.signing import APPROVAL_DOMAIN
from paycheck.db.repositories import fetch_one
from paycheck.ledger import repository as repo
from paycheck.policy.activation import activation_problems
from paycheck.policy.assessment import required_acknowledgements
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow
from paycheck.policy.records import (
    ApprovalRow,
    CallbackRow,
    callbacks_required,
    confirming_users,
    live_approval,
    term_correctors,
    user_has_role,
)
from paycheck.policy.signatures import user_signature_valid
from paycheck.policy.statement import StatementTerms, build_statement, stored_nonce


def statement_terms(conn: psycopg.Connection[Any], invoice: InvoiceRow, *, stage: int, decision: str,
                    assessment_id: int, acknowledged: tuple[str, ...], approver_id: int, signed_at: Any,
                    nonce: str) -> StatementTerms:
    """Terms of an approval statement from the database (used both when signing and when re-verifying)."""
    row = fetch_one(
        conn,
        "SELECT s.public_id::text AS supplier, m.public_id::text AS mandate, encode(m.account_bidx, 'hex') AS mac, "
        "ra.score AS score, u.public_id::text AS approver "
        "FROM invoice i LEFT JOIN supplier s ON s.supplier_id = i.supplier_id "
        "LEFT JOIN bank_mandate m ON m.mandate_id = i.payee_mandate_id "
        "LEFT JOIN risk_assessment ra ON ra.assessment_id = %(a)s "
        "JOIN app_user u ON u.user_id = %(u)s WHERE i.invoice_id = %(i)s",
        {"a": assessment_id, "u": approver_id, "i": invoice.invoice_id},
    )
    if row is None:
        raise ValueError("invoice or approver not found while building a statement")
    return StatementTerms(
        invoice_public_id=invoice.public_id,
        stage=stage,
        decision=decision,
        supplier_public_id=row["supplier"],
        amount_pence=invoice.amount_pence,
        currency=invoice.currency,
        payee_mandate_public_id=row["mandate"],
        payee_account_mac=row["mac"],
        assessment_id=assessment_id,
        risk_score=row["score"],
        acknowledged=tuple(sorted(set(acknowledged))),
        approver_public_id=str(row["approver"]),
        signed_at=signed_at,
        nonce=nonce,
    )


def signature_valid(conn: psycopg.Connection[Any], context: WorkflowContext, approval: ApprovalRow) -> bool:
    if not hmac.compare_digest(hashlib.sha256(approval.statement).digest(), approval.statement_sha256):
        return False
    return user_signature_valid(conn, context, user_id=approval.approver_id, signing_key_id=approval.signing_key_id,
                                statement=approval.statement, signature=approval.signature, signed_at=approval.signed_at,
                                domain=APPROVAL_DOMAIN)


def statement_matches(conn: psycopg.Connection[Any], invoice: InvoiceRow, approval: ApprovalRow) -> bool:
    """Rebuild the statement from the current rows and byte-compare it with the stored one."""
    nonce = stored_nonce(approval.statement)
    if nonce is None:
        return False
    try:
        expected = build_statement(statement_terms(
            conn, invoice, stage=approval.stage, decision=approval.decision, assessment_id=approval.assessment_id,
            acknowledged=approval.acknowledged, approver_id=approval.approver_id, signed_at=approval.signed_at,
            nonce=nonce))
    except ValueError:
        return False
    return hmac.compare_digest(expected, approval.statement)


def approval_valid(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow,
                   approval: ApprovalRow) -> bool:
    """What ``ApprovalView.signature_valid`` shows: the signature verifies and, for a live approval, the statement
    still describes the invoice's current terms (an invalidated approval is checked for its signature only)."""
    if not signature_valid(conn, context, approval):
        return False
    return statement_matches(conn, invoice, approval) if approval.live else True


def payment_problems(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow,
                     approvals: list[ApprovalRow], callbacks: list[CallbackRow]) -> list[str]:
    """Everything that must hold before an AUTHORISED invoice may be paid; empty list = OK.

    Problem codes (PII-free, for the ``security.signature_invalid`` audit event): ``missing_stage1``,
    ``missing_stage2``, ``signature_invalid``, ``statement_mismatch``, ``stale_assessment``, ``same_approver``,
    ``uploader_is_checker``, ``checker_role``, ``callback_missing``, ``verifier_is_checker``,
    ``corrector_is_checker``, ``acknowledgement_missing``, ``terms_incomplete`` and the ``activation_*`` codes of
    :func:`paycheck.policy.activation.activation_problems` for an ACTIVE payee mandate.
    """
    problems: list[str] = []
    stage1, stage2 = live_approval(approvals, 1), live_approval(approvals, 2)
    if stage1 is None:
        problems.append("missing_stage1")
    if stage2 is None:
        problems.append("missing_stage2")
    if invoice.amount_pence is None or invoice.payee_mandate_id is None or invoice.supplier_id is None:
        problems.append("terms_incomplete")
    for approval in (a for a in (stage1, stage2) if a is not None):
        if not signature_valid(conn, context, approval):
            problems.append("signature_invalid")
        if not statement_matches(conn, invoice, approval):
            problems.append("statement_mismatch")
        if approval.assessment_id != invoice.current_assessment_id:
            problems.append("stale_assessment")
    if stage1 is not None and stage2 is not None:
        if stage1.approver_id == stage2.approver_id:
            problems.append("same_approver")
        if stage2.approver_id == invoice.uploaded_by:
            problems.append("uploader_is_checker")
        if not user_has_role(conn, stage2.approver_id, "FINANCE_APPROVER"):
            problems.append("checker_role")
        if stage2.approver_id in term_correctors(conn, invoice.invoice_id):
            problems.append("corrector_is_checker")
        required = {code.value for code in required_acknowledgements(conn, stage2.assessment_id)}
        if not required <= set(stage2.acknowledged):
            problems.append("acknowledgement_missing")
    needed = callbacks_required(conn, invoice_id=invoice.invoice_id, mandate_id=invoice.payee_mandate_id,
                                assessment_id=invoice.current_assessment_id, hold_required=invoice.hold_required)
    confirmers = confirming_users(callbacks, mandate_id=invoice.payee_mandate_id, amount_pence=invoice.amount_pence,
                                  uploader=invoice.uploaded_by, as_made=True)
    if len(confirmers) < needed:
        problems.append("callback_missing")
    if stage2 is not None and any(c.live and c.outcome == "CONFIRMED" and c.performed_by == stage2.approver_id
                                  for c in callbacks):
        problems.append("verifier_is_checker")
    if invoice.payee_mandate_id is not None:
        mandate = repo.get_mandate(conn, invoice.payee_mandate_id)
        if mandate is not None and mandate.status == "ACTIVE":  # a superseded payee is "not payable", not tampering
            problems += activation_problems(conn, context, mandate)
    return sorted(set(problems))
