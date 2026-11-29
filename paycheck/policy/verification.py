"""Re-verification of signed approvals against the *current* database state (threat T10/C20, T16, T17).

Three independent checks per approval:

1. **Signature** - Ed25519 over ``b"PAYCHECK-APPROVAL-V1\\x00" + statement``, accepted only if the key belongs to the
   approver and was valid when they signed, as certified by the key ring
   (:func:`paycheck.policy.signatures.user_signature_valid`; finding F2 - a key row planted for an approver with the
   application's credentials no longer verifies);
2. **Statement rebuild** - the expected statement is rebuilt from the current invoice, supplier, payee mandate,
   assessment, acknowledgement, approval and call-back rows (only the random nonce is taken from the stored bytes)
   and compared byte for byte (constant time). A superuser who edits the amount, payee, supplier or acknowledgements
   after sign-off - even with every trigger disabled - produces a mismatch, because they cannot re-sign without
   the approver's password-wrapped private key (C15). The rebuilt ``callbacks`` list (statement version 2) is the set
   of authentic call-backs that count now, numbers on file judged as of the approval's ``signed_at``
   (:func:`paycheck.policy.records.relied_on_callbacks`): a call-back added, invalidated or altered after the
   sign-off changes it;
3. **Committed call-backs** (:func:`committed_callback_problems`, export) - every call-back the statement commits to
   exists, is live, is its performer's authentic attestation (signature and rebuilt call-back statement) and still
   matches the invoice's payee mandate, amount and currency; and the committed set **on its own** has enough
   distinct eligible confirmers for the invoice's requirement (security review round 2, N1).

Revoked signing keys (round 2, C): until the invoice is BATCHED, an approval or call-back whose signer's key has been
revoked since does not count - the views show it ``signature_valid: false``, stage 2 refuses a stage 1 signed with
such a key, export refuses the batch (``signature_key_revoked`` / ``callback_key_revoked``). Rebuilding which
call-backs an approval relied on when it was signed judges the keys as of its ``signed_at``, so the statement itself
still matches and the precise problem is reported.

Evidence for the state (round 2, E): :func:`callback_evidence_problems` and :func:`stage1_problems` say why the
authentic, counting evidence does not support a VERIFIED or STAGE1_APPROVED invoice; stage 1 and stage 2 refuse such
an invoice and append a critical ``security.signature_invalid`` (``stage: approval``) once per attempt.

:func:`payment_problems` adds the dual-control and call-back conditions of DB-2/DB-3/DB-10 (two independent
call-backs for a payee-changing invoice, checker neither a confirmer nor a corrector of the terms - F4/F5) and the
payee mandate's signed activation (F1) in Python, so the payment export refuses a batch even if those triggers had
been bypassed - or, for call-backs, could never tell (the database cannot verify a signature) - when the invoice
was authorised. These checks are the authoritative ones; the SQL guards are the second layer.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence
from datetime import datetime
from typing import Any

import psycopg

from paycheck.auth.signing import APPROVAL_DOMAIN
from paycheck.contracts import InvoiceState
from paycheck.db.repositories import fetch_one
from paycheck.ledger import repository as repo
from paycheck.policy.acknowledgements import stage2_acknowledgements
from paycheck.policy.activation import activation_problems
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow
from paycheck.policy.records import (
    ApprovalRow,
    CallbackRow,
    callbacks_required,
    confirming_users,
    counts_towards,
    live_approval,
    relied_on_callbacks,
    term_correctors,
    user_has_role,
)
from paycheck.policy.signatures import user_signature_valid
from paycheck.policy.statement import StatementTerms, build_statement, committed_callbacks, stored_nonce


def statement_terms(conn: psycopg.Connection[Any], invoice: InvoiceRow, *, stage: int, decision: str,
                    assessment_id: int, acknowledged: tuple[str, ...], callbacks: Sequence[str], approver_id: int,
                    signed_at: datetime, nonce: str) -> StatementTerms:
    """Terms of an approval statement from the database (used both when signing and when re-verifying).
    ``callbacks`` are the digests of the call-backs relied on (:func:`paycheck.policy.records.relied_on_callbacks`)."""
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
        callbacks=tuple(sorted(set(callbacks))),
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


def statement_matches(conn: psycopg.Connection[Any], invoice: InvoiceRow, approval: ApprovalRow,
                      callbacks: Sequence[CallbackRow]) -> bool:
    """Rebuild the statement from the current rows - ``callbacks`` as loaded by
    :func:`paycheck.policy.records.callbacks_for` (re-verified) - and byte-compare it with the stored one."""
    nonce = stored_nonce(approval.statement)
    if nonce is None:
        return False
    relied = relied_on_callbacks(callbacks, invoice, valid_at=approval.signed_at)
    try:
        expected = build_statement(statement_terms(
            conn, invoice, stage=approval.stage, decision=approval.decision, assessment_id=approval.assessment_id,
            acknowledged=approval.acknowledged, callbacks=relied, approver_id=approval.approver_id,
            signed_at=approval.signed_at, nonce=nonce))
    except ValueError:
        return False
    return hmac.compare_digest(expected, approval.statement)


def approval_valid(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow,
                   approval: ApprovalRow, callbacks: Sequence[CallbackRow]) -> bool:
    """What ``ApprovalView.signature_valid`` shows: the signature verifies and, for a live approval, the statement
    still describes the invoice's current terms and call-backs and the approver's key has not been revoked since
    (unless the invoice is paid); an invalidated approval is checked for its signature only."""
    if not signature_valid(conn, context, approval):
        return False
    if not approval.live:
        return True
    return (approval.trusted(paid=invoice.state is InvoiceState.BATCHED)
            and statement_matches(conn, invoice, approval, callbacks))


def callback_evidence_problems(callbacks: Sequence[CallbackRow], invoice: InvoiceRow, *, required: int) -> list[str]:
    """Why the counting call-backs fall short of ``required``; empty list = enough. PII-free codes for the alert:
    ``callback_missing`` always, plus ``callback_key_revoked`` (a confirmation that would count but for its
    performer's since-revoked key), ``callback_invalid`` (a live CONFIRMED row that is not an authentic attestation)
    and ``callback_number_invalid`` (an authentic confirmation through a number that was not independently verified,
    or already retired, when dialled)."""
    if len(confirming_users(callbacks, invoice)) >= required:
        return []
    problems = ["callback_missing"]
    confirmed = [c for c in callbacks if c.live and c.outcome == "CONFIRMED"]
    if any(not c.trusted and counts_towards(c, invoice, valid_at=c.performed_at) for c in confirmed):
        problems.append("callback_key_revoked")
    if any(not c.signature_valid for c in confirmed):
        problems.append("callback_invalid")
    if any(c.signature_valid and not c.number_valid for c in confirmed):
        problems.append("callback_number_invalid")
    return problems


def stage1_problems(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow,
                    approvals: Sequence[ApprovalRow], callbacks: Sequence[CallbackRow]) -> list[str]:
    """Why the live stage-1 approval does not support STAGE1_APPROVED; empty list = it does: ``stage1_missing``,
    ``stage1_signature_invalid``, ``stage1_statement_mismatch``, ``stage1_key_revoked``."""
    stage1 = live_approval(approvals, 1)
    if stage1 is None:
        return ["stage1_missing"]
    problems = []
    if not signature_valid(conn, context, stage1):
        problems.append("stage1_signature_invalid")
    if not statement_matches(conn, invoice, stage1, callbacks):
        problems.append("stage1_statement_mismatch")
    if not stage1.trusted(paid=invoice.state is InvoiceState.BATCHED):
        problems.append("stage1_key_revoked")
    return problems


def committed_callback_problems(invoice: InvoiceRow, approval: ApprovalRow, callbacks: Sequence[CallbackRow], *,
                                required: int) -> list[str]:
    """Check the call-backs a (version-2) approval statement commits to: each exists among the invoice's call-backs and
    counts towards the requirement now (authentic, live, CONFIRMED, all checks, same mandate, amount and currency,
    through an independently verified number, by an independent performer whose key is still live) - else
    ``callback_key_revoked`` (it counted when the approval was signed) or ``callback_invalid``; and the committed set
    alone has ``required`` distinct confirmers - else ``callback_missing``. ``statement_mismatch`` for a statement that
    does not parse."""
    committed = committed_callbacks(approval.statement)
    if committed is None:
        return ["statement_mismatch"]
    by_digest = {c.statement_digest: c for c in callbacks if c.statement_digest is not None}
    problems: list[str] = []
    confirmers: set[int] = set()
    for digest in committed:
        callback = by_digest.get(digest)
        if callback is not None and counts_towards(callback, invoice):
            confirmers.add(callback.performed_by)
        elif callback is not None and counts_towards(callback, invoice, valid_at=approval.signed_at):
            problems.append("callback_key_revoked")  # counted when signed; its performer's key was revoked since
        else:
            problems.append("callback_invalid")
    if len(confirmers) < required:
        problems.append("callback_missing")
    return problems


def payment_problems(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow,
                     approvals: list[ApprovalRow], callbacks: list[CallbackRow]) -> list[str]:
    """Everything that must hold before an AUTHORISED invoice may be paid; empty list = OK.

    ``callbacks`` must come from :func:`paycheck.policy.records.callbacks_for` (re-verified on load); a row built any
    other way is never authentic and counts for nothing.

    Problem codes (PII-free, for the ``security.signature_invalid`` audit event): ``missing_stage1``,
    ``missing_stage2``, ``signature_invalid``, ``signature_key_revoked``, ``statement_mismatch``, ``stale_assessment``,
    ``same_approver``, ``uploader_is_checker``, ``checker_role``, ``callback_invalid``, ``callback_key_revoked``,
    ``callback_missing``, ``verifier_is_checker``,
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
    needed = callbacks_required(conn, context.keyring, invoice_id=invoice.invoice_id, mandate_id=invoice.payee_mandate_id,
                                assessment_id=invoice.current_assessment_id, hold_required=invoice.hold_required)
    for approval in (a for a in (stage1, stage2) if a is not None):
        if not signature_valid(conn, context, approval):
            problems.append("signature_invalid")
        if not approval.trusted(paid=False):  # payment_problems is evaluated for unpaid (AUTHORISED) invoices
            problems.append("signature_key_revoked")
        if not statement_matches(conn, invoice, approval, callbacks):
            problems.append("statement_mismatch")
        if approval.assessment_id != invoice.current_assessment_id:
            problems.append("stale_assessment")
        problems += committed_callback_problems(invoice, approval, callbacks, required=needed)
    if stage1 is not None and stage2 is not None:
        if stage1.approver_id == stage2.approver_id:
            problems.append("same_approver")
        if stage2.approver_id == invoice.uploaded_by:
            problems.append("uploader_is_checker")
        if not user_has_role(conn, stage2.approver_id, "FINANCE_APPROVER"):
            problems.append("checker_role")
        if stage2.approver_id in term_correctors(conn, invoice.invoice_id):
            problems.append("corrector_is_checker")
        # As the checker had to acknowledge them when signing (R3-1: re-derived as of the stage-2 signature).
        required_acks = {code.value for code in stage2_acknowledgements(conn, context, invoice, until=stage2.signed_at)}
        if not required_acks <= set(stage2.acknowledged):
            problems.append("acknowledgement_missing")
    # Separation of duties looks at every live CONFIRMED row, authentic or not (as approval_sod_guard does).
    if stage2 is not None and any(c.live and c.outcome == "CONFIRMED" and c.performed_by == stage2.approver_id
                                  for c in callbacks):
        problems.append("verifier_is_checker")
    if invoice.payee_mandate_id is not None:
        mandate = repo.get_mandate(conn, invoice.payee_mandate_id)
        if mandate is not None and mandate.status == "ACTIVE":  # a superseded payee is "not payable", not tampering
            problems += activation_problems(conn, context, mandate)
    return sorted(set(problems))
