"""Dual-control sign-off (maker/checker) with per-user Ed25519 signatures, and operator rejection.

``approve`` (threats T08, T10, T16, T17, T41, T42):

1. **Pre-check** (read only): state, ``state_version`` and separation of duties are checked before step-up, so a
   request that cannot succeed never consumes the user's TOTP time-step. Refused separation-of-duties attempts
   are audited (``approval.denied``) in their own committed transaction and answered ``403
   SEPARATION_OF_DUTIES`` with a precise message.
2. **Step-up** on an idle connection (password + fresh TOTP; the security core commits the failure counter and the
   consumed time-step itself - docs/handoff/security-core.md s2.5).
3. **One business transaction**: invoice row ``FOR UPDATE``, ``state_version`` and every rule re-checked under the
   lock (the pre-check may be stale), acknowledgement coverage (stage 2 must tick every
   ``required_acknowledgements`` code; DB-10 re-checks at commit), the canonical statement
   (:mod:`paycheck.policy.statement`, version 2: it also commits to the SHA-256 of every call-back statement the
   sign-off relies on) signed with the approver's password-wrapped key, ``approval`` +
   ``approval_acknowledgement`` rows, the state transition (DB-1/DB-2 re-check), and for stage 2 of an invoice
   paying a PROPOSED mandate: the checker also signs the mandate's **activation statement** with the same key
   (evidence: this invoice and the SHA-256 of its stage-2 statement; :mod:`paycheck.policy.activation`, finding
   F1), the supplier's ACTIVE mandate is superseded and the new one activated with ``activated_by`` = the checker
   (DB-8; the activation record is required at commit, migration 0006). Audit last.

Call-backs (findings F4, N1, P-1/P-2): a payee-changing invoice needs two CONFIRMED call-backs by different users,
neither the uploader, and the checker may confirm none of them; any other held invoice needs one, not by the uploader
(:func:`paycheck.policy.records.callbacks_required`). Only call-backs whose performer's signature and rebuilt statement
verify count (:func:`paycheck.policy.records.counts_towards`) - this check, not the SQL one, is authoritative, because
the database cannot verify a signature. The checker also may not have corrected a field that decides supplier, payee
or amount (F5). Both are checked here with precise errors and again in SQL (migrations 0007, 0013).

Evidence for the state (security review round 2, C and E): stage 1 of a VERIFIED invoice and stage 2 of a
STAGE1_APPROVED one re-derive what the state claims from authentic, counting evidence only - the call-backs
(:func:`paycheck.policy.verification.callback_evidence_problems`) and, at stage 2, the live stage-1 approval
(:func:`paycheck.policy.verification.stage1_problems`: signature, rebuilt statement, and its key not revoked since).
An invoice whose state that evidence does not support (forced into it with database credentials, or left there by
a signer whose key has since been revoked) is refused with ``409`` and a critical ``security.signature_invalid``
(``stage: approval``) is appended once per attempt, in its own committed transaction.

Concurrency: two checkers racing on one invoice both pass step-up; the row lock serialises them and the second
sees a new ``state_version`` -> ``409``. The partial unique index ``approval_one_live_per_stage`` is the
database backstop.

The optional free-text comment is stored only as ``approval.comment_ct`` (migration 0004), AES-256-GCM with the AAD
bound to the approval's public id (:func:`comment_context`; T11/T20/C21). It is not part of the signed statement and
never enters the audit chain.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import datetime
from typing import Any

import psycopg

from paycheck.contracts import ApprovalDecision, InvoiceState, ReasonCode
from paycheck.crypto.aead import FieldContext, encrypt_field
from paycheck.db.repositories import fetch_one
from paycheck.errors import SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.ledger.repository import new_public_id
from paycheck.policy.acknowledgements import stage2_acknowledgements
from paycheck.policy.actions import stage2_blocker
from paycheck.policy.activation import sign_user_activation
from paycheck.policy.assessment import assessment_reason_codes
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import (
    REJECTABLE_STATES,
    InvoiceRow,
    expect_state,
    expect_version,
    get_invoice,
    lock_invoice,
    transition,
)
from paycheck.policy.records import (
    ApprovalRow,
    CallbackRow,
    approvals_for,
    callbacks_for,
    callbacks_required,
    relied_on_callbacks,
    term_correctors,
)
from paycheck.policy.statement import build_statement, new_nonce
from paycheck.policy.verification import callback_evidence_problems, stage1_problems, statement_terms

SOD_MESSAGES = {
    "same_approver": "You gave the stage-1 approval; a different approver must give the stage-2 approval.",
    "uploader": "You uploaded this invoice; a different approver must give the stage-2 approval.",
    "callback_verifier": "You confirmed a call-back for this invoice; a different approver must give the stage-2 approval.",
    "corrector": "You corrected this invoice's payment details; a different approver must give the stage-2 approval.",
}


class EvidenceMissing(StateConflict):
    """``409``: the invoice's state is not supported by its authentic evidence (``problems``: PII-free codes)."""

    def __init__(self, public_message: str, *, problems: Sequence[str]) -> None:
        super().__init__(public_message, detail="state not supported by authentic evidence")
        self.problems = tuple(problems)


def comment_context(approval_public_id: str) -> FieldContext:
    """AAD of ``approval.comment_ct``: bound to the approval row's public id."""
    return FieldContext("approval", "comment_ct", approval_public_id)


def _stage_states(stage: int, decision: ApprovalDecision) -> tuple[InvoiceState, ...]:
    if stage == 2:
        return (InvoiceState.STAGE1_APPROVED,)
    if decision is ApprovalDecision.APPROVE:
        return (InvoiceState.READY, InvoiceState.VERIFIED)
    return (InvoiceState.READY, InvoiceState.VERIFIED, InvoiceState.HELD)


def _check(
    conn: psycopg.Connection[Any],
    context: WorkflowContext,
    principal: Principal,
    invoice: InvoiceRow,
    approvals: list[ApprovalRow],
    callbacks: list[CallbackRow],
    *,
    stage: int,
    decision: ApprovalDecision,
    acknowledged: Sequence[ReasonCode],
    state_version: int,
) -> None:
    """Every Python-side rule of a sign-off (raises a precise error before any trigger is involved)."""
    expect_version(invoice, state_version)
    expect_state(invoice, *_stage_states(stage, decision),
                 message="The invoice is not in a state that allows this approval.")
    if invoice.current_assessment_id is None:
        raise StateConflict("The invoice has no current risk assessment.")
    if stage == 2:
        blocker = stage2_blocker(principal.user_id, invoice, approvals, callbacks, term_correctors(conn, invoice.invoice_id))
        if blocker is not None:
            raise SeparationOfDutiesViolation(SOD_MESSAGES[blocker], detail=f"stage-2 SoD: {blocker}")
    if decision is ApprovalDecision.APPROVE:
        # Only authentic call-backs count (round 2, N1/N3/C): an invoice put into VERIFIED with forged call-back rows -
        # the database guards cannot tell - is refused here with 409, before any step-up or signature.
        required = callbacks_required(conn, context.keyring, invoice_id=invoice.invoice_id,
                                      mandate_id=invoice.payee_mandate_id, assessment_id=invoice.current_assessment_id,
                                      hold_required=invoice.hold_required)
        shortfall = callback_evidence_problems(callbacks, invoice, required=required)
        if shortfall:
            message = (f"This invoice needs {required} verified call-back(s) by different, independent people before "
                       "it can be approved.")
            if invoice.state in (InvoiceState.VERIFIED, InvoiceState.STAGE1_APPROVED):  # the state claims them
                raise EvidenceMissing(message, problems=shortfall)
            raise StateConflict(message)
        if stage == 2:
            problems = stage1_problems(conn, context, invoice, approvals, callbacks)
            if problems:
                raise EvidenceMissing("The stage-1 approval no longer verifies (or its signer's key was revoked); the "
                                      "invoice cannot be authorised.", problems=problems)
    # Re-derived now (R3-1): a call-back number changed after the analysis must be acknowledged too.
    to_acknowledge = stage2_acknowledgements(conn, context, invoice)
    allowed = assessment_reason_codes(conn, invoice.current_assessment_id) | {c.value for c in to_acknowledge}
    if any(code.value not in allowed for code in acknowledged):
        raise ValidationFailed("Only reasons listed on the current risk assessment can be acknowledged.")
    if stage == 2 and decision is ApprovalDecision.APPROVE:
        missing = [c for c in to_acknowledge if c not in set(acknowledged)]
        if missing:
            raise ValidationFailed("Every required risk must be acknowledged before stage-2 approval.")
        if invoice.amount_pence is None or invoice.supplier_id is None or invoice.payee_mandate_id is None:
            raise StateConflict("The invoice cannot be authorised without supplier, amount and payee.")
        mandate = repo.get_mandate(conn, invoice.payee_mandate_id)
        if mandate is None or mandate.status not in ("ACTIVE", "PROPOSED") or mandate.supplier_id != invoice.supplier_id:
            raise StateConflict("The payee bank details are no longer valid; correct or reject the invoice.")


def _record_denial(context: WorkflowContext, principal: Principal, invoice_public_id: str, stage: int,
                   error: SeparationOfDutiesViolation) -> None:
    reason = (error.detail or "").rpartition(": ")[2] or "separation_of_duties"
    with context.database.transaction() as conn:
        context.audit.append(conn, action="approval.denied", actor_user_id=principal.user_id, object_type="invoice",
                             object_id=invoice_public_id, details={"stage": stage, "reason": reason})


def _record_evidence_alert(context: WorkflowContext, principal: Principal, invoice_public_id: str, stage: int,
                           error: EvidenceMissing) -> None:
    codes: list[str | int | bool | None] = list(error.problems[:16])
    with context.database.transaction() as conn:
        context.audit.append(conn, action="security.signature_invalid", actor_user_id=principal.user_id,
                             object_type="invoice", object_id=invoice_public_id,
                             details={"stage": "approval", "approval_stage": stage, "problems": codes,
                                      "severity": "critical"})


def approve(
    context: WorkflowContext,
    principal: Principal,
    invoice_public_id: str,
    *,
    stage: int,
    decision: ApprovalDecision,
    password: str,
    totp_code: str,
    acknowledged: Sequence[ReasonCode],
    comment: str | None,
    state_version: int,
) -> None:
    acknowledged = sorted(set(acknowledged), key=lambda c: c.value)
    try:
        with context.database.connection() as conn:
            invoice = get_invoice(conn, invoice_public_id)
            _check(conn, context, principal, invoice, approvals_for(conn, invoice.invoice_id),
                   callbacks_for(conn, context, invoice.invoice_id), stage=stage, decision=decision,
                   acknowledged=acknowledged, state_version=state_version)
    except SeparationOfDutiesViolation as exc:
        _record_denial(context, principal, invoice_public_id, stage, exc)
        raise
    except EvidenceMissing as exc:
        _record_evidence_alert(context, principal, invoice_public_id, stage, exc)
        raise

    try:
        with context.database.connection() as conn:
            context.step_up(conn, principal, password=password, totp_code=totp_code)
            with conn.transaction():
                _sign_and_apply(conn, context, principal, invoice_public_id, stage=stage, decision=decision,
                                password=password, acknowledged=acknowledged, comment=comment, state_version=state_version)
    except SeparationOfDutiesViolation as exc:
        _record_denial(context, principal, invoice_public_id, stage, exc)
        raise
    except EvidenceMissing as exc:  # changed between the pre-check and the locked re-check
        _record_evidence_alert(context, principal, invoice_public_id, stage, exc)
        raise


def _sign_and_apply(
    conn: psycopg.Connection[Any],
    context: WorkflowContext,
    principal: Principal,
    invoice_public_id: str,
    *,
    stage: int,
    decision: ApprovalDecision,
    password: str,
    acknowledged: Sequence[ReasonCode],
    comment: str | None,
    state_version: int,
) -> None:
    events = AuditEvents()
    invoice = lock_invoice(conn, invoice_public_id)
    approvals = approvals_for(conn, invoice.invoice_id, for_update=True)
    callbacks = callbacks_for(conn, context, invoice.invoice_id)
    _check(conn, context, principal, invoice, approvals, callbacks, stage=stage, decision=decision,
           acknowledged=acknowledged, state_version=state_version)
    assessment_id = invoice.current_assessment_id
    if assessment_id is None:  # pragma: no cover - _check guarantees it
        raise StateConflict()
    signed_at = context.clock.now()
    codes = tuple(code.value for code in acknowledged)
    # Statement version 2 commits to the call-backs this sign-off relies on (their statement digests).
    relied = relied_on_callbacks(callbacks, invoice)
    terms = statement_terms(conn, invoice, stage=stage, decision=decision.value, assessment_id=assessment_id,
                            acknowledged=codes, callbacks=relied, approver_id=principal.user_id, signed_at=signed_at,
                            nonce=new_nonce())
    statement = build_statement(terms)
    signed = context.signing.sign_approval(conn, user_id=principal.user_id, user_public_id=principal.public_id,
                                           password=password, statement=statement)
    approval_public_id = new_public_id()
    comment_ct = encrypt_field(context.keyring, comment, comment_context(approval_public_id)) if comment else None
    row = fetch_one(
        conn,
        "INSERT INTO approval (public_id, invoice_id, stage, decision, approver_id, signing_key_id, assessment_id, "
        "statement, statement_sha256, signature, comment_ct, signed_at) "
        "VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING approval_id",
        (approval_public_id, invoice.invoice_id, stage, decision.value, principal.user_id, signed.signing_key_id,
         assessment_id, signed.statement, hashlib.sha256(signed.statement).digest(), signed.signature, comment_ct,
         signed_at),
    )
    if row is None:  # pragma: no cover
        raise StateConflict(detail="approval insert returned no row")
    if codes:
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO approval_acknowledgement (approval_id, reason_code) VALUES (%s, %s)",
                            [(int(row["approval_id"]), code) for code in codes])
    events.add("approval.signed", actor_user_id=principal.user_id, object_type="invoice", object_id=invoice.public_id,
               details={"approval_id": approval_public_id, "stage": stage, "decision": decision.value,
                        "assessment_id": assessment_id, "statement_sha256": hashlib.sha256(signed.statement).hexdigest(),
                        "acknowledged": list(codes), "callbacks": len(relied),
                        "key_fingerprint": context.signing.fingerprint(signed.public_key)})

    if decision is ApprovalDecision.REJECT:
        transition(conn, events, invoice, InvoiceState.REJECTED, actor_user_id=principal.user_id,
                   cause=f"stage{stage}_rejected")
        events.add("invoice.rejected", actor_user_id=principal.user_id, object_type="invoice", object_id=invoice.public_id,
                   details={"cause": "approval_rejected", "stage": stage, "approval_id": approval_public_id})
    elif stage == 1:
        transition(conn, events, invoice, InvoiceState.STAGE1_APPROVED, actor_user_id=principal.user_id,
                   cause="stage1_approved")
    else:
        transition(conn, events, invoice, InvoiceState.AUTHORISED, actor_user_id=principal.user_id,
                   cause="stage2_approved")
        _activate_payee_mandate(conn, context, events, invoice, principal, password=password,
                                stage2_sha256=hashlib.sha256(signed.statement).hexdigest(), at=signed_at)
    events.flush(conn, context.audit)


def _activate_payee_mandate(conn: psycopg.Connection[Any], context: WorkflowContext, events: AuditEvents,
                            invoice: InvoiceRow, principal: Principal, *, password: str, stage2_sha256: str,
                            at: datetime) -> None:
    """Stage 2 of an invoice paying new (PROPOSED) bank details makes them the supplier's mandate (DB-8): the checker
    signs the activation statement (finding F1) before the status changes."""
    if invoice.payee_mandate_id is None or invoice.supplier_id is None:
        return
    repo.get_supplier(conn, invoice.supplier_id, for_update=True)  # serialise mandate changes per supplier
    payee = repo.get_mandate(conn, invoice.payee_mandate_id, for_update=True)
    if payee is None or payee.status != "PROPOSED":
        return
    activation_sha256 = sign_user_activation(conn, context, principal, password=password, mandate=payee,
                                             evidence={"invoice": invoice.public_id, "stage2_statement_sha256": stage2_sha256},
                                             at=at)
    current = repo.active_mandate(conn, invoice.supplier_id)
    if current is not None:
        repo.supersede_mandate(conn, current.mandate_id, at=at)
        events.add("mandate.superseded", actor_user_id=principal.user_id, object_type="mandate",
                   object_id=current.public_id, details={"superseded_by": payee.public_id, "invoice_id": invoice.public_id})
    if not repo.activate_mandate(conn, payee.mandate_id, activated_by=principal.user_id, at=at):
        raise StateConflict(detail="payee mandate could not be activated")
    events.add("mandate.activated", actor_user_id=principal.user_id, object_type="mandate", object_id=payee.public_id,
               details={"invoice_id": invoice.public_id, "version": payee.version, "source": payee.source,
                        "activation_sha256": activation_sha256})


def reject(context: WorkflowContext, principal: Principal, invoice_public_id: str, *, reason: str,
           state_version: int) -> None:
    """Operator rejection: the reason is stored encrypted; the audit event carries only a salted digest of it."""
    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        invoice = lock_invoice(conn, invoice_public_id)
        expect_version(invoice, state_version)
        expect_state(invoice, *sorted(REJECTABLE_STATES, key=lambda s: s.value),
                     message="The invoice cannot be rejected in its current state.")
        rejection_public_id = new_public_id()
        digest = hashlib.sha256(f"paycheck-rejection-v1|{rejection_public_id}|{reason}".encode()).digest()
        conn.execute(
            "INSERT INTO invoice_rejection (public_id, invoice_id, rejected_by, rejected_at, reason_ct, reason_sha256) "
            "VALUES (%s::uuid, %s, %s, %s, %s, %s)",
            (rejection_public_id, invoice.invoice_id, principal.user_id, now,
             encrypt_field(context.keyring, reason, FieldContext("invoice_rejection", "reason_ct", rejection_public_id)),
             digest),
        )
        transition(conn, events, invoice, InvoiceState.REJECTED, actor_user_id=principal.user_id, cause="operator_rejected")
        events.add("invoice.rejected", actor_user_id=principal.user_id, object_type="invoice", object_id=invoice.public_id,
                   details={"cause": "operator", "rejection_id": rejection_public_id, "reason_sha256": digest.hex(),
                            "from_state": invoice.state.value})
        events.flush(conn, context.audit)
