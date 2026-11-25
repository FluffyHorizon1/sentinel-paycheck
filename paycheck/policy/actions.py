"""Which workflow actions the caller may take on an invoice right now (``InvoiceDetail.allowed_actions``).

This is a *usability* projection of the rules the services enforce - the console hides buttons that would fail -
never the enforcement itself: every service re-checks permission, state, ``state_version`` and separation of
duties under the invoice row lock, and the database triggers check them again (DB-1..DB-3, DB-10).
"""

from __future__ import annotations

from paycheck.api.schemas import AllowedAction
from paycheck.auth.rbac import Permission, has_permission
from paycheck.contracts import CORRECTABLE_STATES, InvoiceState
from paycheck.interfaces import Principal
from paycheck.policy.invoice_state import REJECTABLE_STATES, InvoiceRow
from paycheck.policy.records import ApprovalRow, CallbackRow, live_approval

SodReason = str  # "same_approver" | "uploader" | "callback_verifier" | "corrector"


def stage2_blocker(user_id: int, invoice: InvoiceRow, approvals: list[ApprovalRow], callbacks: list[CallbackRow],
                   correctors: frozenset[int] = frozenset()) -> SodReason | None:
    """Why ``user_id`` may not give the stage-2 (checker) signature, or ``None`` (DB-2 in Python).

    The checker must differ from the stage-1 maker and from the uploader, must not have confirmed any of the
    invoice's call-backs (a single person could otherwise both "verify" fraudulent details and release the payment -
    threats T41, control C55; finding F4), and must not have corrected a field that decides supplier, payee or amount
    (``correctors``, :func:`paycheck.policy.records.term_correctors`; finding F5). ``approval_sod_guard`` re-checks
    the last two in SQL. Exclusions consider every live CONFIRMED call-back, authentic or not - like the SQL guard,
    which cannot tell them apart; only the *counting* of confirmations requires authenticity (N1).
    """
    stage1 = live_approval(approvals, 1)
    if stage1 is not None and stage1.approver_id == user_id:
        return "same_approver"
    if invoice.uploaded_by == user_id:
        return "uploader"
    if any(c.live and c.outcome == "CONFIRMED" and c.performed_by == user_id for c in callbacks):
        return "callback_verifier"
    if user_id in correctors:
        return "corrector"
    return None


def allowed_actions(principal: Principal, invoice: InvoiceRow, approvals: list[ApprovalRow],
                    callbacks: list[CallbackRow], correctors: frozenset[int] = frozenset(),
                    confirmer_exclusions: frozenset[int] = frozenset()) -> list[AllowedAction]:
    """``confirmer_exclusions``: who can never confirm a call-back for this invoice (the uploader, the supplier's
    creator, the payee mandate's proposer - :func:`paycheck.policy.records.confirmer_exclusions`); the proposer and
    verifier of each number are excluded per number by the console (``CallbackContactView``) and the service."""
    state = invoice.state
    actions: list[AllowedAction] = []
    if has_permission(principal, Permission.INVOICE_REVEAL) and state not in (InvoiceState.RECEIVED,
                                                                                InvoiceState.ANALYSIS_FAILED):
        actions.append("reveal")
    if has_permission(principal, Permission.INVOICE_CORRECT) and state in CORRECTABLE_STATES:
        actions.append("correct_fields")
    if (has_permission(principal, Permission.CALLBACK_RECORD) and state is InvoiceState.HELD
            and invoice.payee_mandate_id is not None and invoice.amount_pence is not None
            and principal.user_id != invoice.uploaded_by and principal.user_id not in confirmer_exclusions
            and not any(c.live and c.outcome == "CONFIRMED" and c.performed_by == principal.user_id
                        and c.mandate_id == invoice.payee_mandate_id for c in callbacks)):
        actions.append("record_callback")  # independent call-backs: not the uploader etc., not a second time (F4, N3)
    if (has_permission(principal, Permission.APPROVAL_STAGE1) and state in (InvoiceState.READY, InvoiceState.VERIFIED)
            and invoice.current_assessment_id is not None):
        actions.append("approve_stage1")
    if (has_permission(principal, Permission.APPROVAL_STAGE2) and state is InvoiceState.STAGE1_APPROVED
            and stage2_blocker(principal.user_id, invoice, approvals, callbacks, correctors) is None):
        actions.append("approve_stage2")
    if has_permission(principal, Permission.INVOICE_REJECT) and state in REJECTABLE_STATES:
        actions.append("reject")
    if has_permission(principal, Permission.INVOICE_REANALYSE) and state is InvoiceState.ANALYSIS_FAILED:
        actions.append("reanalyse")
    return actions
