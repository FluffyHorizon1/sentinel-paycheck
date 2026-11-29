"""Out-of-band call-back verification of a held invoice (threats T03, T07, T41; controls C06, C13, C55).

Every outcome is a **signed attestation** by the person who made the call (security review round 2, N1): a call-back
row on its own proves nothing - the application's database role can write one "by" anybody - so ``record_callback``
works exactly like a sign-off (:mod:`paycheck.policy.approvals`):

1. **Pre-check** (read only): state, ``state_version``, the number, the checklist and separation of duties, so a
   request that cannot succeed never consumes the user's TOTP time-step. Refused separation-of-duties attempts are
   audited (``callback.denied``) in their own committed transaction and answered ``403 SEPARATION_OF_DUTIES``.
2. **Step-up** on an idle connection (password + fresh TOTP; the security core's step-up service commits the failure
   counter, lockout and the consumed time-step itself - the same service and semantics as approvals).
3. **One business transaction**, invoice row locked and every rule re-checked: the performer signs the canonical
   call-back statement (:mod:`paycheck.policy.callback_statement`, domain ``PAYCHECK-CALLBACK-V1``) with their own
   certified key; the row, its signature and the six checks are inserted (migration 0013 checks the statement
   describes the row and binds the performer's live key, and makes all of it immutable); the new record is
   re-verified exactly as every reader will verify it (fail closed); then the confirmations are counted - only
   authentic call-backs count (:func:`paycheck.policy.records.counts_towards`) - and the state moves. Audit last.

Rules:

* the number dialled must be a **verified callback number on file** for the invoice's supplier (never a number
  printed on the invoice or in the e-mail - the attacker controls those): VERIFIED, not retired, and its independent
  verification attestation re-verifies (security review round 2, N3; :mod:`paycheck.policy.contact_statement`).
  Checked here with a precise error and again by ``callback_guard`` / ``callback_verified_number_guard``; a VERIFIED
  number whose attestation does not verify is refused and raises ``security.signature_invalid`` (``stage:
  contact``);
* the call verifies exactly the invoice's **payee mandate**, **amount** and **currency** - all bound into the record
  and the signed statement; a later change of any of them voids the call-back;
* ``CONFIRMED`` requires every checklist item and an **independent** caller (findings F4, N3): never the uploader,
  the supplier's creator, the proposer or any verifier of the number dialled, the proposer of the payee mandate, and
  never someone who already confirmed this payee. A payee-changing invoice (PROPOSED payee, P-1; never-paid ACTIVE
  payee, P-2) needs two such confirmations: after the first it stays HELD (HELD -> HELD), after the second it moves
  to VERIFIED; any other held invoice moves to VERIFIED after one (DB-3 and ``invoice_callback_guard`` check it,
  counting signed rows - they cannot verify a signature, the count here can);
* ``DENIED`` (the genuine supplier did not send these details): the invoice is REJECTED and a critical
  ``security.callback_denied`` is appended. A **never-paid** payee mandate is rejected with it - PROPOSED, or ACTIVE
  but not proven paid (:func:`paycheck.ledger.repository.mandate_paid_before`; round 2, N5: the P-2 hold exists
  precisely because such a mandate may be a mule account activated from the supplier page). Its blind index keeps
  feeding mule detection (R7); the previous mandate is **not** restored (the supplier has no verified mandate until a
  new one is verified); every other not-yet-paid invoice paying it is pulled back - its call-backs and approvals
  invalidated, AUTHORISED -> REJECTED, otherwise HELD (``cause: payee_mandate_rejected``) - and call-backs to a
  REJECTED payee are refused. An ACTIVE mandate that has been paid is never rejected: a denial then means the
  *invoice* is not genuine (e.g. a duplicate), not that the proven account is bad;
* ``NO_ANSWER`` keeps the invoice HELD (a HELD -> HELD transition bumps ``state_version`` so that concurrent
  screens refresh).

The name of the person spoken to and the notes are free text: AES-256-GCM encrypted (AAD bound to the call-back's
public id), never audited; the statement binds the SHA-256 of each ciphertext.
"""

from __future__ import annotations

import hashlib
from typing import Any

import psycopg

from paycheck.api.schemas import CallbackChecklist
from paycheck.contracts import CallbackOutcome, InvoiceState
from paycheck.crypto.aead import FieldContext, encrypt_field
from paycheck.db.repositories import fetch_one
from paycheck.errors import IntegrityFailure, SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.ledger.repository import new_public_id
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.callback_statement import (
    CALLBACK_DOMAIN,
    CallbackTerms,
    build_callback_statement,
    ciphertext_digest,
)
from paycheck.policy.contact_statement import contact_problems
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invalidation import pull_back_payee_invoices
from paycheck.policy.invoice_state import (
    InvoiceRow,
    expect_state,
    expect_version,
    get_invoice,
    lock_invoice,
    lock_invoices_paying,
    transition,
)
from paycheck.policy.records import CHECK_CODES, CallbackRow, callbacks_for, callbacks_required, confirming_users
from paycheck.policy.signatures import sign_as_user
from paycheck.policy.statement import new_nonce

_CHECKLIST_FIELDS = {code: code.lower() for code in CHECK_CODES}


def record_callback(
    context: WorkflowContext,
    principal: Principal,
    invoice_public_id: str,
    *,
    contact_public_id: str,
    outcome: CallbackOutcome,
    spoke_to: str,
    checklist: CallbackChecklist,
    notes: str | None,
    state_version: int,
    password: str,
    totp_code: str,
) -> None:
    checks = {code: bool(getattr(checklist, field)) for code, field in _CHECKLIST_FIELDS.items()}
    if outcome is CallbackOutcome.CONFIRMED and not all(checks.values()):
        raise ValidationFailed("A confirmed call-back needs every checklist item.")
    try:
        with context.database.connection() as conn:
            invoice = get_invoice(conn, invoice_public_id)
            _check(conn, context, principal, invoice, callbacks_for(conn, context, invoice.invoice_id),
                   contact_public_id=contact_public_id, outcome=outcome, state_version=state_version)
    except SeparationOfDutiesViolation as exc:
        _record_denial(context, principal, invoice_public_id, exc)
        raise
    except _ForgedNumber as exc:
        with context.database.transaction() as conn:
            context.audit.append(conn, action="security.signature_invalid", actor_user_id=principal.user_id,
                                 object_type="contact", object_id=exc.contact_public_id,
                                 details={"stage": "contact", "problems": list(exc.problems), "severity": "critical",
                                          "invoice_id": invoice_public_id})
        raise

    try:
        with context.database.connection() as conn:
            context.step_up(conn, principal, password=password, totp_code=totp_code)
            with conn.transaction():
                _sign_and_record(conn, context, principal, invoice_public_id, contact_public_id=contact_public_id,
                                 outcome=outcome, spoke_to=spoke_to, checks=checks, notes=notes,
                                 state_version=state_version, password=password)
    except SeparationOfDutiesViolation as exc:
        _record_denial(context, principal, invoice_public_id, exc)
        raise


def _record_denial(context: WorkflowContext, principal: Principal, invoice_public_id: str,
                   error: SeparationOfDutiesViolation) -> None:
    reason = (error.detail or "").rpartition(": ")[2] or "separation_of_duties"
    with context.database.transaction() as conn:
        context.audit.append(conn, action="callback.denied", actor_user_id=principal.user_id, object_type="invoice",
                             object_id=invoice_public_id, details={"reason": reason.replace(" ", "_")})


class _ForgedNumber(ValidationFailed):
    """A VERIFIED number whose verification attestation does not verify (tampering): refused and alerted."""

    def __init__(self, contact_public_id: str, problems: list[str]) -> None:
        super().__init__("The call-back must use a verified number on file for this supplier.",
                         detail="contact attestation does not verify")
        self.contact_public_id = contact_public_id
        self.problems = tuple(problems)


def _check(conn: psycopg.Connection[Any], context: WorkflowContext, principal: Principal, invoice: InvoiceRow,
           callbacks: list[CallbackRow], *, contact_public_id: str, outcome: CallbackOutcome,
           state_version: int) -> repo.ContactRow:
    """Every Python-side rule of a call-back (raises a precise error before any trigger is involved)."""
    expect_version(invoice, state_version)
    expect_state(invoice, InvoiceState.HELD, message="Call-backs are recorded only for held invoices.")
    if invoice.payee_mandate_id is None or invoice.amount_pence is None or invoice.supplier_id is None:
        raise StateConflict("This invoice has no payee or amount to verify; correct the fields or reject it.")
    payee = repo.get_mandate(conn, invoice.payee_mandate_id)
    if payee is None or payee.status == "REJECTED":
        raise StateConflict("The payee bank details were rejected after a denied call-back; correct the bank details "
                            "or reject the invoice.")
    contact = repo.contact_by_public_id(conn, contact_public_id)
    if (contact is None or contact.supplier_id != invoice.supplier_id or not contact.is_callback_number
            or contact.status == "RETIRED"):
        raise ValidationFailed("The call-back must use a verified number on file for this supplier.")
    if contact.status != "VERIFIED":
        raise ValidationFailed("This number has not been independently verified yet: finance approvers other than its "
                               "proposer must each verify it (two by default) before any call-back.")
    problems = contact_problems(conn, context, contact)
    if problems:
        raise _ForgedNumber(contact.public_id, problems)
    if outcome is CallbackOutcome.CONFIRMED:
        if principal.user_id == invoice.uploaded_by:
            raise SeparationOfDutiesViolation("You uploaded this invoice; someone else must make the call-back.",
                                              detail="callback SoD: uploader")
        # Every live CONFIRMED row counts here, authentic or not - exactly what callback_sod_guard refuses.
        if any(c.live and c.outcome == "CONFIRMED" and c.performed_by == principal.user_id
               and c.mandate_id == invoice.payee_mandate_id for c in callbacks):
            raise SeparationOfDutiesViolation("You already confirmed these details; the second call-back must be made "
                                              "by someone else.", detail="callback SoD: repeat confirmer")
        supplier = repo.get_supplier(conn, invoice.supplier_id)
        if supplier is not None and supplier.created_by == principal.user_id:
            raise SeparationOfDutiesViolation("You added this supplier to the ledger; someone else must make the "
                                              "call-back.", detail="callback SoD: supplier creator")
        if principal.user_id in (contact.proposed_by, contact.verified_by,
                                 *repo.contact_verifiers(conn, [contact.contact_id])[contact.contact_id]):
            raise SeparationOfDutiesViolation("You proposed or verified this call-back number; someone else must call "
                                              "it.", detail="callback SoD: number proposer or verifier")
        if payee.proposed_by == principal.user_id:
            raise SeparationOfDutiesViolation("You proposed these bank details; someone else must confirm them.",
                                              detail="callback SoD: mandate proposer")
    return contact


def _sign_and_record(conn: psycopg.Connection[Any], context: WorkflowContext, principal: Principal,
                     invoice_public_id: str, *, contact_public_id: str, outcome: CallbackOutcome, spoke_to: str,
                     checks: dict[str, bool], notes: str | None, state_version: int, password: str) -> None:
    events = AuditEvents()
    invoice = lock_invoice(conn, invoice_public_id)
    contact = _check(conn, context, principal, invoice, callbacks_for(conn, context, invoice.invoice_id),
                     contact_public_id=contact_public_id, outcome=outcome, state_version=state_version)
    if invoice.payee_mandate_id is None or invoice.amount_pence is None:  # pragma: no cover - _check guarantees it
        raise StateConflict()
    mandate = repo.get_mandate(conn, invoice.payee_mandate_id)
    if mandate is None or mandate.supplier_id != invoice.supplier_id:
        raise StateConflict("The payee bank details are no longer valid; correct or reject the invoice.")
    supplier = repo.get_supplier(conn, mandate.supplier_id)
    if supplier is None:  # pragma: no cover - FK
        raise StateConflict()
    now = context.clock.now()
    callback_public_id = new_public_id()
    spoke_ct = encrypt_field(context.keyring, spoke_to, FieldContext("callback_verification", "spoke_to_ct",
                                                                    callback_public_id))
    notes_ct = (encrypt_field(context.keyring, notes, FieldContext("callback_verification", "notes_ct",
                                                                   callback_public_id)) if notes else None)
    statement = build_callback_statement(CallbackTerms(
        callback_public_id=callback_public_id, invoice_public_id=invoice.public_id, outcome=outcome.value,
        supplier_public_id=supplier.public_id, payee_mandate_public_id=mandate.public_id,
        payee_account_mac=mandate.account_bidx_hex, amount_pence=invoice.amount_pence, currency=invoice.currency,
        contact_public_id=contact.public_id, contact_phone_mac=contact.phone_bidx.hex(), checks=checks,
        spoke_to_sha256=ciphertext_digest(spoke_ct), notes_sha256=ciphertext_digest(notes_ct),
        performer_public_id=principal.public_id, performed_at=now, nonce=new_nonce()))
    signed = sign_as_user(conn, context, principal, password=password, statement=statement, domain=CALLBACK_DOMAIN)
    statement_sha256 = hashlib.sha256(statement).digest()
    row = fetch_one(
        conn,
        "INSERT INTO callback_verification (public_id, invoice_id, mandate_id, contact_id, amount_pence, currency, "
        "performed_by, performed_at, outcome, spoke_to_ct, notes_ct, statement, statement_sha256, signature, "
        "signing_key_id) VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING callback_id",
        (callback_public_id, invoice.invoice_id, mandate.mandate_id, contact.contact_id, invoice.amount_pence,
         invoice.currency, principal.user_id, now, outcome.value, spoke_ct, notes_ct, statement, statement_sha256,
         signed.signature, signed.signing_key_id),
    )
    if row is None:  # pragma: no cover
        raise StateConflict(detail="callback insert returned no row")
    callback_id = int(row["callback_id"])
    with conn.cursor() as cur:
        cur.executemany("INSERT INTO callback_check (callback_id, check_code, passed) VALUES (%s, %s, %s)",
                        [(callback_id, code, passed) for code, passed in checks.items()])
    callbacks = callbacks_for(conn, context, invoice.invoice_id)
    if not any(c.callback_id == callback_id and c.signature_valid for c in callbacks):
        # Verify-after-write: never commit an attestation that its readers would not accept.
        raise IntegrityFailure(detail="recorded call-back does not re-verify")
    required = callbacks_required(conn, context.keyring, invoice_id=invoice.invoice_id, mandate_id=invoice.payee_mandate_id,
                                  assessment_id=invoice.current_assessment_id, hold_required=True)
    confirmed = len(confirming_users(callbacks, invoice))
    events.add("callback.recorded", actor_user_id=principal.user_id, object_type="invoice",
               object_id=invoice.public_id,
               details={"callback_id": callback_public_id, "outcome": outcome.value, "contact_id": contact.public_id,
                        "checks_passed": sum(checks.values()), "confirmations": confirmed,
                        "confirmations_required": required, "statement_sha256": statement_sha256.hex(),
                        "key_fingerprint": context.signing.fingerprint(signed.public_key)})
    if outcome is CallbackOutcome.CONFIRMED and confirmed >= required:
        transition(conn, events, invoice, InvoiceState.VERIFIED, actor_user_id=principal.user_id,
                   cause="callback_confirmed")
    elif outcome is CallbackOutcome.CONFIRMED:
        transition(conn, events, invoice, InvoiceState.HELD, actor_user_id=principal.user_id,
                   cause="callback_confirmed_awaiting_second")
    elif outcome is CallbackOutcome.DENIED:
        rejected, held, voided = _reject_unproven_payee(conn, context, events, invoice, principal)
        transition(conn, events, invoice, InvoiceState.REJECTED, actor_user_id=principal.user_id,
                   cause="callback_denied")
        events.add("invoice.rejected", actor_user_id=principal.user_id, object_type="invoice",
                   object_id=invoice.public_id, details={"cause": "callback_denied", "callback_id": callback_public_id})
        events.add("security.callback_denied", actor_user_id=principal.user_id, object_type="invoice",
                   object_id=invoice.public_id,
                   details={"severity": "critical", "callback_id": callback_public_id,
                            "mandate_rejected": rejected is not None,
                            "mandate_status": rejected or mandate.status,
                            "invoices_held": held, "invoices_rejected": voided})
    else:
        transition(conn, events, invoice, InvoiceState.HELD, actor_user_id=principal.user_id,
                   cause="callback_no_answer")
    events.flush(conn, context.audit)


def _reject_unproven_payee(conn: psycopg.Connection[Any], context: WorkflowContext, events: AuditEvents,
                           invoice: InvoiceRow, principal: Principal) -> tuple[str | None, int, int]:
    """N5: a DENIED call-back rejects a never-paid payee mandate (PROPOSED, or ACTIVE but not proven paid) and pulls
    back every other not-yet-paid invoice paying it. Returns (the mandate's previous status if it was rejected,
    invoices put on hold, invoices rejected). The previous mandate is not restored."""
    if invoice.payee_mandate_id is None:  # pragma: no cover - _check guarantees it
        return None, 0, 0
    payee = repo.get_mandate(conn, invoice.payee_mandate_id)
    if payee is None or payee.status not in ("PROPOSED", "ACTIVE"):
        return None, 0, 0
    if payee.status == "ACTIVE" and repo.mandate_paid_before(conn, context.keyring, payee.mandate_id,
                                                             excluding_invoice_id=invoice.invoice_id):
        return None, 0, 0  # proven paid: the denial voids this invoice only
    # Lock order: this invoice (already), then the other invoices paying the mandate, then the mandate - the order a
    # concurrent stage 2 of one of them uses (invoice -> supplier -> mandate) cannot deadlock against it.
    others = [i for i in lock_invoices_paying(conn, payee.mandate_id) if i.invoice_id != invoice.invoice_id]
    payee = repo.get_mandate(conn, payee.mandate_id, for_update=True)
    if payee is None or payee.status not in ("PROPOSED", "ACTIVE"):  # pragma: no cover - changed concurrently
        return None, 0, 0
    previous = payee.status
    if not repo.reject_never_paid_mandate(conn, payee.mandate_id):  # pragma: no cover - status re-checked above
        raise StateConflict(detail="payee mandate changed concurrently")
    events.add("mandate.rejected", actor_user_id=principal.user_id, object_type="mandate", object_id=payee.public_id,
               details={"invoice_id": invoice.public_id, "cause": "callback_denied", "previous_status": previous,
                        "severity": "critical" if previous == "ACTIVE" else "high"})
    held, voided = pull_back_payee_invoices(conn, context, events, others, actor_user_id=principal.user_id,
                                            cause="payee_mandate_rejected")
    return previous, held, voided
