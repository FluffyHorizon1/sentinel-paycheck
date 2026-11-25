"""Out-of-band call-back verification of a held invoice (threats T03, T07, T41; controls C06, C13, C55).

``record_callback`` is one transaction with the invoice row locked and ``state_version`` checked:

* the number dialled must be a **verified callback number on file** for the invoice's supplier (never a number
  printed on the invoice or in the e-mail - the attacker controls those); checked here with a precise error and
  again by ``callback_guard``;
* the call verifies exactly the invoice's **payee mandate** and **amount** - both are bound into the record
  (``callback_verification.mandate_id`` / ``amount_pence``); ``confirmed_callback_by`` (DB-3) only honours a
  call-back whose bound amount still equals the invoice amount, so changing the amount afterwards voids it;
* ``CONFIRMED`` requires every checklist item and an **independent** caller (finding F4): never the uploader, and
  never someone who already confirmed this payee. A payee-changing invoice (PROPOSED payee, P-1; never-paid ACTIVE
  payee, P-2) needs two such confirmations: after the first it stays HELD (HELD -> HELD), after the second it moves
  to VERIFIED; any other held invoice moves to VERIFIED after one (DB-3 and ``invoice_callback_guard`` check it);
* ``DENIED`` (the genuine supplier did not send these details): a PROPOSED payee mandate becomes REJECTED (its
  blind index keeps feeding mule detection, R7), the invoice is REJECTED and ``security.callback_denied`` is
  appended. An ACTIVE payee mandate is never rejected - a denial then means the *invoice* is not genuine
  (e.g. a duplicate), not that the verified account is bad;
* ``NO_ANSWER`` keeps the invoice HELD (a HELD -> HELD transition bumps ``state_version`` so that concurrent
  screens refresh).

The name of the person spoken to and the notes are free text: AES-256-GCM encrypted, never audited.
"""

from __future__ import annotations

from paycheck.api.schemas import CallbackChecklist
from paycheck.contracts import CallbackOutcome, InvoiceState
from paycheck.crypto.aead import FieldContext, encrypt_field
from paycheck.db.repositories import fetch_one
from paycheck.errors import SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.ledger.repository import new_public_id
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import expect_state, expect_version, lock_invoice, transition
from paycheck.policy.records import CHECK_CODES, callbacks_for, callbacks_required, confirming_users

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
) -> None:
    checks = {code: bool(getattr(checklist, field)) for code, field in _CHECKLIST_FIELDS.items()}
    if outcome is CallbackOutcome.CONFIRMED and not all(checks.values()):
        raise ValidationFailed("A confirmed call-back needs every checklist item.")
    try:
        _record(context, principal, invoice_public_id, contact_public_id=contact_public_id, outcome=outcome,
                spoke_to=spoke_to, checks=checks, notes=notes, state_version=state_version)
    except SeparationOfDutiesViolation as exc:
        reason = (exc.detail or "").rpartition(": ")[2] or "separation_of_duties"
        with context.database.transaction() as conn:
            context.audit.append(conn, action="callback.denied", actor_user_id=principal.user_id, object_type="invoice",
                                 object_id=invoice_public_id, details={"reason": reason.replace(" ", "_")})
        raise


def _record(context: WorkflowContext, principal: Principal, invoice_public_id: str, *, contact_public_id: str,
            outcome: CallbackOutcome, spoke_to: str, checks: dict[str, bool], notes: str | None,
            state_version: int) -> None:
    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        invoice = lock_invoice(conn, invoice_public_id)
        expect_version(invoice, state_version)
        expect_state(invoice, InvoiceState.HELD, message="Call-backs are recorded only for held invoices.")
        if invoice.payee_mandate_id is None or invoice.amount_pence is None or invoice.supplier_id is None:
            raise StateConflict("This invoice has no payee or amount to verify; correct the fields or reject it.")
        contact = repo.contact_by_public_id(conn, contact_public_id)
        if (contact is None or contact.supplier_id != invoice.supplier_id or not contact.is_callback_number
                or contact.retired_at is not None):
            raise ValidationFailed("The call-back must use a verified number on file for this supplier.")
        earlier = callbacks_for(conn, invoice.invoice_id)
        if outcome is CallbackOutcome.CONFIRMED:
            if principal.user_id == invoice.uploaded_by:
                raise SeparationOfDutiesViolation("You uploaded this invoice; someone else must make the call-back.",
                                                  detail="callback SoD: uploader")
            if any(c.live and c.outcome == "CONFIRMED" and c.performed_by == principal.user_id
                   and c.mandate_id == invoice.payee_mandate_id for c in earlier):
                raise SeparationOfDutiesViolation("You already confirmed these details; the second call-back must be made "
                                                  "by someone else.", detail="callback SoD: repeat confirmer")
        callback_public_id = new_public_id()
        spoke_ct = encrypt_field(context.keyring, spoke_to, FieldContext("callback_verification", "spoke_to_ct",
                                                                        callback_public_id))
        notes_ct = (encrypt_field(context.keyring, notes, FieldContext("callback_verification", "notes_ct",
                                                                       callback_public_id)) if notes else None)
        row = fetch_one(
            conn,
            "INSERT INTO callback_verification (public_id, invoice_id, mandate_id, contact_id, amount_pence, performed_by, "
            "performed_at, outcome, spoke_to_ct, notes_ct) VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
            "RETURNING callback_id",
            (callback_public_id, invoice.invoice_id, invoice.payee_mandate_id, contact.contact_id, invoice.amount_pence,
             principal.user_id, now, outcome.value, spoke_ct, notes_ct),
        )
        if row is None:  # pragma: no cover
            raise StateConflict(detail="callback insert returned no row")
        callback_id = int(row["callback_id"])
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO callback_check (callback_id, check_code, passed) VALUES (%s, %s, %s)",
                            [(callback_id, code, passed) for code, passed in checks.items()])
        required = callbacks_required(conn, invoice_id=invoice.invoice_id, mandate_id=invoice.payee_mandate_id,
                                      assessment_id=invoice.current_assessment_id, hold_required=True)
        confirmed = len(confirming_users(callbacks_for(conn, invoice.invoice_id), mandate_id=invoice.payee_mandate_id,
                                         amount_pence=invoice.amount_pence, uploader=invoice.uploaded_by))
        events.add("callback.recorded", actor_user_id=principal.user_id, object_type="invoice",
                   object_id=invoice.public_id,
                   details={"callback_id": callback_public_id, "outcome": outcome.value, "contact_id": contact.public_id,
                            "checks_passed": sum(checks.values()), "confirmations": confirmed,
                            "confirmations_required": required})
        if outcome is CallbackOutcome.CONFIRMED and confirmed >= required:
            transition(conn, events, invoice, InvoiceState.VERIFIED, actor_user_id=principal.user_id,
                       cause="callback_confirmed")
        elif outcome is CallbackOutcome.CONFIRMED:
            transition(conn, events, invoice, InvoiceState.HELD, actor_user_id=principal.user_id,
                       cause="callback_confirmed_awaiting_second")
        elif outcome is CallbackOutcome.DENIED:
            mandate = repo.get_mandate(conn, invoice.payee_mandate_id, for_update=True)
            mandate_rejected = mandate is not None and mandate.status == "PROPOSED" and repo.reject_mandate(
                conn, mandate.mandate_id)
            if mandate_rejected and mandate is not None:
                events.add("mandate.rejected", actor_user_id=principal.user_id, object_type="mandate",
                           object_id=mandate.public_id, details={"invoice_id": invoice.public_id, "cause": "callback_denied"})
            transition(conn, events, invoice, InvoiceState.REJECTED, actor_user_id=principal.user_id,
                       cause="callback_denied")
            events.add("invoice.rejected", actor_user_id=principal.user_id, object_type="invoice",
                       object_id=invoice.public_id, details={"cause": "callback_denied", "callback_id": callback_public_id})
            events.add("security.callback_denied", actor_user_id=principal.user_id, object_type="invoice",
                       object_id=invoice.public_id,
                       details={"severity": "critical", "callback_id": callback_public_id,
                                "mandate_rejected": mandate_rejected})
        else:
            transition(conn, events, invoice, InvoiceState.HELD, actor_user_id=principal.user_id,
                       cause="callback_no_answer")
        events.flush(conn, context.audit)
