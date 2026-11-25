"""Call-back numbers on the supplier page: propose, verify, retire (security review round 2, N3 "ghost supplier";
threats T02, T03, T07, T41; migration 0014; API.md "Call-back and call-back number models").

* :func:`propose_contact` (``supplier.write``: C, A) - an additional or replacement number, ``PENDING_VERIFICATION``,
  with its proposer, time, stated :data:`~paycheck.api.schemas.ContactSource` and an encrypted note of where it was
  found (never audited). The first number of a new supplier is proposed the same way by its creator
  (:func:`first_contact`). A number already on file for the supplier is refused (``409``); one on file for
  *another* supplier is refused (``400``): one phone answering for two suppliers is a fraud signal to investigate,
  as for shared bank accounts (R7).
* :func:`verify_contact` (``supplier.contact.verify``: A) - pre-check (the verifier is not the proposer, else ``403
  SEPARATION_OF_DUTIES`` audited ``supplier.contact.verification_denied``, before any TOTP is consumed), step-up,
  then one transaction: the verifier's own independent source and encrypted note, the canonical verification
  statement (:mod:`paycheck.policy.contact_statement`) signed with their certified key under
  ``PAYCHECK-CONTACT-VERIFICATION-V1``, the record and ``verified_at`` (migration 0014 checks both against each other),
  verify-after-write, audit ``supplier.contact.verified``.
* :func:`retire_contact` (``supplier.write``) - final; the number can no longer be dialled, confirmations already
  made through it stay valid evidence. The reason is encrypted and never audited.

Only a VERIFIED number whose attestation verifies can be dialled (:mod:`paycheck.policy.callbacks`); its proposer and
verifier, like the supplier's creator, can never confirm a call-back through it (:mod:`paycheck.policy.records`).
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

import psycopg

from paycheck.api.schemas import ContactProposalRequest
from paycheck.crypto.aead import FieldContext, encrypt_field
from paycheck.crypto.blind_index import phone_index
from paycheck.errors import IntegrityFailure, NotFound, SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.phone import normalise_phone
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.contact_statement import (
    CONTACT_VERIFICATION_DOMAIN,
    build_contact_statement,
    contact_problems,
    contact_terms,
    insert_contact_verification,
)
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import valid_public_id
from paycheck.policy.signatures import sign_as_user
from paycheck.policy.statement import new_nonce


def verification_note_context(contact_public_id: str) -> FieldContext:
    """AAD of ``contact_verification.source_note_ct``: bound to the number's public id."""
    return FieldContext("contact_verification", "source_note_ct", contact_public_id)


def _phone(raw: str) -> str:
    phone = normalise_phone(raw)
    if phone is None:
        raise ValidationFailed("The call-back number is not a valid phone number.")
    return phone


def _supplier(conn: psycopg.Connection[Any], public_id: str, *, lock: bool) -> repo.SupplierRow:
    if not valid_public_id(public_id):
        raise NotFound()
    supplier = repo.get_supplier_by_public_id(conn, public_id)
    if supplier is None:
        raise NotFound()
    if lock:  # serialise number changes per supplier (duplicate checks, verification against retirement)
        repo.get_supplier(conn, supplier.supplier_id, for_update=True)
    return supplier


def _contact(conn: psycopg.Connection[Any], supplier: repo.SupplierRow, public_id: str, *,
             lock: bool) -> repo.ContactRow:
    if not valid_public_id(public_id):
        raise NotFound()
    contact = repo.contact_by_public_id(conn, public_id, for_update=lock)
    if contact is None or contact.supplier_id != supplier.supplier_id or not contact.is_callback_number:
        raise NotFound()
    return contact


def _check_new_number(conn: psycopg.Connection[Any], context: WorkflowContext, supplier_id: int | None,
                      phone: str) -> None:
    bidx = phone_index(context.keyring, phone)
    if bidx is None:  # pragma: no cover - _phone normalised it
        raise ValidationFailed("The call-back number is not a valid phone number.")
    existing = repo.contacts_with_phone(conn, bidx)
    if supplier_id is not None and any(c.supplier_id == supplier_id for c in existing):
        raise StateConflict("This number is already on file for this supplier.")
    if any(c.supplier_id != supplier_id for c in existing):
        raise ValidationFailed("This number is already on file for another supplier; investigate before adding it.")


def first_contact(conn: psycopg.Connection[Any], context: WorkflowContext, principal: Principal,
                  supplier: repo.SupplierRow, *, label: str, phone: str, source: str, source_note: str,
                  at: datetime) -> repo.ContactRow:
    """The first number of a supplier being created (inside its transaction): proposed by the creator, pending."""
    normalised = _phone(phone)
    _check_new_number(conn, context, supplier.supplier_id, normalised)
    return repo.insert_contact(conn, context.keyring, supplier_id=supplier.supplier_id, label=label, phone=normalised,
                               contact_name=None, source=source, source_note=source_note,
                               proposed_by=principal.user_id, proposed_at=at)


def propose_contact(context: WorkflowContext, principal: Principal, supplier_public_id: str,
                    body: ContactProposalRequest) -> repo.ContactRow:
    phone = _phone(body.phone)
    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        supplier = _supplier(conn, supplier_public_id, lock=True)
        if supplier.status == "ARCHIVED":
            raise StateConflict("An archived supplier cannot get new call-back numbers.")
        _check_new_number(conn, context, supplier.supplier_id, phone)
        contact = repo.insert_contact(conn, context.keyring, supplier_id=supplier.supplier_id, label=body.label,
                                      phone=phone, contact_name=None, source=body.source, source_note=body.source_note,
                                      proposed_by=principal.user_id, proposed_at=now)
        events.add("supplier.contact.proposed", actor_user_id=principal.user_id, object_type="supplier",
                   object_id=supplier.public_id, details={"contact_id": contact.public_id, "source": body.source})
        events.flush(conn, context.audit)
    return contact


def verify_contact(context: WorkflowContext, principal: Principal, supplier_public_id: str, contact_public_id: str, *,
                   source: str, source_note: str, password: str, totp_code: str) -> None:
    def check(conn: psycopg.Connection[Any], *, lock: bool) -> tuple[repo.SupplierRow, repo.ContactRow]:
        supplier = _supplier(conn, supplier_public_id, lock=lock)
        contact = _contact(conn, supplier, contact_public_id, lock=lock)
        if contact.status == "RETIRED":
            raise StateConflict("This number has been retired; propose a new one.")
        if contact.status == "VERIFIED":
            raise StateConflict("This number is already verified.")
        if contact.source == repo.IMPORT_SOURCE:  # pragma: no cover - imported numbers are attested by their import
            raise StateConflict("An imported number is verified by the ledger import.")
        if contact.proposed_by == principal.user_id:
            raise SeparationOfDutiesViolation("You proposed this number; a different finance approver must look it up "
                                              "independently and verify it.", detail="contact SoD: proposer")
        return supplier, contact

    try:
        with context.database.connection() as conn:
            check(conn, lock=False)
    except SeparationOfDutiesViolation:
        with context.database.transaction() as conn:
            context.audit.append(conn, action="supplier.contact.verification_denied", actor_user_id=principal.user_id,
                                 object_type="supplier", object_id=supplier_public_id,
                                 details={"contact_id": contact_public_id, "reason": "proposer"})
        raise
    if source not in repo.CONTACT_SOURCES:
        raise ValidationFailed("Choose where you found this number.")
    now = context.clock.now()
    with context.database.connection() as conn:
        context.step_up(conn, principal, password=password, totp_code=totp_code)
        with conn.transaction():
            events = AuditEvents()
            supplier, contact = check(conn, lock=True)
            note_ct = encrypt_field(context.keyring, source_note, verification_note_context(contact.public_id))
            statement = build_contact_statement(contact_terms(
                conn, contact, verified_source=source, verified_note_ct=note_ct, verifier=principal.public_id,
                verified_at=now, nonce=new_nonce()))
            signed = sign_as_user(conn, context, principal, password=password, statement=statement,
                                  domain=CONTACT_VERIFICATION_DOMAIN)
            insert_contact_verification(conn, contact=contact, verifier_id=principal.user_id,
                                        signing_key_id=signed.signing_key_id, import_key_id=None, source=source,
                                        source_note_ct=note_ct, statement=statement, signature=signed.signature,
                                        verified_at=now)
            verified = repo.contact_by_id(conn, contact.contact_id)
            if verified is None or contact_problems(conn, context, verified):
                # Verify-after-write: never commit an attestation that its readers would not accept.
                raise IntegrityFailure(detail="recorded contact verification does not re-verify")
            events.add("supplier.contact.verified", actor_user_id=principal.user_id, object_type="supplier",
                       object_id=supplier.public_id,
                       details={"contact_id": contact.public_id, "source": source,
                                "statement_sha256": hashlib.sha256(statement).hexdigest(),
                                "key_fingerprint": context.signing.fingerprint(signed.public_key)})
            events.flush(conn, context.audit)


def retire_contact(context: WorkflowContext, principal: Principal, supplier_public_id: str, contact_public_id: str, *,
                   reason: str) -> None:
    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        supplier = _supplier(conn, supplier_public_id, lock=True)
        contact = _contact(conn, supplier, contact_public_id, lock=True)
        if contact.status == "RETIRED":
            raise StateConflict("This number is already retired.")
        if not repo.retire_contact(conn, context.keyring, contact, retired_by=principal.user_id, at=now, reason=reason):
            raise StateConflict(detail="contact retired concurrently")  # pragma: no cover - row locked
        events.add("supplier.contact.retired", actor_user_id=principal.user_id, object_type="supplier",
                   object_id=supplier.public_id,
                   details={"contact_id": contact.public_id, "previous_status": contact.status})
        events.flush(conn, context.audit)
