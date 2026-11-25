"""Operator correction of an extracted field (``POST /invoices/{id}/fields/{field}``).

A correction can change who is paid and how much, so it restarts the controls (threat T10, invariant DB-4):

1. the new value is validated server-side (:func:`paycheck.ingest.fields.normalise_correction`);
2. the document is re-read from quarantine and re-analysed in the sandbox *outside* any transaction (the
   evidence column deliberately keeps no field values, so the fresh, deterministic extraction is the baseline);
3. one transaction, invoice row locked and ``state_version`` checked: every live approval and call-back is
   invalidated (``approval.invalidated``), the previous and new values and the operator's free-text reason are stored
   encrypted in ``field_correction``, the field becomes ``source = operator`` (confidence 1.0), supplier, payee mandate and
   amount are re-resolved, and the invoice is re-assessed with history **as of its original submission** (no
   leakage of later events into its features); it then moves to HELD or READY. Audit last.

Because approvals are invalidated before the payment terms change, DB-4 holds; because the call-back's bound
amount and mandate no longer match (or it is invalidated), DB-3 forces a new call-back for held invoices.

Separation of duties (finding F5): a mandate proposed by the re-assessment is attributed to the corrector
(``proposed_by`` and the ``mandate.proposed`` actor), and whoever corrected a field that decides supplier, payee or
amount (:data:`paycheck.policy.records.TERM_FIELDS`) may not give the stage-2 approval (Python and
``approval_sod_guard``).

Encryption contexts (T11/T20/C21): the old and new values are bound to invoice, field and correction time; the
reason (migration 0004) to the correction row's public id - :func:`reason_context`. The reason never enters the
audit chain (its length does).
"""

from __future__ import annotations

from typing import Any

import psycopg

from paycheck.contracts import CORRECTABLE_STATES, ExtractedField, ExtractionResult, FieldName
from paycheck.crypto.aead import FieldContext, encrypt_field
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import NotFound, StateConflict
from paycheck.ingest import analysis
from paycheck.ingest.fields import StoredField, load_fields, normalise_correction, write_field
from paycheck.ingest.service import quarantine_store
from paycheck.interfaces import Principal
from paycheck.ledger.repository import new_public_id
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow, expect_state, expect_version, get_invoice, lock_invoice

_CORRECTABLE = tuple(sorted(CORRECTABLE_STATES, key=lambda s: s.value))


def _correction_context(invoice: InvoiceRow, field: FieldName, column: str, corrected_at: Any) -> FieldContext:
    micros = int(corrected_at.timestamp() * 1_000_000)
    return FieldContext("field_correction", column, f"{invoice.public_id}.{field.value}.{micros}")


def reason_context(correction_public_id: str) -> FieldContext:
    """AAD of ``field_correction.reason_ct``: bound to the correction row's public id."""
    return FieldContext("field_correction", "reason_ct", correction_public_id)


def _corrected_extraction(fresh: ExtractionResult, stored: dict[FieldName, StoredField]) -> ExtractionResult:
    fields: dict[FieldName, ExtractedField] = dict(fresh.fields)
    for name, value in stored.items():
        if value.source == "operator" and value.value is not None:
            fields[name] = analysis.operator_field(name, value.value, validation=value.validation,
                                                   previous=fresh.fields.get(name))
    return analysis.recompute_consistency(fresh.model_copy(update={"fields": fields}))


def _invalidate(conn: psycopg.Connection[Any], invoice: InvoiceRow, at: Any) -> tuple[list[str], int]:
    approvals = fetch_all(
        conn,
        "UPDATE approval SET invalidated_at = %s, invalidation_reason = 'field_correction' "
        "WHERE invoice_id = %s AND invalidated_at IS NULL RETURNING public_id::text AS public_id",
        (at, invoice.invoice_id),
    )
    callbacks = fetch_all(
        conn,
        "UPDATE callback_verification SET invalidated_at = %s WHERE invoice_id = %s AND invalidated_at IS NULL "
        "RETURNING callback_id",
        (at, invoice.invoice_id),
    )
    return [str(r["public_id"]) for r in approvals], len(callbacks)


def correct_field(
    context: WorkflowContext,
    principal: Principal,
    invoice_public_id: str,
    field: FieldName,
    *,
    value: str,
    reason: str,
    state_version: int,
) -> None:
    normalised, validation = normalise_correction(field, value)
    with context.database.connection() as conn:
        invoice = get_invoice(conn, invoice_public_id)
        expect_version(invoice, state_version)
        expect_state(invoice, *_CORRECTABLE, message="Fields can only be corrected before the invoice is authorised.")
        document = fetch_one(conn, "SELECT encode(sha256, 'hex') AS sha, storage_name FROM stored_file WHERE file_id = %s",
                             (invoice.file_id,))
    if document is None or document["storage_name"] is None:
        raise NotFound("The document is no longer stored.")
    fresh: ExtractionResult = context.document_analyser(quarantine_store(context).get(str(document["sha"])),
                                                        settings=context.settings).extraction

    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        invoice = lock_invoice(conn, invoice_public_id)
        expect_version(invoice, state_version)
        expect_state(invoice, *_CORRECTABLE, message="Fields can only be corrected before the invoice is authorised.")
        stored = load_fields(conn, context.keyring, invoice_id=invoice.invoice_id, invoice_public_id=invoice.public_id)
        previous = stored.get(field)
        if previous is not None and previous.value == normalised and previous.source == "operator":
            raise StateConflict("The field already has this value.")
        invalidated, callbacks_invalidated = _invalidate(conn, invoice, now)
        old_ct = (encrypt_field(context.keyring, previous.value, _correction_context(invoice, field, "old_value_ct", now))
                  if previous is not None and previous.value is not None else None)
        new_ct = encrypt_field(context.keyring, normalised, _correction_context(invoice, field, "new_value_ct", now))
        correction_public_id = new_public_id()
        correction = fetch_one(
            conn,
            "INSERT INTO field_correction (public_id, invoice_id, field_name, old_value_ct, new_value_ct, reason_ct, "
            "corrected_by, corrected_at) VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s) RETURNING correction_id",
            (correction_public_id, invoice.invoice_id, field.value, old_ct, new_ct,
             encrypt_field(context.keyring, reason, reason_context(correction_public_id)), principal.user_id, now),
        )
        # Re-baseline the machine-read fields from the fresh extraction, keep every operator value, add this one.
        for name, extracted in fresh.fields.items():
            if name != field and (stored.get(name) is None or stored[name].source != "operator"):
                write_field(conn, context.keyring, invoice_id=invoice.invoice_id, invoice_public_id=invoice.public_id,
                            name=name, value=extracted.value, confidence=extracted.confidence, source=extracted.source,
                            validation=extracted.validation, page=extracted.page, bbox=extracted.bbox,
                            visual_check=extracted.visual_check)
        write_field(conn, context.keyring, invoice_id=invoice.invoice_id, invoice_public_id=invoice.public_id, name=field,
                    value=normalised, confidence=1.0, source="operator", validation=validation,
                    page=previous.page if previous else None, bbox=previous.bbox if previous else None)
        stored = load_fields(conn, context.keyring, invoice_id=invoice.invoice_id, invoice_public_id=invoice.public_id)
        extraction = _corrected_extraction(fresh, stored)
        provenance = analysis.stored_provenance(conn, invoice.message_id)
        outcome = analysis.assess_invoice(conn, context, invoice, extraction=extraction, provenance=provenance,
                                          events=events, at=now, proposer_id=principal.user_id)
        analysis.apply_outcome(conn, events, invoice, outcome, actor_user_id=principal.user_id, cause="field_correction")
        for approval_id in invalidated:
            events.add("approval.invalidated", actor_user_id=principal.user_id, object_type="invoice",
                       object_id=invoice.public_id, details={"approval_id": approval_id, "reason": "field_correction"})
        events.add("invoice.field.corrected", actor_user_id=principal.user_id, object_type="invoice",
                   object_id=invoice.public_id,
                   details={"field": field.value, "correction_id": int(correction["correction_id"]) if correction else None,
                            "correction": correction_public_id,
                            "assessment_id": outcome.assessment_id, "approvals_invalidated": len(invalidated),
                            "callbacks_invalidated": callbacks_invalidated, "reason_length": len(reason),
                            "hold_required": outcome.hold_required})
        events.flush(conn, context.audit)
