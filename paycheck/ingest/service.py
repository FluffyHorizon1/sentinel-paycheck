"""Invoice ingestion: upload -> quarantine -> durable record -> sandboxed analysis -> risk decision.

Sequence (docs/handoff/workflow.md has the diagram)::

    validate size + sniff magic bytes (never the client's MIME type or file name)     T29, T39
    SHA-256 both files; store in quarantine under the digest (O_EXCL, 0600, dir 0700) T39/C52
    transaction 1  stored_file(s) (dedupe on SHA-256), email_message, invoice RECEIVED,
                   audit invoice.uploaded                     -> the upload is durable before analysis
    no transaction analyse_document (sandbox: T28/T33), save PNG previews and redacted previews (0600, rendered in
                   the sandbox - this process never decodes an image, C44); analyse_message (T01-T04)
    transaction 2  invoice FOR UPDATE; document_analysis / email_authentication evidence; supplier match;
                   payee mandate; extracted fields (bank/personal ones encrypted); history as of submission;
                   features; assess (signed model or rules only); risk_assessment + reasons; RECEIVED -> HELD|READY;
                   audit invoice.analysed (latency_ms)
    failure        RECEIVED -> ANALYSIS_FAILED + audit invoice.analysis_failed {reason}; re-analysable

Nothing slow runs inside a transaction (the sandbox may take seconds; the database has a 30 s idle-in-transaction
timeout), and a crash at any point leaves either nothing or a RECEIVED/ANALYSIS_FAILED invoice whose artefacts are
in quarantine.

``replay_submitted_at`` is the only way to back-date an invoice. It exists for the corpus replay tool
(:mod:`paycheck.replay`), which calls this module directly; the HTTP route never passes it, so the submission time
of a real upload is always the server clock.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg

from paycheck.contracts import ExtractionResult, InvoiceState, MediaType, ProvenanceReport
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.document import sniff_media_type
from paycheck.errors import (
    IntegrityFailure,
    NotFound,
    PayloadTooLarge,
    SandboxFailure,
    StateConflict,
    UnsupportedMediaType,
    ValidationFailed,
)
from paycheck.ingest import analysis
from paycheck.ingest.email_meta import EmailMeta, looks_like_rfc5322, summarise_email
from paycheck.ingest.fields import replace_fields
from paycheck.ingest.storage import ContentStore, PageStore
from paycheck.interfaces import Principal
from paycheck.ledger.history import supplier_directory
from paycheck.ledger.repository import new_public_id
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow, expect_state, expect_version, lock_invoice, transition

logger = logging.getLogger("paycheck.ingest")

EMAIL_MEDIA_TYPE = "message/rfc822"


@dataclass(frozen=True)
class IngestResult:
    invoice_public_id: str
    state: InvoiceState
    duplicate_of: tuple[str, ...]
    latency_ms: int
    failure_reason: str | None = None


def quarantine_store(context: WorkflowContext) -> ContentStore:
    settings = context.settings
    return ContentStore(settings.quarantine_dir, max_bytes=max(settings.max_upload_bytes, settings.max_eml_bytes))


def page_store(context: WorkflowContext) -> PageStore:
    return PageStore(context.settings.pages_dir)


# ----------------------------------------------------------------------------------------------- validation
def validate_upload(context: WorkflowContext, document: bytes, email: bytes | None) -> MediaType:
    """Size limits first, then magic-byte sniffing of the document; the e-mail must look like RFC 5322."""
    settings = context.settings
    if not document:
        raise ValidationFailed("No invoice document was uploaded.")
    media = sniff_media_type(document, max_bytes=settings.max_upload_bytes)
    if email is not None:
        if len(email) > settings.max_eml_bytes:
            raise PayloadTooLarge("The e-mail file is too large.")
        try:
            sniff_media_type(email, max_bytes=settings.max_eml_bytes)
        except UnsupportedMediaType:
            pass
        else:
            raise UnsupportedMediaType("The e-mail must be an .eml message, not a document.")
        if not looks_like_rfc5322(email):
            raise UnsupportedMediaType("The e-mail must be an .eml message.")
    return media


# ----------------------------------------------------------------------------------------------- transaction 1
def _upsert_stored_file(conn: psycopg.Connection[Any], *, digest: str, media_type: str, size: int, uploaded_by: int,
                        at: datetime) -> tuple[int, bool]:
    row = fetch_one(
        conn,
        "INSERT INTO stored_file (public_id, sha256, media_type, size_bytes, storage_name, uploaded_by, uploaded_at) "
        "VALUES (%s::uuid, %s, %s, %s, %s, %s, %s) ON CONFLICT (sha256) DO NOTHING RETURNING file_id",
        (new_public_id(), bytes.fromhex(digest), media_type, size, digest, uploaded_by, at),
    )
    if row is not None:
        return int(row["file_id"]), True
    existing = fetch_one(conn, "SELECT file_id, media_type, storage_name FROM stored_file WHERE sha256 = %s FOR UPDATE",
                         (bytes.fromhex(digest),))
    if existing is None:  # pragma: no cover - the conflicting row cannot vanish (no DELETE grant)
        raise IntegrityFailure(detail="stored file disappeared during dedupe")
    if existing["media_type"] != media_type:
        raise UnsupportedMediaType(detail="identical bytes previously stored with another media type")
    if existing["storage_name"] is None:  # purged by retention, uploaded again: the quarantine copy was rewritten
        conn.execute("UPDATE stored_file SET storage_name = %s, purged_at = NULL WHERE file_id = %s",
                     (digest, existing["file_id"]))
    return int(existing["file_id"]), False


def _upsert_email_message(conn: psycopg.Connection[Any], *, file_id: int, meta: EmailMeta) -> int:
    row = fetch_one(
        conn,
        "INSERT INTO email_message (public_id, file_id, rfc_message_id, from_address, from_display_name, from_domain, "
        "reply_to_domain, return_path_domain, subject, sent_at, received_at) "
        "VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (file_id) DO NOTHING RETURNING message_id",
        (new_public_id(), file_id, meta.rfc_message_id, meta.from_address, meta.from_display_name, meta.from_domain,
         meta.reply_to_domain, meta.return_path_domain, meta.subject, meta.sent_at, meta.received_at),
    )
    if row is not None:
        return int(row["message_id"])
    existing = fetch_one(conn, "SELECT message_id FROM email_message WHERE file_id = %s", (file_id,))
    if existing is None:  # pragma: no cover
        raise IntegrityFailure(detail="email message disappeared during dedupe")
    conn.execute(
        "UPDATE email_message SET subject = COALESCE(subject, %s), from_address = COALESCE(from_address, %s), "
        "from_display_name = COALESCE(from_display_name, %s) WHERE message_id = %s",
        (meta.subject, meta.from_address, meta.from_display_name, existing["message_id"]),
    )
    return int(existing["message_id"])


def ingest_invoice(
    context: WorkflowContext,
    principal: Principal,
    *,
    document: bytes,
    email: bytes | None = None,
    replay_submitted_at: datetime | None = None,
) -> IngestResult:
    """Upload, store and analyse one invoice (module docstring). Raises 413/415/400 errors before storing anything."""
    started = time.perf_counter()
    settings = context.settings
    email = email or None
    media = validate_upload(context, document, email)
    now = context.clock.now()
    if replay_submitted_at is not None and replay_submitted_at.tzinfo is None:
        raise ValueError("replay_submitted_at must be timezone-aware")
    submitted_at = replay_submitted_at or now
    meta = summarise_email(email, settings, submitted_at=submitted_at) if email is not None else None

    store = quarantine_store(context)
    document_blob = store.put(document)
    email_blob = store.put(email) if email is not None else None

    invoice_public_id = new_public_id()
    with context.database.transaction() as conn:
        events = AuditEvents()
        file_id, document_new = _upsert_stored_file(conn, digest=document_blob.sha256, media_type=media.value,
                                                    size=len(document), uploaded_by=principal.user_id, at=submitted_at)
        message_id = None
        if email is not None and email_blob is not None and meta is not None:
            email_file_id, _ = _upsert_stored_file(conn, digest=email_blob.sha256, media_type=EMAIL_MEDIA_TYPE,
                                                   size=len(email), uploaded_by=principal.user_id, at=submitted_at)
            message_id = _upsert_email_message(conn, file_id=email_file_id, meta=meta)
        conn.execute(
            "INSERT INTO invoice (public_id, source, file_id, message_id, uploaded_by, submitted_at, created_at) "
            "VALUES (%s::uuid, 'UPLOAD', %s, %s, %s, %s, %s)",
            (invoice_public_id, file_id, message_id, principal.user_id, submitted_at, now),
        )
        events.add("invoice.uploaded", actor_user_id=principal.user_id, object_type="invoice",
                   object_id=invoice_public_id,
                   details={"document_sha256": document_blob.sha256, "media_type": media.value,
                            "size_bytes": len(document), "document_reused": not document_new,
                            "message_present": email is not None,
                            "message_sha256": email_blob.sha256 if email_blob else None})
        events.flush(conn, context.audit)

    received_at = meta.received_at if meta is not None else submitted_at
    return analyse_received(context, invoice_public_id, document=document, document_sha256=document_blob.sha256,
                            email=email, received_at=received_at, actor_user_id=principal.user_id, started=started)


# ----------------------------------------------------------------------------------------------- analysis
def _failure_reason(exc: SandboxFailure) -> str:
    reason = getattr(exc, "reason", None)
    value = getattr(reason, "value", None)
    return str(value) if isinstance(value, str) else "sandbox_failure"


def _run_document(context: WorkflowContext, document: bytes, document_sha256: str) -> tuple[Any, str | None]:
    try:
        result = context.document_analyser(document, settings=context.settings)
    except SandboxFailure as exc:
        return None, _failure_reason(exc)
    try:
        page_store(context).save(document_sha256, tuple(result.page_images),
                                 redacted=tuple(result.redacted_page_images))
    except IntegrityFailure:
        return None, "bad_preview"
    return result, None


def _run_message(context: WorkflowContext, email: bytes | None, *, received_at: datetime,
                 submitted_at: datetime) -> ProvenanceReport | None:
    if email is None:
        return None
    with context.database.connection() as conn:
        directory = supplier_directory(conn, as_of=submitted_at)
    report: ProvenanceReport = context.message_analyser(
        email, directory=directory, resolver=context.resolver, registry=context.registry, settings=context.settings,
        now=received_at,
    )
    return report


def record_failure(context: WorkflowContext, invoice_public_id: str, *, reason: str, actor_user_id: int | None) -> InvoiceRow:
    with context.database.transaction() as conn:
        events = AuditEvents()
        invoice = lock_invoice(conn, invoice_public_id)
        expect_state(invoice, InvoiceState.RECEIVED)
        updated = transition(conn, events, invoice, InvoiceState.ANALYSIS_FAILED, actor_user_id=actor_user_id,
                             cause="analysis_failed")
        events.add("invoice.analysis_failed", actor_user_id=actor_user_id, object_type="invoice",
                   object_id=invoice_public_id, details={"reason": reason})
        events.flush(conn, context.audit)
    return updated


def _duplicates(context: WorkflowContext, invoice_public_id: str) -> tuple[str, ...]:
    with context.database.connection() as conn:
        rows = fetch_all(
            conn,
            "SELECT o.public_id::text AS public_id FROM invoice i JOIN invoice o ON o.invoice_id <> i.invoice_id "
            "AND o.source = 'UPLOAD' AND (o.file_id = i.file_id OR (i.supplier_id IS NOT NULL "
            "AND o.supplier_id = i.supplier_id AND i.invoice_number IS NOT NULL "
            "AND lower(o.invoice_number) = lower(i.invoice_number))) "
            "WHERE i.public_id = %s::uuid ORDER BY o.submitted_at LIMIT 20",
            (invoice_public_id,),
        )
    return tuple(str(r["public_id"]) for r in rows)


def analyse_received(
    context: WorkflowContext,
    invoice_public_id: str,
    *,
    document: bytes,
    document_sha256: str,
    email: bytes | None,
    received_at: datetime,
    actor_user_id: int | None,
    started: float,
) -> IngestResult:
    """Analyse a RECEIVED invoice (upload and re-analysis share this path)."""
    with context.database.connection() as conn:
        submitted_row = fetch_one(conn, "SELECT submitted_at, message_id FROM invoice WHERE public_id = %s::uuid",
                                  (invoice_public_id,))
    if submitted_row is None:
        raise NotFound()
    submitted_at: datetime = submitted_row["submitted_at"]

    result, failure = _run_document(context, document, document_sha256)
    provenance = None
    if result is not None:
        provenance = _run_message(context, email, received_at=received_at, submitted_at=submitted_at)
        if provenance is None and email is None and submitted_row["message_id"] is not None:
            # Re-analysis after the raw e-mail was purged: reuse the verdict recorded at arrival, if any.
            with context.database.connection() as conn:
                provenance = analysis.stored_provenance(conn, submitted_row["message_id"])
    if result is None:
        failed = record_failure(context, invoice_public_id, reason=failure or "sandbox_failure", actor_user_id=actor_user_id)
        latency = int((time.perf_counter() - started) * 1000)
        logger.warning("invoice %s analysis failed reason=%s latency_ms=%d", invoice_public_id, failure, latency)
        return IngestResult(invoice_public_id, failed.state, (), latency, failure)

    extraction: ExtractionResult = result.extraction
    try:
        state = _apply_analysis(context, invoice_public_id, extraction=extraction, provenance=provenance,
                                actor_user_id=actor_user_id, started=started)
    except (NotFound, StateConflict):
        raise  # a concurrent workflow action, not an analysis failure
    except Exception as exc:
        # Fail closed and recoverable: the invoice becomes ANALYSIS_FAILED (re-analysable) rather than being
        # stranded in RECEIVED. Only the exception type and SQLSTATE are logged - database error texts can quote
        # row values.
        logger.error("invoice %s analysis transaction failed: %s sqlstate=%s", invoice_public_id,
                     type(exc).__name__, getattr(exc, "sqlstate", "-"), exc_info=context.settings.env != "prod")
        reason = "model_integrity" if isinstance(exc, IntegrityFailure) else "internal_error"
        failed = record_failure(context, invoice_public_id, reason=reason, actor_user_id=actor_user_id)
        return IngestResult(invoice_public_id, failed.state, (), int((time.perf_counter() - started) * 1000), reason)
    latency = int((time.perf_counter() - started) * 1000)
    logger.info("invoice %s analysed state=%s latency_ms=%d", invoice_public_id, state.value, latency)
    return IngestResult(invoice_public_id, state, _duplicates(context, invoice_public_id), latency)


def _apply_analysis(
    context: WorkflowContext,
    invoice_public_id: str,
    *,
    extraction: ExtractionResult,
    provenance: ProvenanceReport | None,
    actor_user_id: int | None,
    started: float,
) -> InvoiceState:
    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        invoice = lock_invoice(conn, invoice_public_id)
        expect_state(invoice, InvoiceState.RECEIVED)
        if invoice.file_id is not None:
            analysis.insert_document_analysis(conn, file_id=invoice.file_id, extraction=extraction, analysed_at=now)
        if provenance is not None and invoice.message_id is not None:
            analysis.insert_email_authentication(conn, message_id=invoice.message_id, report=provenance)
        replace_fields(conn, context.keyring, invoice_id=invoice.invoice_id, invoice_public_id=invoice.public_id,
                       fields=dict(extraction.fields))
        outcome = analysis.assess_invoice(conn, context, invoice, extraction=extraction, provenance=provenance,
                                          events=events, at=now)
        analysis.apply_outcome(conn, events, invoice, outcome, actor_user_id=actor_user_id, cause="analysis")
        events.add(
            "invoice.analysed",
            actor_user_id=actor_user_id,
            object_type="invoice",
            object_id=invoice.public_id,
            details={
                "assessment_id": outcome.assessment_id,
                "score": outcome.assessment.score,
                "band": outcome.assessment.band.value,
                "hold_required": outcome.hold_required,
                "scorer": outcome.assessment.scorer,
                "supplier_match": outcome.match_method,
                "payee": outcome.payee.kind,
                "pages": extraction.page_count,
                "ocr_used": extraction.ocr_used,
                "parser_ms": max(0, extraction.duration_ms),
                "latency_ms": int((time.perf_counter() - started) * 1000),
            },
        )
        events.flush(conn, context.audit)
    return outcome.target_state


# ----------------------------------------------------------------------------------------------- re-analysis
def reanalyse(context: WorkflowContext, principal: Principal, invoice_public_id: str, *, state_version: int) -> IngestResult:
    """ANALYSIS_FAILED -> RECEIVED -> analysis again (e.g. after a sandbox time-out under load)."""
    started = time.perf_counter()
    with context.database.transaction() as conn:
        events = AuditEvents()
        invoice = lock_invoice(conn, invoice_public_id)
        expect_version(invoice, state_version)
        expect_state(invoice, InvoiceState.ANALYSIS_FAILED, message="Only invoices whose analysis failed can be re-analysed.")
        document_row = fetch_one(conn, "SELECT encode(sha256, 'hex') AS sha, storage_name FROM stored_file WHERE file_id = %s",
                                 (invoice.file_id,))
        email_row = fetch_one(
            conn,
            "SELECT encode(f.sha256, 'hex') AS sha, f.storage_name, m.received_at FROM email_message m "
            "JOIN stored_file f ON f.file_id = m.file_id WHERE m.message_id = %s",
            (invoice.message_id,),
        ) if invoice.message_id is not None else None
        if document_row is None or document_row["storage_name"] is None:
            raise NotFound("The document is no longer stored, so it cannot be re-analysed.")
        transition(conn, events, invoice, InvoiceState.RECEIVED, actor_user_id=principal.user_id, cause="reanalysis")
        events.add("invoice.reanalysis_requested", actor_user_id=principal.user_id, object_type="invoice",
                   object_id=invoice.public_id, details={"state_version": state_version})
        events.flush(conn, context.audit)
    store = quarantine_store(context)
    document = store.get(str(document_row["sha"]))
    email = None
    received_at = invoice.submitted_at
    if email_row is not None and email_row["storage_name"] is not None:
        email = store.get(str(email_row["sha"]))
        received_at = email_row["received_at"]
    return analyse_received(context, invoice.public_id, document=document, document_sha256=str(document_row["sha"]),
                            email=email, received_at=received_at, actor_user_id=principal.user_id, started=started)
