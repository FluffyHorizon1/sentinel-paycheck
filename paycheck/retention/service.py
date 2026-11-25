"""Retention schedule (UK GDPR Art. 5(1)(e) storage limitation; rules in the ``retention_rule`` table).

``run_retention`` (application role, ``paycheck retention run [--dry-run]``):

=================  ================  =========================================================================
data class         default           action
=================  ================  =========================================================================
email_raw          90 days           delete the raw ``.eml`` from quarantine (``stored_file.purged_at``) and
                                     null ``email_message.subject/from_address/from_display_name``; the
                                     PII-free authentication verdict (``email_authentication``) is kept
invoice_document   2190 days         delete the document, its PNG previews and their redacted versions
                                     (HMRC: VAT records 6 years)
callback_notes     2190 days         remove the name of the person spoken to and the notes of each call-back;
                                     the verification record (who, when, number id, outcome) stays
session            30 days           delete authentication sessions that ended more than 30 days ago
payment_export     90 days           delete the exported payment CSV (plaintext payee bank details) once the
                                     bank upload can be reconciled; ``payment_batch.file_purged_at`` records it.
                                     The batch row, its items, the signed manifest and signature remain, so the
                                     payment stays provable; downloads are then refused (404, audited)
=================  ================  =========================================================================

Ages are measured from the *last use* of an artefact (a byte-identical re-upload restarts the clock; a payment file
from its batch's creation), using the workflow clock. Database changes commit first, together with the
``retention.purged`` audit event; files are deleted afterwards and every run re-sweeps purged rows whose file still
exists, so a failed deletion is retried rather than leaving a row that claims a purge that did not happen.

``purge_rejected_mandates`` (rule ``rejected_mandate``, 730 days) removes the plaintext bank details and evidence
of REJECTED mandates while keeping their blind index for mule detection. ``mandate_guard`` allows that change only
to the owner role, so it is a separate command (``paycheck retention purge-rejected-mandates``) run with the owner
connection (``PAYCHECK_ADMIN_DSN``), never by the web application.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any

import psycopg

from paycheck.auth.clock import Clock
from paycheck.config import Settings
from paycheck.db import Database
from paycheck.db.repositories import execute, fetch_all
from paycheck.export.service import MAX_EXPORT_BYTES
from paycheck.ingest.storage import NAME_RE, ContentStore, PageStore
from paycheck.interfaces import AuditLog

logger = logging.getLogger("paycheck.retention")

BATCH_LIMIT = 10_000
DEFAULT_DAYS = {"email_raw": 90, "invoice_document": 2190, "callback_notes": 2190, "session": 30, "rejected_mandate": 730,
                "payment_export": 90}


@dataclass(frozen=True)
class RetentionReport:
    dry_run: bool
    emails: int
    documents: int
    callbacks: int
    sessions: int
    files_deleted: int
    page_folders_deleted: int
    payment_files: int = 0  # batches whose CSV is due (dry run) or was marked purged in this run
    payment_files_deleted: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def retention_days(conn: psycopg.Connection[Any]) -> dict[str, int]:
    days = dict(DEFAULT_DAYS)
    for row in fetch_all(conn, "SELECT data_class, retain_days FROM retention_rule"):
        days[str(row["data_class"])] = int(row["retain_days"])
    return days


def _stale_files(conn: psycopg.Connection[Any], *, email: bool, cutoff: datetime) -> list[dict[str, Any]]:
    if email:
        return fetch_all(
            conn,
            "SELECT f.file_id, encode(f.sha256, 'hex') AS sha FROM stored_file f WHERE f.media_type = 'message/rfc822' "
            "AND f.purged_at IS NULL AND greatest(f.uploaded_at, coalesce((SELECT max(i.submitted_at) FROM invoice i "
            "JOIN email_message m ON m.message_id = i.message_id WHERE m.file_id = f.file_id), f.uploaded_at)) < %s "
            "ORDER BY f.file_id LIMIT %s FOR UPDATE OF f SKIP LOCKED",
            (cutoff, BATCH_LIMIT),
        )
    return fetch_all(
        conn,
        "SELECT f.file_id, encode(f.sha256, 'hex') AS sha FROM stored_file f WHERE f.media_type <> 'message/rfc822' "
        "AND f.purged_at IS NULL AND greatest(f.uploaded_at, coalesce((SELECT max(i.submitted_at) FROM invoice i "
        "WHERE i.file_id = f.file_id), f.uploaded_at)) < %s ORDER BY f.file_id LIMIT %s FOR UPDATE OF f SKIP LOCKED",
        (cutoff, BATCH_LIMIT),
    )


def run_retention(database: Database, settings: Settings, audit: AuditLog, clock: Clock, *,
                  dry_run: bool = False) -> RetentionReport:
    now = clock.now()
    with database.transaction() as conn:
        days = retention_days(conn)
        emails = _stale_files(conn, email=True, cutoff=now - timedelta(days=days["email_raw"]))
        documents = _stale_files(conn, email=False, cutoff=now - timedelta(days=days["invoice_document"]))
        callbacks = fetch_all(conn, "SELECT callback_id FROM callback_verification WHERE pii_purged_at IS NULL "
                                    "AND performed_at < %s ORDER BY callback_id LIMIT %s",
                              (now - timedelta(days=days["callback_notes"]), BATCH_LIMIT))
        session_cutoff = now - timedelta(days=days["session"])
        sessions_row = fetch_all(conn, "SELECT count(*) AS n FROM user_session "
                                       "WHERE coalesce(revoked_at, least(idle_expires_at, absolute_expires_at)) < %s",
                                 (session_cutoff,))
        session_count = int(sessions_row[0]["n"]) if sessions_row else 0
        exports = fetch_all(conn, "SELECT batch_id, storage_name FROM payment_batch WHERE file_purged_at IS NULL "
                                  "AND created_at < %s ORDER BY batch_id LIMIT %s FOR UPDATE SKIP LOCKED",
                            (now - timedelta(days=days["payment_export"]), BATCH_LIMIT))
        if not dry_run:
            file_ids = [int(r["file_id"]) for r in emails + documents]
            if file_ids:
                execute(conn, "UPDATE stored_file SET storage_name = NULL, purged_at = %s WHERE file_id = ANY(%s)",
                        (now, file_ids))
            if emails:
                execute(conn, "UPDATE email_message SET subject = NULL, from_address = NULL, from_display_name = NULL "
                              "WHERE file_id = ANY(%s)", ([int(r["file_id"]) for r in emails],))
            if callbacks:
                execute(conn, "UPDATE callback_verification SET spoke_to_ct = NULL, notes_ct = NULL, pii_purged_at = %s "
                              "WHERE callback_id = ANY(%s)", (now, [int(r["callback_id"]) for r in callbacks]))
            session_count = execute(conn, "DELETE FROM user_session "
                                          "WHERE coalesce(revoked_at, least(idle_expires_at, absolute_expires_at)) < %s",
                                    (session_cutoff,))
            if exports:
                execute(conn, "UPDATE payment_batch SET file_purged_at = %s WHERE batch_id = ANY(%s)",
                        (now, [int(r["batch_id"]) for r in exports]))
            audit.append(conn, action="retention.purged", actor_user_id=None,
                         details={"raw_messages": len(emails), "documents": len(documents), "callbacks": len(callbacks),
                                  "sessions": session_count, "payment_files": len(exports), "dry_run": False})
    if dry_run:
        return RetentionReport(True, len(emails), len(documents), len(callbacks), session_count, 0, 0,
                               payment_files=len(exports))
    deleted, folders = _delete_files(database, settings, [str(r["sha"]) for r in emails], [str(r["sha"]) for r in documents])
    exported = _delete_exports(database, settings, [str(r["storage_name"]) for r in exports])
    return RetentionReport(False, len(emails), len(documents), len(callbacks), session_count, deleted, folders,
                           payment_files=len(exports), payment_files_deleted=exported)


def _delete_files(database: Database, settings: Settings, emails: list[str], documents: list[str]) -> tuple[int, int]:
    quarantine = ContentStore(settings.quarantine_dir, max_bytes=max(settings.max_upload_bytes, settings.max_eml_bytes))
    pages = PageStore(settings.pages_dir)
    with database.connection() as conn:  # re-sweep earlier purges whose file deletion did not happen
        swept = fetch_all(conn, "SELECT encode(sha256, 'hex') AS sha, media_type FROM stored_file "
                                "WHERE purged_at IS NOT NULL ORDER BY purged_at DESC LIMIT %s", (BATCH_LIMIT,))
    document_names = set(documents) | {str(r["sha"]) for r in swept if r["media_type"] != "message/rfc822"}
    names = set(emails) | document_names | {str(r["sha"]) for r in swept}
    deleted = folders = 0
    for name in sorted(names):
        if not NAME_RE.fullmatch(name):
            continue
        try:
            deleted += int(quarantine.delete(name))
            if name in document_names:
                folders += int(pages.delete(name))
        except OSError as exc:
            logger.error("retention could not delete a quarantined file (%s); it will be retried", exc.strerror)
    return deleted, folders


def _delete_exports(database: Database, settings: Settings, names: list[str]) -> int:
    """Delete purged payment files, re-sweeping earlier purges whose deletion did not happen."""
    store = ContentStore(settings.exports_dir, max_bytes=MAX_EXPORT_BYTES)
    with database.connection() as conn:
        swept = fetch_all(conn, "SELECT storage_name FROM payment_batch WHERE file_purged_at IS NOT NULL "
                                "ORDER BY file_purged_at DESC LIMIT %s", (BATCH_LIMIT,))
    deleted = 0
    for name in sorted(set(names) | {str(r["storage_name"]) for r in swept}):
        if not NAME_RE.fullmatch(name):
            continue
        try:
            deleted += int(store.delete(name))
        except OSError as exc:
            logger.error("retention could not delete a payment file (%s); it will be retried", exc.strerror)
    return deleted


def purge_rejected_mandates(owner_conn: psycopg.Connection[Any], audit: AuditLog, clock: Clock, *,
                            dry_run: bool = False) -> int:
    """Owner role only: remove plaintext of REJECTED mandates older than the ``rejected_mandate`` rule."""
    now = clock.now()
    with owner_conn.transaction():
        days = retention_days(owner_conn)
        rows = fetch_all(
            owner_conn,
            "SELECT mandate_id FROM bank_mandate WHERE status = 'REJECTED' AND proposed_at < %s "
            "AND (sort_code_ct IS NOT NULL OR account_number_ct IS NOT NULL OR iban_ct IS NOT NULL "
            "OR account_name_ct IS NOT NULL OR evidence_ct IS NOT NULL) ORDER BY mandate_id LIMIT %s FOR UPDATE",
            (now - timedelta(days=days["rejected_mandate"]), BATCH_LIMIT),
        )
        if dry_run or not rows:
            return len(rows)
        execute(owner_conn, "UPDATE bank_mandate SET sort_code_ct = NULL, account_number_ct = NULL, iban_ct = NULL, "
                            "account_name_ct = NULL, evidence_ct = NULL WHERE mandate_id = ANY(%s)",
                ([int(r["mandate_id"]) for r in rows],))
        audit.append(owner_conn, action="retention.purged", actor_user_id=None,
                     details={"rejected_mandates": len(rows), "role": "owner", "dry_run": False})
    return len(rows)
