"""Retention schedule: raw e-mails after 90 days, documents/previews after 6 years, call-back PII, sessions,
payment files after 90 days (the signed batch stays), dry runs, and the owner-only purge of rejected-mandate
plaintext."""

from __future__ import annotations

from datetime import timedelta

import psycopg
import pytest

from paycheck.api.schemas import CallbackChecklist
from paycheck.contracts import ApprovalDecision, CallbackOutcome, InvoiceState
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import NotFound
from paycheck.export.service import create_batch, download, list_batches, signature_document
from paycheck.ingest.service import ingest_invoice
from paycheck.policy import approvals, callbacks
from paycheck.policy.invoice_state import get_invoice
from paycheck.policy.records import callbacks_for
from paycheck.retention import purge_rejected_mandates, run_retention
from tests.workflow.workflow_kit import ACME, FRAUD_BANK, invoice_pdf, monthly_history, plain_email, seed_supplier

pytestmark = pytest.mark.db


def _files(workflow):
    with workflow.database.connection() as conn:
        return {r["media_type"]: r for r in fetch_all(conn, "SELECT media_type, storage_name, purged_at, "
                                                            "encode(sha256, 'hex') AS sha FROM stored_file")}


def test_retention_purges_files_previews_callback_pii_and_sessions(workflow, core, db, owner_conn, keyring, clerk, clock,
                                                                   settings):
    ledger = seed_supplier(db, owner_conn, keyring)
    email = plain_email(from_address=f"accounts@{ACME['domain']}", sent=clock.now())
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"]), email=email)
    with workflow.database.connection() as conn:
        invoice = get_invoice(conn, result.invoice_public_id)
    callbacks.record_callback(workflow, clerk.principal(), result.invoice_public_id, contact_public_id=ledger.contact_public_id,
                              outcome=CallbackOutcome.NO_ANSWER, spoke_to="Reception desk",
                              checklist=CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True,
                                                          confirmed_sort_code=False, confirmed_account_number=False,
                                                          confirmed_account_name=False, confirmed_amount=False),
                              notes="Left a message", state_version=invoice.state_version, password=clerk.password,
                              totp_code=clerk.next_totp(clock))
    files = _files(workflow)
    email_sha, doc_sha = files["message/rfc822"]["sha"], files["application/pdf"]["sha"]
    assert (settings.quarantine_dir / email_sha).is_file() and (settings.pages_dir / doc_sha / "0.png").is_file()
    assert (settings.pages_dir / doc_sha / "0.redacted.png").is_file()  # removed with the folder below

    clock.advance(days=89)
    assert run_retention(db, settings, workflow.audit, clock).emails == 0
    clock.advance(days=2)
    dry = run_retention(db, settings, workflow.audit, clock, dry_run=True)
    assert dry.emails == 1 and (settings.quarantine_dir / email_sha).is_file()
    report = run_retention(db, settings, workflow.audit, clock)
    assert report.emails == 1 and report.documents == 0 and report.files_deleted >= 1
    assert not (settings.quarantine_dir / email_sha).exists() and (settings.quarantine_dir / doc_sha).is_file()
    with db.connection() as conn:
        message = fetch_one(conn, "SELECT subject, from_address, from_display_name FROM email_message")
        evidence = fetch_one(conn, "SELECT spf_result FROM email_authentication")
    assert message == {"subject": None, "from_address": None, "from_display_name": None}
    assert evidence is not None  # the PII-free verdict outlives the raw message

    clock.advance(days=2190)
    report = run_retention(db, settings, workflow.audit, clock)
    assert report.documents == 1 and report.callbacks == 1 and report.page_folders_deleted == 1
    assert not (settings.quarantine_dir / doc_sha).exists() and not (settings.pages_dir / doc_sha).exists()
    with db.connection() as conn:
        callback = fetch_one(conn, "SELECT spoke_to_ct, notes_ct, pii_purged_at, outcome FROM callback_verification")
        purged = fetch_all(conn, "SELECT storage_name, purged_at FROM stored_file")
        events = fetch_all(conn, "SELECT 1 FROM audit_event WHERE action = 'retention.purged'")
    assert callback["spoke_to_ct"] is None and callback["notes_ct"] is None and callback["pii_purged_at"] is not None
    assert callback["outcome"] == "NO_ANSWER"
    with db.connection() as conn:  # the purge removes the free text, not the performer's signed attestation (N1)
        assert [c.signature_valid for c in callbacks_for(conn, workflow, invoice.invoice_id)] == [True]
    assert all(r["storage_name"] is None and r["purged_at"] is not None for r in purged)
    assert len(events) == 3  # dry runs are not audited


def test_rejected_mandate_plaintext_is_purged_by_the_owner_only(workflow, db, owner_conn, keyring, clerk, clock):
    ledger = seed_supplier(db, owner_conn, keyring)
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"]))
    with workflow.database.connection() as conn:
        invoice = get_invoice(conn, result.invoice_public_id)
    callbacks.record_callback(workflow, clerk.principal(), result.invoice_public_id, contact_public_id=ledger.contact_public_id,
                              outcome=CallbackOutcome.DENIED, spoke_to="Jo Example",
                              checklist=CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True,
                                                          confirmed_sort_code=False, confirmed_account_number=False,
                                                          confirmed_account_name=False, confirmed_amount=False),
                              notes=None, state_version=invoice.state_version, password=clerk.password,
                              totp_code=clerk.next_totp(clock))
    # No column grant: the application role can never strip bank details.
    with pytest.raises(Exception, match="permission denied"), db.transaction() as conn:
        conn.execute("UPDATE bank_mandate SET sort_code_ct = NULL WHERE status = 'REJECTED'")
    clock.advance(days=731)
    assert purge_rejected_mandates(owner_conn, workflow.audit, clock, dry_run=True) == 1
    assert purge_rejected_mandates(owner_conn, workflow.audit, clock) == 1
    with db.connection() as conn:
        mandate = fetch_one(conn, "SELECT sort_code_ct, account_number_ct, account_bidx FROM bank_mandate "
                                  "WHERE status = 'REJECTED'")
    assert mandate["sort_code_ct"] is None and mandate["account_number_ct"] is None and mandate["account_bidx"]
    assert purge_rejected_mandates(owner_conn, workflow.audit, clock) == 0  # idempotent


def _sign(workflow, user, invoice_id, clock, stage):
    with workflow.database.connection() as conn:
        invoice = get_invoice(conn, invoice_id)
    approvals.approve(workflow, user.principal(), invoice_id, stage=stage, decision=ApprovalDecision.APPROVE,
                      password=user.password, totp_code=user.next_totp(clock), acknowledged=[], comment=None,
                      state_version=invoice.state_version)


@pytest.mark.security
def test_payment_files_are_deleted_after_90_days_while_the_signed_batch_remains(workflow, db, owner_conn, keyring, clerk,
                                                                                approver, clock, settings):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-9001", seed=91,
                                                                              total_pence=101_100))
    assert result.state is InvoiceState.READY
    _sign(workflow, clerk, result.invoice_public_id, clock, 1)
    _sign(workflow, approver, result.invoice_public_id, clock, 2)
    batch_id = create_batch(workflow, approver.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=2),
                            password=approver.password, totp_code=approver.next_totp(clock))
    with db.connection() as conn:
        batch = fetch_one(conn, "SELECT storage_name, file_purged_at FROM payment_batch")
    path = settings.exports_dir / batch["storage_name"]
    assert path.is_file() and batch["file_purged_at"] is None

    clock.advance(days=89)
    assert run_retention(db, settings, workflow.audit, clock).payment_files == 0
    clock.advance(days=2)
    dry = run_retention(db, settings, workflow.audit, clock, dry_run=True)
    assert dry.payment_files == 1 and path.is_file()
    report = run_retention(db, settings, workflow.audit, clock)
    assert report.payment_files == 1 and report.payment_files_deleted == 1 and not path.exists()
    assert run_retention(db, settings, workflow.audit, clock).payment_files == 0  # idempotent

    with db.connection() as conn:
        kept = fetch_one(conn, "SELECT file_purged_at, manifest IS NOT NULL AS manifest, item_count FROM payment_batch")
        items = fetch_all(conn, "SELECT 1 FROM payment_batch_item")
        purged = fetch_all(conn, "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' AS d FROM audit_event "
                                 "WHERE action = 'retention.purged' ORDER BY seq")
    assert kept["file_purged_at"] is not None and kept["manifest"] and kept["item_count"] == 1 and len(items) == 1
    assert [e["d"]["payment_files"] for e in purged] == [0, 1, 0]  # day 89, day 91, idempotent re-run (dry runs unaudited)
    assert signature_document(workflow, batch_id)["manifest"]["batch_id"] == batch_id  # still provable
    assert [view.signature_valid for view in list_batches(workflow)] == [True]
    with pytest.raises(NotFound, match="retention schedule"):
        download(workflow, approver.principal(), batch_id)
    with db.connection() as conn:
        refused = fetch_all(conn, "SELECT actor_user_id FROM audit_event WHERE action = 'export.download_refused'")
    assert [r["actor_user_id"] for r in refused] == [approver.user_id]

    # Only the purge time is writable by the application, and a purge can be neither undone nor re-dated.
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.connection() as conn:
        conn.execute("UPDATE payment_batch SET total_pence = 1")
    for statement in ("UPDATE payment_batch SET file_purged_at = NULL",
                      "UPDATE payment_batch SET file_purged_at = file_purged_at + interval '1 day'",
                      "UPDATE payment_batch SET manifest = 'x'::bytea"):
        with pytest.raises(psycopg.errors.CheckViolation):
            owner_conn.execute(statement)
