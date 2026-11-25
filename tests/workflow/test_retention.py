"""Retention schedule: raw e-mails after 90 days, documents/previews after 6 years, call-back PII, sessions,
dry runs, and the owner-only purge of rejected-mandate plaintext."""

from __future__ import annotations

import pytest

from paycheck.api.schemas import CallbackChecklist
from paycheck.contracts import CallbackOutcome
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.ingest.service import ingest_invoice
from paycheck.policy import callbacks
from paycheck.policy.invoice_state import get_invoice
from paycheck.retention import purge_rejected_mandates, run_retention
from tests.workflow.workflow_kit import ACME, FRAUD_BANK, invoice_pdf, plain_email, seed_supplier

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
                              notes="Left a message", state_version=invoice.state_version)
    files = _files(workflow)
    email_sha, doc_sha = files["message/rfc822"]["sha"], files["application/pdf"]["sha"]
    assert (settings.quarantine_dir / email_sha).is_file() and (settings.pages_dir / doc_sha / "0.png").is_file()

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
                              notes=None, state_version=invoice.state_version)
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
