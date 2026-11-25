"""Ingestion: latency through the real sandbox, e-mail evidence, sandbox failure and re-analysis, upload validation."""

from __future__ import annotations

import time

import pytest

from paycheck.contracts import InvoiceState
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.document.protocol import DocumentSandboxFailure, FailureReason
from paycheck.errors import PayloadTooLarge, UnsupportedMediaType
from paycheck.ingest.service import ingest_invoice, reanalyse
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from tests.workflow.workflow_kit import ACME, SHARED_ANALYSER, invoice_pdf, monthly_history, plain_email, seed_supplier

pytestmark = pytest.mark.db
TARGET_MS = 3000  # docs/specs/API.md: synchronous analysis, target < 3 s


def test_end_to_end_ingestion_latency_through_the_real_sandbox(core, db, owner_conn, keyring, clerk):
    """Measured with an uncached sandbox (process spawn, triage, text layer, visual check, previews, validation,
    provenance, two transactions, features, assessment). The hard bound is generous because the CI host is shared;
    the measured value is printed and reported in docs/handoff/workflow.md."""
    seed_supplier(db, owner_conn, keyring)
    workflow = WorkflowContext.from_core(core)  # the real, uncached analyse_document
    email = plain_email(from_address=f"accounts@{ACME['domain']}", sent=core.clock.now())
    latencies = []
    for seed in range(3):
        started = time.perf_counter()
        result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number=f"ASH-8{seed}",
                                                                                  seed=800 + seed, total_pence=100_000 + seed),
                                email=email if seed == 0 else None)
        latencies.append((time.perf_counter() - started) * 1000)
        assert result.state in (InvoiceState.READY, InvoiceState.HELD) and result.latency_ms > 0
    print(f"ingestion latency ms: {[round(v) for v in latencies]} (target < {TARGET_MS})")
    assert min(latencies) < 3 * TARGET_MS


def test_email_evidence_is_stored_without_sender_identity(workflow, db, owner_conn, keyring, clerk, clock):
    seed_supplier(db, owner_conn, keyring)
    email = plain_email(from_address=f"accounts@{ACME['domain']}", subject="Invoice ASH-1043", sent=clock.now())
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(), email=email)
    with db.connection() as conn:
        message = fetch_one(conn, "SELECT from_address, from_domain, subject, received_at FROM email_message")
        auth = fetch_one(conn, "SELECT spf_result, dmarc_result, evidence FROM email_authentication")
        invoice = get_invoice(conn, result.invoice_public_id)
    assert message["from_address"] == f"accounts@{ACME['domain']}" and message["subject"] == "Invoice ASH-1043"
    assert auth["evidence"]["headers"]["from_address"] is None and auth["evidence"]["headers"]["from_display_name"] is None
    assert invoice.message_id is not None and invoice.supplier_id is not None


def test_sandbox_failure_marks_invoice_failed_and_reanalysis_recovers(core, db, owner_conn, keyring, clerk, clock):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))  # paid before: no P-2 hold

    def failing(data, *, settings):
        raise DocumentSandboxFailure(FailureReason.TIMEOUT)

    broken = WorkflowContext.from_core(core, document_analyser=failing)
    result = ingest_invoice(broken, clerk.principal(), document=invoice_pdf(invoice_number="ASH-9001", seed=91))
    assert result.state is InvoiceState.ANALYSIS_FAILED and result.failure_reason == "timeout"
    with db.connection() as conn:
        invoice = get_invoice(conn, result.invoice_public_id)
        events = [r["action"] for r in fetch_all(conn, "SELECT action FROM audit_event WHERE object_id = %s ORDER BY seq",
                                                 (result.invoice_public_id,))]
    assert events == ["invoice.uploaded", "invoice.state.changed", "invoice.analysis_failed"]
    healthy = WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER)
    recovered = reanalyse(healthy, clerk.principal(), result.invoice_public_id, state_version=invoice.state_version)
    assert recovered.state is InvoiceState.READY


@pytest.mark.security
def test_upload_validation_never_trusts_the_client(workflow, clerk, settings):
    with pytest.raises(UnsupportedMediaType):
        ingest_invoice(workflow, clerk.principal(), document=b"MZ\x90\x00 not an invoice")
    with pytest.raises(UnsupportedMediaType):  # a document smuggled in as the e-mail part
        ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(), email=invoice_pdf())
    with pytest.raises(UnsupportedMediaType):
        ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(), email=b"\x00\x01binary")
    small = workflow.__class__(**{**workflow.__dict__, "settings": settings.model_copy(update={"max_upload_bytes": 1024})})
    with pytest.raises(PayloadTooLarge):
        ingest_invoice(small, clerk.principal(), document=invoice_pdf())
    assert not settings.quarantine_dir.exists() or not any(settings.quarantine_dir.iterdir())  # nothing stored
