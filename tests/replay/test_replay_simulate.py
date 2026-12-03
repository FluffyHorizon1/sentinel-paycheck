"""Simulator scheduling, user re-keying and the ingest paths that do not need a full oracle run."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from paycheck.contracts import InvoiceState, Role
from paycheck.db.repositories import fetch_one
from paycheck.document.protocol import DocumentSandboxFailure, FailureReason
from paycheck.policy.context import WorkflowContext
from paycheck.replay.simulate import Simulator, load_manifest, load_users, rekey_users
from tests.replay.replay_kit import sha256_hex, sim_user
from tests.workflow.workflow_kit import create_user

pytestmark = pytest.mark.db

LONDON = ZoneInfo("Europe/London")
TUESDAY = datetime(2026, 11, 3, 10, 0, tzinfo=UTC)


def _team(clerk, clerk2, approver):
    return [sim_user(clerk), sim_user(clerk2), sim_user(approver)]


def _london(moment: datetime) -> datetime:
    return moment.astimezone(LONDON)


def test_the_simulator_requires_two_clerks_and_one_approver(workflow, clerk, approver) -> None:
    with pytest.raises(ValueError, match="two finance clerks"):
        Simulator(workflow, workflow.clock, [sim_user(clerk), sim_user(approver)], rows=[])
    with pytest.raises(ValueError, match="two finance clerks"):
        Simulator(workflow, workflow.clock, [sim_user(clerk), sim_user(clerk)], rows=[])


def test_business_hours_fridays_and_an_empty_run(workflow, clerk, clerk2, approver) -> None:
    users = _team(clerk, clerk2, approver)
    simulator = Simulator(workflow, workflow.clock, users, rows=[])
    assert simulator._fridays() == []
    summary = simulator.run()
    assert summary.invoices == 0 and summary.batches == 0 and dict(summary.final_states) == {}

    saturday = simulator.business_slot(datetime(2026, 11, 7, 15, 0, tzinfo=UTC))
    early = simulator.business_slot(datetime(2026, 11, 3, 7, 15, tzinfo=UTC))
    late = simulator.business_slot(datetime(2026, 11, 3, 18, 0, tzinfo=UTC))
    closing = simulator.business_slot(datetime(2026, 11, 3, 17, 45, tzinfo=UTC))
    friday_night = simulator.business_slot(datetime(2026, 11, 6, 18, 0, tzinfo=UTC))
    inside = simulator.business_slot(datetime(2026, 11, 3, 11, 15, tzinfo=UTC))
    assert _london(saturday).weekday() == 0 and (_london(saturday).hour, _london(saturday).minute) == (9, 30)
    assert _london(early) == _london(datetime(2026, 11, 3, 9, 30, tzinfo=UTC))
    assert _london(late).date().isoformat() == "2026-11-04" and _london(late).hour == 9
    assert _london(closing).date().isoformat() == "2026-11-04"
    assert _london(friday_night).weekday() == 0  # Friday evening rolls over the weekend
    assert _london(inside).hour == 11 and _london(inside).minute == 15

    later = simulator._later(TUESDAY, 90, "INV-1")
    following = simulator._next_working_day(datetime(2026, 11, 6, 16, 0, tzinfo=UTC), "INV-1s2")
    assert later > TUESDAY and _london(later).weekday() < 5
    assert _london(following).weekday() == 0  # the next working day after Friday is Monday


def test_rekey_replaces_finance_keys_and_load_users_checks_the_file(
        workflow, core, clerk, clerk2, approver, tmp_path, caplog) -> None:
    auditor = create_user(core, "auditor.grace", Role.SECURITY_AUDITOR)
    users = [*_team(clerk, clerk2, approver), sim_user(auditor)]

    def key_id(user_id: int) -> int:
        with workflow.database.connection() as conn:
            row = workflow.signing.active_key(conn, user_id)
        assert row is not None
        return row.signing_key_id

    clerk_before, auditor_before = key_id(clerk.user_id), key_id(auditor.user_id)
    rekey_users(workflow, users)
    assert key_id(clerk.user_id) != clerk_before
    assert key_id(auditor.user_id) == auditor_before  # an auditor never signs a payment

    ghost = tmp_path / "ghost.json"
    ghost.write_text(json.dumps({"users": [{"username": "nobody.here", "password": "x", "totp_secret": "y"}]}),
                     encoding="utf-8")
    ghost.chmod(0o600)
    with pytest.raises(ValueError, match="does not exist"):
        load_users(workflow, ghost)

    readable = tmp_path / "seed-users.json"
    readable.write_text(json.dumps({"users": [{"username": clerk.username, "password": clerk.password,
                                               "totp_secret": clerk.totp_secret}]}), encoding="utf-8")
    readable.chmod(0o644)
    caplog.set_level(logging.WARNING, logger="paycheck.replay")
    loaded = load_users(workflow, readable)
    assert "chmod 600" in caplog.text and [user.username for user in loaded] == [clerk.username]
    readable.chmod(0o600)
    caplog.clear()
    again = load_users(workflow, readable)
    assert caplog.text == "" and again[0].user_id == clerk.user_id


def _row(corpus: Path, manifest_id: str, document: bytes, *, email: bytes | None = None,
         email_sha: str | None = None, document_sha: str | None = None):
    documents = corpus / "documents"
    documents.mkdir(parents=True, exist_ok=True)
    (documents / f"{manifest_id}.pdf").write_bytes(document)
    entry: dict[str, object] = {
        "id": manifest_id, "submitted_at": TUESDAY.isoformat(), "label": "BENIGN", "fraud_class": "BENIGN",
        "document": f"documents/{manifest_id}.pdf",
        "document_sha256": document_sha if document_sha is not None else sha256_hex(document),
        "callback_outcome": "CONFIRMED", "email": None,
    }
    if email is not None:
        emails = corpus / "emails"
        emails.mkdir(parents=True, exist_ok=True)
        (emails / f"{manifest_id}.eml").write_bytes(email)
        entry["email"] = f"emails/{manifest_id}.eml"
        entry["email_sha256"] = email_sha if email_sha is not None else sha256_hex(email)
    (corpus / "manifest.jsonl").write_text(json.dumps(entry) + "\n", encoding="utf-8")
    return load_manifest(corpus)[0]


def test_ingest_refuses_a_file_whose_digest_does_not_match_the_manifest(
        workflow, clerk, clerk2, approver, tmp_path) -> None:
    simulator = Simulator(workflow, workflow.clock, _team(clerk, clerk2, approver), rows=[])
    corpus = tmp_path / "corpus"
    mismatch = _row(corpus, "BAD-DOC", b"%PDF-1.4\n% one\n", document_sha=sha256_hex(b"other"))
    with pytest.raises(ValueError, match="does not match its manifest digest"):
        simulator._ingest(mismatch)
    email = b"From: accounts@example.example\r\n\r\nhello\r\n"
    bad_email = _row(tmp_path / "email-corpus", "BAD-EML", b"%PDF-1.4\n% two\n", email=email, email_sha="ab" * 32)
    with pytest.raises(ValueError, match="does not match its manifest digest"):
        simulator._ingest(bad_email)


def test_a_sandbox_failure_is_recorded_as_analysis_failed_and_not_worked(
        core, clerk, clerk2, approver, clock, tmp_path) -> None:
    def failing(data: bytes, *, settings: object) -> None:
        raise DocumentSandboxFailure(FailureReason.TIMEOUT)

    workflow = WorkflowContext.from_core(core, document_analyser=failing, load_model=False)
    document = b"%PDF-1.4\n% failed analysis\n"
    row = _row(tmp_path / "corpus", "FAIL-1", document)
    simulator = Simulator(workflow, clock, _team(clerk, clerk2, approver), rows=[row])
    summary = simulator.run()
    assert summary.invoices == 1 and dict(summary.errors) == {} and summary.batches == 0
    decision = summary.decisions_at_analysis["FAIL-1"]
    assert decision["state"] == InvoiceState.ANALYSIS_FAILED.value
    assert summary.confusion()["analysis_failed"] == 1 and summary.confusion()["fn"] == 0
    with workflow.database.connection() as conn:
        state = fetch_one(conn, "SELECT state FROM invoice WHERE public_id = %s::uuid", (decision["invoice_id"],))
    assert state["state"] == "ANALYSIS_FAILED"
    assert summary.final_states["ANALYSIS_FAILED"] == 1


def test_an_ingest_that_the_workflow_refuses_is_counted_and_the_replay_continues(
        workflow, clerk, clerk2, approver, tmp_path, caplog) -> None:
    empty = _row(tmp_path / "corpus", "EMPTY-1", b"")
    simulator = Simulator(workflow, workflow.clock, _team(clerk, clerk2, approver), rows=[empty])
    caplog.set_level(logging.WARNING, logger="paycheck.replay")
    summary = simulator.run()
    assert summary.invoices == 0 and summary.errors["ingest:VALIDATION_ERROR"] == 1
    assert "replay step ingest refused" in caplog.text
