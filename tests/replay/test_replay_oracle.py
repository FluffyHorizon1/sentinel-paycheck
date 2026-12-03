"""Oracle replay of a few synthetic invoices: call-backs, sign-off and the Friday payment run.

The documents are the in-memory invoices from the workflow kit, not the 1,000-row evaluation corpus.
A payee change needs two confirmers, so the seeded finance manager (clerk and approver) is in the caller
pool; uploading and approving stay with the single-role users.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from paycheck.contracts import InvoiceState, Role
from paycheck.db.repositories import fetch_one
from paycheck.ml.datasets import FeatureDataset
from paycheck.replay.simulate import Simulator, load_manifest, rekey_users, write_outputs
from tests.replay.replay_kit import sha256_hex, sim_user
from tests.workflow.workflow_kit import (
    FRAUD_BANK,
    NEW_BANK,
    create_user,
    invoice_pdf,
    monthly_history,
    plain_email,
    seed_supplier,
)

pytestmark = pytest.mark.db

TUESDAY = datetime(2026, 11, 3, 10, 0, tzinfo=UTC)
TUESDAY_EMAIL = datetime(2026, 11, 3, 11, 30, tzinfo=UTC)
TUESDAY_FRAUD = datetime(2026, 11, 3, 12, 30, tzinfo=UTC)
MONDAY = datetime(2026, 11, 9, 10, 0, tzinfo=UTC)
MONDAY_DENIED = datetime(2026, 11, 9, 11, 0, tzinfo=UTC)
MONDAY_UNKNOWN = datetime(2026, 11, 9, 12, 0, tzinfo=UTC)


def _add(corpus: Path, entries: list[dict[str, object]], manifest_id: str, submitted: datetime, document: bytes, *,
         label: str, fraud_class: str, outcome: str = "CONFIRMED", email: bytes | None = None) -> None:
    relative = f"documents/{manifest_id}.pdf"
    path = corpus / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(document)
    entry: dict[str, object] = {
        "id": manifest_id, "submitted_at": submitted.isoformat(), "label": label, "fraud_class": fraud_class,
        "document": relative, "document_sha256": sha256_hex(document), "callback_outcome": outcome, "email": None,
    }
    if email is not None:
        email_path = corpus / "emails" / f"{manifest_id}.eml"
        email_path.parent.mkdir(parents=True, exist_ok=True)
        email_path.write_bytes(email)
        entry["email"] = f"emails/{manifest_id}.eml"
        entry["email_sha256"] = sha256_hex(email)
    entries.append(entry)


def test_oracle_replay_pays_genuine_invoices_and_refuses_frauds(
        workflow, db, owner_conn, keyring, core, clerk, clerk2, approver, clock, tmp_path) -> None:
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    manager = create_user(core, "manager.isla", Role.FINANCE_CLERK, Role.FINANCE_APPROVER)
    users = [sim_user(clerk), sim_user(clerk2), sim_user(manager), sim_user(approver)]
    rekey_users(workflow, users)

    corpus = tmp_path / "corpus"
    entries: list[dict[str, object]] = []
    _add(corpus, entries, "BEN-1", TUESDAY, invoice_pdf(invoice_number="ASH-7101", invoice_date=date(2026, 11, 3),
                                                        total_pence=131_250, seed=1),
         label="BENIGN", fraud_class="BENIGN")
    _add(corpus, entries, "EMPTY-1", TUESDAY, b"", label="BENIGN", fraud_class="BENIGN")
    _add(corpus, entries, "EML-1", TUESDAY_EMAIL,
         invoice_pdf(invoice_number="ASH-7102", invoice_date=date(2026, 11, 3), total_pence=108_400, seed=2),
         label="BENIGN", fraud_class="BENIGN",
         email=plain_email(from_address="accounts@ashcombe-office.co.uk", subject="Invoice ASH-7102",
                           sent=TUESDAY_EMAIL))
    _add(corpus, entries, "UNH-1", TUESDAY_FRAUD,
         invoice_pdf(invoice_number="ASH-7103", invoice_date=date(2026, 11, 3), total_pence=154_000, seed=3),
         label="FRAUD", fraud_class="DUPLICATE_OR_INFLATED")
    _add(corpus, entries, "CHG-1", MONDAY,
         invoice_pdf(invoice_number="ASH-7104", invoice_date=date(2026, 11, 9), total_pence=142_600, seed=4,
                     sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"]),
         label="BENIGN", fraud_class="BENIGN")
    _add(corpus, entries, "DEN-1", MONDAY_DENIED,
         invoice_pdf(invoice_number="ASH-7105", invoice_date=date(2026, 11, 9), total_pence=87_350, seed=5,
                     sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
                     account_name=FRAUD_BANK["account_name"]),
         label="FRAUD", fraud_class="VENDOR_ACCOUNT_TAKEOVER", outcome="DENIED")
    _add(corpus, entries, "UNK-1", MONDAY_UNKNOWN,
         invoice_pdf(invoice_number="PL-1", invoice_date=date(2026, 11, 9), total_pence=64_000, seed=6,
                     supplier_name="Pebble Lane Catering Ltd", vat_number="GB000000000", company_number="05550001",
                     sort_code="040055", account_number="77889900", account_name="PEBBLE LANE CATERING LTD"),
         label="FRAUD", fraud_class="LOOKALIKE_DOMAIN")
    # Written out of time order so the loader's sort is what the simulator sees.
    (corpus / "manifest.jsonl").write_text("".join(json.dumps(entry) + "\n" for entry in reversed(entries)),
                                           encoding="utf-8")
    rows = load_manifest(corpus)
    assert [row.submitted_at for row in rows] == sorted(row.submitted_at for row in rows)
    assert {row.manifest_id for row in rows} == {"BEN-1", "EMPTY-1", "EML-1", "UNH-1", "CHG-1", "DEN-1", "UNK-1"}
    by_id = {row.manifest_id: row for row in rows}

    simulator = Simulator(workflow, clock, users, rows)
    assert manager.username in [user.username for user in simulator.callers]
    assert manager.username not in [user.username for user in simulator.clerks]
    summary = simulator.run()

    assert summary.invoices == 6 and len(summary.latencies_ms) == 6
    assert dict(summary.errors) == {"ingest:VALIDATION_ERROR": 1}
    assert summary.batches == 2
    decisions = summary.decisions_at_analysis
    assert decisions["BEN-1"]["state"] == "READY" and decisions["BEN-1"]["hold_required"] is False
    assert decisions["EML-1"]["invoice_id"] == summary.invoice_map["EML-1"]
    assert decisions["UNH-1"]["state"] == "READY" and decisions["UNH-1"]["label"] == "FRAUD"
    assert decisions["CHG-1"]["state"] == "HELD" and decisions["CHG-1"]["hold_required"] is True
    assert decisions["DEN-1"]["state"] == "HELD" and decisions["DEN-1"]["label"] == "FRAUD"
    assert decisions["UNK-1"]["state"] == "HELD"
    assert "EMPTY-1" not in decisions
    cells = summary.confusion()
    assert cells["tn"] >= 1 and cells["fn"] >= 1 and cells["fp"] >= 1 and cells["tp"] >= 1

    def state(manifest_id: str) -> InvoiceState:
        return simulator._state(summary.invoice_map[manifest_id]).state

    assert state("BEN-1") is InvoiceState.BATCHED
    assert state("EML-1") is InvoiceState.BATCHED
    assert state("CHG-1") is InvoiceState.BATCHED
    assert state("UNH-1") is InvoiceState.REJECTED
    assert state("DEN-1") is InvoiceState.REJECTED
    assert state("UNK-1") is InvoiceState.REJECTED
    with db.connection() as conn:
        assert fetch_one(conn, "SELECT count(*) AS n FROM payment_batch")["n"] == 2

    outputs = write_outputs(workflow, summary, corpus, tmp_path / "out")
    map_text = Path(outputs["invoice_map"]).read_text(encoding="utf-8")
    assert map_text.startswith("manifest_id,invoice_id\n") and "BEN-1" in map_text and "EMPTY-1" not in map_text
    assert len(FeatureDataset.from_csv(outputs["features"])) == summary.invoices
    saved = json.loads(Path(outputs["summary"]).read_text(encoding="utf-8"))
    assert saved["payment_batches"] == 2 and "oracle" in saved["note"]
    assert set(saved["decisions_at_analysis"]) == set(decisions)

    # Already terminal: the scheduled handlers return without another workflow call.
    simulator._callback(summary.invoice_map["BEN-1"], by_id["BEN-1"])
    simulator._stage1(summary.invoice_map["BEN-1"], by_id["BEN-1"])
    simulator._stage2(summary.invoice_map["DEN-1"], by_id["DEN-1"])
    assert dict(summary.errors) == {"ingest:VALIDATION_ERROR": 1}

    # A payee change with nobody left who may dial (the uploader is the only caller) is recorded, not guessed.
    late = invoice_pdf(invoice_number="ASH-7199", invoice_date=date(2026, 11, 20), total_pence=99_100, seed=99,
                       sort_code="404455", account_number="66778899", account_name="ASHCOMBE OFFICE SUPPLIES LTD")
    _add(corpus, entries, "NOCLERK", clock.now(), late, label="BENIGN", fraud_class="BENIGN")
    (corpus / "manifest.jsonl").write_text(json.dumps(entries[-1]) + "\n", encoding="utf-8")
    late_row = load_manifest(corpus)[0]
    simulator._ingest(late_row)
    late_id = summary.invoice_map["NOCLERK"]
    assert simulator._state(late_id).state is InvoiceState.HELD
    simulator.callers = [simulator._uploader[late_id]]
    simulator._callback(late_id, late_row)
    assert summary.errors["callback:no_independent_clerk"] == 1
    assert simulator._state(late_id).state is InvoiceState.HELD
