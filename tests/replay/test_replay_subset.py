"""Seed the corpus ledger and replay the first 40 corpus invoices through the real workflow."""

from __future__ import annotations

import csv
import json
import stat
from pathlib import Path

import pytest

from paycheck.auth.core import SecurityCore
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.ledger import repository as repo
from paycheck.ml.datasets import FeatureDataset
from paycheck.policy.activation import activation_problems
from paycheck.policy.context import WorkflowContext
from paycheck.policy.records import callbacks_for
from paycheck.replay import run_replay
from paycheck.replay.seed import seed_ledger
from tests.workflow.workflow_kit import SHARED_ANALYSER

pytestmark = [pytest.mark.db, pytest.mark.slow]

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "data" / "corpus"
LEDGER = ROOT / "data" / "fixtures" / "ledger_seed.json"

pytestmark.append(pytest.mark.skipif(not (CORPUS / "manifest.jsonl").exists(), reason="corpus not generated"))


def test_seed_then_replay_forty_invoices(settings, db, owner_conn, tmp_path):
    core = SecurityCore.build(settings, db)
    users_file = tmp_path / "seed-users.json"
    report = seed_ledger(core, owner_conn, ledger_path=LEDGER, users_out=users_file)
    assert report.suppliers == 42 and report.users == 9 and report.history_invoices == 548
    assert stat.S_IMODE(users_file.stat().st_mode) == 0o600
    with pytest.raises(Exception, match="already"):  # seeding is refused on a non-empty ledger
        seed_ledger(core, owner_conn, ledger_path=LEDGER, users_out=tmp_path / "again.json")

    summary, outputs = run_replay(settings, db, corpus_dir=CORPUS, users_file=users_file, out_dir=tmp_path / "out",
                                  limit=40, document_analyser=SHARED_ANALYSER)
    assert summary.invoices == 40 and len(summary.invoice_map) == 40
    with open(outputs["invoice_map"], encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == ["manifest_id", "invoice_id"] and len(rows) == 41

    dataset = FeatureDataset.from_csv(outputs["features"])
    assert 30 <= len(dataset) <= 40
    decisions = json.loads(Path(outputs["summary"]).read_text())
    assert "decisions_at_analysis" in decisions and "oracle" in decisions["note"]
    # The two frauds in the first 40 rows (INV-0027 spoof, INV-0033 lookalike) must never be paid.
    with db.connection() as conn:
        frauds = fetch_all(conn, "SELECT state FROM invoice WHERE public_id = ANY(%s::uuid[])",
                           ([summary.invoice_map["INV-0027"], summary.invoice_map["INV-0033"]],))
        paid = fetch_one(conn, "SELECT count(*) AS n FROM invoice WHERE source = 'UPLOAD' AND state = 'BATCHED'")
        batches = fetch_one(conn, "SELECT count(*) AS n FROM payment_batch")
    assert {r["state"] for r in frauds} <= {"REJECTED", "HELD"}
    assert paid["n"] > 0 and batches["n"] == summary.batches > 0
    # Every simulated step passed the real controls (e.g. no held invoice lacked an independent second caller) ...
    assert decisions["errors"] == {}
    workflow = WorkflowContext.from_core(core, load_model=False)
    with db.connection() as conn:
        # ... every payable mandate carries a verifying signed activation (F1) ...
        active = [repo.get_mandate(conn, int(r["mandate_id"]))
                  for r in fetch_all(conn, "SELECT mandate_id FROM bank_mandate WHERE status = 'ACTIVE'")]
        assert active and all(activation_problems(conn, workflow, m) == [] for m in active if m is not None)
        # ... and each payment to bank details that were new when it was analysed had two independent call-backs and
        # a checker who was neither the uploader nor a confirmer (F3/F4).
        changed = fetch_all(conn, "SELECT DISTINCT i.invoice_id, i.uploaded_by, a.approver_id AS checker FROM invoice i "
                                  "JOIN assessment_reason r ON r.assessment_id = i.current_assessment_id "
                                  "JOIN approval a ON a.invoice_id = i.invoice_id AND a.stage = 2 "
                                  "AND a.invalidated_at IS NULL WHERE i.state = 'BATCHED' "
                                  "AND r.reason_code IN ('BANK_DETAILS_CHANGED', 'UNPROVEN_MANDATE')")
        for row in changed:
            confirmers = {c.performed_by for c in callbacks_for(conn, workflow, int(row["invoice_id"]))
                          if c.live and c.outcome == "CONFIRMED" and c.signature_valid}
            assert len(confirmers - {row["uploaded_by"]}) >= 2 and row["checker"] not in confirmers | {row["uploaded_by"]}
    decisions["payee_changes_paid"] = len(changed)
    print(json.dumps({k: v for k, v in decisions.items() if k != "decisions_at_analysis"}, indent=1))
