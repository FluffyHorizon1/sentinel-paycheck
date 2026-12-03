"""``paycheck seed`` and ``paycheck replay``: argument parsing, exit statuses and the default paths."""

from __future__ import annotations

import json
import stat
from datetime import date
from pathlib import Path

import pytest

from paycheck.cli import EXIT_ERROR, EXIT_OK, CliContext, build_registry, main
from paycheck.db.repositories import fetch_one
from tests.replay.replay_kit import sha256_hex
from tests.workflow.workflow_kit import ACME, invoice_pdf

CLERKS = [
    {"username": "clerk.amira", "display_name": "Amira Shah", "roles": ["FINANCE_CLERK"]},
    {"username": "clerk.ben", "display_name": "Ben Okafor", "roles": ["FINANCE_CLERK"]},
]
APPROVER = {"username": "approver.david", "display_name": "David Mensah", "roles": ["FINANCE_APPROVER"]}


def _ledger(path: Path) -> Path:
    history = []
    for month, amount in ((4, 120_000), (5, 125_000), (6, 118_000)):
        history.append({"invoice_number": f"ASH-10{month}", "invoice_date": f"2024-0{month}-02",
                        "amount_pence": amount, "submitted_at": f"2024-0{month}-02T10:00:00+00:00",
                        "document_producer": "Ashcombe Billing 4.1"})
    document = {
        "version": 1,
        "users": [*CLERKS, APPROVER],
        "suppliers": [{
            "key": "S1", "legal_name": ACME["legal_name"], "trading_name": ACME["trading_name"],
            "companies_house_number": ACME["company_number"], "vat_number": ACME["vat_number"],
            "is_sole_trader": False, "domains": [ACME["domain"]],
            "contacts": [{"label": "Accounts office", "name": "Jo Example", "phone": ACME["phone"]}],
            "mandates": [{"version": 1, "sort_code": ACME["sort_code"], "account_number": ACME["account_number"],
                          "account_name": ACME["account_name"], "activated_at": "2024-02-01T09:00:00+00:00"}],
            "profile": {"onboarded_on": "2024-01-15", "sender": f"accounts@{ACME['domain']}"},
            "history": history,
        }],
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _corpus(root: Path) -> Path:
    corpus = root / "corpus"
    documents = corpus / "documents"
    documents.mkdir(parents=True)
    early = invoice_pdf(invoice_number="ASH-7201", invoice_date=date(2026, 11, 3), total_pence=131_250, seed=21)
    late = b"%PDF-1.4\n% not replayed\n"
    (documents / "EARLY.pdf").write_bytes(early)
    (documents / "LATE.pdf").write_bytes(late)

    def line(manifest_id: str, submitted: str, filename: str, document: bytes) -> str:
        return json.dumps({
            "id": manifest_id, "submitted_at": submitted, "label": "BENIGN", "fraud_class": "BENIGN",
            "document": f"documents/{filename}", "document_sha256": sha256_hex(document),
            "callback_outcome": "CONFIRMED", "email": None,
        })

    # Late row first: ``--limit 1`` keeps the earlier submitted_at after the loader sorts.
    (corpus / "manifest.jsonl").write_text(
        line("LATE", "2026-11-10T10:00:00+00:00", "LATE.pdf", late) + "\n"
        + line("EARLY", "2026-11-03T10:00:00+00:00", "EARLY.pdf", early) + "\n", encoding="utf-8")
    return corpus


def _run(settings, *argv: str) -> int:
    return main(list(argv), context=CliContext(settings_factory=lambda: settings))


def test_seed_and_replay_parse_defaults_overrides_and_usage_errors() -> None:
    parser = build_registry().build_parser()
    seed = parser.parse_args(["seed"])
    assert seed.ledger == Path("data/fixtures/ledger_seed.json") and seed.users_out is None
    replay = parser.parse_args(["replay"])
    assert replay.corpus == Path("data/corpus") and replay.limit is None and replay.users is None
    assert replay.out == Path("reports")
    custom = parser.parse_args(["seed", "--ledger", "ledger.json", "--users-out", "users.json"])
    assert custom.ledger == Path("ledger.json") and custom.users_out == Path("users.json")
    custom = parser.parse_args(["replay", "--corpus", "corpus", "--limit", "2", "--users", "users.json", "--out", "out"])
    assert custom.corpus == Path("corpus") and custom.limit == 2
    assert custom.users == Path("users.json") and custom.out == Path("out")
    with pytest.raises(SystemExit) as caught:
        parser.parse_args(["replay", "--limit", "many"])
    assert caught.value.code == 2
    with pytest.raises(SystemExit) as caught:
        parser.parse_args(["missing"])
    assert caught.value.code == 2


@pytest.mark.db
def test_seed_and_replay_exit_status_for_bad_input(database, settings, monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE", raising=False)
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", database.admin_dsn)
    missing = tmp_path / "missing.json"
    assert _run(settings, "seed", "--ledger", str(missing)) == EXIT_ERROR
    assert "No such file" in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"version": 2, "users": [], "suppliers": []}), encoding="utf-8")
    assert _run(settings, "seed", "--ledger", str(bad), "--users-out", str(tmp_path / "users.json")) == EXIT_ERROR
    assert "version 1" in capsys.readouterr().err

    corpus = tmp_path / "empty-corpus"
    corpus.mkdir()
    (corpus / "manifest.jsonl").write_text("\n", encoding="utf-8")
    assert _run(settings, "replay", "--corpus", str(corpus), "--users", str(tmp_path / "users.json"),
                "--out", str(tmp_path / "out")) == EXIT_ERROR
    assert "empty" in capsys.readouterr().err

    broken = tmp_path / "broken-corpus"
    (broken / "documents").mkdir(parents=True)
    (broken / "documents" / "INV-1.pdf").write_bytes(b"%PDF-1.4\n")
    (broken / "manifest.jsonl").write_text(json.dumps({
        "id": "bad id", "submitted_at": "2026-11-03T10:00:00+00:00", "label": "BENIGN", "fraud_class": "BENIGN",
        "document": "documents/INV-1.pdf", "document_sha256": sha256_hex(b"%PDF-1.4\n"),
    }) + "\n", encoding="utf-8")
    assert _run(settings, "replay", "--corpus", str(broken), "--out", str(tmp_path / "broken-out")) == EXIT_ERROR
    assert "invalid id" in capsys.readouterr().err


@pytest.mark.db
def test_seed_then_replay_uses_the_default_users_file_and_limit(database, db, settings, monkeypatch, tmp_path,
                                                               capsys) -> None:
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE", raising=False)
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", database.admin_dsn)
    ledger = _ledger(tmp_path / "ledger.json")
    assert _run(settings, "seed", "--ledger", str(ledger)) == EXIT_OK
    seeded = json.loads(capsys.readouterr().out)
    users_file = Path(seeded["users_file"])
    assert users_file == settings.data_dir / "seed-users.json"
    assert stat.S_IMODE(users_file.stat().st_mode) == 0o600
    assert seeded["suppliers"] == 1 and seeded["users"] == 3 and seeded["history_invoices"] == 3
    assert _run(settings, "seed", "--ledger", str(ledger)) == EXIT_ERROR
    assert "already has suppliers" in capsys.readouterr().err

    corpus = _corpus(tmp_path)
    out = tmp_path / "replay-out"
    assert _run(settings, "replay", "--corpus", str(corpus), "--limit", "1", "--out", str(out)) == EXIT_OK
    reported = json.loads(capsys.readouterr().out)
    assert reported["summary"]["invoices"] == 1 and "decisions_at_analysis" not in reported["summary"]
    assert set(reported["outputs"]) == {"invoice_map", "features", "summary"}
    saved = json.loads(Path(reported["outputs"]["summary"]).read_text(encoding="utf-8"))
    assert set(saved["decisions_at_analysis"]) == {"EARLY"}
    assert "LATE" not in Path(reported["outputs"]["invoice_map"]).read_text(encoding="utf-8")
    with db.connection() as conn:
        uploaded = fetch_one(conn, "SELECT count(*) AS n FROM invoice WHERE source = 'UPLOAD'")
        paid = fetch_one(conn, "SELECT state FROM invoice WHERE source = 'UPLOAD'")
    assert uploaded["n"] == 1 and paid["state"] == "BATCHED"
