"""Seed and replay a small corpus from the synthetic generator (fixed seed, well under 1,000 invoices).

``n`` is the generator's minimum. The cached TEST-ONLY DKIM keys are copied so the run does not mint a new
RSA key per supplier. Replay stops after the first few manifest rows.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from paycheck.cli import EXIT_OK, CliContext, main
from paycheck.config import settings_for_tests
from tools.corpus.common import DEFAULT_SEED
from tools.corpus.generate import Generator

pytestmark = [pytest.mark.db, pytest.mark.slow]

N = 20  # tools.corpus.generate refuses anything smaller, and this is not the 1,000-invoice corpus
REPLAY_LIMIT = 4
REPO_KEYS = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "keys"


def _run(settings, *argv: str) -> int:
    return main(list(argv), context=CliContext(settings_factory=lambda: settings))


def test_a_generated_subset_seeds_and_replays(database, monkeypatch, tmp_path, capsys) -> None:
    keys = tmp_path / "keys"
    keys.mkdir()
    for pem in REPO_KEYS.glob("*.pem"):
        shutil.copy2(pem, keys / pem.name)
    out = tmp_path / "synth"
    Generator(DEFAULT_SEED, N, out, keys).run()
    manifest = (out / "corpus" / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
    assert len([line for line in manifest if line.strip()]) == N

    settings = settings_for_tests(
        data_dir=tmp_path / "var", model_dir=tmp_path / "models", database_url=database.app_dsn,
        dns_fixture_path=out / "fixtures" / "dns_zone.json",
        domain_registry_path=out / "fixtures" / "domain_registry.json")
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE", raising=False)
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", database.admin_dsn)
    users = tmp_path / "seed-users.json"
    assert _run(settings, "seed", "--ledger", str(out / "fixtures" / "ledger_seed.json"),
                "--users-out", str(users)) == EXIT_OK
    seeded = json.loads(capsys.readouterr().out)
    assert seeded["suppliers"] == 42 and seeded["users"] == 9 and seeded["history_invoices"] == 548
    assert seeded["mandates"] >= 42 and seeded["contacts"] >= 42

    replay_out = tmp_path / "replay-out"
    assert _run(settings, "replay", "--corpus", str(out / "corpus"), "--limit", str(REPLAY_LIMIT),
                "--users", str(users), "--out", str(replay_out)) == EXIT_OK
    reported = json.loads(capsys.readouterr().out)
    assert reported["summary"]["invoices"] == REPLAY_LIMIT
    assert "decisions_at_analysis" not in reported["summary"]
    saved = json.loads(Path(reported["outputs"]["summary"]).read_text(encoding="utf-8"))
    assert len(saved["decisions_at_analysis"]) == REPLAY_LIMIT
    assert "oracle" in saved["note"]
