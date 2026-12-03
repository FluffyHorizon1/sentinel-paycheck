"""The seed and replay commands wire their arguments through without opening a database."""

from __future__ import annotations

import io
import json
from pathlib import Path
from types import SimpleNamespace

from paycheck.cli import CliContext, CommandRegistry
from paycheck.replay.cli import register


class _Report:
    def as_dict(self) -> dict[str, int]:
        return {"suppliers": 1}


class _Summary:
    def as_dict(self) -> dict[str, object]:
        return {"invoices": 2, "decisions_at_analysis": {"drop": True}}


class _Database:
    def __init__(self, *_args: object, **_kwargs: object) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


def _parser() -> object:
    registry = CommandRegistry()
    register(registry)
    return registry.build_parser()


def test_seed_command_prints_the_report_and_defaults_the_users_file(tmp_path: Path, monkeypatch) -> None:
    seen: dict[str, object] = {}

    def seed_ledger(_core, _owner, *, ledger_path: Path, users_out: Path) -> _Report:
        seen["ledger"] = ledger_path
        seen["users"] = users_out
        return _Report()

    monkeypatch.setattr("paycheck.replay.seed.seed_ledger", seed_ledger)

    class _Owner:
        def __enter__(self) -> object:
            return object()

        def __exit__(self, *_exc: object) -> bool:
            return False

    monkeypatch.setattr("paycheck.ledger.owner.owner_connection", lambda: _Owner())
    core = SimpleNamespace(settings=SimpleNamespace(data_dir=tmp_path))
    monkeypatch.setattr(CliContext, "core", lambda _self: core)
    ledger = tmp_path / "ledger.json"
    ledger.write_text("{}", encoding="utf-8")
    stdout = io.StringIO()
    parser = _parser()
    args = parser.parse_args(["seed", "--ledger", str(ledger)])
    assert args._handler(args, CliContext(stdout=stdout)) == 0
    assert seen["ledger"] == ledger
    assert seen["users"] == tmp_path / "seed-users.json"
    assert json.loads(stdout.getvalue()) == {"suppliers": 1}


def test_replay_command_prints_the_summary_without_the_decision_dump(tmp_path: Path, monkeypatch) -> None:
    opened: list[_Database] = []

    def database(*_args: object, **_kwargs: object) -> _Database:
        handle = _Database()
        opened.append(handle)
        return handle

    def run_replay(*_args: object, **kwargs: object) -> tuple[_Summary, dict[str, str]]:
        assert kwargs["limit"] == 3
        assert kwargs["corpus_dir"] == tmp_path / "corpus"
        return _Summary(), {"summary": "reports/replay_summary.json"}

    monkeypatch.setattr("paycheck.db.Database", database)
    monkeypatch.setattr("paycheck.replay.run_replay", run_replay)
    settings = SimpleNamespace(database_url="postgresql://unused", data_dir=tmp_path)
    stdout = io.StringIO()
    parser = _parser()
    args = parser.parse_args(["replay", "--corpus", str(tmp_path / "corpus"), "--limit", "3",
                              "--users", str(tmp_path / "users.json"), "--out", str(tmp_path / "out")])
    ctx = CliContext(stdout=stdout, settings_factory=lambda: settings)
    assert args._handler(args, ctx) == 0
    body = json.loads(stdout.getvalue())
    assert "decisions_at_analysis" not in body["summary"]
    assert body["summary"]["invoices"] == 2
    assert opened and opened[0].closed
