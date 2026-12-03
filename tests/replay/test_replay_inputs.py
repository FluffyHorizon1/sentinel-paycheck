"""Replay inputs that the corpus run does not exercise: manifest validation, the seed file, and the summary."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from paycheck.auth.clock import ManualClock
from paycheck.auth.totp import new_secret
from paycheck.contracts import Role
from paycheck.errors import ValidationFailed
from paycheck.replay import run_replay
from paycheck.replay.seed import _aware, _created_at, load_seed, write_private_json
from paycheck.replay.simulate import ManifestRow, ReplaySummary, Simulator, SimUser

SHA = "ab" * 32


def _clock() -> ManualClock:
    return ManualClock(datetime(2026, 1, 5, 9, 0, tzinfo=UTC))


def _users() -> list[SimUser]:
    def make(name: str, role: Role, user_id: int) -> SimUser:
        return SimUser(username=name, user_id=user_id, public_id=name, display_name=name,
                       roles=frozenset({role}), password="pw", totp_secret=new_secret())

    return [make("clerk-a", Role.FINANCE_CLERK, 1), make("clerk-b", Role.FINANCE_CLERK, 2),
            make("approver", Role.FINANCE_APPROVER, 3)]


def _simulator(rows: list | None = None) -> Simulator:
    context = SimpleNamespace(settings=SimpleNamespace(timezone="Europe/London"))
    return Simulator(context, _clock(), _users(), rows or [])


def _corpus(tmp_path, lines: list[str]) -> None:
    (tmp_path / "doc.pdf").write_bytes(b"%PDF-1.4\n")
    (tmp_path / "note.eml").write_bytes(b"From: a@b\n\nhello\n")
    (tmp_path / "manifest.jsonl").write_text("".join(lines), encoding="utf-8")


def _entry(**overrides: object) -> str:
    entry: dict[str, object] = {
        "id": "inv-1",
        "submitted_at": "2026-01-06T10:00:00+00:00",
        "label": "BENIGN",
        "fraud_class": "none",
        "document": "doc.pdf",
        "document_sha256": SHA,
        "callback_outcome": "CONFIRMED",
    }
    entry.update(overrides)
    return json.dumps(entry) + "\n"


def test_load_manifest_sorts_skips_blanks_and_honours_the_limit(tmp_path) -> None:
    from paycheck.replay.simulate import load_manifest

    later = _entry(id="later", submitted_at="2026-01-08T10:00:00+00:00")
    earlier = _entry(id="earlier", submitted_at="2026-01-02T10:00:00+00:00", email="note.eml",
                     email_sha256=SHA, callback_outcome="DENIED")
    _corpus(tmp_path, ["\n", later, earlier])
    rows = load_manifest(tmp_path)
    assert [row.manifest_id for row in rows] == ["earlier", "later"]
    assert rows[0].email is not None and rows[0].callback_outcome == "DENIED"
    assert rows[1].email is None
    assert [row.manifest_id for row in load_manifest(tmp_path, limit=1)] == ["earlier"]


@pytest.mark.parametrize("overrides, match", [
    ({"id": "bad id"}, "invalid id"),
    ({"submitted_at": "2026-01-06T10:00:00"}, "naive"),
    ({"document_sha256": "abcd"}, "document_sha256"),
    ({"callback_outcome": "MAYBE"}, "callback_outcome"),
    ({"document": "../outside.pdf"}, "escapes"),
    ({"document": "missing.pdf"}, "does not exist"),
])
def test_load_manifest_rejects_a_bad_row(tmp_path, overrides: dict[str, str], match: str) -> None:
    from paycheck.replay.simulate import load_manifest

    _corpus(tmp_path, [_entry(**overrides)])
    with pytest.raises(ValueError, match=match):
        load_manifest(tmp_path)


def test_run_replay_refuses_an_empty_manifest(tmp_path) -> None:
    _corpus(tmp_path, ["\n"])
    with pytest.raises(ValueError, match="empty"):
        run_replay(None, None, corpus_dir=tmp_path, users_file=tmp_path / "users.json", out_dir=tmp_path / "out")


def test_load_seed_rejects_the_wrong_shape(tmp_path, monkeypatch) -> None:
    path = tmp_path / "seed.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValidationFailed, match="version 1"):
        load_seed(path)
    path.write_text(json.dumps({"version": 1, "users": {}, "suppliers": []}), encoding="utf-8")
    with pytest.raises(ValidationFailed, match="users"):
        load_seed(path)
    monkeypatch.setattr("paycheck.replay.seed.MAX_SEED_BYTES", 4)
    path.write_text(json.dumps({"version": 1, "users": [], "suppliers": []}), encoding="utf-8")
    with pytest.raises(ValidationFailed, match="too large"):
        load_seed(path)


def test_seed_timestamps_must_be_aware_and_created_at_uses_the_earliest_event() -> None:
    with pytest.raises(ValidationFailed, match="UTC offset"):
        _aware("2026-01-02T00:00:00")
    onboarded = _created_at({"profile": {"onboarded_on": "2026-03-01"}})
    assert onboarded == datetime.fromisoformat("2026-03-01T00:00:00+00:00")
    created = _created_at({
        "mandates": [{"activated_at": "2026-04-10T00:00:00+00:00"}],
        "history": [{"submitted_at": "2026-04-01T00:00:00+00:00"}],
    })
    assert created == datetime.fromisoformat("2026-03-31T00:00:00+00:00")


def test_write_private_json_is_mode_0600_and_refuses_to_clobber(tmp_path) -> None:
    path = tmp_path / "nested" / "users.json"
    write_private_json(path, {"users": []})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text(encoding="utf-8")) == {"users": []}
    with pytest.raises(FileExistsError):
        write_private_json(path, {"users": [1]})
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(OSError):
        write_private_json(link, {"users": []})
    assert json.loads(path.read_text(encoding="utf-8")) == {"users": []}


def test_summary_confusion_counts_each_cell_and_an_empty_latency() -> None:
    summary = ReplaySummary(decisions_at_analysis={
        "a": {"state": "HELD", "label": "FRAUD", "hold_required": True},
        "b": {"state": "READY", "label": "FRAUD", "hold_required": False},
        "c": {"state": "READY", "label": "BENIGN", "hold_required": True},
        "d": {"state": "READY", "label": "BENIGN", "hold_required": False},
        "e": {"state": "ANALYSIS_FAILED", "label": "FRAUD", "hold_required": False},
    }, latencies_ms=[10, 20, 30, 40])
    assert summary.confusion() == {"tp": 1, "fn": 1, "fp": 1, "tn": 1, "analysis_failed": 1}
    report = summary.as_dict()
    assert report["latency_ms"]["median"] == 25
    assert report["latency_ms"]["max"] == 40
    assert ReplaySummary().as_dict()["latency_ms"] == {"median": None, "p95": None, "max": None}


def test_the_simulator_needs_two_clerks_and_places_work_inside_office_hours() -> None:
    with pytest.raises(ValueError, match="two finance clerks"):
        Simulator(SimpleNamespace(settings=SimpleNamespace(timezone="Europe/London")), _clock(), _users()[:1], [])
    sim = _simulator()
    saturday = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    local = sim.business_slot(saturday).astimezone(sim.tz)
    assert local.weekday() < 5
    assert 9 <= local.hour < 18
    early = sim.business_slot(datetime(2026, 12, 4, 7, 0, tzinfo=UTC))
    assert early.astimezone(sim.tz).hour == 9
    late = sim.business_slot(datetime(2026, 12, 4, 18, 0, tzinfo=UTC))
    assert late > datetime(2026, 12, 4, 18, 0, tzinfo=UTC)
    assert sim._fridays() == []
    row = ManifestRow(
        manifest_id="inv-1", submitted_at=datetime(2026, 1, 5, 10, tzinfo=UTC), label="BENIGN",
        fraud_class="none", document=Path("doc.pdf"), document_sha256=SHA, email=None, email_sha256=None,
        callback_outcome="CONFIRMED")
    fridays = _simulator([row])._fridays()
    assert fridays and all(item.astimezone(sim.tz).weekday() == 4 for item in fridays)
    user = _users()[0]
    user.last_step = 10**9
    assert len(user.next_totp(sim.clock)) == 6
