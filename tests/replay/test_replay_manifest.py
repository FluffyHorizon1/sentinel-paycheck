"""Manifest parsing, the replay summary and simulated-user TOTP, without a database."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from paycheck.auth.clock import ManualClock
from paycheck.auth.totp import new_secret, time_step
from paycheck.contracts import Role
from paycheck.replay.simulate import ManifestRow, ReplaySummary, SimUser, _digest_int, load_manifest
from tests.replay.replay_kit import sha256_hex

SUBMITTED = "2026-11-03T10:00:00+00:00"


def _write(corpus: Path, entries: list[dict[str, object]], *, leading_blank: bool = False) -> None:
    corpus.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(entry) + "\n" for entry in entries)
    if leading_blank:
        body = "\n" + body + "\n"
    (corpus / "manifest.jsonl").write_text(body, encoding="utf-8")


def _entry(corpus: Path, **overrides: object) -> dict[str, object]:
    document = corpus / "documents" / "INV-1.pdf"
    document.parent.mkdir(parents=True, exist_ok=True)
    if not document.exists():
        document.write_bytes(b"%PDF-1.4\n% synthetic\n")
    entry: dict[str, object] = {
        "id": "INV-1", "submitted_at": SUBMITTED, "label": "BENIGN", "fraud_class": "BENIGN",
        "document": "documents/INV-1.pdf", "document_sha256": sha256_hex(document.read_bytes()),
        "callback_outcome": "CONFIRMED", "email": None,
    }
    entry.update(overrides)
    return entry


def test_load_manifest_sorts_skips_blanks_and_honours_limit(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    later = _entry(corpus, id="INV-LATER", submitted_at="2026-11-04T10:00:00+00:00")
    earlier_doc = corpus / "documents" / "INV-EARLY.pdf"
    earlier_doc.write_bytes(b"%PDF-1.4\n% earlier\n")
    email = corpus / "emails" / "INV-EARLY.eml"
    email.parent.mkdir(parents=True, exist_ok=True)
    email.write_bytes(b"From: accounts@example.example\r\n\r\nhello\r\n")
    earlier = _entry(corpus, id="INV-EARLY", submitted_at="2026-11-03T09:00:00+00:00",
                     document="documents/INV-EARLY.pdf", document_sha256=sha256_hex(earlier_doc.read_bytes()),
                     email="emails/INV-EARLY.eml", email_sha256=sha256_hex(email.read_bytes()))
    omitted = dict(earlier)
    del omitted["callback_outcome"]  # the loader defaults a missing outcome to CONFIRMED
    omitted["email"] = None
    del omitted["email_sha256"]
    _write(corpus, [later, omitted], leading_blank=True)

    rows = load_manifest(corpus)
    assert [row.manifest_id for row in rows] == ["INV-EARLY", "INV-LATER"]
    assert rows[0].submitted_at < rows[1].submitted_at
    assert rows[0].email is None and rows[0].callback_outcome == "CONFIRMED"
    assert rows[1].document.is_file()
    limited = load_manifest(corpus, limit=1)
    assert [row.manifest_id for row in limited] == ["INV-EARLY"]
    assert isinstance(rows[0], ManifestRow)


@pytest.mark.parametrize(("override", "match"), [
    ({"id": "bad id"}, "invalid id or naive"),
    ({"id": ""}, "invalid id or naive"),
    ({"id": "A" * 65}, "invalid id or naive"),
    ({"submitted_at": "2026-11-03T10:00:00"}, "invalid id or naive"),
    ({"document_sha256": "abcd"}, "invalid document_sha256"),
    ({"document_sha256": ""}, "invalid document_sha256"),
    ({"callback_outcome": "MAYBE"}, "invalid callback_outcome"),
    ({"document": "../outside.pdf"}, "escapes the corpus"),
    ({"document": "documents/missing.pdf"}, "escapes the corpus"),
    ({"document": "documents"}, "escapes the corpus"),
    ({"email": "emails/missing.eml"}, "escapes the corpus"),
    ({"document": "/etc/passwd"}, "escapes the corpus"),
])
def test_load_manifest_rejects_bad_rows(tmp_path: Path, override: dict[str, object], match: str) -> None:
    corpus = tmp_path / "corpus"
    outside = tmp_path / "outside.pdf"
    outside.write_bytes(b"%PDF-1.4\n")
    (corpus / "documents").mkdir(parents=True)
    _write(corpus, [_entry(corpus, **override)])
    with pytest.raises(ValueError, match=match):
        load_manifest(corpus)


def test_a_manifest_line_that_is_not_json_is_rejected(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "manifest.jsonl").write_text("{not json}\n", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        load_manifest(corpus)


def test_confusion_counts_every_cell_and_an_empty_summary_has_no_latency() -> None:
    summary = ReplaySummary()
    assert summary.as_dict()["latency_ms"] == {"median": None, "p95": None, "max": None}
    assert summary.confusion() == {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "analysis_failed": 0}
    summary.decisions_at_analysis = {
        "failed": {"state": "ANALYSIS_FAILED", "label": "FRAUD", "hold_required": False},
        "tp": {"state": "HELD", "label": "FRAUD", "hold_required": True},
        "fn": {"state": "READY", "label": "FRAUD", "hold_required": False},
        "fp": {"state": "HELD", "label": "BENIGN", "hold_required": True},
        "tn": {"state": "READY", "label": "BENIGN", "hold_required": False},
    }
    summary.latencies_ms = [10, 20, 30, 40, 100]
    assert summary.confusion() == {"tp": 1, "fn": 1, "fp": 1, "tn": 1, "analysis_failed": 1}
    latency = summary.as_dict()["latency_ms"]
    assert latency["median"] == 30 and latency["max"] == 100 and latency["p95"] == 100
    assert "decisions_at_analysis" in summary.as_dict()["note"]


def test_sim_user_totp_advances_the_clock_only_when_the_step_was_already_used() -> None:
    secret = new_secret()
    clock = ManualClock(datetime(2026, 11, 3, 10, 0, tzinfo=UTC))
    user = SimUser(username="clerk.nora", user_id=1, public_id="00000000-0000-4000-8000-000000000010",
                   display_name="Nora Clerk", roles=frozenset({Role.FINANCE_CLERK}), password="unused",
                   totp_secret=secret, last_step=1)
    start = clock.now()
    code = user.next_totp(clock)
    principal = user.principal()
    assert clock.now() == start and len(code) == 6 and code.isdigit()
    assert principal.username == "clerk.nora" and principal.session_id == 0 and principal.user_id == 1
    user.last_step = time_step(clock.now()) + 3
    again = user.next_totp(clock)
    assert clock.now() == start + timedelta(seconds=4 * 30) and len(again) == 6
    assert _digest_int("INV-1", "upload") == _digest_int("INV-1", "upload")
    assert _digest_int("INV-1") != _digest_int("INV-1", "upload")
