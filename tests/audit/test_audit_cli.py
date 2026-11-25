"""``paycheck audit verify`` exit statuses and ``paycheck audit witness-rotate`` (review round 2 follow-up).

Exit 0: intact. Exit 4: the only problems are event anomalies that authentic checkpoints recorded (known: found and
alerted on when those checkpoints were signed). Exit 3: any chain-structural problem, or any problem not recorded yet
- so monitoring can alert on 3 alone without losing the forged events that stay reported for ever.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.audit.chain import AUDIT_CHAIN_LOCK_KEY, event_hash
from paycheck.canonical import canonical_json
from paycheck.cli import EXIT_ERROR, EXIT_INTEGRITY, EXIT_KNOWN_ANOMALIES, EXIT_OK, CliContext, main

pytestmark = [pytest.mark.db, pytest.mark.security]


def _run(settings, *argv: str) -> int:
    return main(list(argv), context=CliContext(settings_factory=lambda: settings))


def _last_json(capsys) -> dict[str, Any]:
    out = capsys.readouterr().out.strip()
    try:
        return json.loads(out)  # audit verify pretty-prints one document
    except json.JSONDecodeError:
        return json.loads(out.splitlines()[-1])


def _forge_event(database) -> int:
    """Correct seq, link and hash through the trigger; no key ring (the application role's credentials only)."""
    with psycopg.connect(database.app_dsn, row_factory=dict_row, autocommit=True) as app, app.transaction():
        app.execute("SET LOCAL search_path = paycheck, pg_temp")
        app.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_KEY,))
        head = app.execute("SELECT last_seq, last_hash, now() AS now FROM audit_chain_head").fetchone()
        seq = head["last_seq"] + 1
        payload = canonical_json({"seq": seq, "occurred_at": head["now"].isoformat(timespec="microseconds"),
                                  "actor_user_id": None, "action": "test.noise", "object_type": None,
                                  "object_id": None, "details": {}, "mac": "0" * 64})
        app.execute("INSERT INTO audit_event (seq, occurred_at, action, payload, prev_hash, hash) "
                    "VALUES (%s, %s, 'test.noise', %s, %s, %s)",
                    (seq, head["now"], payload, head["last_hash"], event_hash(bytes(head["last_hash"]), payload)))
    return seq


def _superuser(database):
    conn = psycopg.connect(database.admin_dsn, autocommit=True)
    conn.execute("SET search_path = paycheck, pg_temp")
    conn.execute("SET session_replication_role = replica")  # triggers and FK checks off
    return conn


def test_verify_exit_status_separates_known_from_new_problems(database, settings, capsys):
    assert _run(settings, "audit", "checkpoint") == EXIT_ERROR  # empty chain: nothing to sign
    capsys.readouterr()
    assert _run(settings, "audit", "verify") == EXIT_OK  # appends audit.verified: the chain is no longer empty
    assert _last_json(capsys)["status"] == "intact"

    forged = _forge_event(database)
    assert _run(settings, "audit", "verify") == EXIT_INTEGRITY  # new: not recorded by any checkpoint yet
    report = _last_json(capsys)
    assert report["status"] == "integrity_problem" and report["problems"][0]["recorded_by"] is None

    assert _run(settings, "audit", "checkpoint") == EXIT_OK  # records it (and raises security.audit_event_forged)
    checkpoint_seq = _last_json(capsys)["seq"]
    assert _run(settings, "audit", "verify") == EXIT_KNOWN_ANOMALIES  # still reported - but known
    report = _last_json(capsys)
    assert report["status"] == "known_anomalies" and report["ok"] is False
    assert [(p["seq"], p["category"], p["recorded_by"]) for p in report["problems"]] == [
        (forged, "authenticity", checkpoint_seq)]

    _forge_event(database)  # a second forgery after the first was handled: exit 3 again
    assert _run(settings, "audit", "verify") == EXIT_INTEGRITY
    capsys.readouterr()
    assert _run(settings, "audit", "checkpoint") == EXIT_OK
    capsys.readouterr()
    assert _run(settings, "audit", "verify") == EXIT_KNOWN_ANOMALIES
    capsys.readouterr()

    with _superuser(database) as su:  # structural damage is never "known"
        su.execute("DELETE FROM audit_event WHERE seq = 1")
    assert _run(settings, "audit", "verify") == EXIT_INTEGRITY
    assert _last_json(capsys)["structural_total"] >= 1
    with psycopg.connect(database.admin_dsn) as conn:
        details = [row[0] for row in conn.execute(
            "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' FROM paycheck.audit_event "
            "WHERE action = 'audit.verified' ORDER BY seq")]
    assert {"structural", "unrecorded"} <= set(details[-1]) and details[-1]["unrecorded"] >= 1


def test_witness_rotate_refuses_a_witness_that_agrees_with_the_chain(database, settings, capsys):
    assert _run(settings, "audit", "witness-rotate") == EXIT_ERROR  # no witness file yet
    assert "nothing to rotate" in capsys.readouterr().err
    assert _run(settings, "audit", "verify") == EXIT_OK
    assert _run(settings, "audit", "checkpoint") == EXIT_OK
    capsys.readouterr()
    witness = settings.checkpoints_dir / "witness.jsonl"
    before = witness.read_bytes()
    assert _run(settings, "audit", "witness-rotate") == EXIT_ERROR  # healthy: the witness is evidence, kept
    assert "agrees with the audit chain" in capsys.readouterr().err
    assert witness.read_bytes() == before and list(settings.checkpoints_dir.iterdir()) == [witness]


def test_a_reset_database_with_an_old_witness_refuses_checkpoints_until_the_witness_is_rotated(database, settings,
                                                                                               capsys):
    for _ in range(3):
        assert _run(settings, "audit", "verify") == EXIT_OK
        assert _run(settings, "audit", "checkpoint") == EXIT_OK
    capsys.readouterr()
    witness = settings.checkpoints_dir / "witness.jsonl"
    old = witness.read_bytes()
    with _superuser(database) as su:  # a development "reset": the chain starts again, the witness is left over
        su.execute("DELETE FROM audit_checkpoint")
        su.execute("DELETE FROM audit_event")
        su.execute("UPDATE audit_chain_head SET last_seq = 0, last_hash = %s WHERE singleton", (bytes(32),))
    assert _run(settings, "audit", "verify") == EXIT_INTEGRITY  # appends seq 1; the witness reports truncation
    capsys.readouterr()
    assert _run(settings, "audit", "checkpoint") == EXIT_ERROR  # refused - correctly: the witness proves loss
    assert "beyond the committed head" in capsys.readouterr().err

    assert _run(settings, "audit", "witness-rotate") == EXIT_OK
    captured = capsys.readouterr()
    rotated = json.loads(captured.out.strip().splitlines()[-1])
    assert "restart every API process" in captured.err
    archive = settings.checkpoints_dir / rotated["archive"].rsplit("/", 1)[-1]
    assert not witness.exists() and archive.read_bytes() == old  # archived, never deleted
    assert rotated["sha256"] == hashlib.sha256(old).hexdigest()
    assert rotated["last_line_sha256"] == hashlib.sha256(old.rstrip(b"\n").rsplit(b"\n", 1)[-1]).hexdigest()
    assert rotated["lines"] == 3 and rotated["witnessed_seq"] > rotated["head_seq"]
    with psycopg.connect(database.admin_dsn) as conn:
        event = conn.execute("SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' FROM paycheck.audit_event "
                             "WHERE action = 'audit.witness.rotated'").fetchone()[0]
    assert event["archive_sha256"] == rotated["sha256"] and event["last_line_sha256"] == rotated["last_line_sha256"]

    assert _run(settings, "audit", "checkpoint") == EXIT_OK  # a new witness starts
    capsys.readouterr()
    assert len(witness.read_bytes().splitlines()) == 1
    assert _run(settings, "audit", "verify") == EXIT_OK
    assert _run(settings, "audit", "witness-rotate") == EXIT_ERROR  # and the new one is protected again
