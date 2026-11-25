"""Independent review, round 2 - findings N2 and N6 (ports of ``/tmp/review/test_r2_audit_availability.py``).

N2: ONE event appended through ``audit_append_guard`` with the application role's credentials (correct seq, link and
    hash, bogus MAC) stopped checkpointing for good, made every business transaction re-verify a growing segment under
    the chain lock, and left an unbounded tail that a superuser could delete undetected. Now problems are classified:
    *event-authenticity* anomalies (MAC, payload form, indexed columns - all producible with the app role alone) are
    recorded in the signed v2 checkpoint, alerted on once (``security.audit_event_forged``) and reported for ever;
    only *chain-structural* damage (gaps, links, stored hashes, a rewritten or truncated certified prefix, a head the
    chain does not reach - impossible without disabling triggers) still blocks signing.
N6: a fresh process (cron CLI, restarted worker) behind >= 64 forged checkpoint rows anchored at genesis and
    re-verified the whole chain inside the global lock. The anchor is now seeded from the witness file, the row scan
    only looks above it, forged rows are not re-verified, and the verification runs before the lock is taken.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.audit.chain import (
    AUDIT_CHAIN_LOCK_KEY,
    CHECKPOINT_SCAN_LIMIT,
    FORGED_EVENT_ACTION,
    ChainedAuditLog,
    _add_run,
    event_hash,
    mac_problem,
)
from paycheck.audit.checkpoints import MAX_ANOMALY_RUNS, list_checkpoints, read_witness
from paycheck.audit.verify import MAX_REPORTED_PROBLEMS, verify_chain
from paycheck.canonical import canonical_json
from paycheck.errors import ConfigurationError, IntegrityFailure

pytestmark = [pytest.mark.db, pytest.mark.security]


# ----------------------------------------------------------------------------------------------- helpers
@contextmanager
def app_role(database) -> Iterator[psycopg.Connection]:
    """The application role's credentials used directly - no key ring (the attacker of N2/N6)."""
    conn = psycopg.connect(database.app_dsn, row_factory=dict_row, autocommit=True)
    try:
        conn.execute("SET search_path = paycheck, pg_temp")
        yield conn
    finally:
        conn.close()


@contextmanager
def superuser(database) -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(database.admin_dsn, autocommit=True, row_factory=dict_row)
    try:
        conn.execute("SET search_path = paycheck, pg_temp")
        conn.execute("SET session_replication_role = replica")  # triggers (and FK checks) off
        yield conn
    finally:
        conn.close()


def _log(settings, keyring, every: int = 5, **kwargs: Any) -> ChainedAuditLog:
    return ChainedAuditLog(settings.model_copy(update={"audit_checkpoint_every": every}), keyring, **kwargs)


def _append(db, log: ChainedAuditLog, n: int) -> None:
    for i in range(n):
        with db.transaction() as conn:
            log.append(conn, action="test.event", actor_user_id=None, details={"n": i})


def _forge(app, *, action: str = "test.noise", object_type: str | None = None, object_id: str | None = None,
           details: dict[str, Any] | None = None, payload_of: Callable[[dict[str, Any]], bytes] | None = None) -> int:
    """Append one event through the trigger exactly as the reviewer did: correct seq, link and hash, no key ring."""
    with app.transaction():
        app.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_KEY,))
        head = app.execute("SELECT last_seq, last_hash, now() AS now FROM audit_chain_head").fetchone()
        seq = head["last_seq"] + 1
        body = {"seq": seq, "occurred_at": head["now"].isoformat(timespec="microseconds"), "actor_user_id": None,
                "action": action, "object_type": object_type, "object_id": object_id, "details": details or {},
                "mac": "0" * 64}
        payload = canonical_json(body) if payload_of is None else payload_of(body)
        app.execute("INSERT INTO audit_event (seq, occurred_at, actor_user_id, action, object_type, object_id, payload, "
                    "prev_hash, hash) VALUES (%s, %s, NULL, %s, %s, %s, %s, %s, %s)",
                    (seq, head["now"], action, object_type, object_id, payload, head["last_hash"],
                     event_hash(bytes(head["last_hash"]), payload)))
    return seq


def _forge_event(database, **kwargs: Any) -> int:
    with app_role(database) as app:
        return _forge(app, **kwargs)


def _flood(database, n: int) -> None:
    """``n`` unsigned checkpoint rows at the committed head (the app role may INSERT; checkpoint_guard accepts)."""
    with app_role(database) as app:
        head = app.execute("SELECT last_seq, last_hash FROM audit_chain_head").fetchone()
        for _ in range(n):
            app.execute("INSERT INTO audit_checkpoint (seq, head_hash, key_id, public_key, signature) "
                        "VALUES (%s, %s, 'k1', %s, %s)", (head["last_seq"], head["last_hash"], b"\x01" * 32, b"\x02" * 64))


def _head(db) -> int:
    with db.connection() as conn:
        return int(conn.execute("SELECT last_seq FROM audit_chain_head").fetchone()["last_seq"])


def _checkpoint_seqs(db) -> list[int]:
    with db.connection() as conn:
        return sorted(cp.seq for cp in list_checkpoints(conn) if cp.public_key != b"\x01" * 32)


def _alerts(db, keyring) -> list[dict[str, Any]]:
    """The *authentic* (MAC-verified) ``security.audit_event_forged`` events, oldest first."""
    with db.connection() as conn:
        rows = conn.execute("SELECT payload FROM audit_event WHERE action = %s ORDER BY seq",
                            (FORGED_EVENT_ACTION,)).fetchall()
    bodies = [json.loads(bytes(row["payload"])) for row in rows]
    return [body["details"] for body in bodies if mac_problem(keyring, body) is None]


def _report(db, keyring, log):
    with db.connection() as conn:
        return verify_chain(conn, keyring, witness_path=log.witness_path)


def _problems(report) -> list[tuple[int | None, str, str, int | None]]:
    return [(p.seq, p.kind, p.category, p.recorded_by) for p in report.problems]


def _skipped(caplog) -> int:
    return sum("auto-checkpoint skipped" in record.message for record in caplog.records)


# ------------------------------------------------------------------------------------- N2: the PoC, fixed
def test_one_forged_event_no_longer_stops_checkpointing(database, db, keyring, settings, caplog):
    every = 5
    log = _log(settings, keyring, every)
    _append(db, log, 12)
    assert _checkpoint_seqs(db) == [5, 10]
    forged = _forge_event(database)  # seq 13: correct seq/link/hash, bogus MAC
    with caplog.at_level(logging.ERROR, logger="paycheck.audit"):
        _append(db, log, 150)  # 150 business transactions later
    assert _skipped(caplog) == 0  # before: 148 skipped auto-checkpoints
    assert any("fail authentication" in record.message for record in caplog.records)  # the ERROR alert line
    head, seqs = _head(db), _checkpoint_seqs(db)
    assert seqs[:3] == [5, 10, 15] and head - seqs[-1] <= every  # before: [5, 10] for ever; tail now bounded

    # The checkpoint covering the forged event records it - signed and witnessed; later ones are clean.
    with db.connection() as conn:
        recording = [cp for cp in list_checkpoints(conn, newest_first=False) if cp.anomalies]
    assert [(cp.seq, cp.since, cp.anomalies) for cp in recording] == [(15, 10, ((forged, forged, "mac_invalid"),))]
    witnessed = [(e.seq, e.since, e.anomalies) for e in read_witness(log.witness_path).entries if e.anomalies]
    assert witnessed == [(15, 10, ((forged, forged, "mac_invalid"),))]
    # Exactly one authentic, PII-free alert.
    assert _alerts(db, keyring) == [{"seq": forged, "last_seq": forged, "problem": "mac_invalid", "checkpoint_seq": 15,
                                     "since_seq": 10}]
    # Bounded work: every event re-verified at most once, and none of it while holding the chain lock.
    assert log.stats.events_verified <= head and log.stats.events_verified_locked == 0

    # Never laundered: the forged event stays reported, now as recorded by the checkpoint at 15.
    report = _report(db, keyring, log)
    assert _problems(report) == [(forged, "mac_invalid", "authenticity", 15)]
    assert not report.ok and report.structural_ok and report.unrecorded_total == 0
    assert report.last_checkpoint_seq == seqs[-1]

    fresh = _log(settings, keyring)  # another process (the cron'd CLI) can checkpoint too
    with db.transaction() as conn:
        checkpoint, created = fresh.create_checkpoint(conn)
    assert created and checkpoint.seq == head

    # The reviewer's follow-up: a superuser deletes every genuine event after the forged one and rewinds the head.
    # Before, the report was identical before and after; now the checkpoints past seq 13 expose the truncation.
    with superuser(database) as su:
        su.execute("DELETE FROM audit_event WHERE seq > %s", (forged,))
        su.execute("UPDATE audit_chain_head SET last_seq = %s, last_hash = (SELECT hash FROM audit_event WHERE seq = %s)",
                   (forged, forged))
    after = _report(db, keyring, log)
    assert any(p.kind == "truncated" and p.category == "structural" for p in after.problems)
    assert (forged, "mac_invalid", "authenticity", 15) in _problems(after) and not after.structural_ok
    with db.transaction() as conn, pytest.raises(IntegrityFailure) as refused:
        _log(settings, keyring).create_checkpoint(conn)  # nothing is signed over the truncated chain
    assert "beyond the committed head" in (refused.value.detail or "")


def test_a_run_of_forged_events_is_recorded_as_one_run_with_one_alert(database, db, keyring, settings):
    """Bounded amplification: a flood of forged events costs one run in the checkpoint and one alert, not one each."""
    log = _log(settings, keyring, 1000)
    _append(db, log, 2)
    with app_role(database) as app:
        for _ in range(30):
            _forge(app)  # 3..32
    _append(db, log, 1)  # 33, genuine
    with app_role(database) as app:
        _forge(app), _forge(app)  # 34, 35
    with db.transaction() as conn:
        checkpoint, _ = log.create_checkpoint(conn)
    assert checkpoint.anomalies == ((3, 32, "mac_invalid"), (34, 35, "mac_invalid"))
    assert [(a["seq"], a["last_seq"]) for a in _alerts(db, keyring)] == [(3, 32), (34, 35)]
    report = _report(db, keyring, log)
    assert report.authenticity_total == 32 and {p.recorded_by for p in report.problems} == {35}


def test_the_anomaly_list_is_bounded():
    runs: list[list[Any]] = []
    for seq in range(1, 4 * MAX_ANOMALY_RUNS, 2):  # every other event forged: one run each
        _add_run(runs, seq, "mac_invalid" if seq % 4 == 1 else "hash_mismatch")
    assert len(runs) == MAX_ANOMALY_RUNS
    assert runs[-1][1] == 4 * MAX_ANOMALY_RUNS - 1 and runs[-1][2] == "mixed"  # the last run absorbed the rest


def test_the_alert_cannot_be_suppressed_by_a_rollback_or_a_forged_marker(database, db, keyring, settings, caplog):
    """The attacker terminates the transaction that records the forged event (a role may terminate its own backends)
    and plants a forged "already alerted" event: the witness line survives, the next process anchoring at it raises
    the alert again, the forged marker does not count - and is itself recorded and alerted on."""
    log = _log(settings, keyring, 3)
    _append(db, log, 2)
    forged = _forge_event(database)  # seq 3
    with pytest.raises(RuntimeError), db.transaction() as conn:
        log.append(conn, action="test.event", actor_user_id=None)  # signs checkpoint 3, alerts, then...
        raise RuntimeError("backend terminated")  # ...the whole transaction is lost
    with db.connection() as conn:
        assert list_checkpoints(conn) == [] and _alerts(db, keyring) == []
        hash_at_3 = bytes(conn.execute("SELECT hash FROM audit_event WHERE seq = 3").fetchone()["hash"])
    assert [(e.seq, e.anomalies) for e in read_witness(log.witness_path).entries] == [(3, ((3, 3, "mac_invalid"),))]
    marker = _forge_event(database, action=FORGED_EVENT_ACTION, object_type="audit_checkpoint",
                          object_id=hash_at_3.hex(), details={"seq": 3, "last_seq": 3, "problem": "mac_invalid",
                                                              "checkpoint_seq": 3, "since_seq": 0})
    with caplog.at_level(logging.ERROR, logger="paycheck.audit"):
        _append(db, log, 1)
    assert any("raising the alert again" in record.message for record in caplog.records)
    assert any("holds no authentic row" in record.message for record in caplog.records)
    _append(db, log, 2)
    _append(db, _log(settings, keyring, 3), 2)  # another process: finds the committed alert, raises no duplicate
    alerts = _alerts(db, keyring)
    assert [a for a in alerts if a["seq"] == forged] == [{"seq": forged, "last_seq": forged, "problem": "mac_invalid",
                                                           "checkpoint_seq": 3, "since_seq": 0}]
    assert [a["seq"] for a in alerts] == [forged, marker]  # the forged marker is a forged event too
    report = _report(db, keyring, log)
    assert _problems(report) == [(forged, "mac_invalid", "authenticity", 3), (marker, "mac_invalid", "authenticity", 6)]


# --------------------------------------------------------------------------------- N2: classification
def _prepared(db, keyring, settings) -> ChainedAuditLog:
    """Events 1..8 with an authentic, witnessed checkpoint at 4."""
    log = _log(settings, keyring, 1000)
    _append(db, log, 4)
    with db.transaction() as conn:
        log.create_checkpoint(conn)
    _append(db, log, 4)
    return log


def _rewrite(su, seq: int) -> None:
    """Superuser: change event ``seq``'s content and recompute its hash, every later link and hash, and the head."""
    prev = bytes(su.execute("SELECT hash FROM audit_event WHERE seq = %s", (seq - 1,)).fetchone()["hash"])
    for row in su.execute("SELECT seq, payload FROM audit_event WHERE seq >= %s ORDER BY seq", (seq,)).fetchall():
        payload = bytes(row["payload"])
        if row["seq"] == seq:
            body = json.loads(payload)
            body["details"] = {"n": -1}
            payload = canonical_json(body)
        digest = event_hash(prev, payload)
        su.execute("UPDATE audit_event SET payload = %s, prev_hash = %s, hash = %s WHERE seq = %s",
                   (payload, prev, digest, row["seq"]))
        prev = digest
    su.execute("UPDATE audit_chain_head SET last_hash = %s WHERE singleton", (prev,))


def _a_forged_mac(database):
    _forge_event(database)
    return ((9, 9, "mac_invalid"),)


def _a_non_canonical_payload(database):  # the trigger only needs valid JSON whose fields match the columns
    _forge_event(database, payload_of=lambda body: json.dumps(body, indent=1).encode())
    return ((9, 9, "hash_mismatch"),)


def _a_timestamp_only_postgresql_accepts(database):  # 'now'::timestamptz = now(): a column "disagreement" via the app
    _forge_event(database, payload_of=lambda body: canonical_json({**body, "occurred_at": "now"}))
    return ((9, 9, "hash_mismatch"),)


def _an_indexed_column_edited(database):  # superuser UPDATE of a column; payload, hash and MAC untouched
    with superuser(database) as su:
        su.execute("UPDATE audit_event SET action = 'test.harmless' WHERE seq = 6")
    return ((6, 6, "hash_mismatch"),)


def _an_uncheckpointed_event_rewritten_and_rehashed(database):  # indistinguishable from a forged append
    with superuser(database) as su:
        _rewrite(su, 6)
    return ((6, 6, "mac_invalid"),)


AUTHENTICITY = [_a_forged_mac, _a_non_canonical_payload, _a_timestamp_only_postgresql_accepts, _an_indexed_column_edited,
                _an_uncheckpointed_event_rewritten_and_rehashed]


@pytest.mark.parametrize("path", ["explicit", "automatic"])
@pytest.mark.parametrize("tamper", AUTHENTICITY, ids=lambda f: f.__name__.strip("_"))
def test_event_authenticity_anomalies_are_recorded_and_never_block(database, db, keyring, settings, caplog, tamper,
                                                                   path):
    log = _prepared(db, keyring, settings)
    expected = tamper(database)
    head = _head(db)
    if path == "explicit":
        with db.transaction() as conn:
            checkpoint, created = log.create_checkpoint(conn)
        assert created
    else:
        with caplog.at_level(logging.ERROR, logger="paycheck.audit"):
            _append(db, _log(settings, keyring, 1), 1)  # a business transaction: the auto-checkpoint is due
        assert _skipped(caplog) == 0
        with db.connection() as conn:
            checkpoint = next(cp for cp in list_checkpoints(conn) if cp.seq == head)
    assert (checkpoint.seq, checkpoint.since, checkpoint.anomalies) == (head, 4, expected)
    first = expected[0][0]
    assert _alerts(db, keyring) == [{"seq": first, "last_seq": first, "problem": expected[0][2], "checkpoint_seq": head,
                                     "since_seq": 4}]
    report = _report(db, keyring, log)
    assert report.structural_ok and report.unrecorded_total == 0
    flagged = [p for p in report.problems if p.seq == first]
    assert flagged and all(p.category == "authenticity" and p.recorded_by == head for p in flagged)
    assert expected[0][2] in {p.kind for p in flagged}


def _a_payload_edited_without_rehashing(database):
    with superuser(database) as su:
        body = json.loads(bytes(su.execute("SELECT payload FROM audit_event WHERE seq = 6").fetchone()["payload"]))
        body["details"]["n"] = 999
        su.execute("UPDATE audit_event SET payload = %s WHERE seq = 6", (canonical_json(body),))
    return "hash_mismatch", 6, "stored hash of event 6"


def _a_broken_link(database):
    with superuser(database) as su:
        su.execute("UPDATE audit_event SET prev_hash = %s WHERE seq = 7", (os.urandom(32),))
    return "link_broken", 7, "event 7 does not link"


def _a_deleted_event(database):
    with superuser(database) as su:
        su.execute("DELETE FROM audit_event WHERE seq = 6")
    return "gap", 6, "event 6 is missing"


def _a_checkpointed_prefix_rewritten(database):  # recomputing everything up to the head cannot fix the checkpoint
    with superuser(database) as su:
        _rewrite(su, 3)
    return "checkpoint_mismatch", 4, "event 4 no longer matches its authentic checkpoint"


def _a_truncation_below_the_checkpoint(database):  # checkpoint rows deleted too: the witness keeps the evidence
    with superuser(database) as su:
        two = su.execute("SELECT hash FROM audit_event WHERE seq = 2").fetchone()
        su.execute("DELETE FROM audit_checkpoint")
        su.execute("DELETE FROM audit_event WHERE seq > 2")
        su.execute("UPDATE audit_chain_head SET last_seq = 2, last_hash = %s WHERE singleton", (bytes(two["hash"]),))
    return "truncated", 4, "beyond the committed head"


def _a_head_the_chain_does_not_reach(database):
    with superuser(database) as su:
        su.execute("UPDATE audit_chain_head SET last_hash = %s WHERE singleton", (os.urandom(32),))
    return "link_broken", 8, "does not reach the committed head hash"


STRUCTURAL = [_a_payload_edited_without_rehashing, _a_broken_link, _a_deleted_event, _a_checkpointed_prefix_rewritten,
              _a_truncation_below_the_checkpoint, _a_head_the_chain_does_not_reach]


@pytest.mark.parametrize("tamper", STRUCTURAL, ids=lambda f: f.__name__.strip("_"))
def test_chain_structural_damage_still_blocks_signing(database, db, keyring, settings, caplog, tamper):
    """Only a writer with triggers disabled (superuser/owner) can produce these; a checkpoint would certify them."""
    log = _prepared(db, keyring, settings)
    kind, seq, refusal = tamper(database)
    report = _report(db, keyring, log)
    assert any(p.kind == kind and p.seq == seq and p.category == "structural" for p in report.problems), report.problems
    assert not report.structural_ok
    before = _checkpoint_seqs(db)
    for process in (log, _log(settings, keyring)):  # this process and a fresh one (the CLI)
        with db.transaction() as conn, pytest.raises(IntegrityFailure) as refused:
            process.create_checkpoint(conn)
        assert refusal in (refused.value.detail or "")
    automatic = _log(settings, keyring, 2)
    with caplog.at_level(logging.ERROR, logger="paycheck.audit"):
        _append(db, automatic, 3)  # business transactions are never blocked
    assert 1 <= _skipped(caplog) <= 2  # refused, then backed off for audit_checkpoint_every events
    assert _checkpoint_seqs(db) == before
    assert automatic.stats.events_verified <= 8  # a refused segment is re-checked from where it broke


def test_a_flood_of_forged_events_cannot_push_structural_damage_out_of_the_report(database, db, keyring, settings):
    log = _log(settings, keyring, 1000)
    _append(db, log, 3)
    with app_role(database) as app:
        for _ in range(MAX_REPORTED_PROBLEMS + 20):
            _forge(app)
    with superuser(database) as su:
        su.execute("DELETE FROM audit_event WHERE seq = 2")
    report = _report(db, keyring, log)
    assert (report.problems[0].kind, report.problems[0].seq, report.problems[0].category) == ("gap", 2, "structural")
    assert report.structural_total == 1 and report.authenticity_total == MAX_REPORTED_PROBLEMS + 20
    assert len(report.problems) == 1 + MAX_REPORTED_PROBLEMS + 1  # the authenticity list is capped, with a marker


# -------------------------------------------------------------------------------------- N6: the anchor
def test_a_fresh_process_anchors_at_the_witnessed_checkpoint_behind_a_flood(database, db, keyring, settings):
    log = _log(settings, keyring, 1000)
    _append(db, log, 30)
    with db.transaction() as conn:
        log.create_checkpoint(conn)  # authentic at seq 30, witnessed
    _append(db, log, 1)
    _flood(database, 100)  # more forged rows than one lookup examines (the PoC used 64)
    fresh = _log(settings, keyring, 1000)
    with db.transaction() as conn:
        state = fresh._with_anchor(conn, fresh._lock_and_read(conn))
    with db.transaction() as conn:
        same = log._with_anchor(conn, log._lock_and_read(conn))
    assert state.anchor_seq == same.anchor_seq == 30  # before: 0 for the fresh process
    assert fresh.stats.checkpoint_rows_examined <= CHECKPOINT_SCAN_LIMIT + 1
    assert fresh.stats.signatures_checked <= CHECKPOINT_SCAN_LIMIT + 2

    with db.transaction() as conn:
        checkpoint, created = fresh.create_checkpoint(conn)
    assert created and (checkpoint.seq, checkpoint.since) == (31, 30)
    assert fresh.stats.events_verified == 1 and fresh.stats.events_verified_locked == 0  # not the whole chain
    checks = fresh.stats.signatures_checked
    with db.transaction() as conn:
        fresh._with_anchor(conn, fresh._lock_and_read(conn))
    assert fresh.stats.signatures_checked - checks <= 2  # forged rows already seen are not verified again

    _append(db, log, 1)
    _flood(database, 100)  # the app role repeats the flood after the new checkpoint: no effect either
    again = _log(settings, keyring, 1000)
    with db.transaction() as conn:
        assert again._with_anchor(conn, again._lock_and_read(conn)).anchor_seq == 31

    report = _report(db, keyring, log)  # the forged rows are still reported (identical rows once per seq)
    assert report.structural_ok and report.last_checkpoint_seq == 31
    assert {(p.seq, p.kind, p.category) for p in report.problems} == {(31, "checkpoint_invalid", "authenticity"),
                                                                       (32, "checkpoint_invalid", "authenticity")}


def test_a_witnessed_checkpoint_whose_row_was_deleted_still_anchors(database, db, keyring, settings, caplog):
    log = _log(settings, keyring, 1000)
    _append(db, log, 10)
    with db.transaction() as conn:
        log.create_checkpoint(conn)
    _append(db, log, 2)
    with superuser(database) as su:
        su.execute("DELETE FROM audit_checkpoint")  # tampering
    _flood(database, CHECKPOINT_SCAN_LIMIT + 10)  # and the table now holds forged rows only
    fresh = _log(settings, keyring, 1000)
    with caplog.at_level(logging.ERROR, logger="paycheck.audit"), db.transaction() as conn:
        assert fresh._with_anchor(conn, fresh._lock_and_read(conn)).anchor_seq == 10  # never genesis
    assert any("holds no authentic row" in record.message for record in caplog.records)  # reported
    with db.transaction() as conn:
        checkpoint, created = fresh.create_checkpoint(conn)
    assert created and checkpoint.since == 10 and fresh.stats.events_verified == 2


def test_a_missing_witness_means_database_rows_and_an_unreadable_one_fails_explicit_checkpoints(
        database, db, keyring, settings, tmp_path, caplog):
    log = _log(settings, keyring, 1000)
    _append(db, log, 5)
    with db.transaction() as conn:
        log.create_checkpoint(conn)
    _append(db, log, 1)
    absent = _log(settings, keyring, 1000, witness_path=tmp_path / "fresh-install" / "witness.jsonl")
    with db.transaction() as conn:  # fresh installation: the database rows, as before
        assert absent._with_anchor(conn, absent._lock_and_read(conn)).anchor_seq == 5
    blocked = tmp_path / "a-directory"
    blocked.mkdir()
    unreadable = _log(settings, keyring, 1, witness_path=blocked)
    with db.transaction() as conn, pytest.raises(ConfigurationError) as failed:
        unreadable.create_checkpoint(conn)  # explicit: fail closed, as for a witness write failure
    assert "witness read failed" in (failed.value.detail or "")
    with caplog.at_level(logging.ERROR, logger="paycheck.audit"):
        _append(db, unreadable, 2)  # automatic: logged, business goes on
    assert any("witness read failed" in record.message for record in caplog.records)
    assert _head(db) == 8
