"""Authenticated audit events and checkpoint authenticity (security review F6) - regression tests, including the
port of ``/tmp/review/test_checkpoint_suppression.py``.

The review showed that an unsigned ``audit_checkpoint`` row inserted by ``paycheck_app`` at the committed head made
``create_checkpoint`` answer "already checkpointed" (no signature check, no witness line) and made auto-checkpoints
count it via ``max(seq)``; and that events were unauthenticated (anyone with the app role's credentials could
append a convincing one). Forged checkpoint rows are now ignored and alerted on, a real checkpoint can always be
written, and every payload carries a MAC. Since review round 2 (N2) a checkpoint is refused only for chain-structural
damage; event-authenticity anomalies are *recorded* in the signed checkpoint instead of blocking it (the round-2
regressions are in ``test_review_round2.py``).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.audit.chain import AUDIT_CHAIN_LOCK_KEY, CHECKPOINT_SCAN_LIMIT, ChainedAuditLog, event_hash, mac_problem
from paycheck.audit.checkpoints import list_checkpoints, read_witness
from paycheck.audit.verify import verify_chain
from paycheck.canonical import canonical_json
from paycheck.crypto.keys import Keyring
from paycheck.errors import IntegrityFailure

pytestmark = [pytest.mark.db, pytest.mark.security]


@contextmanager
def app_role(database) -> Iterator[psycopg.Connection]:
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
        conn.execute("SET session_replication_role = replica")  # triggers off
        yield conn
    finally:
        conn.close()


def _append(db, log, n: int) -> None:
    for i in range(n):
        with db.transaction() as conn:
            log.append(conn, action="test.event", actor_user_id=None, details={"n": i})


def _bogus_checkpoint_at_head(app) -> int:
    """Exactly what the PoC inserts: the real head hash, an arbitrary public key and signature."""
    head = app.execute("SELECT last_seq, last_hash FROM audit_chain_head").fetchone()
    app.execute("INSERT INTO audit_checkpoint (seq, head_hash, key_id, public_key, signature) VALUES (%s, %s, 'k1', %s, %s)",
                (head["last_seq"], head["last_hash"], b"\x01" * 32, b"\x02" * 64))
    return int(head["last_seq"])


def _report(db, keyring, log):
    with db.connection() as conn:
        return verify_chain(conn, keyring, witness_path=log.witness_path)


def test_bogus_checkpoint_no_longer_suppresses_the_real_one(database, db, keyring, settings, caplog):
    log = ChainedAuditLog(settings, keyring)
    _append(db, log, 3)
    with app_role(database) as app:
        seq = _bogus_checkpoint_at_head(app)
    with caplog.at_level(logging.ERROR, logger="paycheck.audit"), db.transaction() as conn:
        checkpoint, created = log.create_checkpoint(conn)
    assert created and checkpoint.seq == seq  # the authentic checkpoint shares the slot with the forged row
    assert any("is not authentic" in record.message for record in caplog.records)  # the alert
    witness = read_witness(log.witness_path)
    assert [entry.seq for entry in witness.entries] == [seq]
    with db.transaction() as conn:
        again, created_again = log.create_checkpoint(conn)  # idempotent on the authentic row, not the forged one
    assert not created_again and again.signature == checkpoint.signature
    report = _report(db, keyring, log)
    assert [p.kind for p in report.problems] == ["checkpoint_invalid"]  # the forged row, reported
    assert report.last_checkpoint_seq == seq


def test_forged_rows_do_not_count_for_auto_checkpoints(database, db, keyring, settings):
    log = ChainedAuditLog(settings.model_copy(update={"audit_checkpoint_every": 3}), keyring)
    for _ in range(4):  # a forged row at every committed head, as soon as it appears
        _append(db, log, 1)
        with app_role(database) as app:
            _bogus_checkpoint_at_head(app)
    _append(db, log, 4)
    with db.connection() as conn:
        authentic = sorted(cp.seq for cp in list_checkpoints(conn) if cp.public_key != b"\x01" * 32)
    assert authentic == [3, 6]  # max(seq) over all rows would have suppressed both
    assert [entry.seq for entry in read_witness(log.witness_path).entries] == [3, 6]


def test_a_flood_of_forged_rows_cannot_hide_the_last_authentic_checkpoint(database, db, keyring, settings):
    log = ChainedAuditLog(settings.model_copy(update={"audit_checkpoint_every": 1000}), keyring)
    _append(db, log, 5)
    with db.transaction() as conn:
        log.create_checkpoint(conn)  # authentic at seq 5, seen (and remembered) by this process
    _append(db, log, 2)
    with app_role(database) as app:
        for _ in range(CHECKPOINT_SCAN_LIMIT + 5):
            _bogus_checkpoint_at_head(app)  # seq 7, many times: more rows than one lookup examines
    with db.transaction() as conn:
        checkpoint, created = log.create_checkpoint(conn)
    assert created and checkpoint.seq == 7
    assert _report(db, keyring, log).last_checkpoint_seq == 7


def test_events_carry_a_mac_that_only_the_key_ring_produces(db, keyring, settings):
    log = ChainedAuditLog(settings, keyring)
    _append(db, log, 2)
    with db.connection() as conn:
        bodies = [json.loads(bytes(r["payload"])) for r in conn.execute("SELECT payload FROM audit_event ORDER BY seq")]
    assert all(mac_problem(keyring, body) is None for body in bodies)
    other = Keyring(root_keys={"k1": b"\x09" * 32}, active_key_id="k1", blind_index_key_id="k1")
    assert all(mac_problem(other, body) is not None for body in bodies)  # a different key ring cannot vouch for them
    tampered = {**bodies[0], "details": {"n": 99}}
    assert mac_problem(keyring, tampered) is not None
    assert mac_problem(keyring, {k: v for k, v in bodies[0].items() if k != "mac"}) == "payload carries no MAC"


def test_macs_survive_a_key_rotation(db, settings):
    old_ring = Keyring(root_keys={"k1": b"\x07" * 32}, active_key_id="k1", blind_index_key_id="k1")
    rotated = Keyring(root_keys={"k1": b"\x07" * 32, "k2": b"\x08" * 32}, active_key_id="k2", blind_index_key_id="k1")
    _append(db, ChainedAuditLog(settings, old_ring), 2)
    _append(db, ChainedAuditLog(settings, rotated), 2)
    with db.connection() as conn:
        assert verify_chain(conn, rotated).ok  # old events under k1, new ones under k2
        assert not verify_chain(conn, old_ring).ok  # the old ring alone cannot vouch for the k2 events


def test_a_rewritten_uncheckpointed_event_is_recorded_not_certified(database, db, keyring, settings, caplog):
    """A superuser rewrites event 5 *after* the newest checkpoint and recomputes its hash and the head: the links stay
    consistent, so this is indistinguishable from an event forged through the trigger (event-authenticity, not
    chain-structural). Checkpointing goes on - before review round 2 it stopped for good - and the checkpoint records
    the anomaly in its signed anomaly list instead of certifying the event."""
    log = ChainedAuditLog(settings.model_copy(update={"audit_checkpoint_every": 4}), keyring)
    _append(db, log, 4)  # auto-checkpoint happens at the next transaction's first append
    _append(db, log, 1)  # -> authentic checkpoint at 4
    with superuser(database) as su:  # rewrite event 5 and recompute its hash and the head: links stay consistent
        row = su.execute("SELECT payload, prev_hash FROM audit_event WHERE seq = 5").fetchone()
        body = json.loads(bytes(row["payload"]))
        body["details"]["n"] = -1
        payload = canonical_json(body)
        digest = event_hash(bytes(row["prev_hash"]), payload)
        su.execute("UPDATE audit_event SET payload = %s, hash = %s WHERE seq = 5", (payload, digest))
        su.execute("UPDATE audit_chain_head SET last_hash = %s WHERE singleton", (digest,))
    with caplog.at_level(logging.ERROR, logger="paycheck.audit"), db.transaction() as conn:
        checkpoint, created = log.create_checkpoint(conn)  # explicit: signed, recording the anomaly
    assert created and checkpoint.seq == 5 and checkpoint.since == 4
    assert checkpoint.anomalies == ((5, 5, "mac_invalid"),)
    assert any("fail authentication" in record.message for record in caplog.records)
    report = _report(db, keyring, log)
    assert [(p.seq, p.kind, p.category, p.recorded_by) for p in report.problems] == [(5, "mac_invalid", "authenticity", 5)]
    assert report.structural_ok and report.unrecorded_total == 0


def test_an_event_forged_through_the_trigger_is_recorded_and_alerted(database, db, keyring, settings):
    """The PoC's forged audit event (correct seq, link and hash via the SECURITY DEFINER trigger, no key ring): the
    checkpoint is signed over it and records it; a ``security.audit_event_forged`` event is raised once."""
    log = ChainedAuditLog(settings, keyring)
    _append(db, log, 2)
    with app_role(database) as app, app.transaction():
        app.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_KEY,))
        head = app.execute("SELECT last_seq, last_hash, now() AS now FROM audit_chain_head").fetchone()
        payload = canonical_json({"seq": head["last_seq"] + 1, "occurred_at": head["now"].isoformat(timespec="microseconds"),
                                  "actor_user_id": None, "action": "approval.signed", "object_type": "invoice",
                                  "object_id": "inv-forged", "details": {"stage": 2}, "mac": "0" * 64})
        app.execute("INSERT INTO audit_event (seq, occurred_at, actor_user_id, action, object_type, object_id, payload, "
                    "prev_hash, hash) VALUES (%s, %s, NULL, 'approval.signed', 'invoice', 'inv-forged', %s, %s, %s)",
                    (head["last_seq"] + 1, head["now"], payload, head["last_hash"],
                     event_hash(bytes(head["last_hash"]), payload)))
    with db.transaction() as conn:
        checkpoint, created = log.create_checkpoint(conn)
    assert created and checkpoint.seq == 3 and checkpoint.anomalies == ((3, 3, "mac_invalid"),)
    with db.connection() as conn:
        alerts = conn.execute("SELECT seq, payload FROM audit_event WHERE action = 'security.audit_event_forged'").fetchall()
    assert len(alerts) == 1 and alerts[0]["seq"] == 4
    assert json.loads(bytes(alerts[0]["payload"]))["details"] == {
        "seq": 3, "last_seq": 3, "problem": "mac_invalid", "checkpoint_seq": 3, "since_seq": 0}
    report = _report(db, keyring, log)
    assert [(p.seq, p.kind, p.recorded_by) for p in report.problems] == [(3, "mac_invalid", 3)]


def test_no_checkpoint_is_signed_over_a_truncated_chain(database, db, keyring, settings):
    """A superuser deletes events covered by an authentic checkpoint (foreign keys off) and rewinds the head: the
    authentic checkpoint now lies beyond the head, which is evidence of removed events - nothing new is signed."""
    log = ChainedAuditLog(settings, keyring)
    _append(db, log, 5)
    with db.transaction() as conn:
        log.create_checkpoint(conn)  # authentic at seq 5
    with superuser(database) as su:
        three = su.execute("SELECT hash FROM audit_event WHERE seq = 3").fetchone()
        su.execute("DELETE FROM audit_event WHERE seq > 3")
        su.execute("UPDATE audit_chain_head SET last_seq = 3, last_hash = %s WHERE singleton", (bytes(three["hash"]),))
    fresh = ChainedAuditLog(settings, keyring)  # another process: nothing cached
    with db.transaction() as conn, pytest.raises(IntegrityFailure) as refused:
        fresh.create_checkpoint(conn)
    assert "beyond the committed head" in refused.value.detail
    assert any(p.kind == "truncated" for p in _report(db, keyring, fresh).problems)

