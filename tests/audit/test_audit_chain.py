"""Audit chain: the append contract with the database trigger, transaction semantics, checkpoints."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import replace
from datetime import UTC, datetime

import psycopg
import pytest

from paycheck.audit.chain import AUDIT_CHAIN_LOCK_KEY, ChainedAuditLog
from paycheck.audit.checkpoints import (
    CHECKPOINT_DOMAIN,
    Checkpoint,
    append_witness,
    checkpoint_message,
    checkpoint_message_v2,
    checkpoint_signature_problem,
    insert_checkpoint,
    list_checkpoints,
    read_witness,
)
from paycheck.audit.verify import verify_chain
from paycheck.crypto import signing
from paycheck.errors import ConfigurationError, StateConflict

pytestmark = pytest.mark.db


@pytest.fixture
def audit_log(settings, keyring) -> ChainedAuditLog:
    return ChainedAuditLog(settings, keyring)


def _append(db, log: ChainedAuditLog, n: int = 1, **kwargs):
    records = []
    for i in range(n):
        with db.transaction() as conn:
            records.append(log.append(conn, action="test.event", actor_user_id=None, details={"i": i}, **kwargs))
    return records


def _verify(db, keyring, log):
    with db.connection() as conn:
        return verify_chain(conn, keyring, witness_path=log.witness_path)


def test_lock_key_is_the_documented_constant():
    assert AUDIT_CHAIN_LOCK_KEY == int.from_bytes(b"PCAUDIT1", "big") == 0x5043415544495431


def test_append_matches_the_trigger_contract(db, audit_log, keyring):
    moment = datetime(2026, 11, 25, 13, 0, 0, 123456, tzinfo=UTC)
    with db.transaction() as conn:
        record = audit_log.append(conn, action="test.contract", actor_user_id=None, object_type="invoice",
                                  object_id="5f0f6a0e-0000-4000-8000-000000000001",
                                  details={"count": 3, "flag": True, "tags": ["a", "b"], "nested": {"k": None}},
                                  occurred_at=moment)
        row = conn.execute("SELECT * FROM audit_event WHERE seq = 1").fetchone()
    payload = bytes(row["payload"])
    assert record.seq == 1
    assert bytes(row["prev_hash"]) == bytes(32)
    assert record.hash_hex == hashlib.sha256(b"PCAUDIT1" + bytes(32) + payload).hexdigest() == bytes(row["hash"]).hex()
    body = json.loads(payload)
    assert set(body) == {"seq", "occurred_at", "actor_user_id", "action", "object_type", "object_id", "details", "mac"}
    # The MAC: HMAC-SHA-256 under the key ring's audit-event-mac key over the canonical payload without "mac".
    unsealed = {key: value for key, value in body.items() if key != "mac"}
    expected_mac = hmac.new(keyring.subkey("audit-event-mac"),
                            json.dumps(unsealed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(),
                            hashlib.sha256).hexdigest()
    assert body["mac"] == expected_mac
    assert body["occurred_at"] == "2026-11-25T13:00:00.123456+00:00"
    assert body["details"] == {"count": 3, "flag": True, "tags": ["a", "b"], "nested": {"k": None}}
    # canonical: sorted keys, no whitespace
    assert payload == json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert row["occurred_at"] == moment


def test_intact_chain_verifies(db, keyring, audit_log):
    records = _append(db, audit_log, 5)
    report = _verify(db, keyring, audit_log)
    assert report.ok, report.problems
    assert report.events_checked == 5
    assert report.head_seq == 5 and report.head_hash.hex() == records[-1].hash_hex
    view = report.to_view()
    assert view.ok and view.head_hash == records[-1].hash_hex and view.problems == []


def test_rollback_leaves_no_gap(db, keyring, audit_log):
    _append(db, audit_log, 2)
    with pytest.raises(RuntimeError), db.transaction() as conn:
        audit_log.append(conn, action="test.event", actor_user_id=None)
        raise RuntimeError("business operation failed after the audit append")
    third = _append(db, audit_log, 1)[0]
    assert third.seq == 3
    assert _verify(db, keyring, audit_log).ok


def test_several_appends_in_one_transaction_and_savepoint_rollback(db, keyring, audit_log):
    with db.transaction() as conn:
        first = audit_log.append(conn, action="test.event", actor_user_id=None)
        with pytest.raises(ZeroDivisionError), conn.transaction():
            audit_log.append(conn, action="test.event", actor_user_id=None)
            raise ZeroDivisionError
        second = audit_log.append(conn, action="test.event", actor_user_id=None)
    assert (first.seq, second.seq) == (1, 2)
    assert _verify(db, keyring, audit_log).ok


def test_append_on_idle_autocommit_connection_is_atomic(db, keyring, audit_log):
    with db.connection() as conn:
        record = audit_log.append(conn, action="test.event", actor_user_id=None)
    assert record.seq == 1
    assert _verify(db, keyring, audit_log).ok


def test_append_in_failed_transaction_is_refused(db, audit_log):
    with db.connection() as conn, conn.transaction(force_rollback=True):
        with pytest.raises(psycopg.errors.DivisionByZero):
            conn.execute("SELECT 1/0")
        with pytest.raises(RuntimeError):
            audit_log.append(conn, action="test.event", actor_user_id=None)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"action": "Bad Action"},
        {"action": "x"},
        {"object_type": "Invoice"},
        {"actor_user_id": True},
        {"object_id": "x" * 65},
        {"object_id": "has space"},
        {"details": {"Bad-Key": 1}},
        {"details": {"amount": 1.5}},
    ],
)
def test_invalid_envelopes_are_refused_and_write_nothing(db, audit_log, kwargs):
    args = {"action": "test.event", "actor_user_id": None} | kwargs
    with db.transaction() as conn, pytest.raises(ValueError):
        audit_log.append(conn, **args)
    with db.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM audit_event").fetchone()["n"] == 0


def test_payload_size_is_bounded(db, audit_log):
    huge = {f"k{i}": ["a" * 200] * 64 for i in range(32)}
    with db.transaction() as conn, pytest.raises(ValueError, match="exceeds"):
        audit_log.append(conn, action="test.event", actor_user_id=None, details=huge)


def test_auto_checkpoints_cover_committed_events(db, keyring, settings):
    log = ChainedAuditLog(settings.model_copy(update={"audit_checkpoint_every": 5}), keyring)
    _append(db, log, 12)
    with db.connection() as conn:
        seqs = sorted(cp.seq for cp in list_checkpoints(conn))
    assert seqs == [5, 10]
    witness = read_witness(log.witness_path)
    assert [entry.seq for entry in witness.entries] == [5, 10] and witness.malformed_lines == []
    report = _verify(db, keyring, log)
    assert report.ok, report.problems
    assert report.last_checkpoint_seq == 10 and report.checkpoints_checked == 2


def test_rolled_back_auto_checkpoint_leaves_a_truthful_witness(db, keyring, settings):
    """The witness line written inside a transaction that later rolls back still describes a committed event,
    so it never causes a false tampering alarm (the reason checkpoints only cover the committed head)."""
    log = ChainedAuditLog(settings.model_copy(update={"audit_checkpoint_every": 3}), keyring)
    _append(db, log, 3)
    with pytest.raises(RuntimeError), db.transaction() as conn:
        log.append(conn, action="test.event", actor_user_id=None)  # triggers the auto-checkpoint at seq 3
        raise RuntimeError("rolled back")
    with db.connection() as conn:
        assert list_checkpoints(conn) == []  # the database row was rolled back with the transaction
    assert [e.seq for e in read_witness(log.witness_path).entries] == [3]
    _append(db, log, 4)
    report = _verify(db, keyring, log)
    assert report.ok, report.problems


def test_explicit_checkpoint_is_idempotent_and_refuses_an_empty_chain(db, keyring, audit_log):
    with db.transaction() as conn, pytest.raises(StateConflict):
        audit_log.create_checkpoint(conn)
    _append(db, audit_log, 3)
    with db.transaction() as conn:
        checkpoint, created = audit_log.create_checkpoint(conn)
    with db.transaction() as conn:
        again, created_again = audit_log.create_checkpoint(conn)
    assert created and not created_again and checkpoint.seq == again.seq == 3
    assert _verify(db, keyring, audit_log).ok


def test_checkpoint_in_a_transaction_with_own_appends_covers_only_the_committed_part(db, keyring, audit_log):
    _append(db, audit_log, 2)
    with db.transaction() as conn:
        audit_log.append(conn, action="test.event", actor_user_id=None)  # seq 3, uncommitted
        checkpoint, _ = audit_log.create_checkpoint(conn)
    assert checkpoint.seq == 2
    assert _verify(db, keyring, audit_log).ok


def test_checkpoint_signature_is_over_the_documented_message(db, keyring, audit_log):
    """Format v2 (review round 2): the signed message carries the verified segment start and its anomaly runs."""
    _append(db, audit_log, 2)
    with db.transaction() as conn:
        checkpoint, _ = audit_log.create_checkpoint(conn)
    assert checkpoint.version == 2 and checkpoint.since == 0 and checkpoint.anomalies == ()
    message = json.dumps(
        {"v": 2, "seq": checkpoint.seq, "head_hash": checkpoint.head_hash.hex(),
         "created_at": checkpoint.created_at.astimezone(UTC).isoformat(timespec="microseconds"),
         "key_id": checkpoint.key_id, "since": 0, "anomalies": []},
        sort_keys=True, separators=(",", ":"),
    ).encode()
    assert message == checkpoint_message_v2(seq=checkpoint.seq, head_hash=checkpoint.head_hash,
                                            created_at=checkpoint.created_at, key_id=checkpoint.key_id, since=0,
                                            anomalies=())
    public = signing.public_key_bytes(keyring.signing_key("audit-checkpoint-signing", checkpoint.key_id))
    assert signing.verify(public, CHECKPOINT_DOMAIN, message, checkpoint.signature)
    assert not signing.verify(public, b"PAYCHECK-APPROVAL-V1", message, checkpoint.signature)  # domain separation
    # No downgrade: the same fields as a v1 message do not verify, nor does the checkpoint without its anomaly list.
    v1 = checkpoint_message(seq=checkpoint.seq, head_hash=checkpoint.head_hash, created_at=checkpoint.created_at,
                            key_id=checkpoint.key_id)
    assert not signing.verify(public, CHECKPOINT_DOMAIN, v1, checkpoint.signature)
    assert checkpoint_signature_problem(keyring, replace(checkpoint, version=1, since=None)) is not None
    assert checkpoint_signature_problem(keyring, replace(checkpoint, anomalies=((1, 1, "mac_invalid"),))) is not None
    witness_entry = read_witness(audit_log.witness_path).entries[-1]
    assert witness_entry.version == 2 and checkpoint_signature_problem(keyring, witness_entry) is None


def test_v1_checkpoints_remain_verifiable(db, keyring, settings):
    """Checkpoints written before format v2 (database rows and witness lines) still verify, still anchor, and the
    first v2 checkpoint after them starts its segment there."""
    log = ChainedAuditLog(settings, keyring)
    _append(db, log, 3)
    with db.connection() as conn:
        head = conn.execute("SELECT hash, occurred_at FROM audit_event WHERE seq = 3").fetchone()
    private = keyring.signing_key("audit-checkpoint-signing", keyring.active_key_id)
    v1 = Checkpoint(seq=3, head_hash=bytes(head["hash"]), created_at=head["occurred_at"], key_id=keyring.active_key_id,
                    public_key=signing.public_key_bytes(private), version=1,
                    signature=signing.sign(private, CHECKPOINT_DOMAIN, checkpoint_message(
                        seq=3, head_hash=bytes(head["hash"]), created_at=head["occurred_at"],
                        key_id=keyring.active_key_id)))
    assert checkpoint_signature_problem(keyring, v1) is None
    with db.transaction() as conn:
        insert_checkpoint(conn, v1)
    append_witness(log.witness_path, v1)
    assert json.loads(log.witness_path.read_text().splitlines()[-1])["v"] == 1
    report = _verify(db, keyring, log)
    assert report.ok and report.last_checkpoint_seq == 3 and report.checkpoints_checked == 1
    _append(db, log, 2)
    fresh = ChainedAuditLog(settings, keyring)
    with db.transaction() as conn:
        checkpoint, created = fresh.create_checkpoint(conn)
    assert created and checkpoint.version == 2 and checkpoint.since == 3 and fresh.stats.events_verified == 2
    assert _verify(db, keyring, log).ok


def test_witness_failure_policy(db, keyring, settings, tmp_path, caplog):
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x")
    log = ChainedAuditLog(settings.model_copy(update={"audit_checkpoint_every": 2}), keyring,
                          witness_path=blocker / "witness.jsonl")
    _append(db, log, 3)  # auto-checkpoint at seq 2: witness write fails, business append still succeeds
    assert any("witness write failed" in record.message for record in caplog.records)
    with db.connection() as conn:
        assert [cp.seq for cp in list_checkpoints(conn)] == [2]
    with db.transaction() as conn, pytest.raises(ConfigurationError):
        log.create_checkpoint(conn)  # explicit checkpoints fail closed
