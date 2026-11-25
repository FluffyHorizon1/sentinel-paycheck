"""Tamper detection. Each test plays a database *superuser* who bypasses every trigger and privilege
(``session_replication_role = replica`` on the admin DSN) and checks what ``verify_chain`` reports."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.rows import dict_row

from paycheck.audit.chain import GENESIS_HASH, ChainedAuditLog, event_hash
from paycheck.audit.checkpoints import CHECKPOINT_DOMAIN, checkpoint_message
from paycheck.audit.verify import verify_chain
from paycheck.canonical import canonical_json
from paycheck.crypto import signing

pytestmark = [pytest.mark.db, pytest.mark.security]


@pytest.fixture
def audit_log(settings, keyring) -> ChainedAuditLog:
    return ChainedAuditLog(settings, keyring)


@contextmanager
def superuser(database) -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(database.admin_dsn, autocommit=True, row_factory=dict_row)
    try:
        conn.execute("SET search_path = paycheck, pg_temp")
        conn.execute("SET session_replication_role = replica")  # disables triggers, FK checks included
        yield conn
    finally:
        conn.close()


def _fill(db, log, n: int) -> None:
    for i in range(n):
        with db.transaction() as conn:
            log.append(conn, action="test.event", actor_user_id=None, object_type="invoice", object_id=f"inv{i}",
                       details={"n": i})


def _checkpoint(db, log):
    with db.transaction() as conn:
        checkpoint, _ = log.create_checkpoint(conn)
    return checkpoint


def _report(db, keyring, log):
    with db.connection() as conn:
        return verify_chain(conn, keyring, witness_path=log.witness_path)


def _kinds(report) -> set[str]:
    return {problem.kind for problem in report.problems}


def test_a_payload_edited_with_triggers_disabled_is_a_hash_mismatch(database, db, keyring, audit_log):
    _fill(db, audit_log, 6)
    with superuser(database) as su:
        row = su.execute("SELECT payload FROM audit_event WHERE seq = 3").fetchone()
        body = json.loads(bytes(row["payload"]))
        body["details"]["n"] = 999
        su.execute("UPDATE audit_event SET payload = %s WHERE seq = 3", (canonical_json(body),))
    report = _report(db, keyring, audit_log)
    assert not report.ok
    assert any(p.kind == "hash_mismatch" and p.seq == 3 for p in report.problems)


def test_indexed_column_edit_is_detected(database, db, keyring, audit_log):
    _fill(db, audit_log, 3)
    with superuser(database) as su:
        su.execute("UPDATE audit_event SET action = 'test.harmless' WHERE seq = 2")
    report = _report(db, keyring, audit_log)
    assert any(p.kind == "hash_mismatch" and p.seq == 2 and "indexed columns" in p.message for p in report.problems)


def test_b_deleted_event_is_a_gap(database, db, keyring, audit_log):
    _fill(db, audit_log, 6)
    with superuser(database) as su:
        su.execute("DELETE FROM audit_event WHERE seq = 4")
    report = _report(db, keyring, audit_log)
    assert not report.ok
    assert any(p.kind == "gap" and p.seq == 4 for p in report.problems)


def test_c_tail_rewritten_with_recomputed_hashes_breaks_the_checkpoint(database, db, keyring, audit_log):
    _fill(db, audit_log, 6)
    checkpoint = _checkpoint(db, audit_log)  # seq 6, also in the witness file
    _fill(db, audit_log, 4)  # seq 7..10
    with superuser(database) as su:
        rows = su.execute("SELECT seq, payload FROM audit_event WHERE seq >= 4 ORDER BY seq").fetchall()
        prev = bytes(su.execute("SELECT hash FROM audit_event WHERE seq = 3").fetchone()["hash"])
        for row in rows:
            body = json.loads(bytes(row["payload"]))
            body["details"]["n"] = -1  # the forged history
            payload = canonical_json(body)
            digest = event_hash(prev, payload)
            su.execute("UPDATE audit_event SET payload = %s, prev_hash = %s, hash = %s WHERE seq = %s",
                       (payload, prev, digest, row["seq"]))
            prev = digest
        su.execute("UPDATE audit_chain_head SET last_hash = %s WHERE singleton", (prev,))
    report = _report(db, keyring, audit_log)
    kinds = _kinds(report)
    # Every stored hash and link is internally consistent again; only the signed checkpoint and the per-event MACs
    # (the rewriter does not hold the key ring) expose the rewrite.
    assert "hash_mismatch" not in kinds and "link_broken" not in kinds and "gap" not in kinds
    assert any(p.kind == "checkpoint_mismatch" and p.seq == checkpoint.seq for p in report.problems)
    assert sorted(p.seq for p in report.problems if p.kind == "mac_invalid") == list(range(4, 11))
    assert report.last_checkpoint_seq is None


def test_d_forged_checkpoint_signature_is_invalid(database, db, keyring, settings):
    log = ChainedAuditLog(settings, keyring, witness_path=None)
    _fill(db, log, 3)
    _checkpoint(db, log)
    with superuser(database) as su:
        su.execute("UPDATE audit_checkpoint SET signature = %s", (os.urandom(64),))
    with db.connection() as conn:
        report = verify_chain(conn, keyring)  # database checkpoints only (no witness file)
    assert any(p.kind == "checkpoint_invalid" and "signature" in p.message for p in report.problems)


def test_d_checkpoint_signed_with_an_attacker_key_is_invalid(database, db, keyring, audit_log):
    _fill(db, audit_log, 4)
    with superuser(database) as su:
        head = su.execute("SELECT seq, hash, occurred_at FROM audit_event WHERE seq = 4").fetchone()
        attacker = Ed25519PrivateKey.generate()
        message = checkpoint_message(seq=4, head_hash=bytes(head["hash"]), created_at=head["occurred_at"], key_id="k1")
        su.execute(
            "INSERT INTO audit_checkpoint (seq, head_hash, created_at, key_id, public_key, signature) "
            "VALUES (4, %s, %s, 'k1', %s, %s)",
            (bytes(head["hash"]), head["occurred_at"], signing.public_key_bytes(attacker),
             signing.sign(attacker, CHECKPOINT_DOMAIN, message)),
        )
    report = _report(db, keyring, audit_log)
    assert any(p.kind == "checkpoint_invalid" and "key ring" in p.message for p in report.problems)


def test_e_truncation_below_a_checkpoint_is_detected_even_without_checkpoint_rows(database, db, keyring, audit_log):
    _fill(db, audit_log, 8)
    _checkpoint(db, audit_log)  # seq 8, witnessed
    _fill(db, audit_log, 4)
    with superuser(database) as su:
        kept = su.execute("SELECT hash FROM audit_event WHERE seq = 5").fetchone()
        su.execute("DELETE FROM audit_event WHERE seq > 5")
        su.execute("DELETE FROM audit_checkpoint")  # cover the tracks inside the database
        su.execute("UPDATE audit_chain_head SET last_seq = 5, last_hash = %s WHERE singleton", (bytes(kept["hash"]),))
    report = _report(db, keyring, audit_log)
    assert not report.ok
    assert any(p.kind == "truncated" and p.seq == 8 and "witness" in p.message for p in report.problems)


def test_e_truncated_tail_without_rewinding_the_head_is_detected(database, db, keyring, audit_log):
    _fill(db, audit_log, 6)
    _checkpoint(db, audit_log)
    _fill(db, audit_log, 3)
    with superuser(database) as su:
        su.execute("DELETE FROM audit_event WHERE seq > 6")
    report = _report(db, keyring, audit_log)
    assert any(p.kind == "truncated" and p.seq == 7 for p in report.problems)


def test_head_rewound_but_events_kept_is_detected(database, db, keyring, audit_log):
    _fill(db, audit_log, 4)
    with superuser(database) as su:
        third = su.execute("SELECT hash FROM audit_event WHERE seq = 3").fetchone()
        su.execute("UPDATE audit_chain_head SET last_seq = 3, last_hash = %s WHERE singleton", (bytes(third["hash"]),))
    report = _report(db, keyring, audit_log)
    assert any(p.kind == "link_broken" and "beyond the recorded chain head" in p.message for p in report.problems)


def test_tampered_or_malformed_witness_lines_are_reported(db, keyring, audit_log):
    _fill(db, audit_log, 3)
    _checkpoint(db, audit_log)
    lines = audit_log.witness_path.read_text().splitlines()
    forged = json.loads(lines[0])
    forged["head_hash"] = GENESIS_HASH.hex()
    with audit_log.witness_path.open("a") as handle:
        handle.write(json.dumps(forged) + "\n")
        handle.write("{not json\n")
    report = _report(db, keyring, audit_log)
    messages = [p.message for p in report.problems if p.kind == "checkpoint_invalid"]
    assert any("witness checkpoint" in m and "signature" in m for m in messages)
    assert any("malformed" in m for m in messages)


def test_window_of_vulnerability_tail_after_last_checkpoint_is_not_detectable(database, db, keyring, audit_log):
    """Characterises the documented residual risk: events after the newest checkpoint are protected only by
    privileges and triggers. A superuser who deletes that tail *and* rewinds the head leaves a chain that
    verifies. (Mitigation: frequent/scheduled checkpoints and an external WORM witness.)"""
    _fill(db, audit_log, 5)
    _checkpoint(db, audit_log)
    _fill(db, audit_log, 3)
    with superuser(database) as su:
        five = su.execute("SELECT hash FROM audit_event WHERE seq = 5").fetchone()
        su.execute("DELETE FROM audit_event WHERE seq > 5")
        su.execute("UPDATE audit_chain_head SET last_seq = 5, last_hash = %s WHERE singleton", (bytes(five["hash"]),))
    report = _report(db, keyring, audit_log)
    assert report.ok and report.head_seq == 5 and report.last_checkpoint_seq == 5
