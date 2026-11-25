"""Concurrent appenders must produce one linear, gapless chain (advisory lock + trigger head check)."""

from __future__ import annotations

import threading

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.audit.chain import ChainedAuditLog
from paycheck.audit.checkpoints import read_witness
from paycheck.audit.verify import verify_chain

pytestmark = pytest.mark.db

THREADS = 8
TRANSACTIONS_PER_THREAD = 12


def test_parallel_appenders_yield_a_linear_gapless_chain(database, db, keyring, settings):
    log = ChainedAuditLog(settings.model_copy(update={"audit_checkpoint_every": 7}), keyring)
    barrier = threading.Barrier(THREADS)
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            with psycopg.connect(database.app_dsn, autocommit=True, row_factory=dict_row) as conn:
                conn.execute("SET search_path = paycheck, pg_temp")
                barrier.wait(timeout=30)
                for t in range(TRANSACTIONS_PER_THREAD):
                    with conn.transaction():
                        # Some transactions append two events to exercise the in-transaction path too.
                        for k in range(1 + (t % 2)):
                            log.append(conn, action="test.concurrent", actor_user_id=None,
                                       object_type="worker", object_id=f"w{index}", details={"t": t, "k": k})
        except BaseException as exc:  # surfaced in the main thread
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(THREADS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert not errors, errors

    expected = THREADS * sum(1 + (t % 2) for t in range(TRANSACTIONS_PER_THREAD))
    with db.connection() as conn:
        seqs = [row["seq"] for row in conn.execute("SELECT seq FROM audit_event ORDER BY seq")]
        per_worker = conn.execute(
            "SELECT object_id, count(*) AS n FROM audit_event GROUP BY object_id ORDER BY object_id"
        ).fetchall()
        report = verify_chain(conn, keyring, witness_path=log.witness_path)
    assert seqs == list(range(1, expected + 1))
    assert [row["n"] for row in per_worker] == [expected // THREADS] * THREADS
    assert report.ok, report.problems
    assert report.events_checked == expected
    witness = read_witness(log.witness_path)
    assert witness.entries and not witness.malformed_lines
    assert report.last_checkpoint_seq == max(entry.seq for entry in witness.entries)
