"""``GET /api/ready`` - readiness, as opposed to the liveness of ``GET /api/health``.

Ready means the API can do its job: the database answers, and the tamper-evident audit log (ADR-006) is reachable
and its head is consistent. The checks are cheap and bounded, so an orchestrator or load balancer can poll them:

* ``database`` - a pooled connection within :data:`TIMEOUT_SECONDS` and ``SELECT 1`` under a
  ``statement_timeout`` of the same length, in a ``READ ONLY`` transaction;
* ``audit_chain`` - the ``audit_chain_head`` row and the newest ``audit_event`` (primary-key lookups only, never
  a chain walk): the head names the newest event and its hash, that event's stored hash recomputes from its
  ``prev_hash`` and payload (:func:`paycheck.audit.chain.event_hash`), and its ``prev_hash`` is the hash of the
  event before it (the genesis value for the first). An empty log needs the genesis head. Full verification
  (MACs, checkpoints, witness) stays with ``GET /api/audit/verify`` and ``paycheck audit verify``; authenticity
  problems are deliberately not checked here, so events forged with the application role's credentials cannot
  take the service out of rotation (the full verification reports them).

The route (:func:`probe`) answers ``200 {"status": "ready"}`` or ``503 {"status": "not_ready"}`` and nothing
else (#117): which check failed, exception text, DSN, hash or sequence number never leave the process. Per-check
states (``ok``, ``fail`` or ``skipped``; ``audit_chain`` is skipped when the database is unreachable) and failures
are logged server-side, with the exception type only. Detailed audit state is for ``GET /api/audit/verify``,
which needs a session.

The route is public, so a probe is single-flight per database: while one is running, other callers wait for its
answer instead of taking another pool connection, and the edge rate-limits the route on its own
(``deploy/nginx/nginx.conf``, zone ``ready``).
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Any, Literal

import psycopg

from paycheck.audit.chain import GENESIS_HASH, event_hash
from paycheck.db import Database
from paycheck.db.repositories import fetch_one

logger = logging.getLogger("paycheck.api.readiness")

TIMEOUT_SECONDS = 2.0
CheckState = Literal["ok", "fail", "skipped"]

_flight_lock = threading.Lock()
_in_flight: dict[int, Future[bool]] = {}


class _NotReady(Exception):
    """An audit-head consistency check failed (the message is for the server log only)."""


def _audit_head_problem(conn: psycopg.Connection[Any]) -> str | None:
    head = fetch_one(conn, "SELECT last_seq, last_hash FROM audit_chain_head WHERE singleton")
    if head is None:
        return "audit_chain_head row missing"
    last_seq, last_hash = int(head["last_seq"]), bytes(head["last_hash"])
    latest = fetch_one(conn, "SELECT seq, prev_hash, payload, hash FROM audit_event ORDER BY seq DESC LIMIT 1")
    if latest is None:
        return None if last_seq == 0 and last_hash == GENESIS_HASH else "head names events but the log is empty"
    seq, prev_hash, stored = int(latest["seq"]), bytes(latest["prev_hash"]), bytes(latest["hash"])
    if seq != last_seq or stored != last_hash:
        return "head does not match the newest event"
    if event_hash(prev_hash, bytes(latest["payload"])) != stored:
        return "newest event hash does not recompute"
    if seq == 1:
        return None if prev_hash == GENESIS_HASH else "first event does not link to genesis"
    before = fetch_one(conn, "SELECT hash FROM audit_event WHERE seq = %s", (seq - 1,))
    if before is None or bytes(before["hash"]) != prev_hash:
        return "newest event does not link to its predecessor"
    return None


def readiness(database: Database) -> dict[str, CheckState]:
    """``{"database": ..., "audit_chain": ...}``; ready when every value is ``ok``."""
    checks: dict[str, CheckState] = {"database": "fail", "audit_chain": "skipped"}
    try:
        with database.connection(timeout=TIMEOUT_SECONDS) as conn, conn.transaction():
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute("SET LOCAL statement_timeout = 2000")  # ms, = TIMEOUT_SECONDS
            conn.execute("SELECT 1").fetchone()
            checks["database"] = "ok"
            checks["audit_chain"] = "fail"
            problem = _audit_head_problem(conn)
            if problem is not None:
                raise _NotReady(problem)
            checks["audit_chain"] = "ok"
    except _NotReady as exc:
        logger.error("readiness: audit chain check failed: %s", exc)
    except Exception as exc:  # any failure means "not ready"; never let it escape as a 500
        # A commit or close error happens after the body has already marked both checks ok.
        # Record the failure here, or the probe returns 200 for a database that just dropped.
        failed = "database" if checks["database"] != "ok" else "audit_chain"
        checks[failed] = "fail"
        if failed == "database":
            checks["audit_chain"] = "skipped"
        logger.warning("readiness: %s check failed (%s)", failed, type(exc).__name__)
    return checks


def probe(database: Database) -> bool:
    """True when every check is ``ok``. One probe per database runs at a time; concurrent callers share its answer.

    A caller that waits longer than twice :data:`TIMEOUT_SECONDS` for the running probe is answered not ready.
    """
    key = id(database)
    with _flight_lock:
        running = _in_flight.get(key)
        if running is None:
            mine: Future[bool] = Future()
            _in_flight[key] = mine
    if running is not None:
        try:
            return running.result(timeout=2 * TIMEOUT_SECONDS)
        except FutureTimeout:
            logger.warning("readiness: timed out waiting for the running probe")
            return False
    ready = False
    try:
        checks = readiness(database)
        ready = all(state == "ok" for state in checks.values())
        if not ready:
            logger.warning("readiness: not ready (%s)", ", ".join(f"{name}={state}" for name, state in checks.items()))
        return ready
    finally:
        with _flight_lock:
            _in_flight.pop(key, None)
        mine.set_result(ready)
