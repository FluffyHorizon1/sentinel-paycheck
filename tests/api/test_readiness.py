"""``GET /api/ready``: readiness (database + audit-chain head) next to the liveness-only ``GET /api/health``.

The unit tests script the queries (no PostgreSQL needed); the ``db`` tests run against a real database and play a
superuser who edits the audit log behind the triggers' back."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.api import readiness as readiness_module
from paycheck.api.readiness import readiness
from paycheck.audit.chain import GENESIS_HASH, ChainedAuditLog, event_hash

SECRET_TEXT = "connection to server at 10.9.8.7 failed: password=hunter2 dbname=paycheck"


# ------------------------------------------------------------------------------------------------- unit tests
class _FakeConn:
    def __init__(self, fail_select: bool = False) -> None:
        self.fail_select = fail_select
        self.statements: list[str] = []

    @contextmanager
    def transaction(self) -> Iterator[None]:
        yield

    def execute(self, query: str):
        self.statements.append(query)
        if self.fail_select and query == "SELECT 1":
            raise psycopg.OperationalError(SECRET_TEXT)
        return self

    def fetchone(self):
        return (1,)


class _FakeDatabase:
    def __init__(self, conn: _FakeConn | None = None, error: Exception | None = None) -> None:
        self.conn = conn or _FakeConn()
        self.error = error
        self.timeouts: list[float | None] = []

    @contextmanager
    def connection(self, *, timeout: float | None = None) -> Iterator[_FakeConn]:
        self.timeouts.append(timeout)
        if self.error is not None:
            raise self.error
        yield self.conn


def _event(seq: int, prev: bytes, payload: bytes = b'{"x":1}') -> dict[str, object]:
    return {"seq": seq, "prev_hash": prev, "payload": payload, "hash": event_hash(prev, payload)}


def _script(monkeypatch, *rows):
    """``fetch_one`` returns ``rows`` in order: head, newest event, predecessor."""
    queue = list(rows)
    monkeypatch.setattr(readiness_module, "fetch_one", lambda conn, query, params=None: queue.pop(0))


def test_ready_with_an_empty_log(monkeypatch):
    _script(monkeypatch, {"last_seq": 0, "last_hash": GENESIS_HASH}, None)
    database = _FakeDatabase()
    assert readiness(database) == {"database": "ok", "audit_chain": "ok"}
    assert database.timeouts == [readiness_module.TIMEOUT_SECONDS]
    assert database.conn.statements[:3] == ["SET TRANSACTION READ ONLY", "SET LOCAL statement_timeout = 2000", "SELECT 1"]


def test_ready_with_a_consistent_head(monkeypatch):
    first = _event(1, GENESIS_HASH)
    second = _event(2, first["hash"])
    _script(monkeypatch, {"last_seq": 2, "last_hash": second["hash"]}, second, {"hash": first["hash"]})
    assert readiness(_FakeDatabase()) == {"database": "ok", "audit_chain": "ok"}


def test_ready_with_a_single_event(monkeypatch):
    first = _event(1, GENESIS_HASH)
    _script(monkeypatch, {"last_seq": 1, "last_hash": first["hash"]}, first)
    assert readiness(_FakeDatabase()) == {"database": "ok", "audit_chain": "ok"}


def _broken_heads():
    first = _event(1, GENESIS_HASH)
    second = _event(2, first["hash"])
    edited = {**second, "payload": b'{"x":2}'}
    orphan = _event(1, b"\x01" * 32)
    return {
        "head row missing": (None,),
        "head names events, log empty": ({"last_seq": 3, "last_hash": b"\x02" * 32}, None),
        "non-genesis head, log empty": ({"last_seq": 0, "last_hash": b"\x02" * 32}, None),
        "head seq behind": ({"last_seq": 1, "last_hash": second["hash"]}, second),
        "head hash differs": ({"last_seq": 2, "last_hash": b"\x03" * 32}, second),
        "payload edited": ({"last_seq": 2, "last_hash": second["hash"]}, edited),
        "first event off genesis": ({"last_seq": 1, "last_hash": orphan["hash"]}, orphan),
        "predecessor missing": ({"last_seq": 2, "last_hash": second["hash"]}, second, None),
        "link broken": ({"last_seq": 2, "last_hash": second["hash"]}, second, {"hash": b"\x04" * 32}),
    }


@pytest.mark.parametrize("case", sorted(_broken_heads()))
def test_not_ready_when_the_audit_head_is_inconsistent(monkeypatch, case):
    _script(monkeypatch, *_broken_heads()[case])
    assert readiness(_FakeDatabase()) == {"database": "ok", "audit_chain": "fail"}


def test_audit_query_error_fails_the_audit_check_only(monkeypatch):
    def boom(conn, query, params=None):
        raise psycopg.errors.InsufficientPrivilege(SECRET_TEXT)

    monkeypatch.setattr(readiness_module, "fetch_one", boom)
    assert readiness(_FakeDatabase()) == {"database": "ok", "audit_chain": "fail"}


@pytest.mark.parametrize("error", [psycopg.OperationalError(SECRET_TEXT), TimeoutError("pool timeout")])
def test_database_unreachable_skips_the_audit_check(error, caplog):
    assert readiness(_FakeDatabase(error=error)) == {"database": "fail", "audit_chain": "skipped"}
    assert "hunter2" not in caplog.text and "10.9.8.7" not in caplog.text  # exception type only, even in the log


def test_select_failure_is_a_database_failure():
    database = _FakeDatabase(conn=_FakeConn(fail_select=True))
    assert readiness(database) == {"database": "fail", "audit_chain": "skipped"}


def test_a_transaction_error_on_the_way_out_is_not_ready(monkeypatch):
    """A commit or close error after both reads must not leave the checks at ok (#107)."""

    class _ClosingConn(_FakeConn):
        @contextmanager
        def transaction(self) -> Iterator[None]:
            yield
            raise psycopg.OperationalError("consuming input failed: server closed the connection unexpectedly")

    _script(monkeypatch, {"last_seq": 0, "last_hash": GENESIS_HASH}, None)
    assert readiness(_FakeDatabase(conn=_ClosingConn())) == {"database": "ok", "audit_chain": "fail"}


# ------------------------------------------------------------------------------------------------- API (database)
@contextmanager
def superuser(database) -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(database.admin_dsn, autocommit=True, row_factory=dict_row)
    try:
        conn.execute("SET search_path = paycheck, pg_temp")
        conn.execute("SET session_replication_role = replica")  # bypasses the append-only triggers
        yield conn
    finally:
        conn.close()


def _fill(db, settings, keyring, n: int) -> None:
    log = ChainedAuditLog(settings, keyring)
    for i in range(n):
        with db.transaction() as conn:
            log.append(conn, action="test.event", actor_user_id=None, object_type="invoice", object_id=f"inv{i}",
                       details={"n": i})


READY = {"status": "ready", "checks": {"database": "ok", "audit_chain": "ok"}}


@pytest.mark.db
def test_ready_and_health_on_a_healthy_stack(client, db, settings, keyring):
    assert client.get("/api/ready").json() == READY
    _fill(db, settings, keyring, 3)
    response = client.get("/api/ready")
    assert response.status_code == 200 and response.json() == READY
    assert response.headers["cache-control"] == "no-store"
    assert client.get("/api/health").json() == {"status": "ok"}  # liveness unchanged


@pytest.mark.db
@pytest.mark.parametrize("tamper", ["payload", "head"])
def test_not_ready_when_the_newest_event_or_head_is_tampered(client, db, settings, keyring, database, tamper):
    _fill(db, settings, keyring, 3)
    with superuser(database) as conn:
        if tamper == "payload":
            conn.execute("UPDATE audit_event SET payload = convert_to('{}', 'UTF8') "
                         "WHERE seq = (SELECT max(seq) FROM audit_event)")
        else:
            conn.execute("UPDATE audit_chain_head SET last_hash = decode(repeat('ab', 32), 'hex')")
        stored = conn.execute("SELECT encode(hash, 'hex') AS h FROM audit_event ORDER BY seq DESC LIMIT 1").fetchone()
    response = client.get("/api/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "checks": {"database": "ok", "audit_chain": "fail"}}
    assert stored is not None and stored["h"] not in response.text and "abab" not in response.text
    assert client.get("/api/health").status_code == 200  # liveness does not depend on readiness


@pytest.mark.db
def test_not_ready_without_a_database_and_nothing_leaks(client, db, monkeypatch):
    @contextmanager
    def unreachable(*, timeout=None):
        raise psycopg.OperationalError(SECRET_TEXT)
        yield  # pragma: no cover

    monkeypatch.setattr(db, "connection", unreachable)
    response = client.get("/api/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "checks": {"database": "fail", "audit_chain": "skipped"}}
    for fragment in ("hunter2", "10.9.8.7", "dbname", "OperationalError", "Traceback"):
        assert fragment not in response.text
    assert client.get("/api/health").json() == {"status": "ok"}  # never touches the database
