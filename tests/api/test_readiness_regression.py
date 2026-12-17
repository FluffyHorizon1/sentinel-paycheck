"""Regression for ``GET /api/ready`` (#94).

Readiness is public: ``PUBLIC_ROUTES`` lists ``GET /api/ready`` and the handler takes no session
dependency (unlike ``GET /api/analytics/clusters``). A ready process answers ``200 {"status": "ready"}``;
anything else is ``503 {"status": "not_ready"}`` (#117). The body is only the status: no check names,
exception text, DSN, password or hash. Probes are single-flight, so concurrent callers share one database
connection. ``GET /api/health`` stays liveness and does not follow readiness.

The scripted cases build the real application around a stand-in database, so they run without
PostgreSQL. The live case uses the ``db`` fixtures and skips when the server is down.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest

from paycheck.api import readiness as readiness_module
from paycheck.api.app import create_app
from paycheck.audit.chain import GENESIS_HASH
from paycheck.auth.clock import ManualClock
from paycheck.auth.rbac import PUBLIC_ROUTES
from paycheck.config import settings_for_tests
from paycheck.policy.context import WorkflowContext
from tests.api.conftest import new_client

# Allow-listed throwaway password (``.gitleaks.toml``) embedded in a URI that must never be echoed.
LEAK_DSN = "postgresql://paycheck_app:paycheck_test_only@10.9.8.7:5432/paycheck_private"
LEAK_FRAGMENTS = (
    "paycheck_test_only",
    "10.9.8.7",
    "paycheck_private",
    "postgresql://",
    "Traceback",
    "OperationalError",
)
READY = {"status": "ready"}
NOT_READY = {"status": "not_ready"}
CHECK_WORDS = ("checks", "database", "audit_chain", "skipped", "fail")


class _FakeConn:
    def __init__(self, *, fail_select: bool = False) -> None:
        self.fail_select = fail_select
        self.statements: list[str] = []

    @contextmanager
    def transaction(self) -> Iterator[None]:
        yield

    def execute(self, query: str, params: object = None):
        self.statements.append(query)
        if self.fail_select and query == "SELECT 1":
            raise psycopg.OperationalError(LEAK_DSN)
        return self

    def fetchone(self):
        return (1,)


class _FakeDatabase:
    def __init__(self, conn: _FakeConn | None = None, error: BaseException | None = None) -> None:
        self.conn = conn or _FakeConn()
        self.error = error
        self.timeouts: list[float | None] = []

    @contextmanager
    def connection(self, *, timeout: float | None = None) -> Iterator[_FakeConn]:
        self.timeouts.append(timeout)
        if self.error is not None:
            raise self.error
        yield self.conn

    @contextmanager
    def transaction(self) -> Iterator[_FakeConn]:
        yield self.conn


def _script(monkeypatch: pytest.MonkeyPatch, *rows: object) -> None:
    queue = list(rows)
    monkeypatch.setattr(readiness_module, "fetch_one", lambda conn, query, params=None: queue.pop(0))


@pytest.fixture
def probe(tmp_path: Path):
    """The real ASGI app, with model loading skipped so startup never opens a database."""
    settings = settings_for_tests(database_url=LEAK_DSN, data_dir=tmp_path / "var", model_dir=tmp_path / "models")
    database = _FakeDatabase()
    app = create_app(settings, database=database, clock=ManualClock())
    app.state.workflow = WorkflowContext.from_core(app.state.security, load_model=False)
    return app, database


def _assert_probe(response, *, status: int, body: dict[str, object]) -> None:
    assert response.status_code == status, response.text
    assert response.json() == body
    assert response.headers["cache-control"] == "no-store"
    assert "retry-after" not in response.headers
    for fragment in LEAK_FRAGMENTS:
        assert fragment not in response.text
    for word in CHECK_WORDS:  # which check failed is for the server log, not the public body
        assert word not in response.text


def test_ready_is_public_and_the_body_is_only_the_status(probe, monkeypatch: pytest.MonkeyPatch) -> None:
    # Design, read from the route table: the probe is public; the cluster explorer is not.
    assert ("GET", "/api/ready") in PUBLIC_ROUTES
    assert ("GET", "/api/analytics/clusters") not in PUBLIC_ROUTES

    app, database = probe
    _script(monkeypatch, {"last_seq": 0, "last_hash": GENESIS_HASH}, None)
    with new_client(app) as client:
        assert len(client.cookies) == 0
        response = client.get("/api/ready")
        _assert_probe(response, status=200, body=READY)
        assert database.timeouts == [readiness_module.TIMEOUT_SECONDS]
        assert database.conn.statements[:3] == [
            "SET TRANSACTION READ ONLY",
            "SET LOCAL statement_timeout = 2000",
            "SELECT 1",
        ]

        # No cookie: a guarded route is 401, and it must not be answered as a readiness document.
        denied = client.get("/api/analytics/clusters")
        assert denied.status_code == 401
        assert set(denied.json()) == {"error"}
        assert denied.json()["error"]["code"] == "UNAUTHENTICATED"

        # A presented session cookie is not consulted: the probe has no auth dependency.
        client.cookies.set(app.state.settings.cookie_name, "not-a-session")
        _script(monkeypatch, {"last_seq": 0, "last_hash": GENESIS_HASH}, None)
        forged = client.get("/api/ready")
        _assert_probe(forged, status=200, body=READY)


def test_database_outage_is_503_and_leaks_no_config(probe, caplog: pytest.LogCaptureFixture) -> None:
    app, database = probe
    database.error = psycopg.OperationalError(LEAK_DSN)
    caplog.set_level(logging.WARNING, logger="paycheck.api.readiness")
    with new_client(app) as client:
        caplog.clear()
        response = client.get("/api/ready")
        _assert_probe(
            response,
            status=503,
            body=NOT_READY,
        )
        assert LEAK_DSN not in caplog.text
        assert "paycheck_test_only" not in caplog.text
        # Liveness does not touch the database, so it stays ok while readiness is down.
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/health").json() == {"status": "ok"}


def test_select_failure_and_a_broken_audit_head_are_not_ready(probe, monkeypatch: pytest.MonkeyPatch) -> None:
    app, database = probe
    database.conn = _FakeConn(fail_select=True)
    with new_client(app) as client:
        select_failed = client.get("/api/ready")
        _assert_probe(
            select_failed,
            status=503,
            body=NOT_READY,
        )

    database.conn = _FakeConn()
    _script(monkeypatch, None)  # audit_chain_head row missing
    with new_client(app) as client:
        broken = client.get("/api/ready")
        _assert_probe(
            broken,
            status=503,
            body=NOT_READY,
        )
        assert "audit_chain_head" not in broken.text
        assert GENESIS_HASH.hex() not in broken.text


@pytest.mark.db
def test_live_database_is_ready_without_a_session_and_an_outage_stays_opaque(
    client, login, auditor, db, settings, monkeypatch
) -> None:
    assert "paycheck_app_test_only" in settings.database_url  # the value the assertion below is guarding

    ready = client.get("/api/ready")
    _assert_probe(ready, status=200, body=READY)
    assert settings.database_url not in ready.text

    # A signed-in caller gets the same public document. Auth is not required and not applied.
    again = login(auditor).get("/api/ready")
    assert again.status_code == 200
    assert again.json() == ready.json()

    denied = client.get("/api/analytics/clusters")
    assert denied.status_code == 401
    assert denied.json()["error"]["code"] == "UNAUTHENTICATED"

    @contextmanager
    def unreachable(*, timeout: float | None = None) -> Iterator[None]:
        raise psycopg.OperationalError(f"synthetic-outage-marker {settings.database_url}")
        yield  # pragma: no cover

    monkeypatch.setattr(db, "connection", unreachable)
    down = client.get("/api/ready")
    _assert_probe(
        down,
        status=503,
        body=NOT_READY,
    )
    assert "synthetic-outage-marker" not in down.text
    assert settings.database_url not in down.text
    assert client.get("/api/health").json() == {"status": "ok"}

    client.cookies.set(settings.cookie_name, "not-a-session")
    forged = client.get("/api/ready")
    assert forged.status_code == 503
    assert forged.json()["status"] == "not_ready"
    assert "not-a-session" not in forged.text


def test_failed_checks_are_logged_server_side_only(probe, monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    app, _database = probe
    _script(monkeypatch, None)  # audit_chain_head row missing
    caplog.set_level(logging.WARNING, logger="paycheck.api.readiness")
    with new_client(app) as client:
        caplog.clear()
        response = client.get("/api/ready")
        _assert_probe(response, status=503, body=NOT_READY)
    assert "database=ok" in caplog.text
    assert "audit_chain=fail" in caplog.text
    assert LEAK_DSN not in caplog.text


def test_concurrent_probes_share_one_database_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    started = threading.Event()
    release = threading.Event()

    class _SlowDatabase(_FakeDatabase):
        @contextmanager
        def connection(self, *, timeout: float | None = None) -> Iterator[_FakeConn]:
            self.timeouts.append(timeout)
            started.set()
            assert release.wait(5)
            yield self.conn

    database = _SlowDatabase()
    _script(monkeypatch, {"last_seq": 0, "last_hash": GENESIS_HASH}, None)
    with ThreadPoolExecutor(max_workers=6) as pool:
        first = pool.submit(readiness_module.probe, database)
        assert started.wait(5)
        followers = [pool.submit(readiness_module.probe, database) for _ in range(5)]
        time.sleep(0.2)  # let the followers reach the running probe
        release.set()
        results = [first.result(timeout=5)] + [item.result(timeout=5) for item in followers]
    assert results == [True] * 6
    assert database.timeouts == [readiness_module.TIMEOUT_SECONDS]  # one connection for all six callers

    # Once the probe has finished, the next caller runs a fresh one.
    _script(monkeypatch, None)
    assert readiness_module.probe(database) is False
    assert len(database.timeouts) == 2


def test_a_waiter_gives_up_as_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(readiness_module, "TIMEOUT_SECONDS", 0.05)
    release = threading.Event()

    class _StuckDatabase(_FakeDatabase):
        @contextmanager
        def connection(self, *, timeout: float | None = None) -> Iterator[_FakeConn]:
            assert release.wait(5)
            raise psycopg.OperationalError(LEAK_DSN)
            yield self.conn  # pragma: no cover

    database = _StuckDatabase()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(readiness_module.probe, database)
        time.sleep(0.05)
        assert readiness_module.probe(database) is False  # waited 2 x TIMEOUT_SECONDS, then gave up
        release.set()
        assert first.result(timeout=5) is False
