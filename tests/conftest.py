"""Shared pytest fixtures.

Database tests use a real PostgreSQL 16 server (the security invariants live partly in triggers, so mocks
would test nothing). A migrated *template* database is built once per test session; each test that asks for
``database`` gets a fresh copy (``CREATE DATABASE ... TEMPLATE``), so tests are isolated and can commit.

Environment:
  PAYCHECK_TEST_ADMIN_DSN  superuser / CREATEDB+CREATEROLE DSN
                           (default postgresql://paycheck_dev:paycheck_dev_only@127.0.0.1:5432/postgres)
  PAYCHECK_REQUIRE_PG      ``1``, ``true`` or ``yes`` (any case; surrounding space ignored) fails the run
                           when PostgreSQL is unreachable. Unset or any other value skips database tests,
                           which is what a local run without a server expects. CI sets ``1`` on test-python (#120).
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

import pytest

from paycheck.config import Settings, settings_for_tests
from paycheck.crypto.keys import Keyring

ADMIN_DSN = os.environ.get(
    "PAYCHECK_TEST_ADMIN_DSN", "postgresql://paycheck_dev:paycheck_dev_only@127.0.0.1:5432/postgres"
)
APP_PASSWORD = "paycheck_app_test_only"
AUDITOR_PASSWORD = "paycheck_auditor_test_only"


def _dsn_for(database: str, *, user: str | None = None, password: str | None = None) -> str:
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    params = conninfo_to_dict(ADMIN_DSN)
    params["dbname"] = database
    if user:
        params["user"] = user
        params["password"] = password or ""
    return make_conninfo(**params)


@dataclass(frozen=True)
class ProvisionedDatabase:
    name: str
    app_dsn: str  # connects as paycheck_app (least privilege) - what the application uses
    admin_dsn: str  # superuser on this database; use with ``SET ROLE paycheck_owner`` for owner operations
    auditor_dsn: str


def _admin_connect(dbname: str = "postgres"):
    import psycopg

    return psycopg.connect(_dsn_for(dbname), autocommit=True)


# CI sets these. Anything else, including unset, keeps the local skip.
_REQUIRE_PG_VALUES = frozenset({"1", "true", "yes"})


def _postgres_required() -> bool:
    return os.environ.get("PAYCHECK_REQUIRE_PG", "").strip().lower() in _REQUIRE_PG_VALUES


def _unavailable_postgres(exc: BaseException) -> NoReturn:
    """Fail when CI requires PostgreSQL; otherwise skip, as a local run without a server does."""
    detail = f"PostgreSQL not available: {exc}"
    if _postgres_required():
        pytest.fail(
            f"{detail}. PAYCHECK_REQUIRE_PG is set, so database tests must run instead of being skipped."
        )
    pytest.skip(detail)


@pytest.fixture(scope="session")
def _template_database() -> Iterator[str]:
    psycopg = pytest.importorskip("psycopg")
    from psycopg import sql

    from paycheck.db.migrate import bootstrap_roles, migrate, set_role_password

    try:
        admin = _admin_connect()
    except psycopg.OperationalError as exc:
        _unavailable_postgres(exc)
    name = f"paycheck_tpl_{uuid.uuid4().hex[:10]}"
    with admin:
        bootstrap_roles(admin)
        set_role_password(admin, "paycheck_app", APP_PASSWORD)
        set_role_password(admin, "paycheck_auditor", AUDITOR_PASSWORD)
        admin.execute(sql.SQL("CREATE DATABASE {} OWNER paycheck_owner").format(sql.Identifier(name)))
    with _admin_connect(name) as conn:
        conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        migrate(conn)
    yield name
    with _admin_connect() as admin:
        admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def database(_template_database: str) -> Iterator[ProvisionedDatabase]:
    """A fresh, fully migrated database for one test."""
    from psycopg import sql

    name = f"paycheck_t_{uuid.uuid4().hex[:12]}"
    with _admin_connect() as admin:
        admin.execute(
            sql.SQL("CREATE DATABASE {} TEMPLATE {} OWNER paycheck_owner").format(
                sql.Identifier(name), sql.Identifier(_template_database)
            )
        )
    from paycheck.db.migrate import harden_database

    with _admin_connect(name) as copy:  # database ACLs are not inherited from the template
        harden_database(copy)
    try:
        yield ProvisionedDatabase(
            name=name,
            app_dsn=_dsn_for(name, user="paycheck_app", password=APP_PASSWORD),
            admin_dsn=_dsn_for(name),
            auditor_dsn=_dsn_for(name, user="paycheck_auditor", password=AUDITOR_PASSWORD),
        )
    finally:
        with _admin_connect() as admin:
            admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def settings(tmp_path: Path, request: pytest.FixtureRequest) -> Settings:
    """Fast, isolated settings. If the test also uses ``database``, the app DSN is wired in."""
    overrides: dict[str, object] = {"data_dir": tmp_path / "var", "model_dir": tmp_path / "models"}
    if "database" in request.fixturenames:
        overrides["database_url"] = request.getfixturevalue("database").app_dsn
    return settings_for_tests(**overrides)


@pytest.fixture
def keyring(settings: Settings) -> Keyring:
    return Keyring.from_settings(settings)


@pytest.fixture
def db(database: ProvisionedDatabase):
    """A :class:`paycheck.db.Database` connected as the least-privilege application role."""
    from paycheck.db import Database

    handle = Database(database.app_dsn, min_size=1, max_size=4)
    try:
        yield handle
    finally:
        handle.close()


@pytest.fixture
def owner_conn(database: ProvisionedDatabase):
    """Autocommit connection acting as ``paycheck_owner`` (for seeding historical imports in tests)."""
    import psycopg
    from psycopg.rows import dict_row

    conn = psycopg.connect(database.admin_dsn, autocommit=True, row_factory=dict_row)
    conn.execute("SET ROLE paycheck_owner")
    conn.execute("SET search_path = paycheck, pg_temp")
    try:
        yield conn
    finally:
        conn.close()
