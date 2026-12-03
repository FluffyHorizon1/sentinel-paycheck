"""Owner-role DSN resolution and the ``paycheck_owner`` connection.

``paycheck seed`` and ``paycheck retention purge-rejected-mandates`` reach
``paycheck_owner`` only through ``admin_dsn`` and ``owner_connection``.
The DSNs below are fictional; their passwords are disposable test credentials.
"""

from __future__ import annotations

import logging

import pytest
from psycopg.conninfo import conninfo_to_dict

from paycheck.errors import ConfigurationError
from paycheck.ledger.owner import admin_dsn, owner_connection

# Synthetic connection strings. Nothing listens on this port; the passwords match the disposable
# test-credential allow-list and authenticate no real role.
FILE_DSN = "postgresql://synthetic_owner:paycheck_file_test_only@127.0.0.1:1/paycheck_synthetic?connect_timeout=2"
ENV_DSN = "postgresql://synthetic_owner:paycheck_env_test_only@127.0.0.1:1/paycheck_synthetic?connect_timeout=2"


def _captured(caplog: pytest.LogCaptureFixture) -> str:
    parts = [caplog.text]
    for record in caplog.records:
        if isinstance(record.msg, str):
            parts.append(record.msg)
        parts.append(record.getMessage())
        if record.args:
            parts.append(repr(record.args))
        if record.exc_text:
            parts.append(record.exc_text)
    return "\n".join(parts)


def _credential_material(dsn: str) -> list[str]:
    """The connection string and its password, the two values that must never be logged."""
    material = [dsn]
    password = conninfo_to_dict(dsn).get("password")
    if isinstance(password, str) and password:
        material.append(password)
    return material


def _assert_unlogged(caplog: pytest.LogCaptureFixture, *dsns: str) -> None:
    captured = _captured(caplog)
    for dsn in dsns:
        for secret in _credential_material(dsn):
            assert secret not in captured


def _assert_owner_session(conn) -> None:
    assert conn.autocommit is True
    row = conn.execute(
        "SELECT session_user AS login_role, current_user AS current_role, "
        "current_setting('search_path') AS search_path"
    ).fetchone()
    assert row is not None
    assert row["current_role"] == "paycheck_owner"
    assert row["login_role"] != row["current_role"]
    shown = str(row["search_path"]).replace(" ", "").replace('"', "")
    assert shown == "paycheck,pg_temp"


def test_admin_dsn_reads_a_stripped_file(tmp_path, monkeypatch):
    target = tmp_path / "admin.dsn"
    target.write_text(f"\n  {FILE_DSN}\n", encoding="utf-8")
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN_FILE", str(target))
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", ENV_DSN)
    assert admin_dsn() == FILE_DSN


def test_admin_dsn_reads_the_environment_variable(monkeypatch):
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE", raising=False)
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", ENV_DSN)
    assert admin_dsn() == ENV_DSN


def test_admin_dsn_missing_raises_configuration_error(monkeypatch):
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE", raising=False)
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN", raising=False)
    with pytest.raises(ConfigurationError, match="PAYCHECK_ADMIN_DSN"):
        admin_dsn()
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", "")
    with pytest.raises(ConfigurationError, match="PAYCHECK_ADMIN_DSN"):
        admin_dsn()


def test_dsn_and_password_are_never_logged(tmp_path, monkeypatch, caplog):
    target = tmp_path / "admin.dsn"
    target.write_text(f"  {FILE_DSN}\n", encoding="utf-8")
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN_FILE", str(target))
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", ENV_DSN)
    with caplog.at_level(logging.DEBUG):
        caplog.set_level(logging.DEBUG, logger="psycopg")
        caplog.set_level(logging.DEBUG, logger="paycheck")
        assert admin_dsn() == FILE_DSN
        monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE")
        assert admin_dsn() == ENV_DSN
        monkeypatch.delenv("PAYCHECK_ADMIN_DSN")
        with pytest.raises(ConfigurationError, match="PAYCHECK_ADMIN_DSN") as raised:
            admin_dsn()
        assert FILE_DSN not in str(raised.value) and ENV_DSN not in str(raised.value)
    _assert_unlogged(caplog, FILE_DSN, ENV_DSN)


@pytest.mark.db
def test_owner_connection_sets_owner_role_and_search_path(database, monkeypatch, caplog):
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE", raising=False)
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", database.admin_dsn)
    with caplog.at_level(logging.DEBUG):
        caplog.set_level(logging.DEBUG, logger="psycopg")
        caplog.set_level(logging.DEBUG, logger="paycheck")
        with owner_connection(database.admin_dsn) as explicit:
            _assert_owner_session(explicit)
        assert explicit.closed
        with owner_connection() as resolved:
            _assert_owner_session(resolved)
        assert resolved.closed
    _assert_unlogged(caplog, database.admin_dsn)
