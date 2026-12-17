"""Database tests fail closed in CI when PostgreSQL is down (#120).

``PAYCHECK_REQUIRE_PG`` of ``1``, ``true`` or ``yes`` (any case) turns the existing skip into a failure.
Unset or any other value, including ``0``, still skips so a laptop without PostgreSQL stays quiet.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from collections.abc import Callable
from pathlib import Path

import psycopg
import pytest
import yaml

from tests import conftest as db_fixtures
from tests.security import test_role_password_scram as role_passwords

ROOT = Path(__file__).resolve().parents[2]
CI = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))

# Closed port: nothing may listen here without root, so the connect fails before any login.
_UNREACHABLE = "postgresql://paycheck_dev:paycheck_dev_only@127.0.0.1:1/postgres?connect_timeout=2"
_FAIL_FLAGS = ("1", "true", "TRUE", "Yes", " yes ")
_SKIP_FLAGS = ("0", "false", "no", "off", "")
_SKIP_IDS = ("unset", "zero", "false", "no", "off", "empty")


def _down(*_args: object, **_kwargs: object) -> None:
    raise psycopg.OperationalError("synthetic-postgres-down")


def _set_flag(monkeypatch: pytest.MonkeyPatch, flag: str | None) -> None:
    if flag is None:
        monkeypatch.delenv("PAYCHECK_REQUIRE_PG", raising=False)
        return
    monkeypatch.setenv("PAYCHECK_REQUIRE_PG", flag)


def _expect(outcome: type[BaseException], opener: Callable[[], None]) -> BaseException:
    with pytest.raises(outcome, match="PostgreSQL not available: synthetic-postgres-down") as caught:
        opener()
    return caught.value


@pytest.mark.parametrize("flag", _FAIL_FLAGS)
def test_required_flag_fails_instead_of_skipping(monkeypatch: pytest.MonkeyPatch, flag: str) -> None:
    _set_flag(monkeypatch, flag)
    message = str(_expect(pytest.fail.Exception, lambda: db_fixtures._unavailable_postgres(
        psycopg.OperationalError("synthetic-postgres-down")
    )))
    assert "PAYCHECK_REQUIRE_PG" in message
    assert "instead of being skipped" in message


@pytest.mark.parametrize("flag", (None, *_SKIP_FLAGS), ids=_SKIP_IDS)
def test_optional_flag_skips(monkeypatch: pytest.MonkeyPatch, flag: str | None) -> None:
    _set_flag(monkeypatch, flag)
    message = str(_expect(pytest.skip.Exception, lambda: db_fixtures._unavailable_postgres(
        psycopg.OperationalError("synthetic-postgres-down")
    )))
    assert message.startswith("PostgreSQL not available:")
    assert "PAYCHECK_REQUIRE_PG" not in message


@pytest.mark.parametrize("flag", ("1", "Yes"))
def test_role_password_probe_fails_when_postgres_is_required(monkeypatch: pytest.MonkeyPatch, flag: str) -> None:
    _set_flag(monkeypatch, flag)
    monkeypatch.setattr(role_passwords, "_admin_connect", _down)
    message = str(_expect(pytest.fail.Exception, lambda: role_passwords.test_matches_libpq_including_saslprep("pencil")))
    assert "PAYCHECK_REQUIRE_PG" in message


@pytest.mark.parametrize("flag", (None, "0"), ids=("unset", "zero"))
def test_role_password_probe_skips_unless_postgres_is_required(
    monkeypatch: pytest.MonkeyPatch, flag: str | None
) -> None:
    _set_flag(monkeypatch, flag)
    monkeypatch.setattr(role_passwords, "_admin_connect", _down)
    message = str(_expect(pytest.skip.Exception, lambda: role_passwords.test_matches_libpq_including_saslprep("pencil")))
    assert "PAYCHECK_REQUIRE_PG" not in message


def _run_database_setup(flag: str | None) -> subprocess.CompletedProcess[str]:
    """Run one test that requests the session database fixture against a closed port."""
    probe = ROOT / "tests" / "ops" / f"_probe_require_pg_{uuid.uuid4().hex}.py"
    probe.write_text(
        "def test_needs_database(_template_database):\n"
        "    raise AssertionError('database setup should have stopped before the test body')\n",
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["PAYCHECK_TEST_ADMIN_DSN"] = _UNREACHABLE
    env.pop("PYTEST_ADDOPTS", None)
    if flag is None:
        env.pop("PAYCHECK_REQUIRE_PG", None)
    else:
        env["PAYCHECK_REQUIRE_PG"] = flag
    try:
        return subprocess.run(
            [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", str(probe)],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    finally:
        probe.unlink(missing_ok=True)


def test_database_setup_fails_when_postgres_is_down_and_required() -> None:
    completed = _run_database_setup("1")
    output = completed.stdout + completed.stderr
    assert completed.returncode == 1, output
    assert "PostgreSQL not available:" in output
    assert "PAYCHECK_REQUIRE_PG is set, so database tests must run instead of being skipped." in output
    assert "1 skipped" not in output
    assert "database setup should have stopped" not in output


@pytest.mark.parametrize("flag", (None, "0"), ids=("unset", "zero"))
def test_database_setup_skips_when_postgres_is_down_and_not_required(flag: str | None) -> None:
    completed = _run_database_setup(flag)
    output = completed.stdout + completed.stderr
    assert completed.returncode == 0, output
    assert "PostgreSQL not available:" in output
    assert "1 skipped" in output
    assert "PAYCHECK_REQUIRE_PG is set" not in output
    assert "database setup should have stopped" not in output


def test_test_python_job_requires_postgres() -> None:
    """The job that runs pytest against the PostgreSQL service must set the fail-on-skip flag."""
    job = CI["jobs"]["test-python"]
    assert job["env"]["PAYCHECK_REQUIRE_PG"] == "1"
    runs = "\n".join(step.get("run") or "" for step in job["steps"])
    assert "pytest" in runs
    assert "postgres" in job["services"]
