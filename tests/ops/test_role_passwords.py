"""``paycheck db set-role-password`` covers every login role, including the deployment-only ``paycheck_migrator``
(docs review discrepancy: the migrator's password could only be set by the init script's ALTER ROLE)."""

from __future__ import annotations

import os

import psycopg
import pytest

from paycheck.db.migrate import LOGIN_ROLES, set_role_password

pytestmark = [pytest.mark.db, pytest.mark.security]

ADMIN_DSN = os.environ.get(
    "PAYCHECK_TEST_ADMIN_DSN", "postgresql://paycheck_dev:paycheck_dev_only@127.0.0.1:5432/postgres"
)


def test_login_roles_are_exactly_the_three_login_roles():
    assert frozenset({"paycheck_app", "paycheck_auditor", "paycheck_migrator"}) == LOGIN_ROLES
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn, pytest.raises(ValueError):
        set_role_password(conn, "paycheck_owner", "x" * 24)  # NOLOGIN owner never gets a password


def test_migrator_password_is_stored_as_a_scram_verifier_sent_by_the_client():
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        created = conn.execute("SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paycheck_migrator')").fetchone()[0]
        if created:
            conn.execute("CREATE ROLE paycheck_migrator LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE")
        try:
            set_role_password(conn, "paycheck_migrator", "Rotated-Migrator-Secret-2026")  # gitleaks:allow - test value
            stored = conn.execute("SELECT rolpassword FROM pg_authid WHERE rolname = 'paycheck_migrator'").fetchone()[0]
            assert stored.startswith("SCRAM-SHA-256$")
            assert "Rotated-Migrator-Secret-2026" not in stored
        finally:
            if created:
                conn.execute("DROP ROLE paycheck_migrator")
