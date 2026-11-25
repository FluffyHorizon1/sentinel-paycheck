"""Regression tests for security-review finding F7 (pg_temp shadowing of trigger-function lookups)."""

from __future__ import annotations

import psycopg
import pytest

pytestmark = [pytest.mark.db, pytest.mark.security]


def test_every_schema_function_pins_its_search_path(owner_conn):
    rows = owner_conn.execute(
        """
        SELECT p.proname, p.proconfig
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'paycheck' AND p.prokind IN ('f', 'p')
        """
    ).fetchall()
    assert rows, "expected trigger/helper functions in the paycheck schema"
    unpinned = [r["proname"] for r in rows if not any(c.startswith("search_path=") for c in (r["proconfig"] or []))]
    assert unpinned == [], f"functions without a pinned search_path: {unpinned}"
    for row in rows:
        setting = next(c for c in row["proconfig"] if c.startswith("search_path="))
        assert setting.replace(" ", "") == "search_path=paycheck,pg_temp", (row["proname"], setting)


def test_app_role_cannot_create_temporary_tables(db):
    with db.connection() as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute("CREATE TEMPORARY TABLE toxic_role_pair (role_a text, role_b text)")


def test_temp_table_shadowing_cannot_bypass_toxic_role_guard(database):
    """Even a role that *can* create temp tables (here: the superuser acting as owner) cannot shadow the
    reference table the trigger reads, because the function's search_path puts pg_temp last."""
    conn = psycopg.connect(database.admin_dsn, autocommit=True)
    try:
        conn.execute("SET search_path = paycheck")
        conn.execute(
            "INSERT INTO app_user (username, display_name, password_hash) VALUES ('eve', 'Eve', '$argon2id$x')"
        )
        uid = conn.execute("SELECT user_id FROM app_user WHERE username = 'eve'").fetchone()[0]
        conn.execute("INSERT INTO user_role (user_id, role_code) VALUES (%s, 'SYSTEM_ADMIN')", (uid,))
        conn.execute("CREATE TEMPORARY TABLE toxic_role_pair (role_a text, role_b text)")  # empty shadow
        conn.execute("SET search_path = pg_temp, paycheck")
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("INSERT INTO user_role (user_id, role_code) VALUES (%s, 'FINANCE_APPROVER')", (uid,))
    finally:
        conn.close()
