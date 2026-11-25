"""Schema smoke tests: migrations apply, reference data matches contracts, privileges are least-privilege."""

from __future__ import annotations

import psycopg
import pytest

from paycheck.contracts import INVOICE_TRANSITIONS, REASON_CATALOG, FieldName, InvoiceState, Role

pytestmark = pytest.mark.db


def test_reference_data_matches_contracts(db):
    with db.transaction() as conn:
        roles = {r["role_code"] for r in conn.execute("SELECT role_code FROM role")}
        states = {r["state"] for r in conn.execute("SELECT state FROM invoice_state")}
        transitions = {(r["from_state"], r["to_state"]) for r in conn.execute("SELECT * FROM invoice_state_transition")}
        reasons = {r["reason_code"] for r in conn.execute("SELECT reason_code FROM reason_code")}
        fields = {r["field_name"] for r in conn.execute("SELECT field_name FROM field_name")}
    assert roles == {r.value for r in Role}
    assert states == {s.value for s in InvoiceState}
    assert transitions == {(a.value, b.value) for a, b in INVOICE_TRANSITIONS}
    assert reasons == {r.value for r in REASON_CATALOG}
    assert fields == {f.value for f in FieldName}


@pytest.mark.security
def test_app_role_cannot_tamper_with_audit_chain(db):
    with db.connection() as conn:
        for statement in (
            "UPDATE audit_chain_head SET last_seq = 99",
            "DELETE FROM audit_event",
            "TRUNCATE audit_event",
            "CREATE TABLE evil (x int)",
            "ALTER TABLE audit_event DISABLE TRIGGER ALL",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)


@pytest.mark.security
def test_app_role_cannot_write_historical_imports(db):
    with db.connection() as conn, pytest.raises(psycopg.Error):
        conn.execute(
            "INSERT INTO invoice (source, state, submitted_at) VALUES ('HISTORICAL_IMPORT', 'BATCHED', now())"
        )


@pytest.mark.security
def test_toxic_role_pair_rejected(db, owner_conn):
    owner_conn.execute(
        "INSERT INTO app_user (username, display_name, password_hash) VALUES ('mallory', 'Mallory', '$argon2id$x')"
    )
    uid = owner_conn.execute("SELECT user_id FROM app_user WHERE username='mallory'").fetchone()["user_id"]
    owner_conn.execute("INSERT INTO user_role (user_id, role_code) VALUES (%s, 'SYSTEM_ADMIN')", (uid,))
    with pytest.raises(psycopg.errors.CheckViolation):
        owner_conn.execute("INSERT INTO user_role (user_id, role_code) VALUES (%s, 'FINANCE_APPROVER')", (uid,))
