"""Operator free text encrypted at rest (migration 0004; threats T11/T20, control C21), and the migration's refusal to
discard legacy plaintext silently."""

from __future__ import annotations

import uuid
from pathlib import Path

import psycopg
import pytest
from psycopg import sql

from paycheck.contracts import ApprovalDecision, FieldName
from paycheck.crypto.aead import decrypt_field
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import IntegrityFailure
from paycheck.ingest.service import ingest_invoice
from paycheck.policy import approvals, corrections
from paycheck.policy.approvals import comment_context
from paycheck.policy.corrections import reason_context
from paycheck.policy.invoice_state import get_invoice
from tests.conftest import _dsn_for
from tests.workflow.workflow_kit import invoice_pdf, monthly_history, seed_supplier

pytestmark = [pytest.mark.db, pytest.mark.security]

MIGRATIONS = Path(__file__).resolve().parents[2] / "db" / "migrations"
REASON = "Total misread; agreed with Jo Bloggs on 01632 960101"
COMMENT = "Checked with Jo Bloggs (jo.bloggs@example.com) before signing"


@pytest.fixture
def ledger(db, owner_conn, keyring, clock):
    return seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))


def _invoice(db, public_id):
    with db.connection() as conn:
        return get_invoice(conn, public_id)


def test_reason_and_comment_are_ciphertext_bound_to_their_rows(workflow, ledger, clerk, clock, db, keyring):
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-5001", seed=51))
    invoice = _invoice(db, result.invoice_public_id)
    approvals.approve(workflow, clerk.principal(), invoice.public_id, stage=1, decision=ApprovalDecision.APPROVE,
                      password=clerk.password, totp_code=clerk.next_totp(clock), acknowledged=[], comment=COMMENT,
                      state_version=invoice.state_version)
    invoice = _invoice(db, result.invoice_public_id)
    corrections.correct_field(workflow, clerk.principal(), invoice.public_id, FieldName.TOTAL_AMOUNT, value="132000",
                              reason=REASON, state_version=invoice.state_version)
    with db.connection() as conn:
        correction = fetch_one(conn, "SELECT public_id::text AS id, reason_ct FROM field_correction")
        approval = fetch_one(conn, "SELECT public_id::text AS id, comment_ct FROM approval")
        columns = {(r["table_name"], r["column_name"]) for r in fetch_all(
            conn, "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'paycheck' "
                  "AND table_name IN ('field_correction', 'approval')")}
        payloads = [r["p"] for r in fetch_all(conn, "SELECT convert_from(payload, 'UTF8') AS p FROM audit_event")]
    assert decrypt_field(keyring, bytes(correction["reason_ct"]), reason_context(correction["id"])) == REASON
    assert decrypt_field(keyring, bytes(approval["comment_ct"]), comment_context(approval["id"])) == COMMENT
    assert b"Bloggs" not in bytes(correction["reason_ct"]) and b"Bloggs" not in bytes(approval["comment_ct"])
    with pytest.raises(IntegrityFailure):  # bound to its row: another correction's context fails
        decrypt_field(keyring, bytes(correction["reason_ct"]), reason_context(str(uuid.uuid4())))
    with pytest.raises(IntegrityFailure):  # ... and to its table/column
        decrypt_field(keyring, bytes(approval["comment_ct"]), reason_context(approval["id"]))
    assert ("field_correction", "reason") not in columns and ("approval", "comment") not in columns
    assert {("field_correction", "reason_ct"), ("field_correction", "public_id"), ("approval", "comment_ct")} <= columns
    assert not any("Bloggs" in p for p in payloads)  # free text never enters the audit chain


def _apply(conn: psycopg.Connection, path: Path) -> None:
    with conn.transaction():
        conn.execute("SET LOCAL ROLE paycheck_owner")
        conn.execute("SET LOCAL search_path = paycheck, pg_temp")
        conn.execute(path.read_text(encoding="utf-8"))


def test_migration_0004_refuses_to_discard_legacy_plaintext_unless_told_to(database):
    name = f"paycheck_m4_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(_dsn_for("postgres"), autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {} OWNER paycheck_owner").format(sql.Identifier(name)))
    try:
        with psycopg.connect(_dsn_for(name), autocommit=True) as conn:
            for version in ("0001_core", "0002_hardening", "0003_workflow"):
                _apply(conn, MIGRATIONS / f"{version}.sql")
            with conn.transaction():  # legacy rows as written before 0004 (referential triggers off for brevity)
                conn.execute("SET LOCAL session_replication_role = replica")
                conn.execute("INSERT INTO paycheck.field_correction (invoice_id, field_name, new_value_ct, reason, "
                             "corrected_by) VALUES (1, 'total_amount', '\\x01', 'Agreed with Jo Bloggs', 1)")
                conn.execute("INSERT INTO paycheck.approval (invoice_id, stage, decision, approver_id, signing_key_id, "
                             "assessment_id, statement, statement_sha256, signature, comment) VALUES "
                             "(1, 1, 'APPROVE', 1, 1, 1, %s, %s, %s, 'Spoke to Jo Bloggs')",
                             (b"s" * 16, b"h" * 32, b"g" * 64))
            migration = MIGRATIONS / "0004_encrypted_free_text.sql"
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="2 plaintext"):
                _apply(conn, migration)
            conn.execute("SET paycheck.discard_legacy_free_text = 'on'")  # the operator's explicit decision
            _apply(conn, migration)
            legacy = conn.execute("SELECT public_id IS NOT NULL, reason_ct IS NULL FROM paycheck.field_correction").fetchone()
            assert legacy == (True, True)  # kept, minus its text
            plain = conn.execute("SELECT count(*) FROM information_schema.columns WHERE table_schema = 'paycheck' AND "
                                 "column_name IN ('reason', 'comment') AND table_name IN ('field_correction', 'approval')")
            assert plain.fetchone() == (0,)
            with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():  # new rows must be encrypted
                conn.execute("SET LOCAL session_replication_role = replica")
                conn.execute("INSERT INTO paycheck.field_correction (invoice_id, field_name, new_value_ct, corrected_by) "
                             "VALUES (1, 'total_amount', '\\x01', 1)")
    finally:
        with psycopg.connect(_dsn_for("postgres"), autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
