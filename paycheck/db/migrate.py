"""Schema migrations and reference-data synchronisation.

* Migrations are plain SQL files in ``db/migrations`` applied in lexical order, each recorded with its SHA-256.
  A previously applied file whose content has changed is a hard error (schema drift / tampering).
* Everything runs inside one transaction as role ``paycheck_owner`` (``SET ROLE``), so objects are owned by
  the NOLOGIN owner role and the web application role never owns anything it could ALTER.
* Reference data is synchronised from :mod:`paycheck.contracts` - Python is the single source of truth for
  roles, invoice states, legal transitions, reason codes, field names and toxic role pairs.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import psycopg

from paycheck.contracts import (
    ENCRYPTED_FIELDS,
    INVOICE_TRANSITIONS,
    REASON_CATALOG,
    TERMINAL_STATES,
    TOXIC_ROLE_PAIRS,
    FieldName,
    InvoiceState,
    Role,
)

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = ROOT / "db" / "migrations"
BOOTSTRAP_SQL = ROOT / "db" / "bootstrap_roles.sql"

ROLE_DESCRIPTIONS = {
    Role.FINANCE_CLERK: "Uploads invoices, triages, records callbacks, gives stage-1 (maker) sign-off",
    Role.FINANCE_APPROVER: "Gives stage-2 (checker) sign-off, activates mandates, creates payment batches",
    Role.SECURITY_AUDITOR: "Read-only access to the audit chain, access logs and model metrics",
    Role.SYSTEM_ADMIN: "Administers users and roles; can never approve or pay",
}


def bootstrap_roles(admin_conn: psycopg.Connection) -> None:
    """Create cluster roles (requires CREATEROLE). Idempotent."""
    admin_conn.execute(BOOTSTRAP_SQL.read_text(encoding="utf-8"))


def _migration_files() -> list[Path]:
    return sorted(MIGRATIONS_DIR.glob("*.sql"))


def migrate(admin_conn: psycopg.Connection) -> list[str]:
    """Apply pending migrations and sync reference data. Returns the versions applied in this run."""
    applied_now: list[str] = []
    with admin_conn.transaction():
        admin_conn.execute("SET LOCAL ROLE paycheck_owner")
        admin_conn.execute("SET LOCAL search_path = paycheck, pg_temp")
        schema_exists = admin_conn.execute(
            "SELECT to_regclass('paycheck.schema_migration') IS NOT NULL"
        ).fetchone()[0]  # type: ignore[index]
        recorded: dict[str, str] = {}
        if schema_exists:
            recorded = dict(admin_conn.execute("SELECT version, sha256 FROM paycheck.schema_migration").fetchall())
        for path in _migration_files():
            version = path.stem
            body = path.read_text(encoding="utf-8")
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if version in recorded:
                if recorded[version] != digest:
                    raise RuntimeError(f"migration {version} changed after it was applied (schema drift)")
                continue
            admin_conn.execute(body)
            admin_conn.execute("SET LOCAL search_path = paycheck, pg_temp")
            admin_conn.execute(
                "INSERT INTO paycheck.schema_migration (version, sha256) VALUES (%s, %s)", (version, digest)
            )
            applied_now.append(version)
        sync_reference_data(admin_conn)
    return applied_now


def sync_reference_data(conn: psycopg.Connection) -> None:
    for role in Role:
        conn.execute(
            "INSERT INTO paycheck.role (role_code, description) VALUES (%s, %s) "
            "ON CONFLICT (role_code) DO UPDATE SET description = EXCLUDED.description",
            (role.value, ROLE_DESCRIPTIONS[role]),
        )
    conn.execute("DELETE FROM paycheck.toxic_role_pair")
    for pair in TOXIC_ROLE_PAIRS:
        a, b = sorted(r.value for r in pair)
        conn.execute("INSERT INTO paycheck.toxic_role_pair (role_a, role_b) VALUES (%s, %s)", (a, b))
    for state in InvoiceState:
        conn.execute(
            "INSERT INTO paycheck.invoice_state (state, is_terminal) VALUES (%s, %s) "
            "ON CONFLICT (state) DO UPDATE SET is_terminal = EXCLUDED.is_terminal",
            (state.value, state in TERMINAL_STATES),
        )
    conn.execute("DELETE FROM paycheck.invoice_state_transition")
    for src, dst in sorted(INVOICE_TRANSITIONS):
        conn.execute(
            "INSERT INTO paycheck.invoice_state_transition (from_state, to_state) VALUES (%s, %s)",
            (src.value, dst.value),
        )
    for info in REASON_CATALOG.values():
        conn.execute(
            "INSERT INTO paycheck.reason_code (reason_code, title, severity, description) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (reason_code) DO UPDATE SET title = EXCLUDED.title, severity = EXCLUDED.severity, "
            "description = EXCLUDED.description",
            (info.code.value, info.title, info.severity.value, info.description),
        )
    for name in FieldName:
        conn.execute(
            "INSERT INTO paycheck.field_name (field_name, encrypted) VALUES (%s, %s) "
            "ON CONFLICT (field_name) DO UPDATE SET encrypted = EXCLUDED.encrypted",
            (name.value, name in ENCRYPTED_FIELDS),
        )


def set_role_password(admin_conn: psycopg.Connection, role: str, password: str) -> None:
    if role not in {"paycheck_app", "paycheck_auditor"}:
        raise ValueError("only login roles get passwords")
    from psycopg import sql

    admin_conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
