"""Schema migrations and reference-data synchronisation.

* Migrations are plain SQL files in ``db/migrations`` applied in lexical order, each recorded with its SHA-256.
  A previously applied file whose content has changed is a hard error (schema drift / tampering).
* Everything runs inside one transaction as role ``paycheck_owner`` (``SET ROLE``), so objects are owned by
  the NOLOGIN owner role and the web application role never owns anything it could ALTER.
* Reference data is synchronised from :mod:`paycheck.contracts` - Python is the single source of truth for
  roles, invoice states, legal transitions, reason codes, field names and toxic role pairs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import stringprep
import unicodedata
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
        harden_database(admin_conn)
    return applied_now


def harden_database(conn: psycopg.Connection) -> None:
    """Database-level hardening that must hold on *every* copy of the database.

    Database ACLs are not copied by ``CREATE DATABASE ... TEMPLATE`` or by a logical restore, so they are re-applied
    on every migration run instead of living only in a migration file. Revoking TEMPORARY from PUBLIC stops the
    application role creating temp tables that could shadow schema relations (security review finding F7).

    Every function in the schema also gets ``search_path = paycheck, pg_temp`` pinned again. Migration 0020 did
    this once; a migration that sorts *before* 0020 but is applied to a database that already has 0020 (a
    deployment upgraded in place) would otherwise leave its functions unpinned unless it declared the setting
    itself. Re-pinning is idempotent and cheap (``tests/db/test_function_hardening.py`` checks the result).
    """
    from psycopg import sql

    name = conn.execute("SELECT current_database()").fetchone()[0]  # type: ignore[index]
    conn.execute(sql.SQL("REVOKE TEMPORARY ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    functions = conn.execute(
        "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        "WHERE n.nspname = 'paycheck' AND p.prokind IN ('f', 'p') "
        "AND NOT coalesce('search_path=paycheck, pg_temp' = ANY(p.proconfig), false)"
    ).fetchall()
    for (signature,) in functions:
        # regprocedure text is a quoted, schema-qualified signature produced by PostgreSQL itself.
        conn.execute(sql.SQL("ALTER FUNCTION {} SET search_path = paycheck, pg_temp").format(sql.SQL(signature)))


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


SCRAM_ITERATIONS = 4096  # RFC 7677's minimum and PostgreSQL's default scram_iterations
SCRAM_SALT_BYTES = 16


def saslprep(password: str) -> str:
    """RFC 4013 SASLprep exactly as PostgreSQL applies it to SCRAM passwords (``src/common/saslprep.c``).

    Pure ASCII passes unchanged. Otherwise: map non-ASCII spaces (C.1.2) to U+0020 and drop "commonly mapped to
    nothing" (B.1), NFKC-normalise (Unicode 3.2, as stringprep requires), then refuse prohibited output (C.1.2,
    C.2.1-C.9), unassigned code points (A.1) and strings violating the bidi rules. When a password fails SASLprep,
    PostgreSQL - server and libpq alike - uses the raw password, and so does this function.
    """
    if password.isascii():
        return password
    mapped = "".join(" " if stringprep.in_table_c12(ch) else ch for ch in password if not stringprep.in_table_b1(ch))
    if not mapped:
        return password
    prepared = unicodedata.ucd_3_2_0.normalize("NFKC", mapped)
    prohibited = (
        stringprep.in_table_c12, stringprep.in_table_c21, stringprep.in_table_c22, stringprep.in_table_c3,
        stringprep.in_table_c4, stringprep.in_table_c5, stringprep.in_table_c6, stringprep.in_table_c7,
        stringprep.in_table_c8, stringprep.in_table_c9, stringprep.in_table_a1,
    )
    if any(check(ch) for ch in prepared for check in prohibited):
        return password
    if any(stringprep.in_table_d1(ch) for ch in prepared) and (
        any(stringprep.in_table_d2(ch) for ch in prepared)
        or not stringprep.in_table_d1(prepared[0])
        or not stringprep.in_table_d1(prepared[-1])
    ):
        return password
    return prepared


def scram_sha256_verifier(password: str, *, iterations: int = SCRAM_ITERATIONS, salt: bytes | None = None) -> str:
    """The SCRAM-SHA-256 secret PostgreSQL stores (RFC 5802 / RFC 7677), computed on the client::

        SaltedPassword = PBKDF2-HMAC-SHA-256(SASLprep(password), salt, iterations)
        StoredKey      = SHA-256(HMAC(SaltedPassword, "Client Key"))
        ServerKey      = HMAC(SaltedPassword, "Server Key")
        -> "SCRAM-SHA-256$<iterations>:<base64 salt>$<base64 StoredKey>:<base64 ServerKey>"

    The salt is 16 random bytes unless one is given (tests only)."""
    if iterations < SCRAM_ITERATIONS:
        raise ValueError(f"SCRAM needs at least {SCRAM_ITERATIONS} iterations")
    salt = os.urandom(SCRAM_SALT_BYTES) if salt is None else salt
    salted = hashlib.pbkdf2_hmac("sha256", saslprep(password).encode("utf-8"), salt, iterations)
    stored_key = hashlib.sha256(hmac.new(salted, b"Client Key", hashlib.sha256).digest()).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()

    def b64(raw: bytes) -> str:
        return base64.b64encode(raw).decode("ascii")

    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


# Login roles whose passwords PayCheck manages. paycheck_migrator exists only in deployments (created by
# deploy/postgres/initdb/10-paycheck.sh: LOGIN, NOINHERIT, may SET ROLE paycheck_owner); rotating its password goes
# through here too, so no plaintext ALTER ROLE ... PASSWORD is ever needed after initialisation.
LOGIN_ROLES = frozenset({"paycheck_app", "paycheck_auditor", "paycheck_migrator"})


def set_role_password(admin_conn: psycopg.Connection, role: str, password: str) -> None:
    """Give a login role its password without the password ever reaching the server.

    PostgreSQL logs DDL text (``log_statement = 'ddl'``, also ``pg_stat_statements`` and error reports), so a
    plaintext ``ALTER ROLE ... PASSWORD 'secret'`` would leave the password in the server log. The SCRAM-SHA-256
    verifier is computed here instead (:func:`scram_sha256_verifier`) and only it is sent; PostgreSQL recognises the
    ``SCRAM-SHA-256$`` form and stores it as is. A leaked verifier allows neither logging in nor (without an offline
    guessing attack against the salted, iterated hash) recovering the password.
    """
    if role not in LOGIN_ROLES:
        raise ValueError("only login roles get passwords")
    if not password or "\x00" in password:
        raise ValueError("a role password must be non-empty and must not contain NUL")
    from psycopg import sql

    verifier = scram_sha256_verifier(password)
    admin_conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(verifier)))
