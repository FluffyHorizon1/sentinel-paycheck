"""``set_role_password`` sends only a client-computed SCRAM-SHA-256 verifier, never the password (security review:
PostgreSQL logs DDL text with ``log_statement = 'ddl'``)."""

from __future__ import annotations

import base64
import hashlib
import hmac

import psycopg
import pytest
from psycopg import sql

from paycheck.db.migrate import SCRAM_ITERATIONS, saslprep, scram_sha256_verifier, set_role_password
from tests.conftest import AUDITOR_PASSWORD, _admin_connect, _dsn_for

pytestmark = pytest.mark.security


def _parse(verifier: str) -> tuple[int, bytes, bytes, bytes]:
    scheme, params, keys = verifier.split("$")
    assert scheme == "SCRAM-SHA-256"
    iterations, salt = params.split(":")
    stored_key, server_key = keys.split(":")
    return int(iterations), base64.b64decode(salt), base64.b64decode(stored_key), base64.b64decode(server_key)


def test_rfc7677_test_vector():
    """RFC 7677 section 3: user "user", password "pencil". The server side of the exchange (what PostgreSQL does
    with the stored verifier) must accept the RFC's client proof and produce the RFC's server signature."""
    verifier = scram_sha256_verifier("pencil", salt=base64.b64decode("W22ZaJ0SNY7soEsUEjb6gQ=="))
    iterations, _, stored_key, server_key = _parse(verifier)
    nonce = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
    auth_message = (f"n=user,r=rOprNGfwEbeRWgbNEkqO,r={nonce},s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,"
                    f"c=biws,r={nonce}").encode()
    proof = base64.b64decode("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
    client_key = bytes(a ^ b for a, b in zip(proof, hmac.new(stored_key, auth_message, hashlib.sha256).digest(),
                                             strict=True))
    assert iterations == 4096 and hashlib.sha256(client_key).digest() == stored_key
    assert hmac.new(server_key, auth_message, hashlib.sha256).digest() == base64.b64decode(
        "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")


def test_verifier_shape_salt_and_iterations():
    first, second = scram_sha256_verifier("same password"), scram_sha256_verifier("same password")
    iterations, salt, stored_key, server_key = _parse(first)
    assert iterations == SCRAM_ITERATIONS >= 4096 and len(salt) == 16 and len(stored_key) == len(server_key) == 32
    assert first != second  # a fresh random salt every time
    assert "same password" not in first
    with pytest.raises(ValueError):
        scram_sha256_verifier("x", iterations=1024)


@pytest.mark.db
@pytest.mark.parametrize("password", [
    "paycheck_app_test_only", "Tangerine-Oyster-Violin-42",  # gitleaks:allow - fictional test passwords
    "p\u00e4ssw\u00f6rd \ufb01\u00a0ligature",  # NFKC (ligature) and a non-ASCII space mapped to U+0020
    "I\u00adX", "\u2168",  # soft hyphen mapped to nothing; ROMAN NUMERAL NINE normalised to "IX"
    "ctl\x01chars",  # ASCII passes unchanged, control characters included (as PostgreSQL does)
    "\u200eLRM", "\u05d0abc\u05d1", "\U0001f600",  # prohibited, bidi violation, unassigned in Unicode 3.2: raw
    "\u05d0\u05d1\u05d2", "\u3000wide\u3000space",
])
def test_matches_libpq_including_saslprep(password):
    """libpq's own PQencryptPasswordConn (which applies SASLprep the way the server does) yields the same verifier
    for the same salt and iteration count - ASCII, mapped, normalised, prohibited, bidi and unassigned input."""
    pytest.importorskip("psycopg")
    try:
        conn = _admin_connect()
    except psycopg.OperationalError as exc:  # pragma: no cover
        pytest.skip(f"PostgreSQL not available: {exc}")
    with conn:
        theirs = conn.pgconn.encrypt_password(password.encode(), b"paycheck_auditor", b"scram-sha-256").decode()
    iterations, salt, _, _ = _parse(theirs)
    assert scram_sha256_verifier(password, iterations=iterations, salt=salt) == theirs
    assert saslprep("abc") == "abc" and saslprep("I\u00adX") == "IX" and saslprep("\u2168") == "IX"


@pytest.mark.db
def test_role_logs_in_with_the_password_and_the_statement_never_carries_it(database):
    sent: list[str] = []

    class Recorder:
        """Wraps the admin connection and records every statement exactly as it goes to the server."""

        def __init__(self, conn: psycopg.Connection) -> None:
            self._conn = conn

        def execute(self, query, params=None):
            sent.append(query.as_string(self._conn) if isinstance(query, sql.Composable) else str(query))
            return self._conn.execute(query, params)

    with _admin_connect() as admin:
        set_role_password(Recorder(admin), "paycheck_auditor", AUDITOR_PASSWORD)  # the session's own password
        stored = admin.execute("SELECT rolpassword FROM pg_authid WHERE rolname = 'paycheck_auditor'").fetchone()[0]
    assert len(sent) == 1 and AUDITOR_PASSWORD not in sent[0] and "SCRAM-SHA-256$4096:" in sent[0]
    assert stored.startswith("SCRAM-SHA-256$4096:") and stored in sent[0]  # stored verbatim, not re-hashed
    with psycopg.connect(database.auditor_dsn) as auditor:  # host 127.0.0.1 -> scram-sha-256 in pg_hba.conf
        assert auditor.execute("SELECT current_user").fetchone()[0] == "paycheck_auditor"
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(_dsn_for(database.name, user="paycheck_auditor", password=AUDITOR_PASSWORD + "x"))
    with pytest.raises(ValueError):
        set_role_password(Recorder(admin), "paycheck_owner", AUDITOR_PASSWORD)  # not a login role
    for bad in ("", "nul\x00inside"):
        with pytest.raises(ValueError):
            set_role_password(Recorder(admin), "paycheck_auditor", bad)
