"""RFC 6238 TOTP: interoperability, window, encryption binding and atomic single use."""

from __future__ import annotations

import base64
import threading
from datetime import UTC, datetime, timedelta

import psycopg
import pyotp
import pytest

from paycheck.auth.totp import TotpResult, TotpService, code_for_step, matching_step, new_secret, time_step
from paycheck.db.repositories import mfa as mfa_repo
from paycheck.errors import IntegrityFailure, StateConflict

NOW = datetime(2026, 11, 25, 12, 0, 10, tzinfo=UTC)


def test_codes_interoperate_with_reference_implementation():
    secret = new_secret()
    assert len(secret) == 32  # 160 bits
    assert code_for_step(secret, time_step(NOW)) == pyotp.TOTP(secret).at(NOW)


def _rfc6238_appendix_b_seed() -> bytes:
    """Twenty ASCII digit bytes, 1..9 then 0, repeated. RFC 6238 Appendix B, built without a literal."""
    return bytes(((index % 10) + 1) % 10 + 0x30 for index in range(20))


def test_rfc6238_sha1_test_vector():
    # Appendix B at T = 59 s. The 8-digit code is 94287082; the 6-digit truncation is 287082.
    secret = base64.b32encode(_rfc6238_appendix_b_seed()).decode()
    assert code_for_step(secret, 59 // 30) == "287082"


def test_window_is_plus_minus_one_step():
    secret = new_secret()
    current = time_step(NOW)
    for offset in (-1, 0, 1):
        assert matching_step(secret, code_for_step(secret, current + offset), NOW) == current + offset
    for offset in (-3, -2, 2, 3):
        code = code_for_step(secret, current + offset)
        found = matching_step(secret, code, NOW)
        assert found is None or code == code_for_step(secret, found)  # only a coincidental collision may match
    assert matching_step(secret, "12345", NOW) is None
    assert matching_step(secret, "١٢٣٤٥٦", NOW) is None  # non-ASCII digits are refused


def _user(owner_conn, name="totp.user"):
    owner_conn.execute(
        "INSERT INTO app_user (username, display_name, password_hash) VALUES (%s, 'T', '$argon2id$x')", (name,)
    )
    row = owner_conn.execute("SELECT user_id, public_id::text AS public_id FROM app_user WHERE username = %s", (name,)).fetchone()
    return row["user_id"], row["public_id"]


@pytest.mark.db
def test_enrolment_verification_and_replay(db, owner_conn, keyring):
    user_id, public_id = _user(owner_conn)
    service = TotpService(keyring)
    with db.transaction() as conn:
        first = service.begin_enrolment(conn, user_id=user_id, public_id=public_id, username="totp.user", now=NOW)
        again = service.begin_enrolment(conn, user_id=user_id, public_id=public_id, username="totp.user", now=NOW)
        row = mfa_repo.get(conn, user_id)
    assert first.created and not again.created and first.secret_base32 == again.secret_base32
    assert first.otpauth_uri.startswith("otpauth://totp/PayCheck:totp.user?secret=")
    assert first.qr_svg.startswith("<svg") and "<script" not in first.qr_svg
    assert first.secret_base32.encode() not in row.secret_ct  # encrypted at rest
    code = code_for_step(first.secret_base32, time_step(NOW))
    window = {code_for_step(first.secret_base32, time_step(NOW) + k) for k in (-1, 0, 1)}
    wrong = next(c for c in (f"{n:06d}" for n in range(1_000_000)) if c not in window)
    with db.transaction() as conn:
        assert service.verify(conn, user_id=user_id, public_id=public_id, code=code, now=NOW) is TotpResult.NOT_ENROLLED
        assert service.confirm_enrolment(conn, user_id=user_id, public_id=public_id, code=wrong, now=NOW) is TotpResult.INVALID
    with db.transaction() as conn:
        assert service.confirm_enrolment(conn, user_id=user_id, public_id=public_id, code=code, now=NOW) is TotpResult.OK
    with db.transaction() as conn:
        assert service.is_enrolled(conn, user_id)
        # The confirmation consumed this step: the same code can never be used again (replay).
        assert service.verify(conn, user_id=user_id, public_id=public_id, code=code, now=NOW) is TotpResult.REPLAY
        later = NOW + timedelta(seconds=30)
        fresh = code_for_step(first.secret_base32, time_step(later))
        assert service.verify(conn, user_id=user_id, public_id=public_id, code=fresh, now=later) is TotpResult.OK
        # An *older* step inside the window is refused once a newer one was accepted.
        assert service.verify(conn, user_id=user_id, public_id=public_id, code=code, now=later) is TotpResult.REPLAY
        with pytest.raises(StateConflict):
            service.begin_enrolment(conn, user_id=user_id, public_id=public_id, username="totp.user", now=NOW)


@pytest.mark.db
def test_concurrent_use_of_one_code_succeeds_exactly_once(database, db, owner_conn, keyring):
    user_id, public_id = _user(owner_conn)
    service = TotpService(keyring)
    with db.transaction() as conn:
        material = service.begin_enrolment(conn, user_id=user_id, public_id=public_id, username="totp.user", now=NOW)
        assert service.confirm_enrolment(conn, user_id=user_id, public_id=public_id,
                                         code=code_for_step(material.secret_base32, time_step(NOW) - 1), now=NOW) is TotpResult.OK
    code = code_for_step(material.secret_base32, time_step(NOW))
    results: list[TotpResult] = []
    barrier = threading.Barrier(6)

    def attempt() -> None:
        with psycopg.connect(database.app_dsn, autocommit=True) as conn:
            conn.execute("SET search_path = paycheck, pg_temp")
            barrier.wait(timeout=30)
            with conn.transaction():
                results.append(service.verify(conn, user_id=user_id, public_id=public_id, code=code, now=NOW))

    threads = [threading.Thread(target=attempt) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert sorted(r.value for r in results) == ["ok"] + ["replay"] * 5


@pytest.mark.db
def test_secret_ciphertext_is_bound_to_its_user(db, owner_conn, keyring):
    alice, alice_pid = _user(owner_conn, "alice.totp")
    bob, bob_pid = _user(owner_conn, "bob.totp")
    service = TotpService(keyring)
    with db.transaction() as conn:
        service.begin_enrolment(conn, user_id=alice, public_id=alice_pid, username="alice.totp", now=NOW)
    owner_conn.execute(
        "INSERT INTO mfa_totp (user_id, secret_ct) SELECT %s, secret_ct FROM mfa_totp WHERE user_id = %s", (bob, alice)
    )
    with db.transaction() as conn, pytest.raises(IntegrityFailure):
        service.begin_enrolment(conn, user_id=bob, public_id=bob_pid, username="bob.totp", now=NOW)
