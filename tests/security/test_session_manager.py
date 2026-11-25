"""Session issue / authenticate / rotate / expire / revoke, and the derived CSRF token."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from paycheck.auth.sessions import (
    SessionManager,
    client_fingerprint,
    csrf_digest,
    csrf_matches_session_token,
    csrf_token_for,
    new_session_token,
    plausible_token,
    token_digest,
)

pytestmark = pytest.mark.db

T0 = datetime(2026, 11, 25, 9, 0, tzinfo=UTC)
UA = client_fingerprint("pytest-browser/1.0")


@pytest.fixture
def manager() -> SessionManager:
    return SessionManager(idle=timedelta(minutes=15), absolute=timedelta(hours=8))


@pytest.fixture
def user_id(owner_conn) -> int:
    owner_conn.execute("INSERT INTO app_user (username, display_name, password_hash) VALUES ('sess.user', 'S', '$argon2id$x')")
    return owner_conn.execute("SELECT user_id FROM app_user WHERE username = 'sess.user'").fetchone()["user_id"]


def test_tokens_are_256_bit_and_only_hashes_are_stored(db, manager, user_id):
    token = new_session_token()
    assert plausible_token(token) and len(token) == 43
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0)
        row = conn.execute("SELECT token_hash, csrf_token_hash FROM user_session WHERE session_id = %s",
                           (issued.session_id,)).fetchone()
    assert bytes(row["token_hash"]) == hashlib.sha256(issued.token.encode()).digest() == token_digest(issued.token)
    assert bytes(row["csrf_token_hash"]) == csrf_digest(issued.csrf_token)
    assert issued.token.encode() not in bytes(row["token_hash"])
    assert issued.csrf_token == csrf_token_for(issued.token) != issued.token
    assert csrf_matches_session_token(issued.csrf_token, issued.token)
    assert not csrf_matches_session_token(issued.csrf_token, new_session_token())
    assert not csrf_matches_session_token(None, issued.token) and not csrf_matches_session_token("x", None)


def test_authenticate_slides_idle_but_never_beyond_absolute(db, manager, user_id):
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0)
    now = T0
    for _ in range(40):  # a request every 12 minutes keeps it alive ...
        now += timedelta(minutes=12)
        with db.transaction() as conn:
            context = manager.authenticate(conn, issued.token, client_hash=UA, now=now)
        if now < T0 + timedelta(hours=8):
            assert context is not None, now
            assert context.session.idle_expires_at == min(now + timedelta(minutes=15), T0 + timedelta(hours=8))
        else:  # ... but never past the absolute lifetime
            assert context is None
            break
    with db.connection() as conn:
        reason = conn.execute("SELECT revoke_reason FROM user_session WHERE session_id = %s",
                              (issued.session_id,)).fetchone()["revoke_reason"]
    assert reason == "absolute_timeout"


def test_idle_timeout(db, manager, user_id):
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0)
    with db.transaction() as conn:
        assert manager.authenticate(conn, issued.token, client_hash=UA, now=T0 + timedelta(minutes=15)) is None


def test_pre_mfa_sessions_have_a_short_lifetime(db, manager, user_id):
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="password_verified", client_hash=UA, now=T0)
    for minute in (5, 10):
        with db.transaction() as conn:
            assert manager.authenticate(conn, issued.token, client_hash=UA, now=T0 + timedelta(minutes=minute))
    with db.transaction() as conn:
        assert manager.authenticate(conn, issued.token, client_hash=UA, now=T0 + timedelta(minutes=15, seconds=1)) is None


def test_rotation_kills_the_old_token_and_changes_csrf(db, manager, user_id):
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="password_verified", client_hash=UA, now=T0)
        context = manager.authenticate(conn, issued.token, client_hash=UA, now=T0)
        rotated = manager.rotate(conn, context, stage="mfa_verified", now=T0)
        assert manager.rotate(conn, context, stage="mfa_verified", now=T0) is None  # compare-and-swap: once only
    assert rotated.session_id == issued.session_id
    assert rotated.token != issued.token and rotated.csrf_token != issued.csrf_token
    with db.transaction() as conn:
        assert manager.authenticate(conn, issued.token, client_hash=UA, now=T0) is None
        fresh = manager.authenticate(conn, rotated.token, client_hash=UA, now=T0)
    assert fresh is not None and fresh.stage == "mfa_verified"
    assert fresh.csrf_matches(rotated.csrf_token) and not fresh.csrf_matches(issued.csrf_token)


def test_client_mismatch_and_inactive_user_revoke(db, manager, user_id, owner_conn):
    with db.transaction() as conn:
        first = manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0)
        second = manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0)
    with db.transaction() as conn:
        assert manager.authenticate(conn, first.token, client_hash=client_fingerprint("curl/8"), now=T0) is None
        assert manager.authenticate(conn, first.token, client_hash=UA, now=T0) is None  # stays revoked
    owner_conn.execute("UPDATE app_user SET is_active = false WHERE user_id = %s", (user_id,))
    with db.transaction() as conn:
        assert manager.authenticate(conn, second.token, client_hash=UA, now=T0) is None
        reasons = {r["revoke_reason"] for r in conn.execute("SELECT revoke_reason FROM user_session")}
    assert reasons == {"client_mismatch", "user_inactive"}


def test_revoke_all_except_current(db, manager, user_id):
    with db.transaction() as conn:
        keep = manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0)
        others = [manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0) for _ in range(3)]
        assert manager.revoke_all(conn, user_id, reason="password_changed", now=T0, except_session_id=keep.session_id) == 3
    with db.transaction() as conn:
        assert manager.authenticate(conn, keep.token, client_hash=UA, now=T0) is not None
        assert all(manager.authenticate(conn, o.token, client_hash=UA, now=T0) is None for o in others)


def test_garbage_tokens_are_rejected_without_lookup(db, manager):
    with db.transaction() as conn:
        for token in (None, "", "short", "x" * 4096, "a" * 42 + "!"):
            assert manager.authenticate(conn, token, client_hash=UA, now=T0) is None
