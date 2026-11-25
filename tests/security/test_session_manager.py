"""Session issue / authenticate / rotate / expire / revoke, the derived CSRF token, and keyed token storage."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from paycheck.auth.sessions import (
    SESSION_MAC_PURPOSE,
    IssuedSession,
    SessionManager,
    client_fingerprint,
    csrf_digest,
    csrf_matches_session_token,
    csrf_token_for,
    new_session_token,
    plausible_token,
    token_digest,
)
from paycheck.db.repositories import sessions as sessions_repo
from paycheck.errors import MfaRequired

pytestmark = pytest.mark.db

T0 = datetime(2026, 11, 25, 9, 0, tzinfo=UTC)
UA = client_fingerprint("pytest-browser/1.0")


def _issue_full(manager: SessionManager, conn, user_id: int) -> IssuedSession:
    """A fully authenticated session created directly (its second factor counts as checked at ``T0``)."""
    return manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0, mfa_verified_at=T0)


def _manager(keyring, *, idle=timedelta(minutes=15), absolute=timedelta(hours=8), pre_mfa=timedelta(minutes=6)):
    return SessionManager(idle=idle, absolute=absolute, pre_mfa=pre_mfa, token_key=keyring.subkey(SESSION_MAC_PURPOSE))


@pytest.fixture
def manager(settings, keyring) -> SessionManager:
    return _manager(keyring, idle=timedelta(minutes=settings.session_idle_minutes),
                    absolute=timedelta(hours=settings.session_absolute_hours),
                    pre_mfa=timedelta(minutes=settings.session_pre_mfa_minutes))


@pytest.fixture
def user_id(owner_conn) -> int:
    owner_conn.execute("INSERT INTO app_user (username, display_name, password_hash) VALUES ('sess.user', 'S', '$argon2id$x')")
    return owner_conn.execute("SELECT user_id FROM app_user WHERE username = 'sess.user'").fetchone()["user_id"]


def test_tokens_are_256_bit_and_only_keyed_macs_are_stored(db, manager, user_id, keyring):
    token = new_session_token()
    assert plausible_token(token) and len(token) == 43
    with db.transaction() as conn:
        issued = _issue_full(manager, conn, user_id)
        row = conn.execute("SELECT token_hash, csrf_token_hash FROM user_session WHERE session_id = %s",
                           (issued.session_id,)).fetchone()
    key = keyring.subkey("session-token-mac")
    assert bytes(row["token_hash"]) == hmac.new(key, issued.token.encode(), hashlib.sha256).digest()
    assert bytes(row["token_hash"]) == token_digest(key, issued.token) == manager.token_digest(issued.token)
    assert bytes(row["csrf_token_hash"]) == hmac.new(key, b"csrf|" + issued.csrf_token.encode(), hashlib.sha256).digest()
    assert bytes(row["csrf_token_hash"]) == csrf_digest(key, issued.csrf_token)
    assert bytes(row["token_hash"]) != hashlib.sha256(issued.token.encode()).digest()  # keyed, not a bare hash
    assert issued.token.encode() not in bytes(row["token_hash"])
    assert issued.csrf_token == csrf_token_for(issued.token) != issued.token
    assert csrf_matches_session_token(issued.csrf_token, issued.token)
    assert not csrf_matches_session_token(issued.csrf_token, new_session_token())
    assert not csrf_matches_session_token(None, issued.token) and not csrf_matches_session_token("x", None)


def test_authenticate_slides_idle_but_never_beyond_absolute(db, manager, user_id):
    with db.transaction() as conn:
        issued = _issue_full(manager, conn, user_id)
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
        issued = _issue_full(manager, conn, user_id)
    with db.transaction() as conn:
        assert manager.authenticate(conn, issued.token, client_hash=UA, now=T0 + timedelta(minutes=15)) is None


@pytest.mark.parametrize("stage", ["password_change_required", "password_verified", "mfa_enrolment"])
def test_pre_mfa_sessions_have_the_configured_short_lifetime(db, user_id, stage, keyring):
    manager = _manager(keyring)
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage=stage, client_hash=UA, now=T0)
    assert issued.idle_expires_at == T0 + timedelta(minutes=6)  # SessionInfo reports the real deadline
    for minute in (2, 4):
        with db.transaction() as conn:
            context = manager.authenticate(conn, issued.token, client_hash=UA, now=T0 + timedelta(minutes=minute))
        assert context is not None and context.session.idle_expires_at == T0 + timedelta(minutes=6)
    with db.transaction() as conn:
        assert manager.authenticate(conn, issued.token, client_hash=UA, now=T0 + timedelta(minutes=6)) is None
        reason = conn.execute("SELECT revoke_reason FROM user_session").fetchone()["revoke_reason"]
    assert reason in {"pre_mfa_timeout", "idle_timeout"}


def test_rotation_to_mfa_verified_lifts_the_pre_mfa_cap(db, user_id, keyring):
    manager = _manager(keyring)
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="password_verified", client_hash=UA, now=T0)
        context = manager.authenticate(conn, issued.token, client_hash=UA, now=T0 + timedelta(minutes=5))
        rotated = manager.rotate(conn, context, stage="mfa_verified", now=T0 + timedelta(minutes=5), mfa_completed=True)
    assert rotated.idle_expires_at == T0 + timedelta(minutes=20)
    with db.transaction() as conn:
        assert manager.authenticate(conn, rotated.token, client_hash=UA, now=T0 + timedelta(minutes=19))


def test_pre_mfa_lifetime_comes_from_settings(settings, db, keyring):
    from paycheck.auth.core import SecurityCore

    core = SecurityCore.build(settings.model_copy(update={"session_pre_mfa_minutes": 7}), db)
    assert core.sessions.pre_mfa == timedelta(minutes=7)
    with pytest.raises(ValueError):
        _manager(keyring, pre_mfa=timedelta(0))
    with pytest.raises(ValueError):
        SessionManager(idle=timedelta(minutes=15), absolute=timedelta(hours=8), pre_mfa=timedelta(minutes=6),
                       token_key=b"short")


def test_rotation_kills_the_old_token_and_changes_csrf(db, manager, user_id):
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="password_verified", client_hash=UA, now=T0)
        context = manager.authenticate(conn, issued.token, client_hash=UA, now=T0)
        rotated = manager.rotate(conn, context, stage="mfa_verified", now=T0, mfa_completed=True)
        # compare-and-swap: once only
        assert manager.rotate(conn, context, stage="mfa_verified", now=T0, mfa_completed=True) is None
    assert rotated.session_id == issued.session_id
    assert rotated.token != issued.token and rotated.csrf_token != issued.csrf_token
    with db.transaction() as conn:
        assert manager.authenticate(conn, issued.token, client_hash=UA, now=T0) is None
        fresh = manager.authenticate(conn, rotated.token, client_hash=UA, now=T0)
    assert fresh is not None and fresh.stage == "mfa_verified"
    assert manager.csrf_matches(fresh, rotated.csrf_token) and not manager.csrf_matches(fresh, issued.csrf_token)


@pytest.mark.security
def test_only_a_completed_second_factor_makes_a_session_fully_authenticated(db, manager, user_id):
    with db.transaction() as conn, pytest.raises(MfaRequired):
        manager.issue(conn, user_id=user_id, stage="mfa_verified", client_hash=UA, now=T0)
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="password_verified", client_hash=UA, now=T0)
        context = manager.authenticate(conn, issued.token, client_hash=UA, now=T0)
        assert context is not None and not context.mfa_completed
        with pytest.raises(MfaRequired):
            manager.rotate(conn, context, stage="mfa_verified", now=T0)  # no second factor recorded
    # The refusal left the session untouched; the second factor leads on to the forced change, recorded once.
    later = T0 + timedelta(minutes=1)
    with db.transaction() as conn:
        context = manager.authenticate(conn, issued.token, client_hash=UA, now=later)
        assert context is not None and context.stage == "password_verified"
        forced = manager.rotate(conn, context, stage="password_change_required", now=later, mfa_completed=True)
        context = manager.authenticate(conn, forced.token, client_hash=UA, now=T0 + timedelta(minutes=2))
        assert context is not None and context.mfa_completed and context.session.mfa_verified_at == later
        done = manager.rotate(conn, context, stage="mfa_verified", now=T0 + timedelta(minutes=2))  # change made
        context = manager.authenticate(conn, done.token, client_hash=UA, now=T0 + timedelta(minutes=3))
    assert context is not None and context.stage == "mfa_verified"
    assert context.session.mfa_verified_at == later  # set once, never moved
    assert len({issued.token, forced.token, done.token}) == 3


@pytest.mark.security
def test_forced_change_before_mfa_cannot_promote_the_session(db, manager, user_id):
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="password_change_required", client_hash=UA, now=T0)
        context = manager.authenticate(conn, issued.token, client_hash=UA, now=T0)
        with pytest.raises(MfaRequired):
            manager.rotate(conn, context, stage="mfa_verified", now=T0)
        enrol = manager.rotate(conn, context, stage="mfa_enrolment", now=T0)
    assert enrol is not None and enrol.stage == "mfa_enrolment"


@pytest.mark.security
def test_database_refuses_a_fully_authenticated_session_without_its_second_factor(db, manager, user_id):
    with db.transaction() as conn:
        issued = manager.issue(conn, user_id=user_id, stage="password_verified", client_hash=UA, now=T0)
    with db.connection() as conn:
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("UPDATE user_session SET stage = 'mfa_verified' WHERE session_id = %s", (issued.session_id,))
        conn.rollback()
        with pytest.raises(psycopg.errors.CheckViolation):
            sessions_repo.insert(conn, token_hash=manager.token_digest(new_session_token()), user_id=user_id,
                                 stage="mfa_verified", csrf_token_hash=manager.csrf_digest("x"), now=T0,
                                 idle_expires_at=T0 + timedelta(minutes=15), absolute_expires_at=T0 + timedelta(hours=8),
                                 client_hash=UA)


def test_client_mismatch_and_inactive_user_revoke(db, manager, user_id, owner_conn):
    with db.transaction() as conn:
        first = _issue_full(manager, conn, user_id)
        second = _issue_full(manager, conn, user_id)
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
        keep = _issue_full(manager, conn, user_id)
        others = [_issue_full(manager, conn, user_id) for _ in range(3)]
        assert manager.revoke_all(conn, user_id, reason="password_changed", now=T0, except_session_id=keep.session_id) == 3
    with db.transaction() as conn:
        assert manager.authenticate(conn, keep.token, client_hash=UA, now=T0) is not None
        assert all(manager.authenticate(conn, o.token, client_hash=UA, now=T0) is None for o in others)


def test_garbage_tokens_are_rejected_without_lookup(db, manager):
    with db.transaction() as conn:
        for token in (None, "", "short", "x" * 4096, "a" * 42 + "!"):
            assert manager.authenticate(conn, token, client_hash=UA, now=T0) is None


@pytest.mark.security
def test_a_database_writer_cannot_mint_a_session(database, db, manager, user_id):
    """Security review (informational finding): while the stored value was ``SHA-256(token)``, anyone holding just
    the ``paycheck_app`` credentials could insert a session row for a token of their choosing. The stored value is
    now an HMAC under a key-ring key that never reaches the database, so such a row opens no session."""
    chosen = new_session_token()
    forged = {
        "unkeyed": (hashlib.sha256(chosen.encode()).digest(), hashlib.sha256(csrf_token_for(chosen).encode()).digest()),
        "guessed key": (hmac.new(b"not-the-key-ring" * 2, chosen.encode(), hashlib.sha256).digest(), bytes(32)),
    }
    with psycopg.connect(database.app_dsn, autocommit=True) as app:
        app.execute("SET search_path = paycheck, pg_temp")
        for token_hash, csrf_hash in forged.values():
            sessions_repo.insert(app, token_hash=token_hash, user_id=user_id, stage="mfa_verified",
                                 csrf_token_hash=csrf_hash, now=T0, idle_expires_at=T0 + timedelta(minutes=15),
                                 absolute_expires_at=T0 + timedelta(hours=8), client_hash=UA, mfa_verified_at=T0)
    with db.transaction() as conn:
        assert manager.authenticate(conn, chosen, client_hash=UA, now=T0 + timedelta(minutes=1)) is None
        issued = _issue_full(manager, conn, user_id)  # the server itself still issues working sessions
        assert manager.authenticate(conn, issued.token, client_hash=UA, now=T0 + timedelta(minutes=1)) is not None
