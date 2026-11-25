"""Session lifecycle over HTTP: fixation, expiry, logout, client binding, password change."""

from __future__ import annotations

from http.cookies import SimpleCookie

import pytest

pytestmark = [pytest.mark.db, pytest.mark.security]
NEW_PASSWORD = "Quartz-Lantern-Meadow-77"  # gitleaks:allow - fictional test password
WRONG_PASSWORD = "Not-My-Password-1"  # gitleaks:allow - fictional test password


def _token(client, core):
    return client.cookies.get(core.settings.cookie_name)


def _with_cookie(make_client, core, token):
    other = make_client()
    other.cookies.set(core.settings.cookie_name, token, domain="testserver.local")
    other.cookies.set(core.settings.cookie_name, token, domain="testserver")
    return other


def test_session_fixation_token_rotates_on_mfa(client, clerk, clock, core, make_client):
    info = client.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password}).json()
    password_stage_token = _token(client, core)
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    verified = client.post("/api/auth/mfa/verify", json={"code": clerk.next_totp(clock)}).json()
    mfa_token = _token(client, core)
    assert password_stage_token != mfa_token and info["csrf_token"] != verified["csrf_token"]
    stale = _with_cookie(make_client, core, password_stage_token)
    assert stale.get("/api/auth/session").json()["stage"] == "anonymous"


def test_a_planted_cookie_is_never_adopted(clerk, core, make_client):
    planted = "A" * 43
    victim = _with_cookie(make_client, core, planted)  # e.g. set by an attacker on a sibling sub-domain
    response = victim.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password})
    assert response.status_code == 200
    issued = SimpleCookie(response.headers["set-cookie"])[core.settings.cookie_name].value
    assert issued != planted and len(issued) == 43
    with core.database.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM user_session").fetchone()["n"] == 1


def test_idle_expiry(login, clerk, clock, core):
    client = login(clerk)
    clock.advance(minutes=core.settings.session_idle_minutes + 1)
    response = client.get("/api/auth/session")
    assert response.json()["stage"] == "anonymous"
    assert core.settings.cookie_name in response.headers.get("set-cookie", "")  # stale cookie cleared
    assert client.post("/api/auth/password", json={"current_password": "a", "new_password": "b"}).status_code in {401, 403}


def test_sliding_refresh_until_the_absolute_limit(login, clerk, clock, core):
    client = login(clerk)
    for _ in range(int(core.settings.session_absolute_hours * 60 / 10) - 1):
        clock.advance(minutes=10)
        assert client.get("/api/auth/session").json()["stage"] == "mfa_verified"
    clock.advance(minutes=10)
    assert client.get("/api/auth/session").json()["stage"] == "anonymous"
    with core.database.connection() as conn:
        assert conn.execute("SELECT revoke_reason FROM user_session").fetchone()["revoke_reason"] == "absolute_timeout"


def test_logout_revokes_and_clears(login, clerk, core, make_client):
    client = login(clerk)
    token = _token(client, core)
    response = client.post("/api/auth/logout")
    assert response.status_code == 204
    # "cookies" is not named: it would also drop the device cookie that protects this browser's future sign-ins
    # against lockout by others (review round 2, B1); the session cookie is expired explicitly instead.
    assert response.headers["clear-site-data"] == '"cache", "storage"'
    assert core.settings.cookie_name in response.headers["set-cookie"] and "Max-Age=0" in response.headers["set-cookie"]
    assert core.settings.device_cookie_name in client.cookies  # kept across logout
    assert _with_cookie(make_client, core, token).get("/api/auth/session").json()["stage"] == "anonymous"


def test_user_agent_change_revokes_the_session(login, clerk):
    client = login(clerk)
    assert client.get("/api/auth/session").json()["stage"] == "mfa_verified"
    client.headers["User-Agent"] = "stolen-cookie-replayer/1.0"
    assert client.get("/api/auth/session").json()["stage"] == "anonymous"
    client.headers["User-Agent"] = "testclient"
    assert client.get("/api/auth/session").json()["stage"] == "anonymous"  # revoked for good


def test_password_change_rotates_revokes_others_and_rewraps_the_key(login, approver, make_client, core):
    client = login(approver)
    other = login(approver, make_client())
    old_token = _token(client, core)
    with core.database.connection() as conn:
        key_before = core.signing.active_key(conn, approver.user_id)
    new_password = NEW_PASSWORD
    response = client.post("/api/auth/password", json={"current_password": approver.password, "new_password": new_password})
    assert response.status_code == 204, response.text
    assert _token(client, core) != old_token
    refreshed = client.get("/api/auth/session").json()
    assert refreshed["stage"] == "mfa_verified" and refreshed["csrf_token"] != client.headers["X-CSRF-Token"]
    assert other.get("/api/auth/session").json()["stage"] == "anonymous"
    anon = make_client()
    assert anon.post("/api/auth/login", json={"username": approver.username, "password": approver.password}).status_code == 401
    assert anon.post("/api/auth/login", json={"username": approver.username, "password": new_password}).status_code == 200
    with core.database.connection() as conn:
        key_after = core.signing.active_key(conn, approver.user_id)
        signed = core.signing.sign_approval(conn, user_id=approver.user_id, user_public_id=approver.public_id,
                                            password=new_password, statement=b'{"approval":"after-change"}')
    assert key_after.signing_key_id == key_before.signing_key_id and key_after.public_key == key_before.public_key
    assert signed.public_key == key_before.public_key


def test_password_change_failures(login, clerk, core):
    client = login(clerk)
    weak = client.post("/api/auth/password", json={"current_password": clerk.password, "new_password": "Password12345"})
    assert weak.status_code == 400 and weak.json()["error"]["code"] == "VALIDATION_ERROR"
    assert "Password12345" not in weak.text
    same = client.post("/api/auth/password", json={"current_password": clerk.password, "new_password": clerk.password})
    assert same.status_code == 400
    wrong = client.post("/api/auth/password",
                        json={"current_password": WRONG_PASSWORD, "new_password": NEW_PASSWORD})
    assert wrong.status_code == 401 and wrong.json()["error"]["code"] == "INVALID_CREDENTIALS"
    with core.database.connection() as conn:
        assert conn.execute("SELECT failed_login_count FROM app_user WHERE user_id = %s",
                            (clerk.user_id,)).fetchone()["failed_login_count"] == 1
    assert client.get("/api/auth/session").json()["stage"] == "mfa_verified"  # a single failure keeps the session
