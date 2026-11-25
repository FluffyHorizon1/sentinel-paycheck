"""Login: uniform failures (no account enumeration), lockout, rate limiting, rehash, key creation."""

from __future__ import annotations

import pytest

from paycheck.config import Argon2Params
from paycheck.contracts import Role

pytestmark = [pytest.mark.db, pytest.mark.security]


STRONG_PASSWORD = "Tangerine-Oyster-Violin-42"  # the UserFactory default  # gitleaks:allow - fictional test password


def _login(client, username, password=STRONG_PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def _body(response) -> dict:
    body = response.json()
    body["error"].pop("request_id")
    return body


def _events(core, action=None):
    with core.database.connection() as conn:
        rows = conn.execute("SELECT action, object_id, convert_from(payload, 'UTF8') AS payload FROM audit_event "
                            "ORDER BY seq").fetchall()
    return [r for r in rows if action is None or r["action"] == action]


class CountingHasher:
    def __init__(self, inner):
        self.inner, self.verifications = inner, 0

    def verify(self, stored, password):
        self.verifications += 1
        return self.inner.verify(stored, password)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def test_login_reaches_password_verified_and_sets_the_cookie(client, clerk, core):
    response = _login(client, clerk.username)
    assert response.status_code == 200, response.text
    info = response.json()
    assert info["stage"] == "password_verified"
    assert info["user"] == {"id": clerk.public_id, "username": "clerk.amy", "display_name": "Amy Clerk",
                            "roles": ["FINANCE_CLERK"]}
    assert info["csrf_token"] and info["idle_expires_at"] and info["absolute_expires_at"]
    assert client.cookies.get(core.settings.cookie_name)
    assert _events(core, "auth.login.succeeded")


def test_login_without_authenticator_goes_to_enrolment(client, users):
    user = users.create("new.starter", Role.FINANCE_CLERK, enrol_mfa=False)
    assert _login(client, user.username).json()["stage"] == "mfa_enrolment"


def test_wrong_password_and_unknown_user_are_indistinguishable(client, clerk, core, monkeypatch):
    counter = CountingHasher(core.passwords._hasher)
    monkeypatch.setattr(core.passwords, "_hasher", counter)
    wrong = _login(client, clerk.username, "Not-The-Right-Password-1")
    unknown = _login(client, "no.such.user", "Not-The-Right-Password-1")
    malformed = _login(client, "NO SUCH USER!", "Not-The-Right-Password-1")
    for response in (wrong, unknown, malformed):
        assert response.status_code == 401
        assert _body(response) == {"error": {"code": "INVALID_CREDENTIALS",
                                             "message": "The credentials supplied were not accepted."}}
        assert "set-cookie" not in response.headers
    assert sorted(wrong.headers) == sorted(unknown.headers)
    assert counter.verifications == 3  # one Argon2id verification on every path, real or dummy
    failures = _events(core, "auth.login.failed")
    assert [r["object_id"] for r in failures] == [clerk.public_id, None, None]
    assert all("clerk.amy" not in r["payload"] and "no.such.user" not in r["payload"] for r in _events(core))


def test_inactive_account_gets_the_uniform_response(client, users, core):
    user = users.create("gone.user", Role.FINANCE_CLERK)
    with core.database.transaction() as conn:
        conn.execute("UPDATE app_user SET is_active = false WHERE user_id = %s", (user.user_id,))
    response = _login(client, user.username)  # correct password
    assert response.status_code == 401 and _body(response)["error"]["code"] == "INVALID_CREDENTIALS"


def test_lockout_after_max_failures_then_expiry(client, clerk, clock, core, settings):
    for _ in range(settings.login_max_failures - 1):
        assert _login(client, clerk.username, "Wrong-Password-123").status_code == 401
    locked = _login(client, clerk.username, "Wrong-Password-123")
    assert locked.status_code == 423 and _body(locked)["error"]["code"] == "ACCOUNT_LOCKED"
    assert _login(client, clerk.username).status_code == 423  # the right password is refused while locked
    assert len(_events(core, "auth.lockout")) == 1
    clock.advance(minutes=settings.lockout_minutes)
    assert _login(client, clerk.username).status_code == 200


def test_unknown_usernames_lock_exactly_like_real_ones(client, clerk, settings):
    real = [_login(client, clerk.username, "Wrong-Password-123").status_code for _ in range(settings.login_max_failures + 1)]
    ghost = [_login(client, "ghost.user", "Wrong-Password-123").status_code for _ in range(settings.login_max_failures + 1)]
    assert real == ghost == [401] * (settings.login_max_failures - 1) + [423, 423]


def test_per_client_rate_limit(make_app, client_for, clerk):
    client = client_for(make_app(login_rate_per_minute=3))
    statuses = [_login(client, clerk.username, "Wrong-Password-123").status_code for _ in range(4)]
    assert statuses == [401, 401, 401, 429]
    limited = _login(client, clerk.username)
    assert limited.status_code == 429 and _body(limited)["error"]["code"] == "RATE_LIMITED"
    assert int(limited.headers["retry-after"]) >= 1


def test_login_revokes_a_presented_session(login, clerk, core):
    client = login(clerk)
    old_token = client.cookies.get(core.settings.cookie_name)
    assert _login(client, clerk.username).status_code == 200
    assert client.cookies.get(core.settings.cookie_name) != old_token
    with core.database.connection() as conn:
        reasons = [r["revoke_reason"] for r in conn.execute("SELECT revoke_reason FROM user_session ORDER BY session_id")]
    assert reasons[0] == "superseded_by_login"


def test_login_transparently_rehashes_outdated_parameters(make_app, client_for, users, db):
    user = users.create("rehash.me", Role.FINANCE_CLERK)
    with db.connection() as conn:
        before = conn.execute("SELECT password_hash FROM app_user WHERE user_id = %s", (user.user_id,)).fetchone()
    stronger = make_app(password_hash=Argon2Params(time_cost=2, memory_cost_kib=16, parallelism=1))
    assert _login(client_for(stronger), user.username).status_code == 200
    with db.connection() as conn:
        after = conn.execute("SELECT password_hash, password_changed_at FROM app_user WHERE user_id = %s",
                             (user.user_id,)).fetchone()
    assert before["password_hash"] != after["password_hash"] and "m=16,t=2,p=1" in after["password_hash"]
    assert _login(client_for(stronger), user.username).status_code == 200


def test_first_login_creates_the_approval_signing_key(client, users, core):
    user = users.create("first.login", Role.FINANCE_APPROVER, signing_key=False)
    with core.database.connection() as conn:
        assert core.signing.active_key(conn, user.user_id) is None
    assert _login(client, user.username).status_code == 200
    with core.database.connection() as conn:
        key = core.signing.active_key(conn, user.user_id)
        signed = core.signing.sign_approval(conn, user_id=user.user_id, user_public_id=user.public_id,
                                            password=user.password, statement=b'{"approval":"statement-bytes"}')
    assert key is not None and signed.signing_key_id == key.signing_key_id
    assert _events(core, "auth.signing_key.created")
