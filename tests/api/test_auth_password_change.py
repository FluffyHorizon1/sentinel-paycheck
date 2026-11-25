"""Forced password change for administrator-set passwords (``must_change_password``).

Two orders, the session token rotating at every step:

* the account has a confirmed authenticator (administrator password reset): ``password_verified`` -> TOTP ->
  ``password_change_required`` -> change -> ``mfa_verified``; the temporary password alone never reaches the
  password change;
* it has none (new account, after an MFA reset): ``password_change_required`` -> change -> ``mfa_enrolment`` ->
  TOTP -> ``mfa_verified``.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from paycheck.auth.sessions import client_fingerprint
from paycheck.auth.totp import code_for_step, time_step
from paycheck.contracts import Role
from paycheck.db.repositories import users as users_repo
from paycheck.errors import MfaRequired

pytestmark = [pytest.mark.db, pytest.mark.security]

INITIAL_PASSWORD = "Quartz-Lantern-Meadow-77"  # gitleaks:allow - fictional test password
OWN_PASSWORD = "Saffron-Glacier-Harp-31"  # gitleaks:allow - fictional test password
WRONG_PASSWORD = "Not-My-Password-1"  # gitleaks:allow - fictional test password
# Routes a forced-change session must not reach (besides session, logout and password change, everything is refused).
GUARDED = (("GET", "/api/admin/users", None), ("GET", "/api/audit/events", None),
           ("GET", "/api/auth/mfa/enrolment", None), ("POST", "/api/auth/mfa/enrolment/confirm", {"code": "123456"}),
           ("POST", "/api/auth/mfa/verify", {"code": "123456"}))


def _events(core, action):
    with core.database.connection() as conn:
        return [r["p"] for r in conn.execute(
            "SELECT convert_from(payload, 'UTF8') AS p FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


def _flag(core, user_id) -> bool:
    with core.database.connection() as conn:
        return conn.execute("SELECT must_change_password FROM app_user WHERE user_id = %s",
                            (user_id,)).fetchone()["must_change_password"]


def _login(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    info = response.json()
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    return info


def _session(client):
    """``GET /api/auth/session``, adopting the (possibly rotated) CSRF token."""
    info = client.get("/api/auth/session").json()
    if info.get("csrf_token"):
        client.headers["X-CSRF-Token"] = info["csrf_token"]
    return info


def _token(client, core):
    return client.cookies.get(core.settings.cookie_name)


def _verify(client, code):
    response = client.post("/api/auth/mfa/verify", json={"code": code})
    assert response.status_code == 200, response.text
    info = response.json()
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    return info


def _reset_password(core, user):
    """The administrator break-glass reset (``paycheck user reset-password``): temporary password, flag set,
    sessions and signing key revoked - the authenticator is kept."""
    with core.database.transaction() as conn:
        target = users_repo.get_by_id(conn, user.user_id)
        core.users.reset_password(conn, actor_user_id=None, target=target, password=INITIAL_PASSWORD, via="test")


def _wrong_code(user, clock):
    valid = {code_for_step(user.totp_secret, time_step(clock.now()) + drift) for drift in (-1, 0, 1)}
    return next(code for code in ("000000", "111111", "222222") if code not in valid)


# ------------------------------------------------------------------------------ change first, then enrol
def test_admin_created_user_changes_password_then_enrols(login, admin, make_client, core, clock):
    created = login(admin).post("/api/admin/users", json={
        "username": "fresh.clerk", "display_name": "Fresh Clerk", "initial_password": INITIAL_PASSWORD,
        "roles": ["FINANCE_CLERK"]}).json()
    client = make_client()
    info = _login(client, "fresh.clerk", INITIAL_PASSWORD)
    assert info["stage"] == "password_change_required"  # no authenticator yet: nothing to ask for first
    assert info["idle_expires_at"] <= info["absolute_expires_at"]
    login_event = _events(core, "auth.login.succeeded")[-1]
    assert '"forced_change":true' in login_event and '"stage":"password_change_required"' in login_event
    with core.database.connection() as conn:
        user_id = conn.execute("SELECT user_id FROM app_user WHERE public_id = %s", (created["id"],)).fetchone()["user_id"]
        assert core.signing.active_key(conn, user_id) is None  # never wrapped with the administrator's password

    # Only session, logout and password change are reachable in this stage.
    for method, path, body in GUARDED:
        refused = client.request(method, path, json=body)
        assert refused.status_code == 403, path
        assert refused.json()["error"]["code"] == "PASSWORD_CHANGE_REQUIRED", path
    assert client.get("/api/auth/session").json()["stage"] == "password_change_required"

    same = client.post("/api/auth/password", json={"current_password": INITIAL_PASSWORD, "new_password": INITIAL_PASSWORD})
    assert same.status_code == 400
    wrong = client.post("/api/auth/password", json={"current_password": WRONG_PASSWORD, "new_password": OWN_PASSWORD})
    assert wrong.status_code == 401
    login_token = _token(client, core)
    changed = client.post("/api/auth/password", json={"current_password": INITIAL_PASSWORD, "new_password": OWN_PASSWORD})
    assert changed.status_code == 204, changed.text
    changed_token = _token(client, core)
    assert changed_token not in (None, login_token)  # rotated
    session = _session(client)
    assert session["stage"] == "mfa_enrolment" and session["csrf_token"] != info["csrf_token"]
    assert _flag(core, user_id) is False
    with core.database.connection() as conn:
        assert core.signing.active_key(conn, user_id) is not None  # created with the user's own password
    assert '"forced":true' in _events(core, "auth.password.changed")[-1]
    assert '"next_stage":"mfa_enrolment"' in _events(core, "auth.password.changed")[-1]

    secret = client.get("/api/auth/mfa/enrolment").json()["secret_base32"]
    confirmed = client.post("/api/auth/mfa/enrolment/confirm", json={"code": code_for_step(secret, time_step(clock.now()))})
    assert confirmed.json()["stage"] == "mfa_verified"
    assert _token(client, core) not in (None, login_token, changed_token)  # rotated again
    assert '"next_stage":"mfa_verified"' in _events(core, "auth.mfa.enrolled")[-1]
    # The temporary password is dead; the next login goes straight to the second factor.
    stale = make_client().post("/api/auth/login", json={"username": "fresh.clerk", "password": INITIAL_PASSWORD})
    assert stale.status_code == 401
    assert _login(make_client(), "fresh.clerk", OWN_PASSWORD)["stage"] == "password_verified"


# ------------------------------------------------------------------------------ second factor first, then change
def test_reset_account_with_authenticator_verifies_mfa_before_the_forced_change(users, make_client, clock, core):
    user = users.create("reset.auditor", Role.SECURITY_AUDITOR)  # established: TOTP confirmed, signing key
    _reset_password(core, user)
    client = make_client()
    info = _login(client, user.username, INITIAL_PASSWORD)
    assert info["stage"] == "password_verified"  # the authenticator is asked for before anything else
    assert '"forced_change":true' in _events(core, "auth.login.succeeded")[-1]
    with core.database.connection() as conn:
        assert core.signing.active_key(conn, user.user_id) is None  # not re-created with the temporary password
    login_token = _token(client, core)

    after_mfa = _verify(client, user.next_totp(clock))
    assert after_mfa["stage"] == "password_change_required"
    mfa_token = _token(client, core)
    assert mfa_token not in (None, login_token)  # rotated
    assert '"next_stage":"password_change_required"' in _events(core, "auth.mfa.verified")[-1]
    # The second factor is done, yet nothing but session / logout / password change is reachable.
    for method, path, body in GUARDED:
        refused = client.request(method, path, json=body)
        assert refused.status_code == 403, path
        assert refused.json()["error"]["code"] == "PASSWORD_CHANGE_REQUIRED", path
    assert _session(client)["stage"] == "password_change_required"

    changed = client.post("/api/auth/password", json={"current_password": INITIAL_PASSWORD, "new_password": OWN_PASSWORD})
    assert changed.status_code == 204, changed.text
    assert _token(client, core) not in (None, login_token, mfa_token)  # rotated again
    assert _session(client)["stage"] == "mfa_verified"  # no second TOTP: it was verified in this very session
    assert client.get("/api/audit/events").status_code == 200
    assert _flag(core, user.user_id) is False
    event = _events(core, "auth.password.changed")[-1]
    assert '"forced":true' in event and '"next_stage":"mfa_verified"' in event
    with core.database.connection() as conn:
        assert core.signing.active_key(conn, user.user_id) is not None  # created with the user's own password

    # The temporary password is dead; the user's own password plus TOTP is an ordinary login again.
    stale = make_client().post("/api/auth/login", json={"username": user.username, "password": INITIAL_PASSWORD})
    assert stale.status_code == 401
    again = make_client()
    assert _login(again, user.username, OWN_PASSWORD)["stage"] == "password_verified"
    assert _verify(again, user.next_totp(clock))["stage"] == "mfa_verified"


def test_temporary_password_alone_never_reaches_the_password_change(users, make_client, clock, core):
    user = users.create("stolen.temp", Role.FINANCE_APPROVER)
    _reset_password(core, user)
    holder = make_client()  # knows the temporary password, not the authenticator
    assert _login(holder, user.username, INITIAL_PASSWORD)["stage"] == "password_verified"
    takeover = {"current_password": INITIAL_PASSWORD, "new_password": OWN_PASSWORD}
    for _ in range(3):
        refused = holder.post("/api/auth/password", json=takeover)
        assert refused.status_code == 403 and refused.json()["error"]["code"] == "MFA_REQUIRED"
    guessed = holder.post("/api/auth/mfa/verify", json={"code": _wrong_code(user, clock)})
    assert guessed.status_code == 401
    refused = holder.post("/api/auth/password", json=takeover)
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "MFA_REQUIRED"
    assert _session(holder)["stage"] == "password_verified"

    # Nothing changed and no change was even attempted: the flag and the temporary password stand.
    assert _flag(core, user.user_id) is True
    assert not _events(core, "auth.password.changed") and not _events(core, "auth.password.change_failed")
    with core.database.connection() as conn:
        record = users_repo.get_by_id(conn, user.user_id)
    assert core.passwords.verify(record.password_hash, INITIAL_PASSWORD)


def test_authenticator_refuses_a_forced_change_before_mfa_for_an_enrolled_account(users, core, clock):
    """Defence in depth below the HTTP guard: a forced-change session that has not completed the second factor
    (login never creates one for an enrolled account - it could come from a race with an enrolment or an older
    release) cannot change the password while the account has a confirmed authenticator; neither can a
    ``password_verified`` session."""
    user = users.create("legacy.session", Role.FINANCE_CLERK)
    _reset_password(core, user)
    fingerprint = client_fingerprint("pytest")
    for stage in ("password_change_required", "password_verified"):
        with core.database.transaction() as conn:
            issued = core.sessions.issue(conn, user_id=user.user_id, stage=stage, client_hash=fingerprint,
                                         now=clock.now())
            context = core.sessions.authenticate(conn, issued.token, client_hash=fingerprint, now=clock.now())
        assert context is not None and not context.mfa_completed
        with pytest.raises(MfaRequired):
            core.authenticator.change_password(context, current_password=INITIAL_PASSWORD, new_password=OWN_PASSWORD)
    assert _flag(core, user.user_id) is True
    with core.database.connection() as conn:
        failures = conn.execute("SELECT failed_login_count FROM app_user WHERE user_id = %s",
                                (user.user_id,)).fetchone()["failed_login_count"]
    assert failures == 0  # refused before an attempt was reserved or any Argon2 work was done

    # Nor can a session that is still enrolling its first authenticator (the stage itself is refused).
    newcomer = users.create("still.enrolling", Role.FINANCE_CLERK, enrol_mfa=False)
    with core.database.transaction() as conn:
        issued = core.sessions.issue(conn, user_id=newcomer.user_id, stage="mfa_enrolment", client_hash=fingerprint,
                                     now=clock.now())
        context = core.sessions.authenticate(conn, issued.token, client_hash=fingerprint, now=clock.now())
    with pytest.raises(MfaRequired):
        core.authenticator.change_password(context, current_password=newcomer.password, new_password=OWN_PASSWORD)


# ------------------------------------------------------------------------------ both orders
def _forced_session(client, user, clock, *, enrolled):
    info = _login(client, user.username, INITIAL_PASSWORD)
    if enrolled:
        assert info["stage"] == "password_verified"
        info = _verify(client, user.next_totp(clock))
    assert info["stage"] == "password_change_required"
    return info


@pytest.mark.parametrize("enrolled", [False, True], ids=["change-first", "mfa-first"])
def test_logout_and_expiry_in_the_forced_change_stage(users, make_client, clock, core, enrolled):
    user = users.create(f"leaving.{'mfa' if enrolled else 'new'}", Role.FINANCE_CLERK, password=INITIAL_PASSWORD,
                        enrol_mfa=enrolled, must_change_password=True)
    client = make_client()
    _forced_session(client, user, clock, enrolled=enrolled)
    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/auth/session").json()["stage"] == "anonymous"

    other = make_client()
    logged_in_at = clock.now()
    _forced_session(other, user, clock, enrolled=enrolled)
    # Not fully authenticated even after the second factor: the short pre-MFA lifetime from login applies.
    deadline = logged_in_at + timedelta(minutes=core.settings.session_pre_mfa_minutes)
    clock.set(deadline - timedelta(seconds=1))
    assert other.get("/api/auth/session").json()["stage"] == "password_change_required"
    clock.set(deadline)
    assert other.get("/api/auth/session").json()["stage"] == "anonymous"
    assert _flag(core, user.user_id) is True  # nothing changed


@pytest.mark.parametrize("enrolled", [False, True], ids=["change-first", "mfa-first"])
def test_forced_change_failures_count_towards_lockout(users, make_client, settings, core, clock, enrolled):
    user = users.create(f"guess.{'mfa' if enrolled else 'new'}", Role.FINANCE_CLERK, password=INITIAL_PASSWORD,
                        enrol_mfa=enrolled, must_change_password=True)
    client = make_client()
    _forced_session(client, user, clock, enrolled=enrolled)
    statuses = [client.post("/api/auth/password", json={"current_password": WRONG_PASSWORD, "new_password": OWN_PASSWORD})
                .status_code for _ in range(settings.login_max_failures - 1)]
    assert statuses == [401] * (settings.login_max_failures - 1)
    final = client.post("/api/auth/password", json={"current_password": WRONG_PASSWORD, "new_password": OWN_PASSWORD})
    assert final.status_code == 423
    assert client.get("/api/auth/session").json()["stage"] == "anonymous"  # in-session lockout revokes sessions
    assert '"forced":true' in _events(core, "auth.password.change_failed")[-1]
