"""Review round 2, B1 (and B3's enumeration chain): anonymous login failures have their own budgets - per
(account, client), account-wide for untrusted clients, per trusted device - and never touch the in-session budget
that MFA, step-up and password changes spend. Ports of /tmp/review_b PoCs, asserting that the attacks now fail."""

from __future__ import annotations

from http.cookies import SimpleCookie

import pytest

from paycheck.auth.totp import code_for_step, time_step
from paycheck.contracts import Role
from paycheck.interfaces import Principal
from tests.api.conftest import login_client, new_client

pytestmark = [pytest.mark.db, pytest.mark.security]

WRONG = "Wrong-Password-Guess-1"  # gitleaks:allow - fictional test password
PROXY = ("10.0.0.5", 443)
ATTACKER_NET = "203.0.113.66"
VICTIM_NET = "198.51.100.7"


def _login(client, username, password=WRONG, **headers):
    return client.post("/api/auth/login", json={"username": username, "password": password}, headers=headers)


def _failed_logins(core, user_id):
    with core.database.connection() as conn:
        return conn.execute("SELECT failed_login_count, locked_until FROM app_user WHERE user_id = %s",
                            (user_id,)).fetchone()


def _principal(user, session_id=1):
    return Principal(user_id=user.user_id, public_id=user.public_id, username=user.username,
                     display_name=user.display_name, roles=frozenset(user.roles), session_id=session_id)


def _events(core, action):
    with core.database.connection() as conn:
        return [r["p"] for r in conn.execute(
            "SELECT convert_from(payload, 'UTF8') AS p FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


def _behind_proxy(make_app):
    return make_app(trusted_proxies=("10.0.0.0/8",))


# ------------------------------------------------------------------------------------------------ B1 (PoC port)
def test_anonymous_failures_never_block_step_up_inside_a_live_session(core, users, clock, login, make_client, settings):
    """PoC test_B_lockout_blocks_stepup_in_existing_session: five wrong logins for a known approver used to lock
    their step-up (423 with the correct password and a fresh TOTP). Now the attacker is blocked, the approver is not."""
    approver = users.create("approver.amy", Role.FINANCE_APPROVER)
    victim = login(approver)
    attacker = make_client()
    statuses = [_login(attacker, approver.username).status_code for _ in range(settings.login_max_failures + 3)]
    assert statuses == [401] * (settings.login_max_failures - 1) + [423] * 4
    assert victim.get("/api/auth/session").json()["stage"] == "mfa_verified"
    assert _failed_logins(core, approver.user_id)["failed_login_count"] == 0  # the in-session budget is untouched
    with core.database.connection() as conn:
        core.step_up(conn, _principal(approver), password=approver.password, totp_code=approver.next_totp(clock))
    assert _events(core, "auth.stepup.succeeded")


def test_the_attackers_network_is_blocked_not_the_account(make_app, users, clock):
    app = _behind_proxy(make_app)
    victim = users.create("approver.bob", Role.FINANCE_APPROVER)
    attacker = new_client(app, peer=PROXY, **{"X-Forwarded-For": ATTACKER_NET})
    statuses = [_login(attacker, victim.username).status_code for _ in range(6)]
    assert statuses == [401, 401, 401, 401, 423, 423]
    blocked = _login(attacker, victim.username, victim.password)  # even the right password: refused unchecked
    assert blocked.status_code == 423 and blocked.json()["error"]["code"] == "ACCOUNT_LOCKED"
    assert int(blocked.headers["retry-after"]) >= 60
    genuine = new_client(app, peer=PROXY, **{"X-Forwarded-For": VICTIM_NET})
    assert login_client(app, victim, clock, genuine).get("/api/auth/session").json()["stage"] == "mfa_verified"
    lockouts = _events(app.state.security, "auth.lockout")
    assert lockouts and '"scope":"source"' in lockouts[-1] and '"client_net":"203.0.113.0/24"' in lockouts[-1]


def test_an_administrator_unlock_is_no_longer_undone_by_the_attacker(make_app, users, clock, settings):
    app = _behind_proxy(make_app)
    victim = users.create("clerk.cora", Role.FINANCE_CLERK)
    admin = users.create("admin.ada", Role.SYSTEM_ADMIN)
    admin_client = login_client(app, admin, clock, new_client(app, peer=PROXY, **{"X-Forwarded-For": "198.51.100.200"}))
    attacker = new_client(app, peer=PROXY, **{"X-Forwarded-For": ATTACKER_NET})
    for _ in range(settings.login_max_failures):
        _login(attacker, victim.username)

    def view():
        return next(u for u in admin_client.get("/api/admin/users").json() if u["username"] == victim.username)

    assert view()["locked_until"] is not None  # the administrator sees the sign-in block
    assert admin_client.post(f"/api/admin/users/{victim.public_id}/unlock").json()["locked_until"] is None
    for _ in range(settings.login_max_failures):  # the attacker immediately tries again ...
        _login(attacker, victim.username)
    genuine = new_client(app, peer=PROXY, **{"X-Forwarded-For": VICTIM_NET})
    assert _login(genuine, victim.username, victim.password).status_code == 200  # ... and blocks only itself


def test_distributed_guessing_is_bounded_while_a_trusted_device_still_signs_in(make_app, users, clock, settings):
    app = _behind_proxy(make_app)
    victim = users.create("approver.dan", Role.FINANCE_APPROVER)
    browser = login_client(app, victim, clock, new_client(app, peer=PROXY, **{"X-Forwarded-For": VICTIM_NET}))
    assert browser.cookies.get(settings.device_cookie_name)  # earned by the completed sign-in
    logout = browser.post("/api/auth/logout")
    assert logout.status_code == 204 and "cookies" not in logout.headers["clear-site-data"]
    guesses = [_login(new_client(app, peer=PROXY, **{"X-Forwarded-For": f"192.0.2.{i}"}), victim.username).status_code
               for i in range(settings.login_account_max_failures)]  # one guess from each of many networks
    assert guesses == [401] * (settings.login_account_max_failures - 1) + [423]  # no network was blocked on its own
    fresh_network = new_client(app, peer=PROXY, **{"X-Forwarded-For": "192.0.2.250"})
    assert _login(fresh_network, victim.username).status_code == 423  # the account-wide untrusted budget is spent
    new_device = new_client(app, peer=PROXY, **{"X-Forwarded-For": "198.51.100.8"})
    assert _login(new_device, victim.username, victim.password).status_code == 423  # untrusted: blocked too
    again = _login(browser, victim.username, victim.password)  # the browser that signed in before is exempt
    assert again.status_code == 200 and again.json()["stage"] == "password_verified"
    assert '"trusted_device":true' in _events(app.state.security, "auth.login.succeeded")[-1]


def test_the_device_cookie_is_strict_bound_to_its_account_and_dies_with_a_password_change(login, clerk, approver, core,
                                                                                        clock, make_client, settings):
    client = make_client()
    info = _login(client, clerk.username, clerk.password).json()
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    verified = client.post("/api/auth/mfa/verify", json={"code": clerk.next_totp(clock)})
    cookies = SimpleCookie()
    for raw in verified.headers.get_list("set-cookie"):
        cookies.load(raw)
    device = cookies[settings.device_cookie_name]
    assert settings.device_cookie_name.startswith("__Host-")
    assert device["secure"] and device["httponly"] and device["path"] == "/" and not device["domain"]
    assert device["samesite"].lower() == "strict" and int(device["max-age"]) == settings.device_cookie_days * 86400
    value = device.value

    # Presented for another account it is ignored (untrusted) ...
    other = make_client()
    other.cookies.set(settings.device_cookie_name, value)
    assert _login(other, approver.username, approver.password).status_code == 200
    assert '"trusted_device":false' in _events(core, "auth.login.succeeded")[-1]
    # ... and a password change (a new credential epoch, password_changed_at) invalidates it; the change response
    # carries a fresh one.
    clock.advance(seconds=1)
    client.headers["X-CSRF-Token"] = verified.json()["csrf_token"]
    changed = client.post("/api/auth/password", json={"current_password": clerk.password,
                                                      "new_password": "Saffron-Glacier-Harp-31"})
    assert changed.status_code == 204 and settings.device_cookie_name in changed.headers.get("set-cookie", "")
    stale = make_client()
    stale.cookies.set(settings.device_cookie_name, value)
    assert _login(stale, clerk.username, "Saffron-Glacier-Harp-31").status_code == 200
    assert '"trusted_device":false' in _events(core, "auth.login.succeeded")[-1]


# ------------------------------------------------------------------------------------------------ B3 chain (PoC port)
def test_real_and_unknown_usernames_stay_indistinguishable_across_a_restart(make_app, users, make_client, settings):
    """PoC test_B_phantom_lockout_lost_on_restart_enumerates_accounts: after a restart real accounts answered 423
    and unknown ones 401. Both now live in the same store, so they behave identically before and after."""
    real = users.create("clerk.carl", Role.FINANCE_CLERK)
    client = make_client()
    real_statuses = [_login(client, real.username).status_code for _ in range(settings.login_max_failures + 1)]
    ghost_statuses = [_login(client, "clerk.nobody").status_code for _ in range(settings.login_max_failures + 1)]
    assert real_statuses == ghost_statuses == [401] * (settings.login_max_failures - 1) + [423, 423]
    restarted = new_client(make_app())  # same database, fresh process state (crash, OOM, deploy)
    after_real, after_ghost = _login(restarted, real.username, "x" * 12), _login(restarted, "clerk.nobody", "x" * 12)
    assert (after_real.status_code, after_ghost.status_code) == (401, 401)
    assert sorted(after_real.headers) == sorted(after_ghost.headers)


def test_blocked_responses_are_identical_for_real_and_unknown_usernames(client, clerk, settings):
    for _ in range(settings.login_max_failures):
        _login(client, clerk.username)
        _login(client, "no.such.person")
    real, ghost = _login(client, clerk.username), _login(client, "no.such.person")
    assert real.status_code == ghost.status_code == 423
    assert real.json()["error"]["code"] == ghost.json()["error"]["code"] == "ACCOUNT_LOCKED"
    assert real.headers["retry-after"] == ghost.headers["retry-after"]
    assert sorted(real.headers) == sorted(ghost.headers)


# ------------------------------------------------------------------------------------------------ in-session budget
def test_a_password_login_does_not_refill_the_second_factor_budget(client, clerk, clock, core, make_client, settings):
    """Round 1 reset the counter at every correct password, so a holder of the password could alternate logins
    and TOTP guesses without ever being locked. Only a successful second factor resets it now."""
    window = {code_for_step(clerk.totp_secret, time_step(clock.now()) + k) for k in (-1, 0, 1)}
    wrong = next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in window)
    attempts = []
    for _ in range(settings.login_max_failures):
        guesser = make_client()
        info = _login(guesser, clerk.username, clerk.password).json()
        guesser.headers["X-CSRF-Token"] = info["csrf_token"]
        attempts.append(guesser.post("/api/auth/mfa/verify", json={"code": wrong}).status_code)
    assert attempts == [401] * (settings.login_max_failures - 1) + [423]
    assert _failed_logins(core, clerk.user_id)["locked_until"] is not None
    assert '"source":"mfa"' in _events(core, "auth.lockout")[-1]


# ------------------------------------------------------------------------------- round 3: refusals and the audit log
def test_refused_logins_do_not_buy_audit_writes(make_app, users, clock, settings):
    """Review round 3: a blocked login costs no Argon2 work, and each one used to write an audit event - a cheap
    amplifier on the hash-chained log. Now: one event when the refusals start, then one per account per minute
    carrying the count; what is left over is reported with the next attempt that runs."""
    app = _behind_proxy(make_app)
    core = app.state.security
    victim = users.create("approver.eve", Role.FINANCE_APPROVER)
    attacker = new_client(app, peer=PROXY, **{"X-Forwarded-For": ATTACKER_NET})
    for _ in range(settings.login_max_failures):
        _login(attacker, victim.username)
    for username in (victim.username, "nobody.at.all"):  # the unknown account: blocked the same way first
        if username != victim.username:
            for _ in range(settings.login_max_failures):
                _login(attacker, username)
        before = len(_events(core, "auth.login.failed"))
        statuses = {_login(attacker, username).status_code for _ in range(200)}
        assert statuses == {423}
        throttled = _events(core, "auth.login.failed")[before:]
        assert len(throttled) == 1 and '"reason":"throttled"' in throttled[0] and '"refused":1' in throttled[0]
    clock.advance(seconds=61)
    before = len(_events(core, "auth.login.failed"))
    assert _login(attacker, victim.username).status_code == 423
    summary = _events(core, "auth.login.failed")[before:]
    assert len(summary) == 1 and '"refused":200' in summary[0] and '"scope":"source"' in summary[0]
    for _ in range(7):
        assert _login(attacker, victim.username).status_code == 423
    # The seven refusals since the last event travel with the next attempt that is actually checked.
    genuine = new_client(app, peer=PROXY, **{"X-Forwarded-For": VICTIM_NET})
    assert _login(genuine, victim.username, victim.password).status_code == 200
    assert '"refused_before":7' in _events(core, "auth.login.succeeded")[-1]
    assert _login(genuine, victim.username, victim.password).status_code == 200
    assert "refused_before" not in _events(core, "auth.login.succeeded")[-1]
