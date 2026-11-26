"""Review round 2, B2: an administrator reset replaces the password with a single-use, short-lived recovery code
(shown once, never stored or audited in clear), so a phished password plus a help-desk reset no longer takes the
account over. Port of /tmp/review_b test_B_mfa_reset_lets_old_password_holder_take_over, asserting it fails.

Review round 3, B3-3 (port of /tmp/review_b/r3 test_recovery_blocked.py, asserting it fails): nobody can keep the
user from redeeming the code by exhausting the account-wide failure counter."""

from __future__ import annotations

import logging
import threading
from datetime import timedelta

import pytest

from paycheck.auth.hooks import signing_key_revocation_listener
from paycheck.auth.recovery import canonical_code
from paycheck.auth.totp import code_for_step, time_step
from paycheck.contracts import Role
from paycheck.db.repositories import users as users_repo
from paycheck.errors import AccountLocked, InvalidCredentials
from tests.api.conftest import login_client, new_client

pytestmark = [pytest.mark.db, pytest.mark.security]

ATTACKER_PASSWORD = "Attacker-Chosen-Passphrase-77"  # gitleaks:allow - fictional test password
OWN_PASSWORD = "Saffron-Glacier-Harp-31"  # gitleaks:allow - fictional test password
ADMIN_VIEW_FIELDS = {"id", "username", "display_name", "roles", "is_active", "mfa_enrolled", "locked_until", "created_at"}


def _reset(admin_client, user):
    response = admin_client.post(f"/api/admin/users/{user.public_id}/reset-mfa")
    assert response.status_code == 200, response.text
    return response


def _login(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    if response.status_code == 200:
        client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
    return response


def _session(client):
    info = client.get("/api/auth/session").json()
    if info.get("csrf_token"):
        client.headers["X-CSRF-Token"] = info["csrf_token"]
    return info


def _payloads(core):
    with core.database.connection() as conn:
        return [r["p"] for r in conn.execute("SELECT convert_from(payload, 'UTF8') AS p FROM audit_event ORDER BY seq")]


def _events(core, action):
    with core.database.connection() as conn:
        return [r["p"] for r in conn.execute(
            "SELECT convert_from(payload, 'UTF8') AS p FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


def test_after_an_mfa_reset_the_old_password_opens_nothing(login, admin, approver, make_client, core):
    """The PoC: old password -> 200 password_change_required -> change -> enrol attacker TOTP -> FINANCE_APPROVER."""
    response = _reset(login(admin), approver)
    view = response.json()
    assert set(view) == ADMIN_VIEW_FIELDS | {"recovery_code", "recovery_code_expires_at"}
    assert view["mfa_enrolled"] is False and canonical_code(view["recovery_code"]) == view["recovery_code"]
    assert response.headers["cache-control"] == "no-store"
    attacker = make_client()  # holds only the phished (old) password
    refused = _login(attacker, approver.username, approver.password)
    assert refused.status_code == 401 and refused.json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert attacker.cookies.get(core.settings.cookie_name) is None
    with core.database.connection() as conn:
        assert core.signing.active_key(conn, approver.user_id) is None  # no key for anyone to wrap


def test_the_recovery_code_reprovisions_the_account_once(login, admin, approver, make_client, core, clock, caplog):
    caplog.set_level(logging.DEBUG)
    revocations = []
    with signing_key_revocation_listener(lambda conn, **event: revocations.append(event)):
        view = _reset(login(admin), approver).json()
    assert [(e["user_id"], e["reason"]) for e in revocations] == [(approver.user_id, "mfa_reset")]
    code = view["recovery_code"]
    typed = code.lower().replace("-", " ")  # read out over the phone: case and separators do not matter

    client = make_client()
    info = _login(client, approver.username, typed).json()
    assert info["stage"] == "password_change_required"  # no authenticator any more: new password first
    assert _login(make_client(), approver.username, code).status_code == 401  # redeemed: single use
    changed = client.post("/api/auth/password", json={"current_password": typed, "new_password": OWN_PASSWORD})
    assert changed.status_code == 204, changed.text
    assert _session(client)["stage"] == "mfa_enrolment"
    secret = client.get("/api/auth/mfa/enrolment").json()["secret_base32"]
    confirmed = client.post("/api/auth/mfa/enrolment/confirm", json={"code": code_for_step(secret, time_step(clock.now()))})
    assert confirmed.status_code == 200 and confirmed.json()["stage"] == "mfa_verified"
    assert core.settings.device_cookie_name in confirmed.headers.get("set-cookie", "")
    client.headers["X-CSRF-Token"] = confirmed.json()["csrf_token"]

    with core.database.connection() as conn:
        key = core.signing.active_key(conn, approver.user_id)
        signed = core.signing.sign_approval(conn, user_id=approver.user_id, user_public_id=approver.public_id,
                                            password=OWN_PASSWORD, statement=b'{"approval":"after-recovery"}')
    assert key is not None and signed.signing_key_id == key.signing_key_id  # wrapped with the user's own password
    assert _login(make_client(), approver.username, code).status_code == 401
    assert _login(make_client(), approver.username, approver.password).status_code == 401

    # The account holder sees what happened at this sign-in.
    notices = client.get("/api/auth/notices")
    assert notices.status_code == 200
    actions = [n["action"] for n in notices.json()["notices"]]
    for expected in ("admin.mfa.reset", "auth.recovery_code.redeemed", "auth.password.changed", "auth.mfa.enrolled",
                     "auth.signing_key.revoked"):
        assert expected in actions
    # The code itself is never written to the audit chain or the logs.
    canonical = canonical_code(code)
    assert all(canonical not in p and code not in p for p in _payloads(core))
    assert canonical not in caplog.text and typed not in caplog.text
    reset_event = _events(core, "admin.mfa.reset")[-1]
    assert '"method":"recovery_code"' in reset_event and '"expires_at":' in reset_event


def test_a_redeemed_code_cannot_be_used_again_after_the_session_ends(login, admin, clerk, make_client):
    code = _reset(login(admin), clerk).json()["recovery_code"]
    first = make_client()
    assert _login(first, clerk.username, code).json()["stage"] == "password_change_required"
    assert first.post("/api/auth/logout").status_code == 204
    again = _login(make_client(), clerk.username, code)
    assert again.status_code == 401  # an administrator must reset again


def test_concurrent_redemptions_admit_exactly_one_session(app, login, admin, clerk, make_client):
    code = _reset(login(admin), clerk).json()["recovery_code"]
    clients = [make_client() for _ in range(4)]
    barrier = threading.Barrier(len(clients))
    statuses: list[int] = []

    def redeem(client):
        barrier.wait(timeout=30)
        statuses.append(_login(client, clerk.username, code).status_code)

    threads = [threading.Thread(target=redeem, args=(c,)) for c in clients]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert sorted(statuses) == [200, 401, 401, 401]


def test_recovery_codes_and_administrator_set_passwords_expire(login, admin, clerk, make_client, core, clock):
    admin_client = login(admin)
    ttl = timedelta(hours=core.settings.temporary_credential_ttl_hours)
    code = _reset(admin_client, clerk).json()["recovery_code"]
    created = admin_client.post("/api/admin/users", json={
        "username": "late.starter", "display_name": "Late Starter", "initial_password": "Quartz-Lantern-Meadow-77",
        "roles": ["FINANCE_CLERK"]})
    assert created.status_code == 201
    clock.advance(ttl - timedelta(seconds=1))
    assert _login(make_client(), "late.starter", "Quartz-Lantern-Meadow-77").status_code == 200  # still in time
    clock.advance(seconds=1)
    expired = _login(make_client(), clerk.username, code)
    assert expired.status_code == 401
    assert '"reason":"credential_expired"' in _events(core, "auth.login.failed")[-1]
    assert _login(make_client(), "late.starter", "Quartz-Lantern-Meadow-77").status_code == 401  # ASVS 2.3.1


def test_the_user_is_notified_out_of_band_after_commit(login, admin, approver, core):
    sent = []

    class Sender:
        def notify(self, notice):
            sent.append(notice)

    core.notifier.set_sender(Sender())
    view = _reset(login(admin), approver).json()
    assert [(n.kind, n.user_public_id) for n in sent] == [("mfa_reset", approver.public_id)]
    assert view["recovery_code"] not in repr(sent[0]) and "expires_at" in sent[0].details

    class Broken:
        def notify(self, notice):
            raise RuntimeError("mail relay down")

    core.notifier.set_sender(Broken())  # a failing sender never undoes (or blocks) the reset
    assert login(admin).post(f"/api/admin/users/{approver.public_id}/reset-mfa").status_code == 200


def test_self_reset_is_refused_and_audited(login, admin, core):
    refused = login(admin).post(f"/api/admin/users/{admin.public_id}/reset-mfa")
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "SEPARATION_OF_DUTIES"
    assert _events(core, "admin.sod.denied")
    assert "recovery_code" not in refused.text


def test_a_code_reset_that_keeps_the_authenticator_asks_for_it_first(users, core, make_client, clock):
    user = users.create("reset.with.code", Role.FINANCE_CLERK)
    with core.database.transaction() as conn:
        target = users_repo.get_by_id(conn, user.user_id)
        issued = core.users.reset_password_with_code(conn, actor_user_id=None, target=target, via="test")
    client = make_client()
    assert _login(client, user.username, user.password).status_code == 401  # the old password is gone
    info = _login(client, user.username, issued.code).json()
    assert info["stage"] == "password_verified"  # TOTP before the forced change
    verified = client.post("/api/auth/mfa/verify", json={"code": user.next_totp(clock)})
    assert verified.json()["stage"] == "password_change_required"
    client.headers["X-CSRF-Token"] = verified.json()["csrf_token"]
    wrong = client.post("/api/auth/password", json={"current_password": "ABCDE-FGHJK-MNPQR-STVWX",
                                                    "new_password": OWN_PASSWORD})
    assert wrong.status_code == 401
    changed = client.post("/api/auth/password", json={"current_password": issued.code, "new_password": OWN_PASSWORD})
    assert changed.status_code == 204
    assert _session(client)["stage"] == "mfa_verified"
    assert '"method":"recovery_code"' in _events(core, "admin.password.reset")[-1]


# ------------------------------------------------------------------------------------ round 3, B3-3 (PoC port)
WRONG_GUESS = "Wrong-Guess-12345"  # gitleaks:allow - fictional test password
WRONG_CODE = "ABCDE-FGHJK-MNPQR-STVWX"


def _attempt(core, username, password, source) -> str:
    try:
        core.authenticator.login(username=username, password=password, user_agent="testclient", presented_token=None,
                                 client_address=source)
    except AccountLocked:
        return "423"
    except InvalidCredentials:
        return "401"
    return "200"


def _account_wide_block(core, username, now):
    return core.login_throttle.blocked_until(core.login_throttle.account_key(username), now)


def test_a_recovery_code_is_redeemable_while_the_account_wide_counter_is_kept_blocked(app, core, users, clock):
    """PoC test_B1_recovery_code_cannot_be_redeemed_during_distributed_block: a reset voids every device cookie, so
    the user redeeming the code is an untrusted client; four networks x five wrong passwords exhausted the
    account-wide budget and one more request after each block kept it shut past the code's 24 h - the genuine code
    got 423 every time. The same attack, sustained for hours: the code still signs the user in."""
    victim = users.create("approver.rae", Role.FINANCE_APPROVER)
    admin = users.create("admin.ann", Role.SYSTEM_ADMIN)
    code = login_client(app, admin, clock).post(f"/api/admin/users/{victim.public_id}/reset-mfa").json()["recovery_code"]
    issued_at = clock.now()
    attacker = [[_attempt(core, victim.username, WRONG_GUESS, f"203.0.113.{n}") for _ in range(5)] for n in (1, 2, 3, 4)]
    assert attacker == [["401", "401", "401", "401", "423"]] * 4
    assert _attempt(core, victim.username, WRONG_GUESS, "198.51.100.77") == "423"  # the account-wide block is real
    for _ in range(5):  # sustain it: one more failure as soon as each block ends (15 min, 30 min, ... 8 h)
        clock.advance(seconds=(_account_wide_block(core, victim.username, clock.now()) - clock.now()).total_seconds() + 1)
        assert _attempt(core, victim.username, WRONG_GUESS, "203.0.113.9") == "423"
    assert clock.now() - issued_at > timedelta(hours=7)
    assert _account_wide_block(core, victim.username, clock.now()) - clock.now() > timedelta(hours=7)
    assert _attempt(core, victim.username, "Still-Not-The-Code-1", "198.51.100.77") == "423"  # passwords: still refused
    assert _attempt(core, victim.username, code, "198.51.100.77") == "200"  # the genuine code: redeemed
    assert '"method":"recovery_code"' in _events(core, "auth.login.succeeded")[-1]


def test_wrong_codes_block_their_sender_only_and_are_treated_alike_for_every_account(make_app, users, login, admin, core):
    """Code-shaped guesses are counted per client - enough for a 100-bit secret - and never account-wide, whatever
    the account: a reset one, an ordinary one, or none at all (the shape of the text decides; no oracle)."""
    app = make_app(trusted_proxies=("10.0.0.0/8",))
    security = app.state.security
    reset_user = users.create("approver.reset", Role.FINANCE_APPROVER)
    ordinary = users.create("approver.ordinary", Role.FINANCE_APPROVER)
    code = _reset(login(admin), reset_user).json()["recovery_code"]

    def client(address):
        return new_client(app, peer=("10.0.0.5", 443), **{"X-Forwarded-For": address})

    for username in (reset_user.username, ordinary.username, "nobody.at.all"):
        for network in range(6):  # 30 wrong codes from six networks: more than the account-wide budget of 20
            statuses = [_login(client(f"203.0.113.{network}"), username, WRONG_CODE).status_code for _ in range(6)]
            assert statuses == [401, 401, 401, 401, 423, 423], username
        fresh = _login(client("198.51.100.77"), username, WRONG_CODE.lower().replace("-", " "))
        assert fresh.status_code == 401, username  # a client that has not failed is still heard, for every account
        assert _login(client("198.51.100.78"), username, WRONG_GUESS).status_code == 401  # nothing was counted account-wide
    assert security.login_throttle.blocked_until(security.login_throttle.account_key(ordinary.username),
                                                 security.clock.now()) is not None  # the per-client blocks exist
    failures = [event for event in _events(core, "auth.login.failed") if '"code_shaped":true' in event]
    assert failures and all("untrusted_failures" not in event for event in failures)
    assert code not in "".join(_payloads(core))
    redeemed = _login(client("198.51.100.77"), reset_user.username, code)
    assert redeemed.status_code == 200 and redeemed.json()["stage"] == "password_change_required"
    assert _login(client("198.51.100.79"), ordinary.username, ordinary.password).status_code == 200


def test_nobody_can_choose_a_password_of_the_form_of_a_recovery_code(login, admin, clerk, make_client, core):
    """The exemption above is safe because only genuine codes have that form: not a user's new password ..."""
    code = _reset(login(admin), clerk).json()["recovery_code"]
    client = make_client()
    assert _login(client, clerk.username, code).status_code == 200
    for chosen in (WRONG_CODE, "abcde fghjk mnpqr stvwx", "correcthorsebattery1", code):
        refused = client.post("/api/auth/password", json={"current_password": code, "new_password": chosen})
        assert refused.status_code == 400 and refused.json()["error"]["code"] == "VALIDATION_ERROR", chosen
        assert "form of a recovery code" in refused.json()["error"]["message"] and chosen not in refused.text
    assert client.post("/api/auth/password", json={"current_password": code,
                                                   "new_password": OWN_PASSWORD}).status_code == 204
    # ... and not one an administrator sets for somebody else.
    new_user = {"username": "clerk.codeform", "display_name": "Code Form", "roles": ["FINANCE_CLERK"]}
    admin_client = login(admin)
    created = admin_client.post("/api/admin/users", json={**new_user, "initial_password": WRONG_CODE})
    assert created.status_code == 400 and "form of a recovery code" in created.json()["error"]["message"]
    assert admin_client.post("/api/admin/users", json={**new_user, "initial_password": OWN_PASSWORD}).status_code == 201
