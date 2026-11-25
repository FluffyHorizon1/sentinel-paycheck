"""Review round 2, B2: an administrator reset replaces the password with a single-use, short-lived recovery code
(shown once, never stored or audited in clear), so a phished password plus a help-desk reset no longer takes the
account over. Port of /tmp/review_b test_B_mfa_reset_lets_old_password_holder_take_over, asserting it fails."""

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
