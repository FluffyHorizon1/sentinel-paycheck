"""MFA enrolment end-to-end, verification, replay protection and stage enforcement."""

from __future__ import annotations

import pytest

from paycheck.auth.totp import code_for_step, time_step
from paycheck.contracts import Role

pytestmark = [pytest.mark.db, pytest.mark.security]


def _actions(core):
    with core.database.connection() as conn:
        return [r["action"] for r in conn.execute("SELECT action FROM audit_event ORDER BY seq")]


def test_enrolment_end_to_end(client, users, clock, core):
    user = users.create("enrol.me", Role.FINANCE_CLERK, enrol_mfa=False)
    info = client.post("/api/auth/login", json={"username": user.username, "password": user.password}).json()
    assert info["stage"] == "mfa_enrolment"
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    pre_mfa_token = client.cookies.get(core.settings.cookie_name)

    assert client.get("/api/admin/users").json()["error"]["code"] == "MFA_REQUIRED"
    enrolment = client.get("/api/auth/mfa/enrolment")
    assert enrolment.status_code == 200
    material = enrolment.json()
    assert material["otpauth_uri"].startswith("otpauth://totp/PayCheck:enrol.me?secret=")
    assert len(material["secret_base32"]) == 32 and material["qr_svg"].startswith("<svg")
    assert client.get("/api/auth/mfa/enrolment").json()["secret_base32"] == material["secret_base32"]

    current = code_for_step(material["secret_base32"], time_step(clock.now()))
    window = {code_for_step(material["secret_base32"], time_step(clock.now()) + k) for k in (-1, 0, 1)}
    wrong = next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in window)
    rejected = client.post("/api/auth/mfa/enrolment/confirm", json={"code": wrong})
    assert rejected.status_code == 401 and rejected.json()["error"]["code"] == "INVALID_CREDENTIALS"

    confirmed = client.post("/api/auth/mfa/enrolment/confirm", json={"code": current})
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["stage"] == "mfa_verified"
    new_token = client.cookies.get(core.settings.cookie_name)
    assert new_token != pre_mfa_token  # rotated on the stage change
    client.headers["X-CSRF-Token"] = confirmed.json()["csrf_token"]
    assert client.get("/api/auth/session").json()["stage"] == "mfa_verified"
    assert client.get("/api/auth/mfa/enrolment").status_code == 403  # secret is never shown again

    actions = _actions(core)
    for expected in ("auth.mfa.enrolment_started", "auth.mfa.failed", "auth.mfa.enrolled"):
        assert expected in actions

    # Next login asks for the code.
    second = client.post("/api/auth/login", json={"username": user.username, "password": user.password}).json()
    assert second["stage"] == "password_verified"


def test_totp_code_replay_is_rejected(app, clerk, clock, make_client, login, core):
    login(clerk)  # consumes the current time-step via next_totp()
    replayed_code = clerk.totp_for_current_step(clock)
    attacker = make_client()
    info = attacker.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password}).json()
    attacker.headers["X-CSRF-Token"] = info["csrf_token"]
    response = attacker.post("/api/auth/mfa/verify", json={"code": replayed_code})
    assert response.status_code == 401 and response.json()["error"]["code"] == "INVALID_CREDENTIALS"
    with core.database.connection() as conn:
        last = conn.execute("SELECT convert_from(payload, 'UTF8') AS p FROM audit_event WHERE action = 'auth.mfa.failed' "
                            "ORDER BY seq DESC LIMIT 1").fetchone()
    assert '"reason":"replay"' in last["p"]


def test_mfa_failures_lock_the_account_and_kill_the_session(client, clerk, clock, settings, core):
    info = client.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password}).json()
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    window = {code_for_step(clerk.totp_secret, time_step(clock.now()) + k) for k in (-1, 0, 1)}
    wrong = next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in window)
    statuses = [client.post("/api/auth/mfa/verify", json={"code": wrong}).status_code
                for _ in range(settings.login_max_failures)]
    assert statuses == [401] * (settings.login_max_failures - 1) + [423]
    assert client.get("/api/auth/session").json()["stage"] == "anonymous"
    assert "auth.lockout" in _actions(core)


def test_stage_enforcement(client, clerk):
    info = client.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password}).json()
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    assert client.get("/api/admin/users").json()["error"]["code"] == "MFA_REQUIRED"
    assert client.get("/api/audit/events").json()["error"]["code"] == "MFA_REQUIRED"
    assert client.post("/api/auth/mfa/enrolment/confirm", json={"code": "123456"}).status_code == 403
    assert client.get("/api/auth/mfa/enrolment").status_code == 403
    anonymous = client.post("/api/auth/mfa/verify", json={"code": "123456"}, headers={"X-CSRF-Token": "x" * 43})
    assert anonymous.status_code == 403  # CSRF token not derived from the cookie
