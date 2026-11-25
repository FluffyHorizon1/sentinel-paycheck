"""User administration: creation, separation of duties, no self-escalation, revocation side effects."""

from __future__ import annotations

import psycopg
import pytest

from paycheck.auth.totp import code_for_step, time_step
from paycheck.contracts import Role

pytestmark = [pytest.mark.db, pytest.mark.security]

NEW_PASSWORD = "Quartz-Lantern-Meadow-77"  # gitleaks:allow - fictional test password
WEAK_PASSWORD = "Password123456"  # gitleaks:allow - deliberately weak test password


def _events(core, action):
    with core.database.connection() as conn:
        return conn.execute("SELECT actor_user_id, object_id, convert_from(payload, 'UTF8') AS payload FROM audit_event "
                            "WHERE action = %s ORDER BY seq", (action,)).fetchall()


def test_admin_lists_and_creates_users(login, admin, clerk, core, make_client):
    client = login(admin)
    listed = client.get("/api/admin/users").json()
    assert {u["username"] for u in listed} == {"admin.dev", "clerk.amy"}
    assert all(set(u) == {"id", "username", "display_name", "roles", "is_active", "mfa_enrolled", "locked_until",
                          "created_at"} for u in listed)
    created = client.post("/api/admin/users", json={"username": "new.approver", "display_name": "New Approver",
                                                    "initial_password": NEW_PASSWORD, "roles": ["FINANCE_APPROVER"]})
    assert created.status_code == 201, created.text
    view = created.json()
    assert view["roles"] == ["FINANCE_APPROVER"] and view["is_active"] and not view["mfa_enrolled"]
    assert _events(core, "admin.user.created")[-1]["actor_user_id"] == admin.user_id
    assert '"role":"FINANCE_APPROVER"' in _events(core, "admin.role.granted")[-1]["payload"]
    assert '"forced_change":true' in _events(core, "admin.user.created")[-1]["payload"]
    first_login = make_client().post("/api/auth/login", json={"username": "new.approver", "password": NEW_PASSWORD})
    assert first_login.json()["stage"] == "password_change_required"  # the administrator chose this password


def test_toxic_role_pairs_are_rejected_by_the_api_and_the_database(login, admin, clerk, core, owner_conn):
    client = login(admin)
    created = client.post("/api/admin/users", json={"username": "toxic.user", "display_name": "Toxic",
                                                    "initial_password": NEW_PASSWORD,
                                                    "roles": ["SYSTEM_ADMIN", "FINANCE_APPROVER"]})
    assert created.status_code == 403 and created.json()["error"]["code"] == "SEPARATION_OF_DUTIES"
    changed = client.put(f"/api/admin/users/{clerk.public_id}/roles", json={"roles": ["FINANCE_CLERK", "SECURITY_AUDITOR"]})
    assert changed.status_code == 403 and changed.json()["error"]["code"] == "SEPARATION_OF_DUTIES"
    denials = _events(core, "admin.sod.denied")
    assert len(denials) == 2 and all('"reason":"toxic_role_pair"' in d["payload"] for d in denials)
    with core.database.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM app_user WHERE username = 'toxic.user'").fetchone()["n"] == 0
    with pytest.raises(psycopg.errors.CheckViolation):  # the database trigger is the backstop (DB-7)
        owner_conn.execute("INSERT INTO user_role (user_id, role_code) VALUES (%s, 'SECURITY_AUDITOR')", (clerk.user_id,))


def test_admin_cannot_change_their_own_account(login, admin):
    client = login(admin)
    for method, path, body in (
        ("PUT", f"/api/admin/users/{admin.public_id}/roles", {"roles": ["SYSTEM_ADMIN", "SECURITY_AUDITOR"]}),
        ("POST", f"/api/admin/users/{admin.public_id}/deactivate", None),
        ("POST", f"/api/admin/users/{admin.public_id}/reset-mfa", None),
        ("POST", f"/api/admin/users/{admin.public_id}/unlock", None),
    ):
        response = client.request(method, path, json=body)
        assert response.status_code == 403 and response.json()["error"]["code"] == "SEPARATION_OF_DUTIES", path


def test_another_admin_may_change_an_admin(login, admin, admin2):
    response = login(admin).put(f"/api/admin/users/{admin2.public_id}/roles", json={"roles": ["SECURITY_AUDITOR"]})
    assert response.status_code == 200 and response.json()["roles"] == ["SECURITY_AUDITOR"]


def test_role_change_revokes_the_targets_sessions(login, admin, clerk, core):
    clerk_client = login(clerk)
    response = login(admin).put(f"/api/admin/users/{clerk.public_id}/roles", json={"roles": ["FINANCE_APPROVER"]})
    assert response.status_code == 200 and response.json()["roles"] == ["FINANCE_APPROVER"]
    assert clerk_client.get("/api/auth/session").json()["stage"] == "anonymous"
    assert len(_events(core, "admin.role.revoked")) == 1 and len(_events(core, "admin.role.granted")) >= 1


def test_deactivation_revokes_sessions_keys_and_logins(login, admin, approver, core, make_client):
    approver_client = login(approver)
    response = login(admin).post(f"/api/admin/users/{approver.public_id}/deactivate")
    assert response.status_code == 200 and response.json()["is_active"] is False
    assert approver_client.get("/api/auth/session").json()["stage"] == "anonymous"
    assert approver_client.post("/api/auth/logout").status_code in {204, 403}
    login_again = make_client().post("/api/auth/login", json={"username": approver.username, "password": approver.password})
    assert login_again.status_code == 401
    with core.database.connection() as conn:
        assert core.signing.active_key(conn, approver.user_id) is None
    assert _events(core, "admin.user.deactivated")


def test_mfa_reset_forces_password_change_re_enrolment_and_a_new_signing_key(login, admin, approver, core, make_client,
                                                                       clock):
    with core.database.connection() as conn:
        old_key = core.signing.active_key(conn, approver.user_id)
    response = login(admin).post(f"/api/admin/users/{approver.public_id}/reset-mfa")
    assert response.status_code == 200 and response.json()["mfa_enrolled"] is False
    code = response.json()["recovery_code"]  # replaced the password (review round 2, B2); shown once
    client = make_client()
    stale = client.post("/api/auth/login", json={"username": approver.username, "password": approver.password})
    assert stale.status_code == 401  # the old password alone no longer opens the account
    info = client.post("/api/auth/login", json={"username": approver.username, "password": code}).json()
    assert info["stage"] == "password_change_required"
    with core.database.connection() as conn:
        assert core.signing.active_key(conn, approver.user_id) is None  # not re-created with an issued credential
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    changed = client.post("/api/auth/password", json={"current_password": code, "new_password": NEW_PASSWORD})
    assert changed.status_code == 204, changed.text
    session = client.get("/api/auth/session").json()
    assert session["stage"] == "mfa_enrolment"  # no authenticator any more: change first, then enrol
    client.headers["X-CSRF-Token"] = session["csrf_token"]
    secret = client.get("/api/auth/mfa/enrolment").json()["secret_base32"]
    confirmed = client.post("/api/auth/mfa/enrolment/confirm",
                            json={"code": code_for_step(secret, time_step(clock.now()))})
    assert confirmed.status_code == 200 and confirmed.json()["stage"] == "mfa_verified"
    with core.database.connection() as conn:
        new_key = core.signing.active_key(conn, approver.user_id)
        revoked = conn.execute("SELECT revoked_at FROM user_signing_key WHERE signing_key_id = %s",
                               (old_key.signing_key_id,)).fetchone()["revoked_at"]
        signed = core.signing.sign_approval(conn, user_id=approver.user_id, user_public_id=approver.public_id,
                                            password=NEW_PASSWORD, statement=b'{"approval":"after-reset"}')
    assert new_key.signing_key_id != old_key.signing_key_id and new_key.public_key != old_key.public_key
    assert revoked is not None and signed.signing_key_id == new_key.signing_key_id


def test_unlock_clears_a_lockout(login, admin, clerk, make_client, settings):
    anon = make_client()
    for _ in range(settings.login_max_failures):
        anon.post("/api/auth/login", json={"username": clerk.username, "password": "Wrong-Password-123"})  # gitleaks:allow
    assert anon.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password}).status_code == 423
    admin_client = login(admin)
    locked = next(u for u in admin_client.get("/api/admin/users").json() if u["username"] == clerk.username)
    assert locked["locked_until"] is not None
    assert admin_client.post(f"/api/admin/users/{clerk.public_id}/unlock").json()["locked_until"] is None
    assert anon.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password}).status_code == 200


def test_unknown_or_malformed_ids_are_404(login, admin):
    client = login(admin)
    for user_id in ("00000000-0000-4000-8000-000000000000", "not-a-uuid", "1", "00000000-0000-4000-8000-00000000000G"):
        response = client.post(f"/api/admin/users/{user_id}/unlock")
        assert response.status_code == 404 and response.json()["error"]["code"] == "NOT_FOUND", user_id


def test_duplicate_usernames_and_weak_passwords(login, admin, clerk):
    client = login(admin)
    duplicate = client.post("/api/admin/users", json={"username": clerk.username, "display_name": "Dup",
                                                      "initial_password": NEW_PASSWORD, "roles": ["FINANCE_CLERK"]})
    assert duplicate.status_code == 409
    weak = client.post("/api/admin/users", json={"username": "weak.user", "display_name": "Weak",
                                                 "initial_password": WEAK_PASSWORD, "roles": ["FINANCE_CLERK"]})
    assert weak.status_code == 400 and WEAK_PASSWORD not in weak.text
    no_roles = client.post("/api/admin/users", json={"username": "no.roles", "display_name": "No Roles",
                                                     "initial_password": NEW_PASSWORD, "roles": []})
    assert no_roles.status_code == 422
    unknown_role = client.post("/api/admin/users", json={"username": "odd.role", "display_name": "Odd Role",
                                                         "initial_password": NEW_PASSWORD, "roles": ["ROOT"]})
    assert unknown_role.status_code == 422 and {r.value for r in Role} >= {"SYSTEM_ADMIN"}
