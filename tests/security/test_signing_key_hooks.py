"""Signing-key revocation listeners (paycheck.auth.hooks): called inside the revoking transaction on every
revocation path, fail closed, and no code path sets ``revoked_at`` except through ApprovalSigningService.revoke."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from psycopg.pq import TransactionStatus

from paycheck.auth.clock import ManualClock
from paycheck.auth.core import SecurityCore
from paycheck.auth.hooks import (
    register_signing_key_revocation_listener,
    registered_signing_key_revocation_listeners,
    signing_key_revocation_listener,
)
from paycheck.auth.sessions import client_fingerprint
from paycheck.config import Argon2Params
from paycheck.contracts import Role
from paycheck.db.repositories import users as users_repo

pytestmark = [pytest.mark.db, pytest.mark.security]
PASSWORD = "tangerine oyster violin"  # gitleaks:allow - fictional test password
PAYCHECK = Path(__file__).resolve().parents[2] / "paycheck"


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
def core(settings, db, clock) -> SecurityCore:
    return SecurityCore.build(settings, db, clock=clock)


def _user(core, username, *roles):
    with core.database.transaction() as conn:
        user = core.users.create_user(conn, actor_user_id=None, username=username, display_name=username,
                                      password=PASSWORD, roles=list(roles) or [Role.FINANCE_APPROVER], via="test",
                                      must_change_password=False)
        core.signing.store_new_key(conn, user.user_id,
                                   core.signing.prepare_new_key(user_public_id=user.public_id, password=PASSWORD))
    return user


def _admin(core):
    return _user(core, "hook.admin", Role.SYSTEM_ADMIN)


def _target(core, user):
    with core.database.connection() as conn:
        return users_repo.get_by_id(conn, user.user_id)


class Recorder:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def __call__(self, conn, *, user_id, signing_key_id, reason, revoked_at):
        row = conn.execute("SELECT revoked_at FROM user_signing_key WHERE signing_key_id = %s", (signing_key_id,)).fetchone()
        self.calls.append({"user_id": user_id, "signing_key_id": signing_key_id, "reason": reason,
                           "revoked_at": revoked_at, "seen_revoked_at": row["revoked_at"],
                           "in_transaction": conn.info.transaction_status == TransactionStatus.INTRANS})


@pytest.mark.parametrize("operation", ["deactivate", "reset_mfa", "reset_password", "reset_password_with_code"])
def test_every_administrative_revocation_notifies_inside_the_transaction(core, operation):
    admin, user = _admin(core), _user(core, f"hook.{operation.replace('_', '.')}")
    with core.database.connection() as conn:
        key_id = core.signing.active_key(conn, user.user_id).signing_key_id
    recorder = Recorder()
    with signing_key_revocation_listener(recorder), core.database.transaction() as conn:
        target = _target(core, user)
        if operation == "reset_password":
            core.users.reset_password(conn, actor_user_id=admin.user_id, target=target, password="Quartz-Lantern-Meadow-77")
        elif operation == "reset_password_with_code":
            core.users.reset_password_with_code(conn, actor_user_id=admin.user_id, target=target)
        else:
            getattr(core.users, operation)(conn, actor_user_id=admin.user_id, target=target)
    expected_reason = {"deactivate": "deactivated", "reset_mfa": "mfa_reset"}.get(operation, "password_reset")
    assert len(recorder.calls) == 1
    call = recorder.calls[0]
    assert (call["user_id"], call["signing_key_id"], call["reason"]) == (user.user_id, key_id, expected_reason)
    assert call["in_transaction"] and call["seen_revoked_at"] == call["revoked_at"]  # same transaction, row updated


def test_replacing_an_undecryptable_key_at_login_notifies(settings, db, clock, core, owner_conn):
    user = _user(core, "hook.login")
    owner_conn.execute("UPDATE user_signing_key SET wrapped_private_key = %s WHERE user_id = %s AND revoked_at IS NULL",
                       (b"\x00" * 80, user.user_id))  # tampered envelope
    stronger = SecurityCore.build(settings.model_copy(update={"signing_key_kdf": Argon2Params(
        time_cost=2, memory_cost_kib=16, parallelism=1)}), db, clock=clock)  # parameters changed: re-wrap at login
    recorder = Recorder()
    with signing_key_revocation_listener(recorder):
        stronger.authenticator.login(username=user.username, password=PASSWORD, user_agent="ua", presented_token=None)
    assert [c["reason"] for c in recorder.calls] == ["integrity_failure"]


def test_a_failing_listener_aborts_the_revocation_and_everything_with_it(core, clock):
    admin, user = _admin(core), _user(core, "hook.abort")
    with core.database.transaction() as conn:
        issued = core.sessions.issue(conn, user_id=user.user_id, stage="mfa_verified", client_hash=client_fingerprint("ua"),
                                     now=clock.now(), mfa_verified_at=clock.now())

    def refuse(conn, **event):
        raise RuntimeError("workflow could not invalidate the approvals")

    with signing_key_revocation_listener(refuse), pytest.raises(RuntimeError), core.database.transaction() as conn:
        core.users.deactivate(conn, actor_user_id=admin.user_id, target=_target(core, user))
    with core.database.transaction() as conn:
        assert core.signing.active_key(conn, user.user_id) is not None  # still live
        assert users_repo.get_by_id(conn, user.user_id).is_active  # not deactivated either
        assert core.sessions.authenticate(conn, issued.token, client_hash=client_fingerprint("ua"), now=clock.now())
        actions = [r["action"] for r in conn.execute("SELECT action FROM audit_event")]
    assert "admin.user.deactivated" not in actions


def test_no_live_key_means_no_notification(core):
    admin = _admin(core)
    with core.database.transaction() as conn:
        bare = core.users.create_user(conn, actor_user_id=None, username="hook.keyless", display_name="K",
                                      password=PASSWORD, roles=[Role.FINANCE_CLERK], via="test")
    recorder = Recorder()
    with signing_key_revocation_listener(recorder), core.database.transaction() as conn:
        core.users.deactivate(conn, actor_user_id=admin.user_id, target=_target(core, bare))
    assert recorder.calls == []


def test_registration_is_idempotent_ordered_and_reversible():
    def first(conn, **event): ...

    def second(conn, **event): ...

    before = registered_signing_key_revocation_listeners()
    undo_first = register_signing_key_revocation_listener(first)
    register_signing_key_revocation_listener(first)
    undo_second = register_signing_key_revocation_listener(second)
    assert registered_signing_key_revocation_listeners() == (*before, first, second)
    undo_first()
    undo_second()
    assert registered_signing_key_revocation_listeners() == before
    with pytest.raises(TypeError):
        register_signing_key_revocation_listener("not callable")  # type: ignore[arg-type]


def test_every_revocation_goes_through_the_service():
    """Static guard for future code: only ApprovalSigningService.revoke calls the repository's revoke_active, and no
    module outside the repository writes ``user_signing_key.revoked_at`` itself."""
    offenders = []
    for path in PAYCHECK.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(PAYCHECK).as_posix()
        if "revoke_active(" in text and relative not in {"auth/signing.py", "db/repositories/signing_keys.py"}:
            offenders.append(relative)
        if re.search(r"UPDATE\s+user_signing_key\s+SET[^;]*revoked_at", text, re.IGNORECASE | re.DOTALL) and \
                relative != "db/repositories/signing_keys.py":
            offenders.append(relative)
    assert offenders == []
