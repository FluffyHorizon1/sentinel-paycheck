"""Step-up re-authentication: password + fresh TOTP, failures persist and lock, sessions die on lockout."""

from __future__ import annotations

import pytest

from paycheck.auth.clock import ManualClock
from paycheck.auth.core import SecurityCore
from paycheck.auth.sessions import client_fingerprint
from paycheck.auth.totp import TOTP_PERIOD_SECONDS, code_for_step, new_secret, time_step
from paycheck.contracts import Role
from paycheck.crypto.aead import FieldContext, encrypt_field
from paycheck.db.repositories import mfa as mfa_repo
from paycheck.errors import AccountLocked, InvalidCredentials

pytestmark = [pytest.mark.db, pytest.mark.security]
PASSWORD = "tangerine oyster violin"


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
def core(settings, db, clock) -> SecurityCore:
    return SecurityCore.build(settings, db, clock=clock)


@pytest.fixture
def approver(core, clock):
    secret = new_secret()
    with core.database.transaction() as conn:
        user = core.users.create_user(conn, actor_user_id=None, username="step.up", display_name="Step Up",
                                      password=PASSWORD, roles=[Role.FINANCE_APPROVER], via="test")
        ct = encrypt_field(core.keyring, secret, FieldContext("mfa_totp", "secret_ct", user.public_id))
        mfa_repo.insert_unconfirmed(conn, user.user_id, ct, now=clock.now())
        mfa_repo.confirm_with_step(conn, user.user_id, 1, now=clock.now())
        issued = core.sessions.issue(conn, user_id=user.user_id, stage="mfa_verified",
                                     client_hash=client_fingerprint("ua"), now=clock.now(), mfa_verified_at=clock.now())
        context = core.sessions.authenticate(conn, issued.token, client_hash=client_fingerprint("ua"), now=clock.now())
    return context.principal(), secret, issued


def _code(secret: str, clock: ManualClock) -> str:
    return code_for_step(secret, time_step(clock.now()))


def _failures(core, user_id: int) -> int:
    with core.database.connection() as conn:
        row = conn.execute("SELECT failed_login_count FROM app_user WHERE user_id = %s", (user_id,)).fetchone()
    return row["failed_login_count"]


def _actions(core) -> list[str]:
    with core.database.connection() as conn:
        return [r["action"] for r in conn.execute("SELECT action FROM audit_event ORDER BY seq")]


def test_correct_password_and_fresh_code_pass_once(core, approver, clock):
    principal, secret, _ = approver
    code = _code(secret, clock)
    with core.database.connection() as conn:
        core.step_up(conn, principal, password=PASSWORD, totp_code=code)
        with pytest.raises(InvalidCredentials):  # the same time-step can never be used twice
            core.step_up(conn, principal, password=PASSWORD, totp_code=code)
    assert _actions(core)[-2:] == ["auth.stepup.succeeded", "auth.stepup.failed"]


def test_failures_are_committed_even_though_the_call_raises(core, approver, clock):
    principal, secret, _ = approver
    with core.database.connection() as conn:
        with pytest.raises(InvalidCredentials):
            core.step_up(conn, principal, password="wrong password!", totp_code=_code(secret, clock))
        with pytest.raises(InvalidCredentials):
            core.step_up(conn, principal, password=PASSWORD, totp_code="000000" if _code(secret, clock) != "000000" else "111111")
    assert _failures(core, principal.user_id) == 2
    clock.advance(seconds=TOTP_PERIOD_SECONDS)
    with core.database.connection() as conn:
        core.step_up(conn, principal, password=PASSWORD, totp_code=_code(secret, clock))
    assert _failures(core, principal.user_id) == 0  # success resets the budget


def test_wrong_password_does_not_consume_the_totp_step(core, approver, clock):
    principal, secret, _ = approver
    code = _code(secret, clock)
    with core.database.connection() as conn:
        with pytest.raises(InvalidCredentials):
            core.step_up(conn, principal, password="wrong password!", totp_code=code)
        core.step_up(conn, principal, password=PASSWORD, totp_code=code)  # still usable


def test_lockout_revokes_sessions(core, approver, clock, settings):
    principal, secret, issued = approver
    with core.database.connection() as conn:
        for _ in range(settings.login_max_failures - 1):
            with pytest.raises(InvalidCredentials):
                core.step_up(conn, principal, password="wrong password!", totp_code=_code(secret, clock))
        with pytest.raises(AccountLocked):
            core.step_up(conn, principal, password="wrong password!", totp_code=_code(secret, clock))
        with pytest.raises(AccountLocked):  # even the right credentials are refused while locked
            core.step_up(conn, principal, password=PASSWORD, totp_code=_code(secret, clock))
    with core.database.transaction() as conn:
        assert core.sessions.authenticate(conn, issued.token, client_hash=client_fingerprint("ua"), now=clock.now()) is None
    assert "auth.lockout" in _actions(core)


def test_must_be_called_outside_a_transaction(core, approver, clock):
    principal, secret, _ = approver
    with core.database.transaction() as conn, pytest.raises(RuntimeError, match="idle connection"):
        core.step_up(conn, principal, password=PASSWORD, totp_code=_code(secret, clock))
