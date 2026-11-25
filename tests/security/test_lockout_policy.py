"""Failure budgets (review round 2, B1/B3): the in-session budget (database, progressive, exact under concurrency)
and the anonymous login throttle (memory, per client / account-wide / per trusted device)."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.auth.lockout import (
    SCOPE_ACCOUNT,
    SCOPE_DEVICE,
    SCOPE_SOURCE,
    AccountLockout,
    BackoffPolicy,
    LoginThrottle,
    LoginThrottled,
)
from paycheck.errors import AccountLocked

T0 = datetime(2026, 11, 25, 9, 0, tzinfo=UTC)
WINDOW = timedelta(minutes=15)
CAP = timedelta(minutes=60)
KEY = b"k" * 32


@pytest.fixture
def user_id(owner_conn) -> int:
    owner_conn.execute("INSERT INTO app_user (username, display_name, password_hash) VALUES ('lock.user', 'L', '$argon2id$x')")
    return owner_conn.execute("SELECT user_id FROM app_user WHERE username = 'lock.user'").fetchone()["user_id"]


def _state(db, user_id):
    with db.connection() as conn:
        return conn.execute("SELECT failed_login_count, locked_until FROM app_user WHERE user_id = %s",
                            (user_id,)).fetchone()


def test_backoff_policy_doubles_up_to_the_cap():
    policy = BackoffPolicy(max_failures=3, base=WINDOW, cap=CAP)
    assert [policy.block_for(n) for n in (1, 2)] == [None, None]
    assert [policy.block_for(n) for n in (3, 4, 5, 6, 50)] == [WINDOW, 2 * WINDOW, CAP, CAP, CAP]
    with pytest.raises(ValueError):
        BackoffPolicy(max_failures=3, base=CAP, cap=WINDOW)


# ------------------------------------------------------------------------------------------- in-session (DB)
@pytest.mark.db
def test_in_session_budget_blocks_progressively_and_success_resets(db, user_id):
    policy = AccountLockout(max_failures=3, lockout=WINDOW, cap=CAP)
    with db.transaction() as conn:
        for expected in (1, 2):
            reservation = policy.reserve(conn, user_id, now=T0)
            assert reservation.allowed and reservation.failures == expected
            assert policy.failed(conn, user_id, reservation, now=T0) is None
        third = policy.reserve(conn, user_id, now=T0)
        assert third.allowed and policy.failed(conn, user_id, third, now=T0) == T0 + WINDOW
        refused = policy.reserve(conn, user_id, now=T0 + timedelta(minutes=14))
        assert not refused.allowed and refused.locked_until == T0 + WINDOW  # refused attempts do not extend it
        # After the block one attempt is allowed; failing it doubles the block (no free restart).
        fourth = policy.reserve(conn, user_id, now=T0 + WINDOW)
        assert fourth.allowed and fourth.failures == 4
        assert policy.failed(conn, user_id, fourth, now=T0 + WINDOW) == T0 + WINDOW + 2 * WINDOW
        fifth = policy.reserve(conn, user_id, now=T0 + 3 * WINDOW)
        assert policy.failed(conn, user_id, fifth, now=T0 + 3 * WINDOW) == T0 + 3 * WINDOW + CAP  # capped
        policy.succeeded(conn, user_id)
        again = policy.reserve(conn, user_id, now=T0 + 3 * WINDOW + CAP)
        assert again.allowed and again.failures == 1 and again.locked_until is None


@pytest.mark.db
def test_in_session_budget_is_forgotten_after_a_quiet_cap(db, user_id):
    policy = AccountLockout(max_failures=2, lockout=WINDOW, cap=CAP)
    with db.transaction() as conn:
        for _ in range(2):
            policy.reserve(conn, user_id, now=T0)
        quiet = policy.reserve(conn, user_id, now=T0 + WINDOW + CAP)  # a whole cap after the block ended
        assert quiet.allowed and quiet.failures == 1


@pytest.mark.db
def test_release_takes_back_an_attempt_that_never_ran(db, user_id):
    policy = AccountLockout(max_failures=3, lockout=WINDOW, cap=CAP)
    with db.transaction() as conn:
        policy.reserve(conn, user_id, now=T0)
        policy.reserve(conn, user_id, now=T0)
        third = policy.reserve(conn, user_id, now=T0)  # places the block provisionally
        policy.release(conn, user_id, third)  # e.g. 503 from the Argon2 gate
    state = _state(db, user_id)
    assert state["failed_login_count"] == 2 and state["locked_until"] is None


@pytest.mark.db
def test_parallel_attempts_cannot_exceed_the_budget(database, db, user_id):
    policy = AccountLockout(max_failures=5, lockout=WINDOW, cap=CAP)
    barrier = threading.Barrier(12)
    allowed: list[bool] = []

    def attempt() -> None:
        with psycopg.connect(database.app_dsn, autocommit=True, row_factory=dict_row) as conn:
            conn.execute("SET search_path = paycheck, pg_temp")
            barrier.wait(timeout=30)
            with conn.transaction():
                reservation = policy.reserve(conn, user_id, now=T0)
                if reservation.allowed:
                    policy.failed(conn, user_id, reservation, now=T0)
                allowed.append(reservation.allowed)

    threads = [threading.Thread(target=attempt) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert allowed.count(True) == 5 and allowed.count(False) == 7


# ------------------------------------------------------------------------------------------- anonymous (memory)
def _throttle(**kwargs) -> LoginThrottle:
    return LoginThrottle(key=KEY, source=BackoffPolicy(max_failures=5, base=WINDOW, cap=CAP),
                         account=BackoffPolicy(max_failures=20, base=WINDOW, cap=CAP), **kwargs)


def _fail(throttle, account, *, source="198.51.100.1", device=None, now=T0):
    reservation = throttle.reserve(account, source=source, device=device, now=now)
    return reservation


def test_login_throttled_is_a_423_with_retry_after():
    error = LoginThrottled(42)
    assert isinstance(error, AccountLocked) and error.http_status == 423 and error.code == "ACCOUNT_LOCKED"
    assert error.retry_after_seconds == 42


def test_a_client_blocks_only_itself():
    throttle = _throttle()
    account = throttle.account_key("approver.amy")
    results = [_fail(throttle, account, source="203.0.113.66").allowed for _ in range(6)]
    assert results == [True] * 5 + [False]  # the 5th failure places the block; the 6th is refused unchecked
    refused = _fail(throttle, account, source="203.0.113.66")
    assert refused.blocked_scope == SCOPE_SOURCE and refused.retry_after_seconds == WINDOW.total_seconds()
    assert _fail(throttle, account, source="198.51.100.7").allowed  # the genuine user's network is unaffected
    assert throttle.blocked_until(account, T0) == T0 + WINDOW


def test_distributed_guessing_is_bounded_but_trusted_devices_still_get_in():
    throttle = _throttle()
    account = throttle.account_key("approver.amy")
    for i in range(20):  # 20 networks, one guess each: no per-client block anywhere ...
        assert _fail(throttle, account, source=f"192.0.2.{i}").allowed
    blocked = _fail(throttle, account, source="192.0.2.200")  # ... but the account-wide budget is spent
    assert not blocked.allowed and blocked.blocked_scope == SCOPE_ACCOUNT
    trusted = _fail(throttle, account, source="192.0.2.200", device="dev-1")
    assert trusted.allowed and trusted.placed[0].scope == SCOPE_DEVICE  # the genuine user's browser is exempt
    throttle.succeeded(trusted)


def test_device_budget_is_separate_and_cleared_by_success():
    throttle = _throttle()
    account = throttle.account_key("approver.amy")
    for _ in range(4):
        _fail(throttle, account, device="dev-1")
    ok = throttle.reserve(account, source="x", device="dev-1", now=T0)
    throttle.succeeded(ok)
    assert _fail(throttle, account, device="dev-1").failures(SCOPE_DEVICE) == 1
    assert _fail(throttle, account, source="203.0.113.9").failures(SCOPE_ACCOUNT) == 1  # devices never count here


def test_success_clears_the_client_but_not_the_account_wide_count():
    throttle = _throttle()
    account = throttle.account_key("approver.amy")
    for i in range(3):
        _fail(throttle, account, source=f"192.0.2.{i}")
    for _ in range(3):
        _fail(throttle, account, source="198.51.100.1")
    good = throttle.reserve(account, source="198.51.100.1", device=None, now=T0)
    throttle.succeeded(good)
    after = throttle.reserve(account, source="198.51.100.1", device=None, now=T0)
    assert after.failures(SCOPE_SOURCE) == 1  # the client's earlier failures are disregarded (NIST)
    assert after.failures(SCOPE_ACCOUNT) == 7  # 6 failures + this one: the success took back only itself


def test_progressive_blocks_and_release():
    throttle = _throttle()
    account = throttle.account_key("ghost.user")
    for _ in range(5):
        last = _fail(throttle, account)
    assert last.block_after_failure() == (SCOPE_SOURCE, T0 + WINDOW)
    sixth = _fail(throttle, account, now=T0 + WINDOW)
    assert sixth.allowed and sixth.block_after_failure() == (SCOPE_SOURCE, T0 + WINDOW + 2 * WINDOW)
    throttle.release(sixth)  # the attempt never ran (busy gate): the doubled block is taken back
    assert _fail(throttle, account, now=T0 + WINDOW).allowed


def test_parallel_anonymous_attempts_cannot_exceed_the_budget():
    throttle = _throttle()
    account = throttle.account_key("approver.amy")
    barrier = threading.Barrier(12)
    allowed: list[bool] = []

    def attempt() -> None:
        barrier.wait(timeout=30)
        allowed.append(throttle.reserve(account, source="203.0.113.66", device=None, now=T0).allowed)

    threads = [threading.Thread(target=attempt) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert allowed.count(True) == 5


def test_memory_is_bounded_and_eviction_spares_blocks():
    throttle = _throttle(max_accounts=8, max_sources=4)
    victim = throttle.account_key("approver.amy")
    for _ in range(5):
        _fail(throttle, victim, source="203.0.113.66")
    for i in range(50):  # a flood of fresh usernames ...
        _fail(throttle, throttle.account_key(f"spray.{i}"))
    assert len(throttle) == 8
    assert not _fail(throttle, victim, source="203.0.113.66").allowed  # ... cannot flush the block
    for i in range(10):
        _fail(throttle, victim, source=f"192.0.2.{i}")
    assert not _fail(throttle, victim, source="203.0.113.66").allowed  # per-account tables keep blocks too


def test_forget_and_keys():
    throttle = _throttle()
    account = throttle.account_key("approver.amy")
    assert account == throttle.account_key("approver.amy") != throttle.account_key("approver.amz")
    assert len(account) == 32 and "approver" not in account
    for _ in range(5):
        _fail(throttle, account)
    assert throttle.forget(account) == 2  # the client counter and the account-wide counter
    assert throttle.blocked_until(account, T0) is None and _fail(throttle, account).allowed
