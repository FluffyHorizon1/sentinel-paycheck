"""Per-account failure budget: exact under concurrency, uniform for unknown accounts."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.auth.lockout import AccountLockout, PhantomLockout

T0 = datetime(2026, 11, 25, 9, 0, tzinfo=UTC)
WINDOW = timedelta(minutes=15)


@pytest.fixture
def user_id(owner_conn) -> int:
    owner_conn.execute("INSERT INTO app_user (username, display_name, password_hash) VALUES ('lock.user', 'L', '$argon2id$x')")
    return owner_conn.execute("SELECT user_id FROM app_user WHERE username = 'lock.user'").fetchone()["user_id"]


@pytest.mark.db
def test_budget_lock_and_expiry(db, user_id):
    policy = AccountLockout(max_failures=3, lockout=WINDOW)
    with db.transaction() as conn:
        for expected in (1, 2):
            reservation = policy.reserve(conn, user_id, now=T0)
            assert reservation.allowed and reservation.failures == expected
            assert policy.failed(conn, user_id, reservation, now=T0) is None
        third = policy.reserve(conn, user_id, now=T0)
        assert policy.failed(conn, user_id, third, now=T0) == T0 + WINDOW
        locked = policy.reserve(conn, user_id, now=T0 + timedelta(minutes=14))
        assert not locked.allowed and locked.locked_until == T0 + WINDOW
        after = policy.reserve(conn, user_id, now=T0 + WINDOW)  # lock expired: counter restarts
        assert after.allowed and after.failures == 1
        policy.succeeded(conn, user_id)
        assert policy.reserve(conn, user_id, now=T0 + WINDOW).failures == 1


@pytest.mark.db
def test_parallel_attempts_cannot_exceed_the_budget(database, db, user_id):
    policy = AccountLockout(max_failures=5, lockout=WINDOW)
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


def test_phantom_lockout_mirrors_the_real_policy():
    phantom = PhantomLockout(max_failures=3, lockout=WINDOW, max_entries=2)
    for expected in (1, 2):
        reservation = phantom.reserve("ghost", now=T0)
        assert reservation.allowed and reservation.failures == expected
        assert phantom.failed("ghost", reservation, now=T0) is None
    third = phantom.reserve("ghost", now=T0)
    assert phantom.failed("ghost", third, now=T0) == T0 + WINDOW
    assert not phantom.reserve("ghost", now=T0 + timedelta(minutes=1)).allowed
    assert phantom.reserve("ghost", now=T0 + WINDOW).allowed  # expired
    phantom.reserve("other-1", now=T0)
    phantom.reserve("other-2", now=T0)
    assert len(phantom) == 2  # bounded
