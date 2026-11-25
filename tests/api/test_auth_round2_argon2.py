"""Review round 2, B3 at the HTTP level: when the process-wide Argon2 budget is exhausted, credential checks fail
fast with 503 SERVICE_BUSY + Retry-After - and a refused attempt never costs the user anything from a failure budget."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from paycheck.auth.argon2gate import Argon2Busy
from paycheck.contracts import Role
from paycheck.interfaces import Principal
from tests.api.conftest import new_client

pytestmark = [pytest.mark.db, pytest.mark.security]

WRONG = "Wrong-Password-Guess-1"  # gitleaks:allow - fictional test password


@contextmanager
def exhausted(gate) -> Iterator[None]:
    """Another thread holds the whole budget (as 4 concurrent production-cost logins would)."""
    inside, release = threading.Event(), threading.Event()

    def hog() -> None:
        with gate.admit(gate.budget_kib):
            inside.set()
            release.wait(timeout=30)

    thread = threading.Thread(target=hog)
    thread.start()
    assert inside.wait(timeout=10)
    try:
        yield
    finally:
        release.set()
        thread.join(timeout=10)


def test_login_fails_fast_when_the_budget_is_exhausted_and_costs_no_attempt(make_app, users, settings):
    app = make_app(argon2_max_waiting=0)
    gate = app.state.security.argon2_gate
    user = users.create("busy.clerk", Role.FINANCE_CLERK)
    client = new_client(app)
    for _ in range(settings.login_max_failures - 1):
        assert client.post("/api/auth/login", json={"username": user.username, "password": WRONG}).status_code == 401
    with exhausted(gate):
        busy = client.post("/api/auth/login", json={"username": user.username, "password": WRONG})
        unknown = client.post("/api/auth/login", json={"username": "nobody.at.all", "password": WRONG})
    assert busy.status_code == unknown.status_code == 503
    assert busy.json()["error"]["code"] == "SERVICE_BUSY" and int(busy.headers["retry-after"]) >= 1
    assert busy.headers["x-content-type-options"] == "nosniff"
    # The refused attempts never ran: this is still the 5th failure (block), not a 6th.
    last = client.post("/api/auth/login", json={"username": user.username, "password": WRONG})
    assert last.status_code == 423
    elsewhere = new_client(app, peer=("198.51.100.9", 50000))  # the block is this client's, not the account's
    assert elsewhere.post("/api/auth/login", json={"username": user.username, "password": user.password}).status_code == 200


def test_step_up_fails_fast_without_spending_the_in_session_budget(make_app, users, clock):
    app = make_app(argon2_max_waiting=0)
    core = app.state.security
    user = users.create("busy.approver", Role.FINANCE_APPROVER)
    principal = Principal(user_id=user.user_id, public_id=user.public_id, username=user.username,
                          display_name=user.display_name, roles=frozenset(user.roles), session_id=1)
    with exhausted(core.argon2_gate), core.database.connection() as conn, pytest.raises(Argon2Busy):
        core.step_up(conn, principal, password=user.password, totp_code=user.next_totp(clock))
    with core.database.connection() as conn:
        failures = conn.execute("SELECT failed_login_count FROM app_user WHERE user_id = %s",
                                (user.user_id,)).fetchone()["failed_login_count"]
        assert failures == 0
        core.step_up(conn, principal, password=user.password, totp_code=user.next_totp(clock))  # works once free


def test_password_change_fails_fast_without_spending_the_in_session_budget(make_app, users, clock):
    from tests.api.conftest import login_client

    app = make_app(argon2_max_waiting=0)
    core = app.state.security
    user = users.create("busy.changer", Role.FINANCE_CLERK)
    client = login_client(app, user, clock)
    with exhausted(core.argon2_gate):
        busy = client.post("/api/auth/password", json={"current_password": user.password,
                                                       "new_password": "Saffron-Glacier-Harp-31"})
    assert busy.status_code == 503 and busy.json()["error"]["code"] == "SERVICE_BUSY"
    with core.database.connection() as conn:
        assert conn.execute("SELECT failed_login_count FROM app_user WHERE user_id = %s",
                            (user.user_id,)).fetchone()["failed_login_count"] == 0
    assert client.get("/api/auth/session").json()["stage"] == "mfa_verified"
