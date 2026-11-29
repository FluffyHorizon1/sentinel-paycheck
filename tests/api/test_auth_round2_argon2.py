"""Review round 2, B3 at the HTTP level: when the process-wide Argon2 budget is exhausted, credential checks fail
fast with 503 SERVICE_BUSY + Retry-After - and a refused attempt never costs the user anything from a failure budget.

Review round 3, B3-1 (port of /tmp/review_b/r3 test_gate_dos.py, asserting the attack fails): a flood of anonymous
logins can no longer starve step-up - it has a lane of its own, capped and refused cheaply - and a sign-off holds
one Argon2 admission from step-up to signature, so a consumed TOTP step is never followed by a 503."""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from paycheck.auth.argon2gate import LANE_ANONYMOUS, LANE_SESSION, Argon2Busy
from paycheck.auth.signing import APPROVAL_DOMAIN
from paycheck.config import Argon2Params
from paycheck.contracts import Role
from paycheck.errors import InvalidCredentials
from paycheck.interfaces import Principal
from tests.api.conftest import UserFactory, login_client, new_client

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


# ------------------------------------------------------------------------------------ round 3, B3-1 (PoC port)
REAL_WORK = Argon2Params(time_cost=2, memory_cost_kib=16 * 1024, parallelism=2)  # 16 MiB: real, overlapping work


def _principal(user) -> Principal:
    return Principal(user_id=user.user_id, public_id=user.public_id, username=user.username,
                     display_name=user.display_name, roles=frozenset(user.roles), session_id=1)


def _audit_count(core, action: str) -> int:
    with core.database.connection() as conn:
        return conn.execute("SELECT count(*) AS n FROM audit_event WHERE action = %s", (action,)).fetchone()["n"]


def test_an_anonymous_login_flood_cannot_starve_step_up(make_app, clock):
    """PoC test_B3_gate_starvation: 22 threads of logins with throw-away usernames kept every Argon2 slot and
    every waiting place, and an approver's step-up answered 503 six times out of six. Same flood, same budget
    shape (four computations, 16 waiting places, 2 s): every step-up now succeeds, the flood is refused."""
    app = make_app(password_hash=REAL_WORK, signing_key_kdf=REAL_WORK, argon2_memory_budget_mib=64,
                   argon2_max_waiting=16, argon2_wait_seconds=2.0)
    core = app.state.security
    gate = core.argon2_gate
    victim = UserFactory(core).create("approver.victim", Role.FINANCE_APPROVER)
    refused_before = dict(gate.refused_by_lane)  # the gate is process-wide: compare, do not assume zero
    gate.peak_kib = gate.peak_anonymous_kib = 0
    stop = threading.Event()
    outcomes: dict[str, int] = {"401": 0, "503": 0, "other": 0}
    tally = threading.Lock()

    def flood(index: int) -> None:
        while not stop.is_set():
            try:
                core.authenticator.login(username=f"x{secrets.token_hex(6)}", password="guess-" + secrets.token_hex(4),
                                         user_agent=None, presented_token=None, client_address=f"198.51.100.{index}")
                outcome = "other"
            except InvalidCredentials:
                outcome = "401"
            except Argon2Busy:
                outcome = "503"
            except Exception:  # anything else would be a bug of its own
                outcome = "other"
            with tally:
                outcomes[outcome] += 1

    threads = [threading.Thread(target=flood, args=(i,), daemon=True) for i in range(22)]
    for thread in threads:
        thread.start()
    try:
        deadline = time.monotonic() + 30
        while gate.refused_by_lane[LANE_ANONYMOUS] - refused_before[LANE_ANONYMOUS] < 50:  # the lane is saturated
            assert time.monotonic() < deadline
            time.sleep(0.01)
        step_ups = []
        for _ in range(6):
            started = time.monotonic()
            with core.database.connection() as conn:
                core.step_up(conn, _principal(victim), password=victim.password, totp_code=victim.next_totp(clock))
            step_ups.append(time.monotonic() - started)
        while outcomes["401"] == 0:  # the flood itself is being served too (within its share)
            assert time.monotonic() < deadline
            time.sleep(0.01)
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=30)
    assert len(step_ups) == 6  # none raised Argon2Busy (or anything else)
    assert outcomes["503"] > 0 and outcomes["401"] > 0 and outcomes["other"] == 0
    assert gate.refused_by_lane[LANE_SESSION] == refused_before[LANE_SESSION]  # no session-bound work was refused
    assert gate.peak_anonymous_kib == gate.anonymous_budget_kib == 32 * 1024  # its whole share, never more
    assert gate.peak_kib <= gate.budget_kib and gate.in_use_kib == 0
    assert _audit_count(core, "auth.stepup.succeeded") == 6


def test_a_saturated_anonymous_lane_refuses_logins_before_any_work_but_not_trusted_devices(make_app, users, clock):
    app = make_app(argon2_anonymous_max_waiting=1, argon2_wait_seconds=20.0)
    core = app.state.security
    gate = core.argon2_gate
    known = users.create("known.device", Role.FINANCE_CLERK)
    trusted = login_client(app, known, clock)  # this browser now holds a device cookie for the account
    assert core.settings.device_cookie_name in trusted.cookies
    inside, release = threading.Event(), threading.Event()

    def occupy() -> None:
        with gate.admit(gate.anonymous_budget_kib, lane=LANE_ANONYMOUS):
            inside.set()
            release.wait(timeout=30)

    def wait_in_line() -> None:
        with gate.admit(1, lane=LANE_ANONYMOUS):
            pass

    holder, waiter = threading.Thread(target=occupy), threading.Thread(target=wait_in_line)
    holder.start()
    assert inside.wait(timeout=10)
    waiter.start()
    try:
        deadline = time.monotonic() + 10
        while gate.waiting_in(LANE_ANONYMOUS) < 1:
            assert time.monotonic() < deadline
            time.sleep(0.005)
        failed_before, tracked_before = _audit_count(core, "auth.login.failed"), len(core.login_throttle)
        stranger = new_client(app)
        started = time.monotonic()
        refused = [stranger.post("/api/auth/login", json={"username": name, "password": WRONG})
                   for name in (known.username, "nobody.at.all")]
        assert time.monotonic() - started < 5  # at once: nobody waited for the lane
        for response in refused:  # identical for real and unknown accounts
            assert response.status_code == 503 and response.json()["error"]["code"] == "SERVICE_BUSY"
            assert int(response.headers["retry-after"]) >= 1
        # ... and nothing was done for them: no counter, no audit event.
        assert len(core.login_throttle) == tracked_before
        assert _audit_count(core, "auth.login.failed") == failed_before
        # The browser the account has used before is admitted with the session-bound work.
        again = trusted.post("/api/auth/login", json={"username": known.username, "password": known.password})
        assert again.status_code == 200 and again.json()["stage"] == "password_verified"
        with core.database.connection() as conn:  # and so is step-up
            core.step_up(conn, _principal(known), password=known.password, totp_code=known.next_totp(clock))
    finally:
        release.set()
        holder.join(timeout=10)
        waiter.join(timeout=10)


def test_step_up_keeps_its_reservation_for_the_signature_that_follows(make_app, users, clock):
    """After a successful step-up the TOTP step is spent. The signature that follows must not need the gate again:
    here everything else is taken (and nothing may queue) between the two - inside a request the signature runs in
    the reservation step-up kept; without that reservation the same sequence is refused."""
    app = make_app(argon2_max_waiting=0)
    core = app.state.security
    gate = core.argon2_gate
    user = users.create("signing.approver", Role.FINANCE_APPROVER)
    statement = b'{"statement":"round-3 regression"}'

    @contextmanager
    def rest_of_the_budget_taken() -> Iterator[None]:
        inside, release = threading.Event(), threading.Event()

        def hog() -> None:
            with gate.admit(gate.budget_kib - gate.in_use_kib):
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

    def sign(conn):
        return core.signing.sign_statement(conn, user_id=user.user_id, user_public_id=user.public_id,
                                           password=user.password, domain=APPROVAL_DOMAIN, statement=statement)

    with gate.request_scope() as scope, core.database.connection() as conn:
        core.step_up(conn, _principal(user), password=user.password, totp_code=user.next_totp(clock))
        kept = gate.in_use_kib
        assert kept >= core.signing.unwrap_cost_kib(conn, user.user_id) > 0
        with rest_of_the_budget_taken():
            assert gate.in_use_kib == gate.budget_kib
            for _ in range(2):  # an approval may sign twice (approval + mandate activation)
                assert len(sign(conn).signature) == 64  # Ed25519; self-verified by the service
        scope.release()
        assert gate.in_use_kib == 0
    # Control: outside a request nothing is kept, and the same squeeze refuses the signature.
    with core.database.connection() as conn:
        core.step_up(conn, _principal(user), password=user.password, totp_code=user.next_totp(clock))
        assert gate.in_use_kib == 0
        with rest_of_the_budget_taken(), pytest.raises(Argon2Busy):
            sign(conn)


def test_a_failed_step_up_keeps_nothing(app, users, clock):
    core = app.state.security
    gate = core.argon2_gate
    user = users.create("failing.approver", Role.FINANCE_APPROVER)
    with gate.request_scope(), core.database.connection() as conn:
        with pytest.raises(InvalidCredentials):
            core.step_up(conn, _principal(user), password=WRONG, totp_code=user.next_totp(clock))
        assert gate.in_use_kib == 0
        with pytest.raises(InvalidCredentials):
            core.step_up(conn, _principal(user), password=user.password, totp_code="000000")
        assert gate.in_use_kib == 0


def test_a_sign_off_over_http_asks_the_gate_exactly_once_and_returns_everything(make_app, users, clock, monkeypatch):
    """The whole path: POST .../mandates/{id}/activate is step-up + signature. One acquisition - sized for the
    signing-key unwrap, which here costs more than the password check - and nothing left behind."""
    from paycheck.policy.context import WorkflowContext
    from tests.workflow.workflow_kit import SHARED_ANALYSER

    heavier_kdf = Argon2Params(time_cost=1, memory_cost_kib=64, parallelism=1)
    app = make_app(signing_key_kdf=heavier_kdf)
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)
    core = app.state.security
    gate = core.argon2_gate
    clerk = users.create("clerk.signoff", Role.FINANCE_CLERK)
    proposer = users.create("approver.proposes", Role.FINANCE_APPROVER)
    activator = users.create("approver.activates", Role.FINANCE_APPROVER)
    clerk_client, proposer_client, activator_client = (login_client(app, u, clock) for u in (clerk, proposer, activator))
    supplier = clerk_client.post("/api/suppliers", json={
        "legal_name": "Kittiwake Catering Ltd", "trading_name": "Kittiwake", "companies_house_number": "12345678",
        "vat_number": "GB 123 4567 82", "domains": ["kittiwake-catering.co.uk"], "callback_label": "Accounts",
        "callback_phone": "0113 496 0123", "callback_source": "SIGNED_CONTRACT",
        "callback_source_note": "Signed supply contract, page 4"})
    assert supplier.status_code == 201, supplier.text
    proposed = proposer_client.post(f"/api/suppliers/{supplier.json()['id']}/mandates", json={
        "sort_code": "20-98-76", "account_number": "55667788", "account_name": "KITTIWAKE CATERING LTD",
        "evidence": "Confirmed on letterhead and by phone to the number on file"})
    assert proposed.status_code == 200, proposed.text
    entry = proposed.json()["mandate_history"][0]
    with core.database.connection() as conn:  # the login above re-wrapped the key with this app's KDF parameters
        assert core.signing.unwrap_cost_kib(conn, activator.user_id) == 64 > core.passwords.cost_kib

    acquired: list[tuple[str, int]] = []
    original = gate._acquire

    def spy(lane: str, extra: int) -> None:
        acquired.append((lane, extra))
        original(lane, extra)

    monkeypatch.setattr(gate, "_acquire", spy)
    activated = activator_client.post(
        f"/api/suppliers/{supplier.json()['id']}/mandates/{entry['id']}/activate",
        json={"password": activator.password, "totp_code": activator.next_totp(clock)})
    assert activated.status_code == 200, activated.text
    assert activated.json()["mandate_history"][0]["status"] == "ACTIVE"
    assert acquired == [(LANE_SESSION, 64)]  # step-up asked once, for the signature too; the signature never asked
    assert gate.in_use_kib == 0  # returned when the response started
