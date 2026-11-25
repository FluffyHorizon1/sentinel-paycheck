"""API test helpers - shared by every ``tests/api/test_*.py`` module (security core *and* workflow tests).

Everything runs against the real application (:func:`paycheck.api.app.create_app`) and a real, per-test
PostgreSQL database (root ``tests/conftest.py``), with the fast Argon2 parameters of ``settings_for_tests``.

Fixtures
--------
``clock``        :class:`~paycheck.auth.clock.ManualClock` shared by the app and the helpers. Advance it to test
                 expiry (``clock.advance(minutes=16)``). TOTP codes are computed from it, never from wall time.
``app``          the FastAPI application wired to ``db`` and ``clock``.
``make_app``     ``make_app(**settings_overrides)`` -> a second application with modified settings (same DB).
                 Both apps use ``API_TEST_SETTINGS`` (a very high login rate limit) unless overridden.
``core``         ``app.state.security`` (:class:`~paycheck.auth.core.SecurityCore`): database, audit, signing,
                 step_up, users, ... for arranging state directly.
``client``       an anonymous :class:`TestClient` (``https://testserver``, allowed ``Origin`` header preset).
``make_client``  factory for more anonymous clients (each has its own cookie jar).
``client_for``   ``client_for(other_app, peer=("10.0.0.5", 443))`` -> anonymous client for an app from
                 ``make_app`` (``peer`` optional: the TCP peer address, e.g. to play a trusted proxy).
``users``        :class:`UserFactory` - ``users.create("clerk.zoe", Role.FINANCE_CLERK)`` -> :class:`ApiUser`
                 (TOTP enrolled, approval signing key created, no forced password change - all by default;
                 ``must_change_password=True`` reproduces an administrator-created account).
``login``        ``login(user)`` -> a client logged in to stage ``mfa_verified`` with ``X-CSRF-Token`` set.
``clerk`` / ``clerk2`` / ``approver`` / ``approver2`` / ``auditor`` / ``admin`` / ``admin2``
                 ready-made :class:`ApiUser` objects, one role each.

Typical workflow test::

    def test_clerk_uploads(login, clerk, approver, clock):
        clerk_client = login(clerk)
        resp = clerk_client.post("/api/invoices", files={"document": ("inv.pdf", pdf_bytes, "application/pdf")})
        ...
        approver_client = login(approver)
        resp = approver_client.post(f"/api/invoices/{iid}/approvals",
                                    json={"stage": 2, "decision": "APPROVE", "password": approver.password,
                                          "totp_code": approver.next_totp(clock), "state_version": 3})

``ApiUser.next_totp(clock)`` always returns a code for a time-step the user has not used yet (advancing the
shared clock by 30 s when necessary), so step-up and login codes never trip replay protection by accident.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from paycheck.api.app import create_app
from paycheck.auth.clock import ManualClock
from paycheck.auth.core import SecurityCore
from paycheck.auth.totp import TOTP_PERIOD_SECONDS, code_for_step, new_secret, time_step
from paycheck.config import Settings
from paycheck.contracts import Role
from paycheck.crypto.aead import FieldContext, encrypt_field
from paycheck.db.repositories import mfa as mfa_repo

# The per-client login limiter runs on real monotonic time and every test client shares the peer address
# "testclient", so tests that log several users in would otherwise be throttled. Rate-limit tests opt back in
# with ``make_app(login_rate_per_minute=...)``.
API_TEST_SETTINGS: dict[str, Any] = {"login_rate_per_minute": 10_000}
BASE_URL = "https://testserver"
ORIGIN = "https://testserver"
STRONG_PASSWORD = "Tangerine-Oyster-Violin-42"  # gitleaks:allow - fictional test password


@dataclass
class ApiUser:
    """A user created for a test, with everything needed to authenticate as them."""

    username: str
    password: str
    display_name: str
    user_id: int
    public_id: str
    roles: frozenset[Role]
    totp_secret: str | None
    last_step: int = 1

    def next_totp(self, clock: ManualClock) -> str:
        """A TOTP code for an unused time-step (advances ``clock`` to the next step if needed)."""
        if self.totp_secret is None:
            raise RuntimeError(f"{self.username} has no TOTP authenticator")
        step = time_step(clock.now())
        if step <= self.last_step:
            clock.advance(seconds=(self.last_step + 1 - step) * TOTP_PERIOD_SECONDS)
            step = time_step(clock.now())
        self.last_step = step
        return code_for_step(self.totp_secret, step)

    def totp_for_current_step(self, clock: ManualClock) -> str:
        """The code for the clock's current step, *without* bookkeeping (for replay tests)."""
        if self.totp_secret is None:
            raise RuntimeError(f"{self.username} has no TOTP authenticator")
        return code_for_step(self.totp_secret, time_step(clock.now()))


class UserFactory:
    """Create users directly through the security core (no admin session needed)."""

    def __init__(self, core: SecurityCore) -> None:
        self.core = core

    def create(
        self,
        username: str,
        *roles: Role,
        password: str = STRONG_PASSWORD,
        display_name: str | None = None,
        enrol_mfa: bool = True,
        signing_key: bool = True,
        must_change_password: bool = False,
    ) -> ApiUser:
        """Fixture users are established accounts (no forced password change) unless ``must_change_password``."""
        display = display_name or username.replace(".", " ").title()
        secret = new_secret() if enrol_mfa else None
        with self.core.database.transaction() as conn:
            record = self.core.users.create_user(
                conn, actor_user_id=None, username=username, display_name=display, password=password,
                roles=roles, via="test", must_change_password=must_change_password,
            )
            if secret is not None:
                ciphertext = encrypt_field(self.core.keyring, secret, FieldContext("mfa_totp", "secret_ct", record.public_id))
                mfa_repo.insert_unconfirmed(conn, record.user_id, ciphertext, now=self.core.clock.now())
                mfa_repo.confirm_with_step(conn, record.user_id, 1, now=self.core.clock.now())
            if signing_key:
                wrapped = self.core.signing.prepare_new_key(user_public_id=record.public_id, password=password)
                self.core.signing.store_new_key(conn, record.user_id, wrapped)
        return ApiUser(username=username, password=password, display_name=display, user_id=record.user_id,
                       public_id=record.public_id, roles=frozenset(roles), totp_secret=secret)


def new_client(app: FastAPI, *, peer: tuple[str, int] | None = None, **headers: str) -> TestClient:
    """Anonymous client: HTTPS base URL (so ``Secure`` cookies are kept) and the allowed ``Origin``.

    ``peer`` sets the TCP peer address the application sees (default ``("testclient", 50000)``), e.g.
    ``peer=("10.0.0.5", 443)`` to play a reverse proxy listed in ``Settings.trusted_proxies``.
    """
    extra: dict[str, Any] = {"client": peer} if peer is not None else {}
    client = TestClient(app, base_url=BASE_URL, raise_server_exceptions=False, **extra)
    client.headers.update({"Origin": ORIGIN, **headers})
    return client


def login_client(app: FastAPI, user: ApiUser, clock: ManualClock, client: TestClient | None = None) -> TestClient:
    """Password + TOTP login; returns the client with its session cookie and ``X-CSRF-Token`` header set."""
    client = client or new_client(app)
    response = client.post("/api/auth/login", json={"username": user.username, "password": user.password})
    assert response.status_code == 200, response.text
    info = response.json()
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    if info["stage"] == "password_verified":
        response = client.post("/api/auth/mfa/verify", json={"code": user.next_totp(clock)})
        assert response.status_code == 200, response.text
        info = response.json()
        client.headers["X-CSRF-Token"] = info["csrf_token"]
    assert info["stage"] == "mfa_verified", info  # users with must_change_password need the forced change first
    return client


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
def app(settings: Settings, db: Any, clock: ManualClock) -> FastAPI:
    return create_app(settings.model_copy(update=API_TEST_SETTINGS), database=db, clock=clock)


@pytest.fixture
def make_app(settings: Settings, db: Any, clock: ManualClock) -> Callable[..., FastAPI]:
    def factory(**overrides: Any) -> FastAPI:
        return create_app(settings.model_copy(update={**API_TEST_SETTINGS, **overrides}), database=db, clock=clock)

    return factory


@pytest.fixture
def core(app: FastAPI) -> SecurityCore:
    security: SecurityCore = app.state.security
    return security


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with new_client(app) as test_client:
        yield test_client


@pytest.fixture
def make_client(app: FastAPI) -> Callable[..., TestClient]:
    def factory(**headers: str) -> TestClient:
        return new_client(app, **headers)

    return factory


@pytest.fixture
def client_for() -> Callable[..., TestClient]:
    """``client_for(other_app, peer=None, **headers)`` - an anonymous client for an app built with ``make_app``."""
    return new_client


@pytest.fixture
def users(core: SecurityCore) -> UserFactory:
    return UserFactory(core)


@pytest.fixture
def login(app: FastAPI, clock: ManualClock) -> Callable[..., TestClient]:
    def do_login(user: ApiUser, client: TestClient | None = None) -> TestClient:
        return login_client(app, user, clock, client)

    return do_login


@pytest.fixture
def clerk(users: UserFactory) -> ApiUser:
    return users.create("clerk.amy", Role.FINANCE_CLERK, display_name="Amy Clerk")


@pytest.fixture
def clerk2(users: UserFactory) -> ApiUser:
    return users.create("clerk.carl", Role.FINANCE_CLERK, display_name="Carl Clerk")


@pytest.fixture
def approver(users: UserFactory) -> ApiUser:
    return users.create("approver.ben", Role.FINANCE_APPROVER, display_name="Ben Approver")


@pytest.fixture
def approver2(users: UserFactory) -> ApiUser:
    return users.create("approver.bea", Role.FINANCE_APPROVER, display_name="Bea Approver")


@pytest.fixture
def auditor(users: UserFactory) -> ApiUser:
    return users.create("auditor.cara", Role.SECURITY_AUDITOR, display_name="Cara Auditor")


@pytest.fixture
def admin(users: UserFactory) -> ApiUser:
    return users.create("admin.dev", Role.SYSTEM_ADMIN, display_name="Dev Admin")


@pytest.fixture
def admin2(users: UserFactory) -> ApiUser:
    return users.create("admin.eve", Role.SYSTEM_ADMIN, display_name="Eve Admin")
