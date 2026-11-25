"""Failure budgets: anonymous login throttling and the in-session credential budget (ASVS 2.2.1; NIST SP 800-63B
rev. 4 s3.2.2). Review round 2, findings B1 and B3.

Two budgets that never touch each other
---------------------------------------
* :class:`LoginThrottle` - **anonymous** password attempts at ``POST /api/auth/login``. Kept in bounded process
  memory and keyed by an HMAC of the *submitted* username, so real and unknown usernames take exactly the same
  path, with the same lifetime: a restart forgets both (the round-1 design kept real accounts' counters in the
  database and unknown ones in memory, so a restart turned ``423`` into an account oracle). Its blocks refuse a
  login before any Argon2 work, identically for every username.
* :class:`AccountLockout` - the **in-session** budget on ``app_user.failed_login_count`` / ``locked_until``: the
  second factor after a correct password (``mfa/verify``, ``mfa/enrolment/confirm``), step-up re-authentication
  and the password change. Only a party that holds a session (and so already passed the password) can spend it;
  anonymous failures never do. In round 1 both shared that counter, so five anonymous guesses at a known username
  locked an approver out of step-up inside a live session and undid an administrator's unlock at once.

Progressive blocks (one :class:`BackoffPolicy` for every counter)
------------------------------------------------------------------
``max_failures`` consecutive failures are free; the failure that reaches the limit starts a block of ``base``
(``Settings.lockout_minutes``, 15) and every further failure - one attempt is allowed after each block - doubles
it up to ``cap`` (``Settings.login_backoff_cap_minutes``, 24 h): 15 min, 30 min, 1 h, ... 24 h, 24 h. A counter
nobody fails for ``cap`` after its last block (or attempt) is forgotten; a success resets it (the account-wide
counter excepted, below). While blocked, attempts are refused **without consulting the credential** and do not
count, so an attacker cannot lengthen a block by hammering it. Each attempt is reserved *before* the credential
is checked and the reservation that reaches the limit places the block provisionally, so N parallel guesses can
never exceed the budget; an attempt that never ran (``503`` from the Argon2 gate) is released, not counted.

Anonymous scopes (``Settings.login_max_failures`` = 5, ``login_account_max_failures`` = 20)
--------------------------------------------------------------------------------------------
* **trusted device** - a valid device cookie for the account (:mod:`paycheck.auth.devices`: this browser completed a
  full sign-in of this account before): counted per device only. Attackers elsewhere can neither block it nor
  consume its budget;
* **untrusted client** - everything else, counted twice: per *(account, client)* (the client's IPv4 address or IPv6
  /64, :func:`paycheck.auth.network.rate_limit_key`), so guesses from one network block only that network; and in
  one *account-wide* counter shared by all untrusted clients (higher limit), so distributed guessing from many
  networks stays bounded too. A success resets the (account, client) counter (NIST: disregard earlier failures
  from that address) but only takes back its own reservation from the account-wide one - a genuine sign-in does
  not hand an attacker a fresh allowance.

Guessing bound: an untrusted attacker gets about ``login_account_max_failures`` + 7 guesses in the first day and
one per ``cap`` (24 h) after that, per account, however many networks they use; a trusted device the same with
``login_max_failures``. The genuine user on a trusted device is never blocked by anyone else; on a new device they
can be, during a distributed attack (administrator unlock: ``POST /api/admin/users/{id}/unlock`` clears the
account's throttling state in this process).

Memory: at most ``max_accounts`` accounts (LRU), ``max_sources`` clients and ``max_devices`` devices per account;
eviction prefers entries that are not blocking (a flood of fresh usernames cannot flush a block).
Multi-instance deployments need a shared store (docs/handoff/auth-round2.md).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import psycopg

from paycheck.auth.ratelimit import RateLimitExceeded
from paycheck.db.repositories import users as users_repo
from paycheck.errors import AccountLocked

LOGIN_THROTTLE_PURPOSE = "login-throttle"  # key-ring purpose of the account-key HMAC (paycheck.crypto.keys)
SCOPE_SOURCE = "source"  # (account, client address or /64)
SCOPE_ACCOUNT = "account"  # account-wide, untrusted clients
SCOPE_DEVICE = "device"  # (account, trusted device)
_EVICTION_SCAN = 64


class LoginThrottled(AccountLocked, RateLimitExceeded):
    """``423 ACCOUNT_LOCKED`` with ``Retry-After``: sign-in from this client (or for this account from untrusted
    clients) is blocked for a while. Identical for real and unknown usernames."""

    public_message = "Sign-in is temporarily blocked after repeated failed attempts. Try again later."


@dataclass(frozen=True)
class BackoffPolicy:
    max_failures: int
    base: timedelta
    cap: timedelta

    def __post_init__(self) -> None:
        if self.max_failures < 1 or self.base <= timedelta(0) or self.cap < self.base:
            raise ValueError("invalid back-off policy")

    def block_for(self, failures: int) -> timedelta | None:
        """The block that follows the ``failures``-th consecutive failure (``None`` while still free)."""
        if failures < self.max_failures:
            return None
        doublings = min(failures - self.max_failures, 60)  # float arithmetic: no timedelta overflow
        return timedelta(seconds=min(self.cap.total_seconds(), self.base.total_seconds() * 2.0**doublings))


# ============================================================================================ in-session (DB)
@dataclass(frozen=True)
class AttemptReservation:
    allowed: bool  # False: blocked - refuse without checking credentials
    failures: int  # consecutive failures including this (reserved) attempt
    locked_until: datetime | None = None  # the block in force (refused) or placed provisionally (allowed)
    previous_locked_until: datetime | None = None  # for release()

    def block_minutes(self, now: datetime) -> int:
        if self.locked_until is None:
            return 0
        return max(1, math.ceil((self.locked_until - now).total_seconds() / 60))


class AccountLockout:
    """The in-session budget on ``app_user.failed_login_count`` / ``locked_until`` (progressive, see above).

    Callers reserve inside their own transaction; the row is locked (``FOR UPDATE``) until it ends, so concurrent
    reservations for one user serialise and the budget is exact (statements:
    :func:`paycheck.db.repositories.users.lock_failure_state` and friends)."""

    def __init__(self, *, max_failures: int, lockout: timedelta, cap: timedelta | None = None) -> None:
        if max_failures < 1 or lockout <= timedelta(0):
            raise ValueError("invalid lockout policy")
        self.policy = BackoffPolicy(max_failures=max_failures, base=lockout, cap=cap or lockout)
        self.max_failures = max_failures
        self.lockout = lockout

    def reserve(self, conn: psycopg.Connection[Any], user_id: int, *, now: datetime) -> AttemptReservation:
        state = users_repo.lock_failure_state(conn, user_id)
        if state is None:
            return AttemptReservation(False, 0)
        failures, locked = state.failures, state.locked_until
        if locked is not None and locked > now:
            return AttemptReservation(False, failures, locked)
        if locked is not None and locked + self.policy.cap <= now:
            failures = 0  # quiet for a whole cap after the last block: forgotten
        failures += 1
        block = self.policy.block_for(failures)
        placed = now + block if block is not None else None
        users_repo.store_failure_state(conn, user_id, failures=failures, locked_until=placed)
        return AttemptReservation(True, failures, placed, locked)

    @staticmethod
    def succeeded(conn: psycopg.Connection[Any], user_id: int) -> None:
        users_repo.reset_failures(conn, user_id)

    @staticmethod
    def failed(
        conn: psycopg.Connection[Any], user_id: int, reservation: AttemptReservation, *, now: datetime
    ) -> datetime | None:
        """Finalise a failed attempt: returns the block deadline if this failure leaves the account blocked (the
        block was placed provisionally by :meth:`reserve` and now stands)."""
        del conn, user_id, now  # nothing to write: the failure was counted when it was reserved
        return reservation.locked_until if reservation.allowed else None

    @staticmethod
    def release(conn: psycopg.Connection[Any], user_id: int, reservation: AttemptReservation) -> None:
        """Take back a reservation whose attempt never ran (e.g. ``503`` from the Argon2 gate)."""
        if reservation.allowed:
            users_repo.release_reserved_failure(conn, user_id, placed=reservation.locked_until,
                                                previous=reservation.previous_locked_until)


# ============================================================================================ anonymous (memory)
@dataclass
class _Counter:
    failures: int = 0
    blocked_until: datetime | None = None
    touched: datetime | None = None

    def blocking(self, now: datetime) -> bool:
        return self.blocked_until is not None and self.blocked_until > now

    def stale(self, now: datetime, cap: timedelta) -> bool:
        anchors = [moment for moment in (self.touched, self.blocked_until) if moment is not None]
        return bool(anchors) and max(anchors) + cap <= now


@dataclass
class _Account:
    untrusted: _Counter = field(default_factory=_Counter)
    sources: OrderedDict[str, _Counter] = field(default_factory=OrderedDict)
    devices: OrderedDict[str, _Counter] = field(default_factory=OrderedDict)

    def counters(self) -> list[_Counter]:
        return [self.untrusted, *self.sources.values(), *self.devices.values()]

    def blocking(self, now: datetime) -> bool:
        return any(counter.blocking(now) for counter in self.counters())


@dataclass(frozen=True)
class _Placed:
    scope: str
    key: str
    previous_blocked_until: datetime | None
    placed_blocked_until: datetime | None
    failures: int


@dataclass(frozen=True)
class LoginReservation:
    allowed: bool
    account_key: str
    trusted: bool  # a valid device cookie for this account was presented
    retry_after_seconds: int = 0  # refused: seconds until the earliest moment an attempt is possible again
    blocked_scope: str | None = None  # refused: the scope that blocks
    placed: tuple[_Placed, ...] = ()

    def failures(self, scope: str) -> int:
        return next((p.failures for p in self.placed if p.scope == scope), 0)

    def block_after_failure(self) -> tuple[str, datetime] | None:
        """``(scope, until)`` of the longest block a failure of this attempt leaves in place, if any."""
        blocks = [(p.placed_blocked_until, p.scope) for p in self.placed if p.placed_blocked_until is not None]
        if not blocks:
            return None
        until, scope = max(blocks)
        return scope, until


class LoginThrottle:
    """Anonymous login throttling in bounded memory (see the module docstring)."""

    def __init__(
        self,
        *,
        key: bytes,
        source: BackoffPolicy,
        account: BackoffPolicy,
        max_accounts: int = 50_000,
        max_sources: int = 256,
        max_devices: int = 64,
    ) -> None:
        if len(key) < 32:
            raise ValueError("the login throttle key must be at least 32 bytes")
        self._key = key
        self.source_policy = source
        self.account_policy = account
        self.max_accounts = max_accounts
        self.max_sources = max_sources
        self.max_devices = max_devices
        self._accounts: OrderedDict[str, _Account] = OrderedDict()
        self._lock = threading.Lock()

    def account_key(self, username: str) -> str:
        """Pseudonymous key of a *submitted* username (real or not): HMAC-SHA-256 under
        ``keyring.subkey("login-throttle")``."""
        digest = hmac.new(self._key, b"login-account-v1|" + username.encode("utf-8", "replace"), hashlib.sha256)
        return digest.hexdigest()[:32]

    # ------------------------------------------------------------------ reservation
    def reserve(self, account_key: str, *, source: str, device: str | None, now: datetime) -> LoginReservation:
        trusted = device is not None
        with self._lock:
            account = self._account(account_key, now)
            scopes = self._scopes(account, source=source, device=device, now=now)
            for _, _, policy, counter in scopes:
                if counter.stale(now, policy.cap):
                    counter.failures, counter.blocked_until, counter.touched = 0, None, None
            blocking = [(counter.blocked_until, scope) for scope, _, _, counter in scopes
                        if counter.blocked_until is not None and counter.blocked_until > now]
            if blocking:
                until, scope = max(blocking)
                seconds = max(1, math.ceil((until - now).total_seconds()))
                return LoginReservation(False, account_key, trusted, seconds, scope)
            placed = []
            for scope, key, policy, counter in scopes:
                previous = counter.blocked_until
                counter.failures += 1
                block = policy.block_for(counter.failures)
                counter.blocked_until = now + block if block is not None else None
                counter.touched = now
                placed.append(_Placed(scope, key, previous, counter.blocked_until, counter.failures))
            return LoginReservation(True, account_key, trusted, placed=tuple(placed))

    def succeeded(self, reservation: LoginReservation) -> None:
        """The attempt was right: clear its client / device counter; take back only its own reservation from the
        account-wide counter."""
        if not reservation.allowed:
            return
        with self._lock:
            account = self._accounts.get(reservation.account_key)
            if account is None:
                return
            for placed in reservation.placed:
                if placed.scope == SCOPE_SOURCE:
                    account.sources.pop(placed.key, None)
                elif placed.scope == SCOPE_DEVICE:
                    account.devices.pop(placed.key, None)
                else:
                    self._undo(account.untrusted, placed)

    def release(self, reservation: LoginReservation) -> None:
        """Take back a reservation whose attempt never ran (``503`` from the Argon2 gate)."""
        if not reservation.allowed:
            return
        with self._lock:
            account = self._accounts.get(reservation.account_key)
            if account is None:
                return
            for placed in reservation.placed:
                counter = self._existing(account, placed)
                if counter is not None:
                    self._undo(counter, placed)

    # ------------------------------------------------------------------ administration / views
    def blocked_until(self, account_key: str, now: datetime) -> datetime | None:
        """The latest block in force for the account in any scope (shown to administrators)."""
        with self._lock:
            account = self._accounts.get(account_key)
            if account is None:
                return None
            active = [c.blocked_until for c in account.counters() if c.blocked_until is not None and c.blocked_until > now]
            return max(active) if active else None

    def forget(self, account_key: str) -> int:
        """Drop every counter of the account (administrator unlock); returns how many counters were dropped."""
        with self._lock:
            account = self._accounts.pop(account_key, None)
            return 0 if account is None else len(account.counters())

    def __len__(self) -> int:
        with self._lock:
            return len(self._accounts)

    # ------------------------------------------------------------------ internals (lock held)
    def _account(self, account_key: str, now: datetime) -> _Account:
        account = self._accounts.get(account_key)
        if account is None:
            account = _Account()
            self._evict(self._accounts, self.max_accounts - 1, lambda a: a.blocking(now))
            self._accounts[account_key] = account
        else:
            self._accounts.move_to_end(account_key)
        return account

    def _scopes(
        self, account: _Account, *, source: str, device: str | None, now: datetime
    ) -> list[tuple[str, str, BackoffPolicy, _Counter]]:
        if device is not None:
            return [(SCOPE_DEVICE, device, self.source_policy, self._child(account.devices, device, self.max_devices, now))]
        return [
            (SCOPE_SOURCE, source, self.source_policy, self._child(account.sources, source, self.max_sources, now)),
            (SCOPE_ACCOUNT, "", self.account_policy, account.untrusted),
        ]

    def _child(self, table: OrderedDict[str, _Counter], key: str, limit: int, now: datetime) -> _Counter:
        counter = table.get(key)
        if counter is None:
            counter = _Counter()
            self._evict(table, limit - 1, lambda c: c.blocking(now))
            table[key] = counter
        else:
            table.move_to_end(key)
        return counter

    @staticmethod
    def _evict(table: OrderedDict[str, Any], keep: int, is_blocking: Any) -> None:
        """Shrink ``table`` to ``keep`` entries, least recently used first, sparing blocking entries if possible."""
        while len(table) > max(keep, 0):
            victim = None
            for index, (key, value) in enumerate(table.items()):
                if index >= _EVICTION_SCAN:
                    break
                if not is_blocking(value):
                    victim = key
                    break
            table.pop(victim if victim is not None else next(iter(table)))

    @staticmethod
    def _existing(account: _Account, placed: _Placed) -> _Counter | None:
        if placed.scope == SCOPE_SOURCE:
            return account.sources.get(placed.key)
        if placed.scope == SCOPE_DEVICE:
            return account.devices.get(placed.key)
        return account.untrusted

    @staticmethod
    def _undo(counter: _Counter, placed: _Placed) -> None:
        counter.failures = max(0, counter.failures - 1)
        if counter.blocked_until == placed.placed_blocked_until:
            counter.blocked_until = placed.previous_blocked_until
