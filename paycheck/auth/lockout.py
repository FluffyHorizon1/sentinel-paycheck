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

Recovery codes are outside the account-wide counter (review round 3, B3-3)
--------------------------------------------------------------------------
An attempt whose credential has the *form of a recovery code* (:func:`paycheck.auth.recovery.canonical_code`) is
neither refused by nor counted in the account-wide counter - only per client. Otherwise anyone who knows a
username could keep that counter blocked for the code's whole life (20 wrong guesses from four networks, then one
per block), and the user an administrator has just reset - who has no trusted device left - could never redeem
the code. Nothing is given away: a code has 100 bits of entropy (per-client limits are far more than enough), and
the password policy refuses new passwords of that form, so no other credential can be guessed through this path.
The decision depends on the *submitted* text alone - never on the account - so it is the same for real, unknown
and reset accounts (no oracle).

Memory (review round 3)
-----------------------
Hard ceilings, none of which an anonymous client can raise: ``max_accounts`` account entries (50,000; least
recently used first, sparing blocking entries), ``max_sources`` clients (32) and ``max_devices`` devices (16) per
account, and ``max_source_counters`` client counters over all accounts (65,536) - beyond that a new client gets no
counter of its own and is counted in the account-wide counter alone (code-shaped attempts: not at all). A
**refused attempt allocates nothing** - blocks are looked up before any entry is created - and an attempt that
never ran gives its entries back. With every ceiling reached the throttle holds about 31 MiB (measured in
tests/security/test_lockout_policy.py; about 45 MiB if every counter also carries a block) - a few per cent of the
container, where the earlier ceilings allowed about 2.8 GiB. Entries nobody has touched for a whole ``cap`` are
swept, a few at a time, whenever room is needed. Multi-instance deployments need a shared store
(docs/handoff/auth-round2.md).

Refusals in the audit trail (review round 3)
--------------------------------------------
A refused attempt costs no Argon2 work, so writing an audit event for each would hand anonymous clients a cheap
write amplifier on the hash-chained log. Refusals are counted per account and :meth:`LoginThrottle.reserve` asks
for an event (``LoginReservation.report_refused`` > 0) at most once per account per ``report_interval`` (60 s) -
the first refusal at once, later ones summed into the next event - and at most ``max_reports`` (30) times per
interval over all accounts. Refusals not yet reported are added to the event of the next attempt that does run
(``refused_before``), so the totals stay honest.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import threading
from collections import OrderedDict
from dataclasses import dataclass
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
_SWEEP_ACCOUNTS = 16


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
@dataclass(slots=True)
class _Counter:
    failures: int = 0
    blocked_until: datetime | None = None
    touched: datetime | None = None

    def blocking(self, now: datetime) -> bool:
        return self.blocked_until is not None and self.blocked_until > now

    def stale(self, now: datetime, cap: timedelta) -> bool:
        anchors = [moment for moment in (self.touched, self.blocked_until) if moment is not None]
        return bool(anchors) and max(anchors) + cap <= now

    def idle(self) -> bool:
        return self.failures == 0 and self.blocked_until is None

    def reset(self) -> None:
        self.failures, self.blocked_until, self.touched = 0, None, None


class _Account:
    """One submitted username: the account-wide counter, its per-client and per-device counters (plain dicts in
    least-recently-used order) and the refusals not yet written to the audit trail."""

    __slots__ = ("devices", "reported_at", "sources", "unreported", "untrusted")

    def __init__(self) -> None:
        self.untrusted = _Counter()
        self.sources: dict[str, _Counter] = {}
        self.devices: dict[str, _Counter] = {}
        self.unreported = 0  # refusals since the last audit event about this account
        self.reported_at: datetime | None = None

    def counters(self) -> list[_Counter]:
        return [self.untrusted, *self.sources.values(), *self.devices.values()]

    def blocking(self, now: datetime) -> bool:
        return any(counter.blocking(now) for counter in self.counters())

    def empty(self) -> bool:
        return not self.sources and not self.devices and self.untrusted.idle() and not self.unreported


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
    report_refused: int = 0  # refused: > 0 = write one audit event now, standing for this many refusals
    refused_before: int = 0  # allowed: earlier refusals for this account that no audit event has covered yet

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
        max_sources: int = 32,
        max_devices: int = 16,
        max_source_counters: int = 65_536,
        report_interval: timedelta = timedelta(seconds=60),
        max_reports: int = 30,
    ) -> None:
        if len(key) < 32:
            raise ValueError("the login throttle key must be at least 32 bytes")
        if min(max_accounts, max_sources, max_devices, max_source_counters, max_reports) < 1 \
                or report_interval <= timedelta(0):
            raise ValueError("invalid login throttle limits")
        self._key = key
        self.source_policy = source
        self.account_policy = account
        self.max_accounts = max_accounts
        self.max_sources = max_sources
        self.max_devices = max_devices
        self.max_source_counters = max_source_counters
        self.report_interval = report_interval
        self.max_reports = max_reports
        self._accounts: OrderedDict[str, _Account] = OrderedDict()
        self._source_counters = 0  # over all accounts
        self._report_window: datetime | None = None
        self._reports_in_window = 0
        self._lock = threading.Lock()

    def account_key(self, username: str) -> str:
        """Pseudonymous key of a *submitted* username (real or not): HMAC-SHA-256 under
        ``keyring.subkey("login-throttle")``."""
        digest = hmac.new(self._key, b"login-account-v1|" + username.encode("utf-8", "replace"), hashlib.sha256)
        return digest.hexdigest()[:32]

    # ------------------------------------------------------------------ reservation
    def reserve(self, account_key: str, *, source: str, device: str | None, now: datetime,
                code_shaped: bool = False) -> LoginReservation:
        """Reserve one attempt. ``code_shaped``: the submitted credential has the form of a recovery code - the
        account-wide counter neither refuses nor counts it (module docstring, B3-3).

        A refusal is decided on existing entries only and allocates nothing."""
        trusted = device is not None
        with self._lock:
            account = self._accounts.get(account_key)
            refused_before = 0
            if account is not None:
                self._accounts.move_to_end(account_key)
                self._expire(account, now)
                blocking: list[tuple[datetime, str]] = []
                if device is not None:
                    self._note_block(blocking, account.devices.get(device), SCOPE_DEVICE, now)
                else:
                    if not code_shaped:
                        self._note_block(blocking, account.untrusted, SCOPE_ACCOUNT, now)
                    self._note_block(blocking, account.sources.get(source), SCOPE_SOURCE, now)
                if blocking:
                    until, scope = max(blocking)
                    seconds = max(1, math.ceil((until - now).total_seconds()))
                    return LoginReservation(False, account_key, trusted, seconds, scope,
                                            report_refused=self._count_refusal(account, now))
                refused_before, account.unreported = account.unreported, 0
            else:
                account = self._new_account(account_key, now)
            placed: list[_Placed] = []
            if device is not None:
                counter = self._child(account, account.devices, device, self.max_devices, now, counted=False)
                if counter is not None:
                    placed.append(self._count(SCOPE_DEVICE, device, self.source_policy, counter, now))
            else:
                counter = self._child(account, account.sources, source, self.max_sources, now, counted=True)
                if counter is not None:
                    placed.append(self._count(SCOPE_SOURCE, source, self.source_policy, counter, now))
                if not code_shaped:
                    placed.append(self._count(SCOPE_ACCOUNT, "", self.account_policy, account.untrusted, now))
            if not placed:  # code-shaped, and no room for a client counter: nothing is kept for this attempt
                self._discard_if_empty(account_key, account)
            return LoginReservation(True, account_key, trusted, placed=tuple(placed), refused_before=refused_before)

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
                    self._drop_source(account, placed.key)
                elif placed.scope == SCOPE_DEVICE:
                    account.devices.pop(placed.key, None)
                else:
                    self._undo(account.untrusted, placed)
            self._discard_if_empty(reservation.account_key, account)

    def release(self, reservation: LoginReservation) -> None:
        """Take back a reservation whose attempt never ran (``503`` from the Argon2 gate): its counts, and the
        entries it leaves empty - an attempt that never happened keeps no memory."""
        if not reservation.allowed:
            return
        with self._lock:
            account = self._accounts.get(reservation.account_key)
            if account is None:
                return
            account.unreported += reservation.refused_before  # its audit event will not be written either
            for placed in reservation.placed:
                counter = self._existing(account, placed)
                if counter is None:
                    continue
                self._undo(counter, placed)
                if counter.idle():
                    if placed.scope == SCOPE_SOURCE:
                        self._drop_source(account, placed.key)
                    elif placed.scope == SCOPE_DEVICE:
                        account.devices.pop(placed.key, None)
                    else:
                        counter.reset()
            self._discard_if_empty(reservation.account_key, account)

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
            if account is None:
                return 0
            self._source_counters -= len(account.sources)
            return len(account.counters())

    def __len__(self) -> int:
        with self._lock:
            return len(self._accounts)

    @property
    def source_counters(self) -> int:
        """Client counters over all accounts (bounded by ``max_source_counters``)."""
        with self._lock:
            return self._source_counters

    # ------------------------------------------------------------------ internals (lock held)
    @staticmethod
    def _note_block(blocking: list[tuple[datetime, str]], counter: _Counter | None, scope: str, now: datetime) -> None:
        if counter is not None and counter.blocked_until is not None and counter.blocked_until > now:
            blocking.append((counter.blocked_until, scope))

    @staticmethod
    def _count(scope: str, key: str, policy: BackoffPolicy, counter: _Counter, now: datetime) -> _Placed:
        """Count the attempt as a failure and place the block that failure would start (provisional)."""
        previous = counter.blocked_until
        counter.failures += 1
        block = policy.block_for(counter.failures)
        counter.blocked_until = now + block if block is not None else None
        counter.touched = now
        return _Placed(scope, key, previous, counter.blocked_until, counter.failures)

    def _count_refusal(self, account: _Account, now: datetime) -> int:
        """Count a refusal; the number of refusals an audit event should stand for now (0: write nothing)."""
        account.unreported += 1
        if account.reported_at is not None and timedelta(0) <= now - account.reported_at < self.report_interval:
            return 0
        if (self._report_window is None
                or not timedelta(0) <= now - self._report_window < self.report_interval):
            self._report_window, self._reports_in_window = now, 0
        if self._reports_in_window >= self.max_reports:
            return 0
        self._reports_in_window += 1
        count, account.unreported = account.unreported, 0
        account.reported_at = now
        return count

    def _expire(self, account: _Account, now: datetime) -> None:
        """Forget what has been quiet for a whole ``cap``."""
        if account.untrusted.stale(now, self.account_policy.cap):
            account.untrusted.reset()
        for key in [key for key, counter in account.sources.items() if counter.stale(now, self.source_policy.cap)]:
            self._drop_source(account, key)
        for key in [key for key, counter in account.devices.items() if counter.stale(now, self.source_policy.cap)]:
            del account.devices[key]

    def _new_account(self, account_key: str, now: datetime) -> _Account:
        self._sweep(now)
        while len(self._accounts) >= self.max_accounts:
            victim = None
            for index, (key, value) in enumerate(self._accounts.items()):
                if index >= _EVICTION_SCAN:
                    break
                if not value.blocking(now):
                    victim = key
                    break
            if victim is None:
                victim = next(iter(self._accounts))
            self._source_counters -= len(self._accounts.pop(victim).sources)
        account = _Account()
        self._accounts[account_key] = account
        return account

    def _sweep(self, now: datetime, keep: _Account | None = None) -> None:
        """Drop the least recently used accounts while everything they hold has gone stale (a bounded step that
        returns the memory of a past flood without a timer). ``keep``: the account being served, never dropped."""
        for _ in range(_SWEEP_ACCOUNTS):
            if not self._accounts:
                return
            key = next(iter(self._accounts))
            account = self._accounts[key]
            if account is keep:
                return
            self._expire(account, now)
            if account.sources or account.devices or not account.untrusted.idle():
                return
            del self._accounts[key]

    def _child(self, account: _Account, table: dict[str, _Counter], key: str, limit: int, now: datetime, *,
               counted: bool) -> _Counter | None:
        """The counter for ``key``, moved to the most-recently-used end; created if there is room. ``counted``
        tables (clients) share ``max_source_counters``: at that ceiling no new counter is made (``None``)."""
        counter = table.pop(key, None)
        if counter is None:
            if counted and len(table) < limit and self._source_counters >= self.max_source_counters:
                self._sweep(now, keep=account)
                if self._source_counters >= self.max_source_counters:
                    return None
            while len(table) >= limit:  # least recently used first, sparing blocking counters if possible
                victim = next((k for k, c in table.items() if not c.blocking(now)), None)
                del table[victim if victim is not None else next(iter(table))]
                if counted:
                    self._source_counters -= 1
            counter = _Counter()
            if counted:
                self._source_counters += 1
        table[key] = counter
        return counter

    def _drop_source(self, account: _Account, key: str) -> None:
        if account.sources.pop(key, None) is not None:
            self._source_counters -= 1

    def _discard_if_empty(self, account_key: str, account: _Account) -> None:
        if account.empty() and self._accounts.get(account_key) is account:
            del self._accounts[account_key]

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
