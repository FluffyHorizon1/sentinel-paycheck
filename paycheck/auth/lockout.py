"""Per-account failure counting and temporary lockout (ASVS 2.2.1; NIST SP 800-63B rev. 4 s3.2.2).

Policy
------
* Every password, TOTP or step-up attempt is **reserved** (counted) *before* the credential is checked and the
  counter is reset only by a success. Reservation is a single atomic ``UPDATE ... RETURNING`` so N parallel
  guesses consume N attempts - the budget of ``Settings.login_max_failures`` (5) is exact under concurrency, and
  a crash between "reserve" and "finalise" counts as a failure (fail-safe).
* When the count reaches the maximum the account is locked for ``Settings.lockout_minutes`` (15). While locked,
  every attempt is refused *without consulting the real credential* (no oracle), and the lock is not extended
  by further attempts, so a lockout cannot be made permanent by an attacker who keeps guessing. After expiry
  the counter restarts. An administrator can unlock early (``POST /api/admin/users/{id}/unlock``).
* **Uniform responses for unknown usernames**: :class:`PhantomLockout` applies the identical policy, in
  bounded memory, to usernames that do not exist. Without it an attacker could enumerate accounts by noticing
  that only real usernames ever produce ``423 ACCOUNT_LOCKED``.
* Session consequences (implemented by the callers): a lockout triggered from *inside* a session (MFA
  verification, step-up, password change) revokes all of the user's sessions, because whoever holds that
  session evidently does not hold the credentials. A lockout caused by anonymous login failures does not revoke
  existing sessions, otherwise an anonymous attacker could log any known user out at will.

Trade-off: lockout lets an attacker who knows a username deny that user logins for the lockout period (a known
property of NIST "rate limiting" designs); the per-IP limiter and the short, non-extending lock bound the impact.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import psycopg

from paycheck.db.repositories import users as users_repo


@dataclass(frozen=True)
class AttemptReservation:
    allowed: bool  # False: the account is locked - refuse without checking credentials
    failures: int  # failure count including this (reserved) attempt
    locked_until: datetime | None = None


class AccountLockout:
    """Database-backed counter on ``app_user.failed_login_count`` / ``locked_until``."""

    def __init__(self, *, max_failures: int, lockout: timedelta) -> None:
        if max_failures < 1 or lockout <= timedelta(0):
            raise ValueError("invalid lockout policy")
        self.max_failures = max_failures
        self.lockout = lockout

    def reserve(self, conn: psycopg.Connection[Any], user_id: int, *, now: datetime) -> AttemptReservation:
        count = users_repo.reserve_attempt(conn, user_id, now=now)
        if count is None:
            current = users_repo.get_by_id(conn, user_id)
            locked_until = current.locked_until if current is not None else None
            return AttemptReservation(False, current.failed_login_count if current else 0, locked_until)
        if count > self.max_failures:
            # Concurrent attempts overshot the budget before the lock was written: lock now and refuse.
            until = now + self.lockout
            users_repo.lock_until(conn, user_id, until=until, now=now)
            return AttemptReservation(False, count, until)
        return AttemptReservation(True, count)

    @staticmethod
    def succeeded(conn: psycopg.Connection[Any], user_id: int) -> None:
        users_repo.reset_failures(conn, user_id)

    def failed(
        self, conn: psycopg.Connection[Any], user_id: int, reservation: AttemptReservation, *, now: datetime
    ) -> datetime | None:
        """Finalise a failed attempt. Returns the lock deadline if *this* failure locked the account."""
        if reservation.failures >= self.max_failures:
            until = now + self.lockout
            if users_repo.lock_until(conn, user_id, until=until, now=now):
                return until
        return None


class PhantomLockout:
    """The same policy for usernames that do not exist, kept in a bounded LRU map (per process)."""

    def __init__(self, *, max_failures: int, lockout: timedelta, max_entries: int = 10_000) -> None:
        self.max_failures = max_failures
        self.lockout = lockout
        self.max_entries = max_entries
        self._entries: OrderedDict[str, tuple[int, datetime | None]] = OrderedDict()
        self._lock = threading.Lock()

    def _store(self, key: str, value: tuple[int, datetime | None]) -> None:
        self._entries[key] = value
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    def reserve(self, key: str, *, now: datetime) -> AttemptReservation:
        with self._lock:
            count, until = self._entries.pop(key, (0, None))
            if until is not None and until > now:
                self._store(key, (count, until))
                return AttemptReservation(False, count, until)
            if until is not None:
                count, until = 0, None
            count += 1
            if count > self.max_failures:
                until = now + self.lockout
                self._store(key, (count, until))
                return AttemptReservation(False, count, until)
            self._store(key, (count, None))
            return AttemptReservation(True, count)

    def failed(self, key: str, reservation: AttemptReservation, *, now: datetime) -> datetime | None:
        if reservation.failures < self.max_failures:
            return None
        with self._lock:
            count, until = self._entries.pop(key, (reservation.failures, None))
            if until is not None and until > now:
                self._store(key, (count, until))
                return None
            until = now + self.lockout
            self._store(key, (count, until))
            return until

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)
