"""Injectable wall clock.

Every time-dependent security decision (TOTP time-steps, session idle/absolute expiry, account lockout windows,
audit ``occurred_at``) reads the time from a :class:`Clock` rather than calling ``datetime.now`` directly. This
keeps the decisions deterministic under test (``ManualClock``) and lets the replay/simulation tooling run the
workflow on a synthetic timeline. Production uses :class:`SystemClock`.

All values are timezone-aware UTC ``datetime`` objects; naive datetimes never enter the security core.
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Protocol, runtime_checkable


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime:
        """Return the current time as an aware UTC datetime."""
        ...


class SystemClock:
    """The real UTC wall clock."""

    def now(self) -> datetime:
        return datetime.now(UTC)


class ManualClock:
    """A clock that only moves when told to (tests, simulations). Thread-safe.

    ``ManualClock()`` starts at the current real time so that database defaults such as ``now()`` and
    clock-derived timestamps stay close together; pass ``start`` for a fixed timeline.
    """

    def __init__(self, start: datetime | None = None) -> None:
        start = start or datetime.now(UTC)
        if start.tzinfo is None:
            raise ValueError("ManualClock requires an aware datetime")
        self._now = start.astimezone(UTC)
        self._lock = threading.Lock()

    def now(self) -> datetime:
        with self._lock:
            return self._now

    def advance(self, delta: timedelta | None = None, /, **kwargs: float) -> datetime:
        """Move forward by ``delta`` (or ``timedelta(**kwargs)``) and return the new time."""
        step = delta if delta is not None else timedelta(**kwargs)
        if step < timedelta(0):
            raise ValueError("a clock never moves backwards")
        with self._lock:
            self._now += step
            return self._now

    def set(self, moment: datetime) -> None:
        if moment.tzinfo is None:
            raise ValueError("ManualClock requires an aware datetime")
        with self._lock:
            self._now = moment.astimezone(UTC)


def utc(moment: datetime) -> datetime:
    """Normalise an aware datetime to UTC; reject naive values (fail closed)."""
    if moment.tzinfo is None:
        raise ValueError("naive datetimes are not accepted by the security core")
    return moment.astimezone(UTC)
