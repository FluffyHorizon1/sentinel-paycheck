"""Bounded-memory per-client rate limiting for authentication endpoints (ASVS 2.2.1, 11.1.4).

Algorithm: one token bucket per key (client address). Capacity = ``Settings.login_rate_per_minute`` requests,
refilled continuously at ``rate / 60`` tokens per second, so a client may burst up to the per-minute budget and
is then held to the steady rate. Buckets live in an LRU-ordered dict capped at ``max_keys`` entries; memory is
therefore O(max_keys) whatever the number of distinct clients (no unbounded growth under a spoofed-source or
botnet flood). Evicting a bucket only ever *resets* that client's budget, so the cap trades precision for a hard
memory bound - per-account lockout (:mod:`paycheck.auth.lockout`) is the control that bounds guessing against a
single account regardless of how many addresses the attacker controls.

Deployment limits (documented in docs/handoff/security-core.md):

* State is per process. With several application instances behind a load balancer each instance enforces its
  own budget, so the effective limit is ``instances x rate``; a multi-instance deployment must enforce the limit
  in a shared store (e.g. Redis ``INCR``/``EXPIRE``) or at the reverse proxy (nginx ``limit_req``).
* The key is the direct peer address. Behind a reverse proxy every client shares the proxy's address; trusting
  ``X-Forwarded-For`` safely requires an explicit list of trusted proxy addresses, which ``Settings`` does not
  provide yet (requested contract change ``trusted_proxies``). Until then the limiter never trusts forwarded
  headers (they are client-controlled and would let an attacker pick a fresh key per request).
"""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

from paycheck.errors import RateLimited


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    retry_after_seconds: int  # 0 when allowed


class RateLimitExceeded(RateLimited):
    """429 with a ``Retry-After`` hint (the API error handler emits the header)."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(detail=f"rate limit exceeded; retry after {retry_after_seconds}s")
        self.retry_after_seconds = max(1, retry_after_seconds)


class RateLimiter:
    def __init__(
        self,
        *,
        rate_per_minute: int,
        burst: int | None = None,
        max_keys: int = 10_000,
        time_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate_per_minute < 1 or max_keys < 1:
            raise ValueError("rate_per_minute and max_keys must be positive")
        self.capacity = float(burst if burst is not None else rate_per_minute)
        self.refill_per_second = rate_per_minute / 60.0
        self.max_keys = max_keys
        self._time = time_fn
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()  # key -> (tokens, last_update)
        self._lock = threading.Lock()

    def hit(self, key: str) -> RateDecision:
        """Consume one token for ``key`` if available."""
        now = self._time()
        with self._lock:
            tokens, last = self._buckets.pop(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.refill_per_second)
            if tokens >= 1.0:
                tokens -= 1.0
                decision = RateDecision(True, 0)
            else:
                decision = RateDecision(False, math.ceil((1.0 - tokens) / self.refill_per_second))
            self._buckets[key] = (tokens, now)  # re-inserted at the MRU end
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)  # evict the least recently used bucket
            return decision

    def check(self, key: str) -> None:
        """Consume a token or raise :class:`RateLimitExceeded`."""
        decision = self.hit(key)
        if not decision.allowed:
            raise RateLimitExceeded(decision.retry_after_seconds)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)
