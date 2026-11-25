"""Token-bucket rate limiter: semantics and bounded memory."""

from __future__ import annotations

import pytest

from paycheck.auth.ratelimit import RateLimiter, RateLimitExceeded


class FakeTime:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_burst_then_steady_rate():
    t = FakeTime()
    limiter = RateLimiter(rate_per_minute=6, time_fn=t)
    assert all(limiter.hit("1.2.3.4").allowed for _ in range(6))
    denied = limiter.hit("1.2.3.4")
    assert not denied.allowed and denied.retry_after_seconds == 10
    t.now += 10
    assert limiter.hit("1.2.3.4").allowed
    assert not limiter.hit("1.2.3.4").allowed
    assert limiter.hit("5.6.7.8").allowed  # keys are independent


def test_check_raises_with_retry_after():
    limiter = RateLimiter(rate_per_minute=1, time_fn=FakeTime())
    limiter.check("k")
    with pytest.raises(RateLimitExceeded) as info:
        limiter.check("k")
    assert info.value.code == "RATE_LIMITED" and info.value.retry_after_seconds >= 1


def test_memory_is_bounded_by_lru_eviction():
    limiter = RateLimiter(rate_per_minute=1, max_keys=100, time_fn=FakeTime())
    for i in range(10_000):
        limiter.hit(f"10.0.{i // 256}.{i % 256}")
    assert len(limiter) == 100
    # the most recent client is still tracked (and throttled)
    assert not limiter.hit("10.0.39.15").allowed


def test_invalid_configuration_is_rejected():
    with pytest.raises(ValueError):
        RateLimiter(rate_per_minute=0)
