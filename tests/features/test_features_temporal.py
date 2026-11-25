"""Temporal features: local time via the tz database, including both Europe/London DST transitions."""

from __future__ import annotations

import math
from datetime import UTC, datetime

import pytest
from feature_factories import context, features


def _temporal(moment: datetime, tz: str = "Europe/London") -> dict[str, float]:
    values = features(invoice_context=context(moment, local_timezone=tz))
    return {k: values[k] for k in ("hour_sin", "hour_cos", "weekend", "off_hours")}


def _hour_from(values: dict[str, float]) -> float:
    return (math.degrees(math.atan2(values["hour_sin"], values["hour_cos"])) / 15.0) % 24.0


@pytest.mark.parametrize(
    ("utc", "local_hour", "off_hours"),
    [
        # Spring forward (30 March 2025, 01:00 UTC): 06:30 UTC is 06:30 GMT before, 07:30 BST after.
        (datetime(2025, 3, 28, 6, 30, tzinfo=UTC), 6.5, 1.0),
        (datetime(2025, 3, 31, 6, 30, tzinfo=UTC), 7.5, 0.0),
        # Fall back (26 October 2025, 01:00 UTC): 06:30 UTC is 07:30 BST before, 06:30 GMT after.
        (datetime(2025, 10, 24, 6, 30, tzinfo=UTC), 7.5, 0.0),
        (datetime(2025, 10, 27, 6, 30, tzinfo=UTC), 6.5, 1.0),
        # Evening boundary: 18:30 UTC is 19:30 BST in summer (off) but 18:30 GMT in winter (on).
        (datetime(2025, 7, 1, 18, 30, tzinfo=UTC), 19.5, 1.0),
        (datetime(2025, 12, 2, 18, 30, tzinfo=UTC), 18.5, 0.0),
    ],
)
def test_dst_transitions_use_local_time(utc, local_hour, off_hours):
    values = _temporal(utc)
    assert _hour_from(values) == pytest.approx(local_hour)
    assert values["off_hours"] == off_hours


def test_spring_forward_gap_hour():
    # 01:30 UTC on 30 March 2025 is 02:30 BST: the wall clock skipped 01:00-02:00.
    assert _hour_from(_temporal(datetime(2025, 3, 30, 1, 30, tzinfo=UTC))) == pytest.approx(2.5)


def test_ambiguous_autumn_hour_maps_to_the_same_wall_clock_time():
    # 00:30 UTC = 01:30 BST and 01:30 UTC = 01:30 GMT: the same local time, so identical features.
    first = _temporal(datetime(2025, 10, 26, 0, 30, tzinfo=UTC))
    second = _temporal(datetime(2025, 10, 26, 1, 30, tzinfo=UTC))
    assert first == pytest.approx(second)
    assert _hour_from(first) == pytest.approx(1.5)


@pytest.mark.parametrize(
    ("hour", "minute", "off"),
    [(6, 59, 1.0), (7, 0, 0.0), (12, 0, 0.0), (18, 59, 0.0), (19, 0, 1.0), (23, 59, 1.0), (0, 0, 1.0)],
)
def test_business_hours_are_half_open(hour, minute, off):
    # December: London is on GMT, so UTC equals local time.
    assert _temporal(datetime(2025, 12, 3, hour, minute, tzinfo=UTC))["off_hours"] == off


@pytest.mark.parametrize(("hour", "sin", "cos"), [(0, 0.0, 1.0), (6, 1.0, 0.0), (12, 0.0, -1.0), (18, -1.0, 0.0)])
def test_cyclical_encoding(hour, sin, cos):
    values = _temporal(datetime(2025, 12, 3, hour, 0, tzinfo=UTC))
    assert values["hour_sin"] == pytest.approx(sin, abs=1e-12)
    assert values["hour_cos"] == pytest.approx(cos, abs=1e-12)


def test_minutes_are_part_of_the_hour():
    values = _temporal(datetime(2025, 12, 3, 9, 45, tzinfo=UTC))
    assert _hour_from(values) == pytest.approx(9.75)


def test_weekend_is_decided_in_local_time():
    # Friday 23:30 UTC in July is Saturday 00:30 BST.
    assert _temporal(datetime(2025, 7, 4, 23, 30, tzinfo=UTC))["weekend"] == 1.0
    assert _temporal(datetime(2025, 7, 4, 22, 30, tzinfo=UTC))["weekend"] == 0.0
    assert _temporal(datetime(2025, 7, 6, 12, 0, tzinfo=UTC))["weekend"] == 1.0  # Sunday


def test_other_timezones():
    moment = datetime(2025, 12, 3, 13, 0, tzinfo=UTC)  # 08:00 in New York
    assert _hour_from(_temporal(moment, "America/New_York")) == pytest.approx(8.0)
    assert _temporal(datetime(2025, 12, 3, 11, 0, tzinfo=UTC), "America/New_York")["off_hours"] == 1.0


def test_naive_submission_time_is_rejected():
    with pytest.raises(ValueError, match="timezone-aware"):
        features(invoice_context=context(datetime(2025, 12, 3, 9, 0)))
