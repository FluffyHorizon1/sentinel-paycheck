"""describe_feature: complete coverage of the schema, sensible text, no disclosure of exact values."""

from __future__ import annotations

import math
import re

import pytest

from paycheck.contracts import FEATURE_NAMES
from paycheck.features import describe_feature

SAMPLE_VALUES = (0.0, 1.0, 0.5, 2.0, 5.0, -3.2, math.log1p(3650), 7.4)


@pytest.mark.parametrize("name", FEATURE_NAMES)
def test_every_feature_has_a_description(name):
    for value in SAMPLE_VALUES:
        text = describe_feature(name, value)
        assert isinstance(text, str) and len(text) > 10
        assert text[0].isupper() or text[0].isdigit()
        assert "@" not in text


def test_binary_descriptions_differ_by_state():
    assert describe_feature("bank_details_changed", 1.0) != describe_feature("bank_details_changed", 0.0)
    assert "differ" in describe_feature("bank_details_changed", 1.0)


def test_amount_is_reported_only_as_a_band():
    text = describe_feature("amount_log10", math.log10(123456.78 + 1))
    assert text == "The invoice amount is in the GBP 100,000-999,999 range."
    assert "123" not in text.replace("100,000-999,999", "")


def test_continuous_descriptions():
    assert "about 12 days" in describe_feature("domain_age_log", math.log1p(12))
    assert "years" in describe_feature("domain_age_log", math.log1p(4000))
    assert "4.2 robust standard deviations above" in describe_feature("amount_robust_z", 4.2)
    assert "(at least) 10.0" in describe_feature("amount_robust_z", -10.0)
    assert "treated as 10 years" in describe_feature("days_since_mandate_change_log", math.log1p(3650))
    assert describe_feature("header_anomaly_count", 1.0) == "1 structural header anomaly was found."
    assert describe_feature("pdf_incremental_updates", 5.0) == "The PDF was revised 5 or more times after creation."
    assert "3 prior invoices" in describe_feature("history_count_log", math.log1p(3))
    assert "2.00x" in describe_feature("interval_ratio_log", math.log(2.0))


def test_no_long_digit_runs_leak():
    # Bank details are 6-8 digit runs; no description may ever contain one.
    for name in FEATURE_NAMES:
        for value in (*SAMPLE_VALUES, 13.0, 1e3, -1e3):
            assert not re.search(r"\d{6,}", describe_feature(name, value)), name


def test_invalid_input():
    with pytest.raises(KeyError):
        describe_feature("not_a_feature", 1.0)
    with pytest.raises(ValueError):
        describe_feature("spf_pass", float("nan"))
    with pytest.raises(ValueError):
        describe_feature("amount_log10", float("inf"))
