"""Behavioural / ledger features: mandate comparison, robust amount statistics, cadence, numbering, duplicates."""

from __future__ import annotations

import math
from datetime import timedelta

import pytest
from feature_factories import (
    ACCOUNT,
    IBAN,
    OTHER_ACCOUNT,
    SORT_CODE,
    T0,
    context,
    extraction,
    features,
    history,
    priors,
    with_fields,
)

from paycheck.banking import BankDetails
from paycheck.features.history import (
    MAD_CONSISTENCY,
    amount_robust_z,
    duplicate_window,
    invoice_number_anomaly,
    invoice_number_shape,
    robust_scale,
)


def _with(fields=None, supplier_history=None, invoice_context=None) -> dict[str, float]:
    return features(
        extraction_result=extraction(fields=fields) if fields is not None else None,
        supplier_history=supplier_history,
        invoice_context=invoice_context,
    )


# --- payee vs mandate ----------------------------------------------------------------------------


def test_same_domestic_account_is_not_a_change():
    values = _with()
    assert values["bank_details_changed"] == 0.0
    assert values["no_active_mandate"] == 0.0


def test_different_account_is_a_change():
    assert _with(with_fields(account_number=OTHER_ACCOUNT))["bank_details_changed"] == 1.0


def test_iban_only_payee_equals_domestic_mandate():
    fields = with_fields(sort_code=None, account_number=None, iban=IBAN)
    assert _with(fields)["bank_details_changed"] == 0.0


def test_domestic_payee_equals_iban_only_mandate():
    mandate = BankDetails.from_raw(iban=IBAN)
    assert _with(supplier_history=history(active_mandate=mandate))["bank_details_changed"] == 0.0


def test_foreign_iban_payee_differs_from_domestic_mandate():
    fields = with_fields(sort_code=None, account_number=None, iban="DE89370400440532013000")
    assert _with(fields)["bank_details_changed"] == 1.0


def test_empty_payee_cannot_be_compared():
    fields = with_fields(sort_code=None, account_number=None)
    values = _with(fields)
    assert values["bank_details_changed"] == 0.0
    assert values["no_active_mandate"] == 0.0


def test_unparseable_payee_is_caught_by_bank_details_invalid():
    """A payee that does not normalise cannot be "changed" (nothing to compare) - fs-2 flags it instead (R12)."""
    fields = with_fields(sort_code="60-16-1", account_number="3192")
    values = _with(fields)
    assert values["bank_details_changed"] == 0.0
    assert values["bank_details_invalid"] == 1.0


@pytest.mark.parametrize("mandate", [None, BankDetails()])
def test_no_usable_mandate(mandate):
    values = _with(supplier_history=history(active_mandate=mandate))
    assert values["no_active_mandate"] == 1.0
    assert values["bank_details_changed"] == 0.0


@pytest.mark.parametrize(
    ("since", "expected"),
    [(None, math.log1p(3650)), (T0 - timedelta(days=10), math.log1p(10)), (T0 + timedelta(days=5), 0.0)],
)
def test_days_since_mandate_change(since, expected):
    values = _with(supplier_history=history(active_mandate_since=since))
    assert values["days_since_mandate_change_log"] == pytest.approx(expected)


@pytest.mark.parametrize(("changes", "expected"), [(0, 0.0), (2, 2.0), (9, 5.0), (-1, 0.0)])
def test_mandate_changes_capped(changes, expected):
    assert _with(supplier_history=history(mandate_changes_180d=changes))["mandate_changes_180d"] == expected


def test_payee_seen_other_supplier():
    assert _with(supplier_history=history(payee_seen_with_other_supplier=True))["payee_seen_other_supplier"] == 1.0


# --- amounts --------------------------------------------------------------------------------------


def test_robust_z_needs_three_priors():
    assert amount_robust_z(500000, []) == 0.0
    assert amount_robust_z(500000, [100000, 100000]) == 0.0
    values = _with(with_fields(total_amount="900000"), supplier_history=history(prior_invoices=priors(2)))
    assert values["amount_robust_z"] == 0.0


def test_robust_z_textbook_case():
    amounts = [100000, 110000, 120000, 130000, 140000]  # median 120000, MAD 10000
    median, scale = robust_scale(amounts)
    assert (median, scale) == (120000.0, MAD_CONSISTENCY * 10000)
    assert amount_robust_z(150000, amounts) == pytest.approx(30000 / (MAD_CONSISTENCY * 10000))
    assert amount_robust_z(90000, amounts) == pytest.approx(-30000 / (MAD_CONSISTENCY * 10000))


def test_robust_z_with_zero_mad_uses_relative_floor():
    amounts = [100000, 100000, 100000]
    assert robust_scale(amounts) == (100000.0, 5000.0)  # 5 % of the median
    assert amount_robust_z(110000, amounts) == pytest.approx(2.0)
    assert amount_robust_z(100001, amounts) == pytest.approx(1 / 5000)  # one penny is not an outlier
    assert amount_robust_z(200000, amounts) == 10.0  # clipped
    assert amount_robust_z(1, amounts) == -10.0


def test_robust_z_absolute_floor_for_tiny_amounts():
    assert robust_scale([500, 500, 500]) == (500.0, 100.0)
    assert amount_robust_z(700, [500, 500, 500]) == pytest.approx(2.0)


def test_robust_z_feature_from_history():
    supplier_history = history(prior_invoices=priors(5, amount=[100000, 110000, 120000, 130000, 140000]))
    values = _with(with_fields(total_amount="150000"), supplier_history=supplier_history)
    assert values["amount_robust_z"] == pytest.approx(30000 / (MAD_CONSISTENCY * 10000))


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("125050", math.log10(1250.5 + 1)),
        ("0", 0.0),
        (None, 0.0),
        ("\u00b2", 0.0),  # superscript two: str.isdigit() is True but int() rejects it
        ("\uff11\uff12\uff13", 0.0),  # full-width digits are not a normalised amount
        ("12.50", 0.0),
    ],
)
def test_amount_log10(raw, expected):
    assert _with(with_fields(total_amount=raw))["amount_log10"] == pytest.approx(expected)


@pytest.mark.parametrize(
    ("amount", "threshold", "expected"),
    [
        ("900000", 1_000_000, 1.0),
        ("899999", 1_000_000, 0.0),
        ("999999", 1_000_000, 1.0),
        ("1000000", 1_000_000, 0.0),
        ("450000", 500_000, 1.0),
        ("450000", 0, 0.0),
    ],
)
def test_amount_near_threshold(amount, threshold, expected):
    values = _with(with_fields(total_amount=amount), invoice_context=context(high_value_threshold_pence=threshold))
    assert values["amount_near_threshold"] == expected


@pytest.mark.parametrize(("amount", "expected"), [("500000", 1.0), ("10000", 1.0), ("500050", 0.0), ("0", 0.0), (None, 0.0)])
def test_round_amount(amount, expected):
    assert _with(with_fields(total_amount=amount))["round_amount"] == expected


# --- cadence ----------------------------------------------------------------------------------------------


def test_interval_ratio_typical_cadence_is_zero():
    assert _with()["interval_ratio_log"] == pytest.approx(0.0)


def test_interval_ratio_needs_three_priors():
    assert _with(supplier_history=history(prior_invoices=priors(2, last=T0 - timedelta(days=200))))["interval_ratio_log"] == 0.0


def test_interval_ratio_long_gap_and_burst():
    late = _with(supplier_history=history(prior_invoices=priors(6, last=T0 - timedelta(days=90))))
    assert late["interval_ratio_log"] == pytest.approx(math.log(91 / 31))
    burst = _with(supplier_history=history(prior_invoices=priors(6, last=T0 - timedelta(hours=12))))
    assert burst["interval_ratio_log"] == pytest.approx(math.log(1.5 / 31))


# --- invoice numbering -------------------------------------------------------------------------------


def test_shape_generalises_prefix_and_ignores_leading_zeros():
    assert invoice_number_shape("ACM-1043").skeleton == "acm-#"
    assert invoice_number_shape("ACM-0042") == invoice_number_shape("acm-42")
    assert invoice_number_shape("INV/2025/0042").key == (2025, 42)
    assert invoice_number_shape("000123").skeleton == "#"
    assert invoice_number_shape("  ") is None
    assert invoice_number_shape(None) is None


@pytest.mark.parametrize(
    ("current", "expected"),
    [
        ("ACM-1013", False),  # next in sequence
        ("acm - 1013", False),  # case/space-insensitive
        ("ACM-1020", False),  # small gap
        ("ACM-1012", True),  # repeat of the latest number
        ("ACM-0999", True),  # regression
        ("INV-1013", True),  # prefix change
        ("ACM-1013-CR", True),  # pattern change (suffix)
        ("ACM-1112", False),  # jump of exactly 100 is allowed
        ("ACM-1113", True),  # jump of 101 > max(100, 20 x 1)
        ("ACM-\u0661\u0660\u0661\u0663", True),  # Arabic-Indic digits are not digits: pattern change
        ("ACM-\uff11\uff10\uff11\uff13", False),  # full-width digits fold to ASCII under NFKC
        (None, False),
    ],
)
def test_invoice_number_anomaly_with_prefix(current, expected):
    prior_numbers = [p.invoice_number for p in priors(12)]  # ACM-1012 ... ACM-1001
    assert invoice_number_anomaly(current, prior_numbers) is expected


@pytest.mark.parametrize(("current", "expected"), [("1013", False), ("001013", False), ("1012", True), ("A1013", True)])
def test_invoice_number_anomaly_without_prefix(current, expected):
    prior_numbers = [p.invoice_number for p in priors(6, prefix="")]
    assert invoice_number_anomaly(current, prior_numbers) is expected


@pytest.mark.parametrize(("current", "expected"), [("INV-0013", False), ("INV-13", False), ("INV-0012", True)])
def test_invoice_number_anomaly_with_zero_padded_priors(current, expected):
    prior_numbers = [f"INV-{n:04d}" for n in range(12, 0, -1)]
    assert invoice_number_anomaly(current, prior_numbers) is expected


def test_invoice_number_jump_scales_with_median_step():
    prior_numbers = [p.invoice_number for p in priors(8, first_seq=1500, step=50)]  # median step 50
    assert invoice_number_anomaly("ACM-2500", prior_numbers) is False  # jump 1000 == 20 x 50
    assert invoice_number_anomaly("ACM-2501", prior_numbers) is True


def test_year_rollover_restarts_the_series():
    prior_numbers = [f"INV-2025-{n:04d}" for n in range(40, 28, -1)]
    assert invoice_number_anomaly("INV-2026-0001", prior_numbers) is False
    assert invoice_number_anomaly("INV-2025-0041", prior_numbers) is False
    assert invoice_number_anomaly("INV-2024-0099", prior_numbers) is True


def test_invoice_number_anomaly_needs_three_numbered_priors():
    assert invoice_number_anomaly("XYZ-1", ["ACM-1", "ACM-2"]) is False
    assert invoice_number_anomaly("XYZ-1", ["ACM-1", "ACM-2", None, None]) is False
    assert invoice_number_anomaly("XYZ-1", ["ACM-1", "ACM-2", "ACM-3"]) is True


def test_tied_dominant_patterns_are_both_accepted():
    prior_numbers = ["A-1", "A-2", "B-1", "B-2"]
    assert invoice_number_anomaly("A-3", prior_numbers) is False
    assert invoice_number_anomaly("B-3", prior_numbers) is False
    assert invoice_number_anomaly("C-3", prior_numbers) is True


def test_invoice_number_feature():
    assert _with(with_fields(invoice_number="ACM-0001"))["invoice_number_anomaly"] == 1.0
    assert _with()["invoice_number_anomaly"] == 0.0


# --- duplicates ------------------------------------------------------------------------------------------


def test_duplicate_by_number_is_case_and_space_insensitive():
    assert _with(with_fields(invoice_number="acm- 1012"))["duplicate_suspect"] == 1.0
    assert _with(with_fields(invoice_number="ACM-1013"))["duplicate_suspect"] == 0.0


@pytest.mark.parametrize(
    ("age", "amount", "expected"),
    [
        (timedelta(days=3), "125000", 1.0),
        (timedelta(days=7), "125000", 1.0),  # inclusive window
        (timedelta(days=7, minutes=1), "125000", 0.0),
        (timedelta(days=3), "125001", 0.0),
        (timedelta(days=3), None, 0.0),
    ],
)
def test_duplicate_by_amount_within_seven_days(age, amount, expected):
    supplier_history = history(prior_invoices=priors(4, last=T0 - age))
    assert _with(with_fields(total_amount=amount), supplier_history=supplier_history)["duplicate_suspect"] == expected


def test_weekly_fixed_fee_supplier_is_not_a_duplicate():
    weekly = history(prior_invoices=priors(8, last=T0 - timedelta(days=7), interval_days=7.0))  # same amount weekly
    assert _with(with_fields(invoice_number="ACM-1013"), supplier_history=weekly)["duplicate_suspect"] == 0.0


def test_same_amount_resubmitted_two_days_later_is_a_duplicate():
    weekly = history(prior_invoices=priors(8, last=T0 - timedelta(days=2), interval_days=7.0))
    assert _with(with_fields(invoice_number="ACM-1013"), supplier_history=weekly)["duplicate_suspect"] == 1.0
    monthly = history(prior_invoices=priors(8, last=T0 - timedelta(days=2)))
    assert _with(with_fields(invoice_number="ACM-1013"), supplier_history=monthly)["duplicate_suspect"] == 1.0


@pytest.mark.parametrize(
    ("interval_days", "gap_days", "expected"),
    [
        (7.0, 3.5, 1.0),  # window = min(7, 3.5) = 3.5 days, inclusive
        (7.0, 3.6, 0.0),
        (30.0, 6.9, 1.0),  # window = min(7, 15) = 7 days
        (30.0, 7.1, 0.0),
        (2.0, 0.9, 1.0),  # window = 1 day for a supplier billing every other day
        (2.0, 1.1, 0.0),
    ],
)
def test_duplicate_window_scales_with_billing_interval(interval_days, gap_days, expected):
    supplier_history = history(prior_invoices=priors(6, last=T0 - timedelta(days=gap_days), interval_days=interval_days))
    values = _with(with_fields(invoice_number="ACM-1013"), supplier_history=supplier_history)
    assert values["duplicate_suspect"] == expected


@pytest.mark.parametrize(("gap_days", "expected"), [(2.0, 1.0), (3.0, 1.0), (3.1, 0.0)])
def test_short_history_uses_a_three_day_window(gap_days, expected):
    supplier_history = history(prior_invoices=priors(2, last=T0 - timedelta(days=gap_days)))
    assert _with(with_fields(invoice_number="ACM-1013"), supplier_history=supplier_history)["duplicate_suspect"] == expected


def test_same_day_batch_biller_window_is_zero():
    # median interval 0 -> window 0: same-amount invoices hours apart are normal for this supplier
    batch = history(prior_invoices=priors(5, last=T0 - timedelta(hours=3), interval_days=0.0))
    assert _with(with_fields(invoice_number="ACM-1013"), supplier_history=batch)["duplicate_suspect"] == 0.0
    # ...but a repeated invoice number is still a duplicate
    assert _with(with_fields(invoice_number="ACM-1012"), supplier_history=batch)["duplicate_suspect"] == 1.0


def test_duplicate_window_helper():
    times = [T0 - timedelta(days=7 * i) for i in range(1, 6)]
    assert duplicate_window(times) == timedelta(days=3.5)
    assert duplicate_window(times[:2]) == timedelta(days=3)
    assert duplicate_window([T0 - timedelta(days=30 * i) for i in range(1, 6)]) == timedelta(days=7)


def test_no_history_means_no_duplicate():
    assert _with(supplier_history=history(prior_invoices=()))["duplicate_suspect"] == 0.0


# --- history size and supplier match ----------------------------------------------------------------------


def test_history_count_and_unmatched_supplier():
    assert _with()["history_count_log"] == pytest.approx(math.log1p(12))
    values = _with(supplier_history=history(prior_invoices=(), supplier_id=None, active_mandate=None))
    assert values["history_count_log"] == 0.0
    assert values["supplier_unmatched"] == 1.0
    assert _with()["supplier_unmatched"] == 0.0


def test_no_history_defaults_are_neutral():
    values = _with(supplier_history=history(prior_invoices=()))
    for name in ("amount_robust_z", "interval_ratio_log", "invoice_number_anomaly", "duplicate_suspect"):
        assert values[name] == 0.0


@pytest.mark.parametrize("n", [1, 2])
def test_one_or_two_priors_disable_relative_statistics(n):
    supplier_history = history(prior_invoices=priors(n, last=T0 - timedelta(days=200), amount=10_000))
    values = _with(with_fields(total_amount="990000", invoice_number="ZZZ-1"), supplier_history=supplier_history)
    assert values["amount_robust_z"] == 0.0
    assert values["interval_ratio_log"] == 0.0
    assert values["invoice_number_anomaly"] == 0.0
    assert values["history_count_log"] == pytest.approx(math.log1p(n))


def test_account_constants_are_consistent():
    assert BankDetails.from_raw(iban=IBAN).domestic_pair() == (SORT_CODE, ACCOUNT)
