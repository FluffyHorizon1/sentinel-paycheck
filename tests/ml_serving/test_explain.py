"""Model explanations: polarity guard, aggregation, ranking, PII-free details."""

from __future__ import annotations

import math
import re

import paycheck_tests_support as support
import pytest

from paycheck.contracts import FEATURE_NAMES, FEATURE_SPECS, FeatureVector, ReasonCode
from paycheck.crypto.signing import public_key_bytes
from paycheck.ml.explain import BINARY_FEATURES, POLARITY, format_value, model_reasons
from paycheck.ml.serving import load_model_bundle


def test_polarity_and_binary_come_from_the_contract() -> None:
    assert dict(POLARITY) == {spec.name: spec.risk_polarity for spec in FEATURE_SPECS}
    assert {spec.name for spec in FEATURE_SPECS if spec.binary} == BINARY_FEATURES
    assert set(FEATURE_NAMES) >= BINARY_FEATURES
    assert POLARITY["dkim_present"] == "low" and POLARITY["sender_domain_known"] == "low"
    assert POLARITY["pdf_visual_mismatch"] == "high" and POLARITY["bank_details_invalid"] == "high"
    assert {"spf_fail", "dkim_present", "pdf_visual_mismatch", "bank_details_invalid", "weekend"} <= BINARY_FEATURES
    assert "lookalike_score" not in BINARY_FEATURES and "extraction_min_conf" not in BINARY_FEATURES
    # The guard needs a definite risky state for every reason-bearing 0/1 indicator.
    for spec in FEATURE_SPECS:
        if spec.reason is not None and spec.binary:
            assert spec.risk_polarity in ("high", "low"), spec.name


def test_new_document_features_are_guarded() -> None:
    contributions = {"pdf_visual_mismatch": 0.4, "bank_details_invalid": 0.3}
    assert model_reasons(contributions, support.vector()) == ()  # both indicators are 0: nothing to report
    reasons = model_reasons(contributions, support.vector(pdf_visual_mismatch=1, bank_details_invalid=1))
    assert [r.code for r in reasons] == [ReasonCode.PDF_VISUAL_MISMATCH, ReasonCode.BANK_DETAILS_INVALID]
    assert reasons[0].detail == "pdf_visual_mismatch=1 (+0.4)"


def test_positive_contributions_only_and_detail_format() -> None:
    fv = support.vector(spf_fail=1, urgency_score=0.82)
    reasons = model_reasons({"spf_fail": 0.21, "urgency_score": 0.05, "round_amount": -0.3}, fv)
    assert [r.code for r in reasons] == [ReasonCode.SPF_FAIL, ReasonCode.URGENCY_LANGUAGE]
    assert reasons[0].detail == "spf_fail=1 (+0.21)" and reasons[0].source == "model"
    assert reasons[1].detail == "urgency_score=0.82 (+0.05)"


def test_polarity_guard_suppresses_contradictory_reasons() -> None:
    # DKIM present (value 1) with a positive contribution must not be reported as "DKIM missing";
    # a phone mismatch flag of 0 must not be reported as "Unrecognised phone number".
    fv = support.vector(dkim_present=1, phone_mismatch=0, sender_domain_known=0)
    reasons = model_reasons({"dkim_present": 0.4, "phone_mismatch": 0.3, "sender_domain_known": 0.2}, fv)
    assert [r.code for r in reasons] == [ReasonCode.SENDER_DOMAIN_UNKNOWN]
    fv_missing = support.vector(dkim_present=0)
    assert model_reasons({"dkim_present": 0.4}, fv_missing)[0].code == ReasonCode.DKIM_MISSING


def test_ranking_top_k_exclusion_and_determinism() -> None:
    fv = support.vector(spf_fail=1, dmarc_fail=1, bank_details_changed=1, weekend=1, off_hours=1)
    contributions = {"spf_fail": 0.1, "dmarc_fail": 0.3, "bank_details_changed": 0.3, "weekend": 0.05, "off_hours": 0.02,
                     "spf_pass": 0.9}  # spf_pass has no reason code
    reasons = model_reasons(contributions, fv, top_k=3)
    assert [r.code for r in reasons] == [ReasonCode.BANK_DETAILS_CHANGED, ReasonCode.DMARC_FAIL, ReasonCode.SPF_FAIL]
    excluded = model_reasons(contributions, fv, top_k=3, exclude={ReasonCode.BANK_DETAILS_CHANGED})
    assert [r.code for r in excluded] == [ReasonCode.DMARC_FAIL, ReasonCode.SPF_FAIL, ReasonCode.WEEKEND_SUBMISSION]
    assert model_reasons(contributions, fv, top_k=0) == ()
    assert model_reasons(contributions, fv) == model_reasons(dict(reversed(contributions.items())), fv)


def test_invalid_inputs() -> None:
    fv = support.vector()
    with pytest.raises(ValueError, match="schema"):
        model_reasons({"customer_name": 1.0}, fv)
    with pytest.raises(ValueError, match="finite"):
        model_reasons({"spf_fail": math.nan}, fv)
    with pytest.raises(ValueError, match="top_k"):
        model_reasons({}, fv, top_k=-1)


# One numeric token: optional sign, digits, optional fraction, optional exponent.
_NUMBER = r"-?\d+(?:\.\d+)?(?:e[+-]?\d+)?"
_REASON_DETAIL = re.compile(rf"^[a-z0-9_]+={_NUMBER} \(\+{_NUMBER}\)(?:; [a-z0-9_]+={_NUMBER} \(\+{_NUMBER}\))*$")


def test_format_value() -> None:
    rendered = [format_value(v) for v in (1.0, 0.0, -3.0, 0.8215, 1234567.0, 1e-7, 2.5e20)]
    assert rendered == ["1", "0", "-3", "0.822", "1234567", "1e-07", "2.5e+20"]
    assert all(re.fullmatch(r"[a-z0-9_]+", name) for name in FEATURE_NAMES)
    for text in rendered:
        contribution = 0.05 if text in {"0", "1"} else abs(float(text))
        assert _REASON_DETAIL.fullmatch(f"lookalike_score={text} (+{format_value(contribution)})"), text
        assert _REASON_DETAIL.fullmatch(f"lookalike_score={text} ({contribution:+.3g})"), text
    assert _REASON_DETAIL.fullmatch("spf_fail=1 (+0.21); urgency_score=0.82 (+0.05)")


def test_real_model_reasons_are_pii_free(bundle, signing_key, gb_models) -> None:
    model = load_model_bundle(bundle, public_key=public_key_bytes(signing_key))
    seen = 0
    for row in gb_models.x[:60]:
        fv = FeatureVector(values=tuple(float(v) for v in row))
        out = model.predict(fv)
        for reason in model_reasons(out.contributions, fv):
            seen += 1
            assert _REASON_DETAIL.fullmatch(reason.detail), reason.detail
            assert reason.contribution > 0
    assert seen > 0
