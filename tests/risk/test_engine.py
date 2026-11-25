"""Risk-engine combination logic: properties (hypothesis) and integration with a real signed model."""

from __future__ import annotations

import math

import paycheck_tests_support as support
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from paycheck.contracts import FEATURE_INDEX, FEATURE_NAMES, FeatureVector, ReasonCode, band_for_score
from paycheck.errors import IntegrityFailure
from paycheck.risk import ANOMALY_FLOOR, HARD_RULES, ML_ACKNOWLEDGEMENT_SCORE, assess

FLAGS = sorted({name for rule in HARD_RULES for name in rule.features} - {"lookalike_score", "extraction_min_conf"})
BINARY = set(support.BINARY)


@st.composite
def feature_vectors(draw) -> FeatureVector:
    values = []
    for name in FEATURE_NAMES:
        if name in BINARY:
            values.append(float(draw(st.sampled_from([0, 1]))))
        elif name in ("lookalike_score", "extraction_min_conf"):
            values.append(draw(st.sampled_from([0.0, 0.5, 0.75, 0.79, 0.8, 1.0]) | st.floats(0.0, 1.0)))
        else:
            values.append(draw(st.floats(-10.0, 10.0, allow_nan=False)))
    return FeatureVector(values=tuple(values))


def _with(fv: FeatureVector, **overrides: float) -> FeatureVector:
    values = list(fv.values)
    for name, value in overrides.items():
        values[FEATURE_INDEX[name]] = value
    return FeatureVector(values=tuple(values))


stub_outputs = st.builds(
    support.StubModel,
    probability=st.floats(0.0, 1.0),
    anomaly_score=st.none() | st.floats(0.0, 1.0),
    hold_threshold=st.integers(0, 100),
    anomaly_threshold=st.none() | st.floats(0.01, 1.0),
    scorer_kind=st.sampled_from(["native", "python"]),
)
models = st.none() | stub_outputs


@settings(max_examples=300, deadline=None)
@given(feature_vectors(), models, st.integers(0, 100))
def test_invariants(fv, model, default_threshold) -> None:
    a = assess(fv, model, default_hold_threshold=default_threshold)
    assert a.band == band_for_score(a.score)
    assert a.rule_floor == max((h.floor for h in a.rule_hits), default=0)
    assert a.score >= a.rule_floor  # ML can never lower a rule floor
    if any(h.hold for h in a.rule_hits):
        assert a.hold_required
    for hit in a.rule_hits:
        if hit.acknowledgement_required:
            assert hit.reason in a.acknowledgements_required
    sources = [r.source for r in a.reasons]
    assert sources == sorted(sources, key=["rule", "model", "anomaly"].index)  # rules, then model, then anomaly
    rule_floors = [r.contribution for r in a.reasons if r.source == "rule"]
    assert rule_floors == sorted(rule_floors, reverse=True)
    assert assess(fv, model, default_hold_threshold=default_threshold) == a  # deterministic
    pairs = [(r.code, r.source) for r in a.reasons]
    assert len(pairs) == len(set(pairs))  # persistence keys on (assessment, code, source)
    if model is None:
        assert a.scorer == "rules-only" and a.ml_probability is None and a.contributions == {}
        assert a.score == a.rule_floor and a.anomaly_score is None and not a.anomaly_flag
        assert a.ml_score is None and a.hold_threshold_applied is None
        assert a.hold_required == any(h.hold for h in a.rule_hits)
    else:
        ml_score = round(100 * model.probability)
        assert a.ml_score == ml_score and a.hold_threshold_applied == model.hold_threshold
        # the stored assessment alone is enough to re-derive the hold decision
        assert a.hold_required == (any(h.hold for h in a.rule_hits) or a.ml_score >= a.hold_threshold_applied)
        anomaly_flag = (model.anomaly_score is not None and model.anomaly_threshold is not None
                        and model.anomaly_score >= model.anomaly_threshold)
        assert a.anomaly_flag == anomaly_flag
        assert a.score == max(a.rule_floor, ml_score, ANOMALY_FLOOR if anomaly_flag else 0)
        assert a.hold_required == (any(h.hold for h in a.rule_hits) or ml_score >= model.hold_threshold)
        assert (ReasonCode.ML_HIGH_RISK in a.acknowledgements_required) == (ml_score >= ML_ACKNOWLEDGEMENT_SCORE)
        assert a.scorer == model.scorer_kind and a.model_id == model.model_id and a.ml_probability == model.probability


@settings(max_examples=300, deadline=None)
@given(feature_vectors(), models, st.sampled_from(FLAGS))
def test_raising_a_rule_flag_never_lowers_risk(fv, model, flag) -> None:
    """Holding the model output fixed, setting any rule-triggering indicator can only raise the score,
    keep or add holds and keep or add acknowledgements (rules are monotone, combination is max/or)."""
    low = assess(_with(fv, **{flag: 0.0}), model, default_hold_threshold=60)
    high = assess(_with(fv, **{flag: 1.0}), model, default_hold_threshold=60)
    assert high.score >= low.score and high.rule_floor >= low.rule_floor
    assert high.hold_required or not low.hold_required
    assert set(low.acknowledgements_required) <= set(high.acknowledgements_required)


@settings(max_examples=200, deadline=None)
@given(feature_vectors(), models, st.floats(0.0, 1.0), st.floats(0.0, 1.0))
def test_lookalike_monotone(fv, model, a, b) -> None:
    lo, hi = sorted((a, b))
    assert (assess(_with(fv, lookalike_score=hi), model, default_hold_threshold=60).score
            >= assess(_with(fv, lookalike_score=lo), model, default_hold_threshold=60).score)


@settings(max_examples=200, deadline=None)
@given(feature_vectors(), models, st.floats(1e-9, 1.0), st.floats(1e-9, 1.0))
def test_lower_extraction_confidence_never_lowers_risk(fv, model, a, b) -> None:
    """For extracted bank details (confidence > 0), lower confidence is riskier."""
    lo, hi = sorted((a, b))
    assert (assess(_with(fv, extraction_min_conf=lo), model, default_hold_threshold=60).score
            >= assess(_with(fv, extraction_min_conf=hi), model, default_hold_threshold=60).score)


@settings(max_examples=200, deadline=None)
@given(feature_vectors(), st.floats(0.0, 1.0), st.floats(0.0, 1.0))
def test_higher_probability_never_lowers_risk(fv, p, q) -> None:
    lo, hi = sorted((p, q))
    a_lo = assess(fv, support.StubModel(probability=lo), default_hold_threshold=60)
    a_hi = assess(fv, support.StubModel(probability=hi), default_hold_threshold=60)
    assert a_hi.score >= a_lo.score and (a_hi.hold_required or not a_lo.hold_required)


def test_ml_cannot_lower_rule_floor_or_cancel_hold() -> None:
    fv = support.vector(payee_seen_other_supplier=1)
    a = assess(fv, support.StubModel(probability=0.0, anomaly_score=0.0), default_hold_threshold=60)
    assert a.score == 95 and a.band.value == "CRITICAL" and a.hold_required and a.ml_probability == 0.0
    assert a.ml_score == 0


def test_new_document_rules_through_the_engine() -> None:
    a = assess(support.vector(pdf_visual_mismatch=1), support.StubModel(probability=0.02), default_hold_threshold=60)
    assert a.score == 85 and a.band.value == "CRITICAL" and a.hold_required
    assert a.acknowledgements_required == (ReasonCode.PDF_VISUAL_MISMATCH,)
    b = assess(support.vector(bank_details_invalid=1), None, default_hold_threshold=60)
    assert b.score == 70 and b.hold_required and b.acknowledgements_required == (ReasonCode.BANK_DETAILS_INVALID,)


def test_model_alone_can_hold_and_require_acknowledgement() -> None:
    fv = support.vector()
    a = assess(fv, support.StubModel(probability=0.9, hold_threshold=55), default_hold_threshold=60)
    assert a.score == 90 and a.hold_required and a.rule_hits == ()
    assert a.acknowledgements_required == (ReasonCode.ML_HIGH_RISK,)
    assert a.reasons[0].code == ReasonCode.ML_HIGH_RISK and a.reasons[0].source == "model"
    assert a.reasons[0].detail == "p=0.900; ml score 90 (hold threshold 55)"
    below = assess(fv, support.StubModel(probability=0.54, hold_threshold=55), default_hold_threshold=60)
    assert not below.hold_required and below.score == 54 and below.reasons == ()


def test_rounding_and_threshold_edges() -> None:
    fv = support.vector()
    # the engine uses exactly round(100 * p) (half to even on the binary64 product)
    for p in (0.545, 0.5449999999, 0.555, 0.565):
        expected = round(100 * p) >= 55
        result = assess(fv, support.StubModel(probability=p, hold_threshold=55), default_hold_threshold=60)
        assert result.hold_required is expected
    assert assess(fv, support.StubModel(probability=0.55, hold_threshold=55), default_hold_threshold=60).hold_required
    zero = assess(fv, support.StubModel(probability=0.0, hold_threshold=0), default_hold_threshold=60)
    assert zero.hold_required  # threshold 0 holds everything (a valid, if extreme, configuration)


def test_model_without_threshold_uses_default() -> None:
    model = support.StubModel(probability=0.62)
    model.hold_threshold = None  # type: ignore[assignment]
    held = assess(support.vector(), model, default_hold_threshold=60)
    assert held.hold_required and held.hold_threshold_applied == 60 and held.ml_score == 62
    released = assess(support.vector(), model, default_hold_threshold=70)
    assert not released.hold_required and released.hold_threshold_applied == 70


def test_anomaly_flag_floor_and_reason() -> None:
    a = assess(support.vector(), support.StubModel(probability=0.05, anomaly_score=0.8, anomaly_threshold=0.7),
               default_hold_threshold=60)
    assert a.anomaly_flag and a.score == ANOMALY_FLOOR and not a.hold_required
    assert a.reasons[-1].code == ReasonCode.ANOMALY_OUTLIER and a.reasons[-1].source == "anomaly"
    unflagged = assess(support.vector(), support.StubModel(probability=0.05, anomaly_score=0.8, anomaly_threshold=None),
                       default_hold_threshold=60)
    assert not unflagged.anomaly_flag and unflagged.anomaly_score == 0.8 and unflagged.score == 5


def test_model_reasons_follow_rules_and_skip_rule_codes() -> None:
    fv = support.vector(bank_details_changed=1, spf_fail=1)
    model = support.StubModel(probability=0.3, contributions={"bank_details_changed": 0.5, "spf_fail": 0.2})
    a = assess(fv, model, default_hold_threshold=60)
    assert [(r.code, r.source) for r in a.reasons] == [(ReasonCode.BANK_DETAILS_CHANGED, "rule"),
                                                       (ReasonCode.SPF_FAIL, "model")]
    assert a.contributions == {"bank_details_changed": 0.5, "spf_fail": 0.2}


@pytest.mark.security
@pytest.mark.parametrize("bad", [math.nan, -0.1, 1.5, math.inf])
def test_invalid_model_outputs_fail_closed(bad: float) -> None:
    with pytest.raises(IntegrityFailure):
        assess(support.vector(), support.StubModel(probability=bad), default_hold_threshold=60)
    with pytest.raises(IntegrityFailure):
        assess(support.vector(), support.StubModel(anomaly_score=bad), default_hold_threshold=60)


def test_invalid_arguments() -> None:
    fv = support.vector()
    for threshold in (-1, 101, True, 60.0):
        with pytest.raises(ValueError):
            assess(fv, None, default_hold_threshold=threshold)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        assess(fv, support.StubModel(hold_threshold=150), default_hold_threshold=60)
    with pytest.raises(ValueError):
        assess(fv, support.StubModel(scorer_kind="rules-only"), default_hold_threshold=60)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="schema"):
        assess(FeatureVector(schema_hash="x" * 64, values=fv.values), None, default_hold_threshold=60)
    with pytest.raises(TypeError):
        assess(fv.values, None, default_hold_threshold=60)  # type: ignore[arg-type]


def test_integration_with_signed_model(trained_bundle_model) -> None:
    model, trained = trained_bundle_model
    held = 0
    for row in trained.x[:80]:
        fv = FeatureVector(values=tuple(float(v) for v in row))
        a = assess(fv, model, default_hold_threshold=60)
        assert a.ml_probability is not None
        assert a.scorer in ("native", "python") and a.model_id == "gb-risk-0001" and a.model_sha256 == model.sha256
        assert set(a.contributions) == set(FEATURE_NAMES)
        assert a.score >= a.rule_floor and a.band == band_for_score(a.score)
        held += a.hold_required
        for reason in a.reasons:
            assert "@" not in reason.detail and len(reason.detail) < 300
    assert 0 < held < 80
