"""Risk engine: hard rules + calibrated ML + Isolation Forest -> :class:`~paycheck.contracts.RiskAssessment`.

``assess`` is pure and deterministic: no I/O, clock, randomness or global state; the same inputs give the
same assessment (a property the audit trail relies on when an invoice is re-scored).

Combination (all scores are integers 0..100)
--------------------------------------------
* ``ml_score = round(100 * p)`` (Python ``round``, i.e. half to even, the expression used for threshold
  selection) for the calibrated probability ``p``;
* ``anomaly_flag = anomaly_score >= anomaly_threshold`` (only when the model has both), floor 40
  (ANOMALY_OUTLIER: an outlier is a reason to look, not evidence of fraud, and it never holds by itself);
* ``score = max(rule floors, ml_score, anomaly floor)`` - so the model can raise but never lower a rule
  floor, and a rule can never be "explained away" by a low probability;
* ``hold = any(rule.hold) or ml_score >= hold_threshold`` with the model's own validated threshold
  (recorded in the signed manifest), or ``default_hold_threshold`` if the model does not carry one;
* acknowledgements: reason codes of acknowledgement rules, plus ML_HIGH_RISK when ``ml_score >= 85``
  (CRITICAL band);
* reasons: rule reasons (highest floor first), then model reasons (ML_HIGH_RISK first when the model
  alone reaches the hold or acknowledgement level, then the top Saabas reasons, skipping codes a rule
  already explains), then the anomaly reason;
* ``model is None``: ``scorer="rules-only"``, ``ml_probability``, ``ml_score`` and
  ``hold_threshold_applied`` are ``None`` and the score is the rule floor;
* the assessment records ``ml_score`` and ``hold_threshold_applied`` (the threshold that decided the ML
  hold), so an auditor can re-derive ``hold_required`` from the stored assessment alone.

``ReasonDetail.contribution`` by source
---------------------------------------
* ``rule``: the rule floor / 100;
* ``model``: the summed signed Saabas contribution of the reason's features, in the classifier's space
  (probability for rf, log-odds for gb); for ``ML_HIGH_RISK`` it is the calibrated probability itself;
* ``anomaly`` (``ANOMALY_OUTLIER``): the anomaly score in [0, 1].
The ``(code, source)`` pairs of one assessment are unique (the persistence layer keys on them).

Invalid inputs (wrong feature schema, a threshold outside 0..100, a model output outside [0, 1]) raise
instead of producing a weaker assessment: a failed analysis leaves the invoice un-payable (fail closed).
"""

from __future__ import annotations

import math
from typing import Final

from paycheck.contracts import (
    FEATURE_SCHEMA_HASH,
    FeatureVector,
    ReasonCode,
    ReasonDetail,
    RiskAssessment,
    band_for_score,
)
from paycheck.errors import IntegrityFailure
from paycheck.interfaces import LoadedModel
from paycheck.ml.explain import model_reasons
from paycheck.risk.rules import evaluate_rules

__all__ = ["ANOMALY_FLOOR", "ML_ACKNOWLEDGEMENT_SCORE", "MODEL_REASON_TOP_K", "assess"]

ANOMALY_FLOOR: Final = 40
ML_ACKNOWLEDGEMENT_SCORE: Final = 85
MODEL_REASON_TOP_K: Final = 5


def _threshold(value: object, *, what: str) -> int:
    if type(value) is not int or not 0 <= value <= 100:
        raise ValueError(f"{what} must be an integer in 0..100")
    return value


def _unit_interval(value: object, *, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise IntegrityFailure(detail=f"model returned an invalid {what}")
    return float(value)


def assess(features: FeatureVector, model: LoadedModel | None, *, default_hold_threshold: int) -> RiskAssessment:
    """Assess one invoice (see the module docstring for the exact combination rules)."""
    if not isinstance(features, FeatureVector):
        raise TypeError("features must be a FeatureVector")
    if features.schema_hash != FEATURE_SCHEMA_HASH:
        raise ValueError("feature vector was built for a different feature schema")
    default_threshold = _threshold(default_hold_threshold, what="default_hold_threshold")

    fired = evaluate_rules(features)
    hits = tuple(rule.hit() for rule in fired)
    rule_floor = max((rule.floor for rule in fired), default=0)
    rule_hold = any(rule.hold for rule in fired)
    reasons: list[ReasonDetail] = [
        ReasonDetail(code=rule.reason, contribution=rule.floor / 100.0, source="rule", detail=rule.detail(features))
        for rule in fired
    ]
    acknowledgements: list[ReasonCode] = []
    for rule in fired:
        if rule.acknowledgement_required and rule.reason not in acknowledgements:
            acknowledgements.append(rule.reason)

    if model is None:
        return RiskAssessment(
            score=rule_floor,
            band=band_for_score(rule_floor),
            ml_probability=None,
            anomaly_score=None,
            anomaly_flag=False,
            rule_floor=rule_floor,
            ml_score=None,
            hold_threshold_applied=None,
            hold_required=rule_hold,
            rule_hits=hits,
            reasons=tuple(reasons),
            contributions={},
            model_id=None,
            model_sha256=None,
            scorer="rules-only",
            acknowledgements_required=tuple(acknowledgements),
        )

    scorer = model.scorer_kind
    if scorer not in ("native", "python"):
        raise ValueError("model.scorer_kind must be 'native' or 'python'")
    model_threshold = getattr(model, "hold_threshold", None)
    hold_threshold = default_threshold if model_threshold is None else _threshold(model_threshold, what="model hold_threshold")
    output = model.predict(features)
    probability = _unit_interval(output.probability, what="probability")
    anomaly_score = None if output.anomaly_score is None else _unit_interval(output.anomaly_score, what="anomaly score")
    anomaly_threshold = model.anomaly_threshold
    anomaly_flag = anomaly_score is not None and anomaly_threshold is not None and anomaly_score >= anomaly_threshold

    ml_score = min(max(round(100.0 * probability), 0), 100)
    score = max(rule_floor, ml_score, ANOMALY_FLOOR if anomaly_flag else 0)
    hold = rule_hold or ml_score >= hold_threshold

    if ml_score >= min(hold_threshold, ML_ACKNOWLEDGEMENT_SCORE):
        reasons.append(
            ReasonDetail(
                code=ReasonCode.ML_HIGH_RISK,
                contribution=probability,
                source="model",
                detail=f"p={probability:.3f}; ml score {ml_score} (hold threshold {hold_threshold})",
            )
        )
    rule_codes = {rule.reason for rule in fired}
    reasons.extend(model_reasons(output.contributions, features, top_k=MODEL_REASON_TOP_K, exclude=rule_codes))
    if anomaly_flag and anomaly_score is not None and anomaly_threshold is not None:
        reasons.append(
            ReasonDetail(
                code=ReasonCode.ANOMALY_OUTLIER,
                contribution=anomaly_score,
                source="anomaly",
                detail=f"anomaly_score={anomaly_score:.3f} (threshold {anomaly_threshold:.4g}); floor {ANOMALY_FLOOR}",
            )
        )
    if ml_score >= ML_ACKNOWLEDGEMENT_SCORE and ReasonCode.ML_HIGH_RISK not in acknowledgements:
        acknowledgements.append(ReasonCode.ML_HIGH_RISK)

    return RiskAssessment(
        score=score,
        band=band_for_score(score),
        ml_probability=probability,
        anomaly_score=anomaly_score,
        anomaly_flag=anomaly_flag,
        rule_floor=rule_floor,
        ml_score=ml_score,
        hold_threshold_applied=hold_threshold,
        hold_required=hold,
        rule_hits=hits,
        reasons=tuple(reasons),
        contributions={name: float(value) for name, value in output.contributions.items()},
        model_id=model.model_id,
        model_sha256=model.sha256,
        scorer=scorer,
        acknowledgements_required=tuple(acknowledgements),
    )
