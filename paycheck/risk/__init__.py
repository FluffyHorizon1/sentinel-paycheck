"""Risk engine: deterministic hard rules plus the signed ML model (see :mod:`paycheck.risk.engine`).

``assess(features, model, *, default_hold_threshold) -> RiskAssessment`` implements
:class:`paycheck.interfaces.Assess`; :data:`HARD_RULES` documents every rule and its rationale.
"""

from paycheck.risk.engine import ANOMALY_FLOOR, ML_ACKNOWLEDGEMENT_SCORE, MODEL_REASON_TOP_K, assess
from paycheck.risk.rules import HARD_RULES, HardRule, evaluate_rules

__all__ = [
    "ANOMALY_FLOOR",
    "HARD_RULES",
    "ML_ACKNOWLEDGEMENT_SCORE",
    "MODEL_REASON_TOP_K",
    "HardRule",
    "assess",
    "evaluate_rules",
]
