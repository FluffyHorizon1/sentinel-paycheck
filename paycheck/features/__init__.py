"""Deterministic feature engineering shared by training replay and live scoring (CITY2161).

``build_features`` implements :class:`paycheck.interfaces.BuildFeatures`; every definition is documented
in :mod:`paycheck.features.builder`. ``describe_feature`` renders an operator-facing, PII-free sentence for
one feature value. See ``docs/handoff/ml.md``.
"""

from paycheck.features.builder import build_features, feature_dict
from paycheck.features.describe import describe_feature

__all__ = ["build_features", "describe_feature", "feature_dict"]
