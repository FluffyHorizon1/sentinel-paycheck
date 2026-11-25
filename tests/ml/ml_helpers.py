"""Test helpers shared by the ML tests (imported by name; no fixtures here)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from paycheck.ml.evaluate import ml_score

SEED = 20261125


def fake_assess(features: Any, model: Any, *, default_hold_threshold: int) -> SimpleNamespace:
    """Stand-in for ``paycheck.risk.assess``: a bank-change rule (floor 85, hold) plus the ML score."""
    rule_hold = features.get("bank_details_changed") >= 0.5
    ml = 0
    threshold = default_hold_threshold
    if model is not None:
        ml = int(ml_score([model.predict(features).probability])[0])
        threshold = model.hold_threshold
    score = max(85 if rule_hold else 0, ml)
    return SimpleNamespace(hold_required=bool(rule_hold or ml >= threshold), score=score)
