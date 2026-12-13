#!/usr/bin/env python3
"""Fail when a fresh corpus evaluation regresses against the committed reports baseline (#30).

Higher-is-better scores (precision, PR-AUC, recall) may fall by at most ``SCORE_TOLERANCE``.
False-positive rate may rise by at most that much. Python/C++ bundle probability parity may rise by
at most ``PARITY_TOLERANCE`` above the baseline (the committed figure is 0). A missing metric is a
failure: the run did not produce the comparison the baseline records.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SCORE_TOLERANCE = 0.01
PARITY_TOLERANCE = 1e-6

# (dotted path, higher_is_better)
METRICS: tuple[tuple[str, bool], ...] = (
    ("system.rules_plus_ml.metrics.precision.point", True),
    ("system.rules_plus_ml.metrics.pr_auc.point", True),
    ("system.rules_plus_ml.metrics.recall.point", True),
    ("system.rules_plus_ml.metrics.fpr.point", False),
    ("system.rules_plus_ml.bundle_probability_parity_max_abs_diff", False),
    ("classifiers.rf.metrics.precision.point", True),
    ("classifiers.rf.metrics.pr_auc.point", True),
    ("classifiers.rf.metrics.recall.point", True),
    ("classifiers.rf.metrics.fpr.point", False),
    ("classifiers.gb.metrics.precision.point", True),
    ("classifiers.gb.metrics.pr_auc.point", True),
    ("classifiers.gb.metrics.recall.point", True),
    ("classifiers.gb.metrics.fpr.point", False),
)


def _lookup(document: dict[str, Any], path: str) -> float:
    current: Any = document
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            raise KeyError(path)
        current = current[part]
    if isinstance(current, bool) or not isinstance(current, (int, float)):
        raise KeyError(path)
    return float(current)


def regressions(baseline: dict[str, Any], candidate: dict[str, Any]) -> list[str]:
    """Return one line per metric that moved the wrong way, or is missing from the candidate."""
    found: list[str] = []
    for path, higher_is_better in METRICS:
        try:
            before = _lookup(baseline, path)
        except KeyError:
            found.append(f"{path}: missing from the committed baseline")
            continue
        try:
            after = _lookup(candidate, path)
        except KeyError:
            found.append(f"{path}: missing from the new evaluation")
            continue
        tolerance = PARITY_TOLERANCE if path.endswith("bundle_probability_parity_max_abs_diff") else SCORE_TOLERANCE
        if higher_is_better and after < before - tolerance:
            found.append(f"{path}: {after:.6f} is below baseline {before:.6f} by more than {tolerance}")
        if not higher_is_better and after > before + tolerance:
            found.append(f"{path}: {after:.6f} is above baseline {before:.6f} by more than {tolerance}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: check_eval_baseline.py BASELINE.json CANDIDATE.json", file=sys.stderr)
        return 2
    baseline = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    candidate = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    found = regressions(baseline, candidate)
    if found:
        print("evaluation regressed against the committed baseline:", file=sys.stderr)
        for line in found:
            print(f"  {line}", file=sys.stderr)
        return 1
    print(f"evaluation matches the baseline within tolerance ({len(METRICS)} metrics)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
