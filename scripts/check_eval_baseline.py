#!/usr/bin/env python3
"""Fail when a fresh corpus evaluation regresses against the committed reports baseline (#30).

Higher-is-better scores (precision, PR-AUC, recall) may fall by at most ``SCORE_TOLERANCE``.
False-positive rate may rise by at most that much. Python/C++ bundle probability parity may rise by
at most ``PARITY_TOLERANCE`` above the baseline (the committed figure is 0). A missing metric is a
failure: the run did not produce the comparison the baseline records.

The per-run check alone lets a metric slide by just under the tolerance each time the baseline is refreshed. An
optional third file, the pinned reference (``reports/evaluation-reference.json``), bounds the total move: each
metric may differ from its pinned value by at most ``CUMULATIVE_TOLERANCE`` (parity keeps ``PARITY_TOLERANCE``).
The reference only changes in a reviewed commit that records why (#116).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SCORE_TOLERANCE = 0.01
CUMULATIVE_TOLERANCE = 0.02
PARITY_TOLERANCE = 1e-6
PARITY_SUFFIX = "bundle_probability_parity_max_abs_diff"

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


def _moved(path: str, before: float, after: float, higher_is_better: bool, tolerance: float, label: str) -> str | None:
    if higher_is_better and after < before - tolerance:
        return f"{path}: {after:.6f} is below {label} {before:.6f} by more than {tolerance}"
    if not higher_is_better and after > before + tolerance:
        return f"{path}: {after:.6f} is above {label} {before:.6f} by more than {tolerance}"
    return None


def reference_regressions(reference: dict[str, Any], candidate: dict[str, Any]) -> list[str]:
    """Return one line per metric whose total move from the pinned reference exceeds the cumulative limit."""
    pinned = reference.get("metrics")
    if not isinstance(pinned, dict):
        return ["reference: no metrics map"]
    found: list[str] = []
    for path, higher_is_better in METRICS:
        value = pinned.get(path)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            found.append(f"{path}: missing from the pinned reference")
            continue
        try:
            after = _lookup(candidate, path)
        except KeyError:
            found.append(f"{path}: missing from the new evaluation")
            continue
        tolerance = PARITY_TOLERANCE if path.endswith(PARITY_SUFFIX) else CUMULATIVE_TOLERANCE
        line = _moved(path, float(value), after, higher_is_better, tolerance, "the pinned reference")
        if line:
            found.append(line)
    return found


def regressions(baseline: dict[str, Any], candidate: dict[str, Any], reference: dict[str, Any] | None = None) -> list[str]:
    """Return one line per metric that moved the wrong way, or is missing from the candidate.

    With a pinned reference, also report metrics whose total move from that reference exceeds
    the cumulative limit.
    """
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
        tolerance = PARITY_TOLERANCE if path.endswith(PARITY_SUFFIX) else SCORE_TOLERANCE
        line = _moved(path, before, after, higher_is_better, tolerance, "baseline")
        if line:
            found.append(line)
    if reference is not None:
        found.extend(reference_regressions(reference, candidate))
    return found


def main(argv: list[str]) -> int:
    if len(argv) not in (3, 4):
        print("usage: check_eval_baseline.py BASELINE.json CANDIDATE.json [REFERENCE.json]", file=sys.stderr)
        return 2
    baseline = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    candidate = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    reference = json.loads(Path(argv[3]).read_text(encoding="utf-8")) if len(argv) == 4 else None
    found = regressions(baseline, candidate, reference)
    if found:
        print("evaluation regressed against the committed baseline or the pinned reference:", file=sys.stderr)
        for line in found:
            print(f"  {line}", file=sys.stderr)
        return 1
    print(f"evaluation matches the baseline within tolerance ({len(METRICS)} metrics)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
