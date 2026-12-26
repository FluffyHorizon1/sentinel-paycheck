"""Compare two signed model bundles on the same feature rows (#129).

A scikit-learn minor update is taken only after the bundle it exports has been compared with the bundle of the
version in use, on the evaluation corpus and not only on a test fixture. Typical use, with the same corpus seed,
numpy and scipy, once per scikit-learn version::

    python -m paycheck.ml.compare --a models/<id-1.9.1> --b models/<id-1.10.0> \\
        --public-key model-signing.pub.b64 --csv features.csv

Both bundles are verified and loaded with the serving loader (pure-Python scorer, so the comparison does not depend
on a native build). The report is JSON on stdout:

* ``classifier_identical`` / ``anomaly_identical``: the signed model files are byte-identical (same SHA-256);
* ``probability_max_abs`` / ``probability_mean_abs`` and ``anomaly_max_abs`` over the rows;
* ``hold_flips``: rows where the ML hold decision (``round(100 * p) >= hold_threshold``, each bundle with its own
  signed threshold, as :func:`paycheck.risk.engine.assess` applies it) differs; ``anomaly_flips`` likewise for
  ``anomaly_score >= anomaly_threshold``;
* the hold thresholds, the number of calibration knots and the scikit-learn version recorded in each manifest.

The command exits 1 when the probability difference exceeds ``--max-probability-diff`` (default 0: identical) or
there are more hold flips than ``--max-hold-flips`` (default 0), so it can gate a Dependabot PR. Accepting a
difference is a reviewed decision: record the report with the change that moves the version pins.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np
import numpy.typing as npt

from paycheck.ml.serving import BundleModel, load_model_bundle

__all__ = ["BundleDiff", "compare_bundles", "main"]


@dataclass(frozen=True, slots=True)
class BundleDiff:
    rows: int
    model_ids: tuple[str, str]
    sklearn_versions: tuple[str, str]
    classifier_identical: bool
    anomaly_identical: bool | None
    calibration_knots: tuple[int, int]
    hold_thresholds: tuple[int, int]
    probability_max_abs: float
    probability_mean_abs: float
    hold_flips: int
    anomaly_max_abs: float | None
    anomaly_flips: int | None

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def _knots(model: BundleModel) -> int:
    calibration = model.classifier_model.calibration
    return 0 if calibration is None else len(calibration[0])


def _holds(model: BundleModel, probabilities: npt.NDArray[np.float64]) -> npt.NDArray[np.bool_]:
    scores = np.clip(np.array([round(100.0 * float(p)) for p in probabilities]), 0, 100)
    return np.asarray(scores >= model.hold_threshold)


def compare_bundles(a: BundleModel, b: BundleModel, x: npt.ArrayLike) -> BundleDiff:
    """Score ``x`` with both bundles and summarise how far apart they are."""
    rows = np.asarray(x, dtype=np.float64)
    if rows.ndim != 2 or rows.shape[0] == 0:
        raise ValueError("x must be a non-empty [n, features] matrix")
    p_a, s_a = a.predict_batch(rows)
    p_b, s_b = b.predict_batch(rows)
    delta = np.abs(np.asarray(p_a, dtype=np.float64) - np.asarray(p_b, dtype=np.float64))
    anomaly_max: float | None = None
    anomaly_flips: int | None = None
    if s_a is not None and s_b is not None:
        anomaly_max = float(np.max(np.abs(np.asarray(s_a) - np.asarray(s_b))))
        if a.anomaly_threshold is not None and b.anomaly_threshold is not None:
            flags_a = np.asarray(s_a) >= a.anomaly_threshold
            flags_b = np.asarray(s_b) >= b.anomaly_threshold
            anomaly_flips = int(np.count_nonzero(flags_a != flags_b))
    anomaly_identical: bool | None = None
    if a.manifest.anomaly is not None and b.manifest.anomaly is not None:
        anomaly_identical = a.manifest.anomaly.sha256 == b.manifest.anomaly.sha256
    return BundleDiff(
        rows=int(rows.shape[0]),
        model_ids=(a.model_id, b.model_id),
        sklearn_versions=(a.manifest.training.get("sklearn", "?"), b.manifest.training.get("sklearn", "?")),
        classifier_identical=a.manifest.classifier.sha256 == b.manifest.classifier.sha256,
        anomaly_identical=anomaly_identical,
        calibration_knots=(_knots(a), _knots(b)),
        hold_thresholds=(a.hold_threshold, b.hold_threshold),
        probability_max_abs=float(np.max(delta)),
        probability_mean_abs=float(np.mean(delta)),
        hold_flips=int(np.count_nonzero(_holds(a, p_a) != _holds(b, p_b))),
        anomaly_max_abs=anomaly_max,
        anomaly_flips=anomaly_flips,
    )


def _public_key(path: Path) -> bytes:
    text = path.read_text(encoding="ascii").strip()
    key = base64.b64decode(text, validate=True)
    if len(key) != 32:
        raise ValueError("the public key file must hold base64 of 32 raw Ed25519 bytes")
    return key


def main(argv: Sequence[str] | None = None) -> int:
    from paycheck.ml.datasets import FeatureDataset

    parser = argparse.ArgumentParser(prog="python -m paycheck.ml.compare", description=__doc__.splitlines()[0])
    parser.add_argument("--a", required=True, type=Path, help="bundle directory of the version in use")
    parser.add_argument("--b", required=True, type=Path, help="bundle directory of the candidate version")
    parser.add_argument("--public-key", required=True, type=Path, help="base64 raw Ed25519 key that signed bundle A")
    parser.add_argument("--public-key-b", type=Path, default=None, help="key for bundle B (default: --public-key)")
    parser.add_argument("--csv", required=True, type=Path, help="feature CSV (FeatureDataset.to_csv / replay tool)")
    parser.add_argument("--max-probability-diff", type=float, default=0.0)
    parser.add_argument("--max-hold-flips", type=int, default=0)
    args = parser.parse_args(argv)
    key_a = _public_key(args.public_key)
    key_b = _public_key(args.public_key_b) if args.public_key_b is not None else key_a
    a = load_model_bundle(args.a, public_key=key_a, prefer_native=False)
    b = load_model_bundle(args.b, public_key=key_b, prefer_native=False)
    diff = compare_bundles(a, b, FeatureDataset.from_csv(args.csv).X)
    print(json.dumps(diff.to_json(), indent=2, sort_keys=True))
    if diff.probability_max_abs > args.max_probability_diff or diff.hold_flips > args.max_hold_flips:
        print("bundles differ beyond the accepted limits", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
