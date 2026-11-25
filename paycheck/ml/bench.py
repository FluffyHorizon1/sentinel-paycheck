"""Benchmark the Python and native scorers on a signed bundle.

    python -m paycheck.ml.bench --bundle models/<model_id> [--public-key BASE64] [--reps 30] [--json]

The public key defaults to ``$PAYCHECK_MODEL_PUBLIC_KEY``; the bundle is verified exactly as in serving.
Three measurements per scorer, each repeated ``--reps`` (>= 30) times after ``--warmup`` discarded runs,
with the garbage collector paused while timing (as ``timeit`` does):

* ``classifier_predict``: one classifier evaluation (``scorer.predict(x)``), per call;
* ``invoice_predict``: the full per-invoice path ``LoadedModel.predict(FeatureVector)`` (classifier,
  Saabas contributions and anomaly score), per call;
* ``batch_throughput``: ``predict_batch`` over ``--batch`` rows, in rows per second.

Each repetition yields one sample (mean over ``--calls`` calls, or one batch). Reported: median and a
percentile-bootstrap 95 % confidence interval of the median (``--resamples`` resamples, fixed seed).
Inputs are synthetic feature rows (Bernoulli(0.2) indicators, Gaussian elsewhere) from a fixed seed.
"""

from __future__ import annotations

import argparse
import base64
import gc
import json
import os
import platform
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import numpy.typing as npt

from paycheck.contracts import FEATURE_NAMES, FeatureVector
from paycheck.ml import native as native_scorer
from paycheck.ml.explain import BINARY_FEATURES
from paycheck.ml.serving import BundleModel, load_model_bundle

__all__ = ["Measurement", "bootstrap_median_ci", "main", "run_benchmark", "synthetic_rows"]

FloatArray = npt.NDArray[np.float64]


@dataclass(frozen=True)
class Measurement:
    scorer: str
    metric: str
    unit: str
    median: float
    ci_low: float
    ci_high: float
    reps: int


def bootstrap_median_ci(samples: Sequence[float], *, resamples: int = 5000, seed: int = 0,
                        confidence: float = 0.95) -> tuple[float, float, float]:
    """``(median, lower, upper)``: percentile bootstrap CI of the median."""
    data = np.asarray(samples, dtype=np.float64)
    if data.size < 2:
        raise ValueError("at least two samples are required")
    rng = np.random.default_rng(seed)
    medians = np.median(data[rng.integers(0, data.size, size=(resamples, data.size))], axis=1)
    alpha = (1.0 - confidence) / 2.0
    low, high = np.quantile(medians, [alpha, 1.0 - alpha])
    return float(np.median(data)), float(low), float(high)


def synthetic_rows(n_rows: int, *, seed: int = 0) -> FloatArray:
    """Deterministic feature rows over the serving schema."""
    rng = np.random.default_rng(seed)
    rows = rng.normal(size=(n_rows, len(FEATURE_NAMES)))
    for index, name in enumerate(FEATURE_NAMES):
        if name in BINARY_FEATURES:
            rows[:, index] = (rng.random(n_rows) < 0.2).astype(np.float64)
    return rows


def _repeat(fn: Callable[[], float], *, reps: int, warmup: int) -> list[float]:
    for _ in range(warmup):
        fn()
    samples = []
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(reps):
            samples.append(fn())
    finally:
        if gc_was_enabled:
            gc.enable()
    return samples


def _measure(model: BundleModel, rows: FloatArray, *, reps: int, warmup: int, calls: int, batch: int,
             resamples: int) -> list[Measurement]:
    vectors = [FeatureVector(values=tuple(float(v) for v in row)) for row in rows[:calls]]
    singles = [np.ascontiguousarray(row) for row in rows[:calls]]
    matrix = np.ascontiguousarray(np.resize(rows, (batch, rows.shape[1])))
    classifier = model.classifier

    def classifier_predict() -> float:
        start = time.perf_counter_ns()
        for x in singles:
            classifier.predict(x)
        return (time.perf_counter_ns() - start) / 1e3 / len(singles)

    def invoice_predict() -> float:
        start = time.perf_counter_ns()
        for fv in vectors:
            model.predict(fv)
        return (time.perf_counter_ns() - start) / 1e3 / len(vectors)

    def batch_throughput() -> float:
        start = time.perf_counter_ns()
        classifier.predict_batch(matrix)
        return batch / ((time.perf_counter_ns() - start) / 1e9)

    results = []
    for metric, unit, fn in (
        ("classifier_predict", "us/call", classifier_predict),
        ("invoice_predict", "us/call", invoice_predict),
        ("batch_throughput", "rows/s", batch_throughput),
    ):
        samples = _repeat(fn, reps=reps, warmup=warmup)
        median, low, high = bootstrap_median_ci(samples, resamples=resamples)
        results.append(Measurement(model.scorer_kind, metric, unit, median, low, high, reps))
    return results


def run_benchmark(bundle: Path, public_key: bytes, *, reps: int = 30, warmup: int = 5, calls: int = 200,
                  batch: int = 2000, resamples: int = 5000, seed: int = 0) -> dict[str, object]:
    """Run every measurement for the Python scorer and, if available, the native scorer."""
    if reps < 30:
        raise ValueError("at least 30 repetitions are required")
    rows = synthetic_rows(max(calls, 64), seed=seed)
    python_model = load_model_bundle(bundle, public_key=public_key, prefer_native=False)
    models = [python_model]
    native_model = load_model_bundle(bundle, public_key=public_key, prefer_native=True)
    if native_model.scorer_kind == "native":
        models.append(native_model)
    measurements = [m for model in models for m in _measure(model, rows, reps=reps, warmup=warmup, calls=calls,
                                                             batch=batch, resamples=resamples)]
    library = native_scorer.load_library()
    classifier_model = python_model.classifier_model
    anomaly_model = python_model.anomaly_model
    return {
        "model_id": python_model.model_id,
        "classifier": {"kind": classifier_model.kind, "trees": classifier_model.n_trees,
                       "nodes": sum(t.n_nodes for t in classifier_model.trees)},
        "anomaly": None if anomaly_model is None else {
            "trees": anomaly_model.n_trees, "nodes": sum(t.n_nodes for t in anomaly_model.trees),
        },
        "environment": {"python": platform.python_version(), "numpy": np.__version__, "machine": platform.machine(),
                        "cpus": os.cpu_count(), "native": library.version if library else None},
        "settings": {"reps": reps, "warmup": warmup, "calls": calls, "batch": batch, "resamples": resamples},
        "measurements": [asdict(m) for m in measurements],
    }


def _format(report: dict[str, object]) -> str:
    lines = [f"bundle {report['model_id']}  classifier {report['classifier']}  anomaly {report['anomaly']}",
             f"environment {report['environment']}  settings {report['settings']}", ""]
    lines.append(f"{'scorer':8} {'metric':20} {'median':>14} {'95% CI (bootstrap)':>30}  unit")
    measurements = report["measurements"]
    if not isinstance(measurements, list):
        raise TypeError("malformed benchmark report")
    for m in measurements:
        lines.append(f"{m['scorer']:8} {m['metric']:20} {m['median']:14.4g} "
                     f"{'[' + format(m['ci_low'], '.4g') + ', ' + format(m['ci_high'], '.4g') + ']':>30}  {m['unit']}")
    by_metric: dict[str, dict[str, float]] = {}
    for m in measurements:
        by_metric.setdefault(m["metric"], {})[m["scorer"]] = m["median"]
    for metric, values in by_metric.items():
        if "native" in values and "python" in values:
            ratio = values["python"] / values["native"] if metric != "batch_throughput" else values["native"] / values["python"]
            lines.append(f"speed-up native vs python, {metric}: {ratio:.1f}x")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m paycheck.ml.bench", description=__doc__.splitlines()[0])
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--public-key", default=os.environ.get("PAYCHECK_MODEL_PUBLIC_KEY"),
                        help="base64 Ed25519 public key (default: $PAYCHECK_MODEL_PUBLIC_KEY)")
    parser.add_argument("--reps", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--calls", type=int, default=200)
    parser.add_argument("--batch", type=int, default=2000)
    parser.add_argument("--resamples", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    if not args.public_key:
        parser.error("a public key is required (--public-key or PAYCHECK_MODEL_PUBLIC_KEY)")
    public_key = base64.b64decode(args.public_key, validate=True)
    report = run_benchmark(args.bundle, public_key, reps=args.reps, warmup=args.warmup, calls=args.calls,
                           batch=args.batch, resamples=args.resamples, seed=args.seed)
    print(json.dumps(report, indent=2) if args.json else _format(report))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
