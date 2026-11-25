"""Benchmark harness: statistics and an end-to-end run on a small bundle."""

from __future__ import annotations

import numpy as np
import pytest

from paycheck.crypto.signing import public_key_bytes
from paycheck.ml.bench import bootstrap_median_ci, main, run_benchmark, synthetic_rows


def test_bootstrap_ci_brackets_the_median() -> None:
    samples = np.random.default_rng(0).lognormal(size=31)
    median, low, high = bootstrap_median_ci(samples, resamples=2000)
    assert low <= median <= high and median == float(np.median(samples))
    assert bootstrap_median_ci(samples, resamples=2000) == (median, low, high)  # deterministic
    with pytest.raises(ValueError):
        bootstrap_median_ci([1.0])


def test_synthetic_rows_are_deterministic() -> None:
    assert np.array_equal(synthetic_rows(10, seed=1), synthetic_rows(10, seed=1))


def test_run_benchmark_small(bundle, signing_key, capsys) -> None:
    report = run_benchmark(bundle, public_key_bytes(signing_key), reps=30, warmup=1, calls=3, batch=20, resamples=200)
    scorers = {m["scorer"] for m in report["measurements"]}
    assert "python" in scorers
    assert {m["metric"] for m in report["measurements"]} == {"classifier_predict", "invoice_predict", "batch_throughput"}
    for m in report["measurements"]:
        assert m["reps"] == 30 and m["ci_low"] <= m["median"] <= m["ci_high"] and m["median"] > 0
    with pytest.raises(ValueError):
        run_benchmark(bundle, public_key_bytes(signing_key), reps=10)
    import base64

    key = base64.b64encode(public_key_bytes(signing_key)).decode()
    assert main(["--bundle", str(bundle), "--public-key", key, "--reps", "30", "--warmup", "1", "--calls", "2",
                 "--batch", "10", "--resamples", "100"]) == 0
    assert "invoice_predict" in capsys.readouterr().out
