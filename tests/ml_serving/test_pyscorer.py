"""Reference scorer semantics: float32 decision rule, numerics, batch/scalar identity, Saabas identity."""

from __future__ import annotations

import math
import struct

import numpy as np
import paycheck_tests_support as support
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from paycheck.ml.model_format import Tree, TreeModel, average_path_length, parse_pctree
from paycheck.ml.pyscorer import (
    PyScorer,
    adversarial_probes,
    adversarial_values,
    float32_neighbours,
    interp_breakpoints,
    round_to_float32,
    sigmoid,
)

NAMES = support.CORPUS_NAMES
VALID = sorted((support.CORPUS_DIR / "valid").glob("*.pctree"))


def _corpus(name: str) -> PyScorer:
    return PyScorer(parse_pctree((support.CORPUS_DIR / "valid" / f"{name}.pctree").read_bytes(), expected_features=NAMES))


def test_hand_computed_rf() -> None:
    scorer = _corpus("rf_small")  # calibrated: (0.1,0.05) (0.5,0.4) (0.9,0.95)
    raw, final = scorer.predict([0.0, 0.0, 0.0])
    assert raw == (0.1 + 0.25) / 2.0
    assert final == (0.4 - 0.05) / (0.5 - 0.1) * (raw - 0.1) + 0.05
    contrib, bias = scorer.contributions([1.0, -2.0, 0.2])
    assert bias == (0.4 + 0.5) / 2.0
    assert contrib.tolist() == [(0.7 - 0.4) / 2.0, (0.2 - 0.7) / 2.0, (0.75 - 0.5) / 2.0]


def test_float32_rule_differs_from_naive_double_comparison() -> None:
    scorer = _corpus("rf_small")  # tree 1 splits f2 at 0.1 (binary64); float32(0.1) > 0.1
    assert scorer.predict([0.0, 0.0, 0.1])[0] == (0.1 + 0.75) / 2.0
    assert scorer.predict([0.0, 0.0, float(np.nextafter(np.float32(0.1), np.float32(0)))])[0] == (0.1 + 0.25) / 2.0


def test_hand_computed_gb_and_iforest() -> None:
    raw, p = _corpus("gb_small").predict([0.0, 0.0, 0.0])
    assert raw == -0.7 and p == 1.0 / (1.0 + math.exp(0.7))
    raw, score = _corpus("iforest_small").predict([-1.0, 0.0, 0.0])
    assert raw == 2.0 and score == math.exp2(-(4.0 / (2.0 * average_path_length(256))))


def test_average_path_length_matches_sklearn() -> None:
    from sklearn.ensemble._iforest import _average_path_length

    ns = [0, 1, 2, 3, 4, 10, 64, 100, 128, 255, 256, 257, 1000, 4096, 2**31 - 1]
    ours = [average_path_length(n) for n in ns]
    theirs = _average_path_length(np.array(ns)).tolist()
    assert max(abs(a - b) for a, b in zip(ours, theirs, strict=True)) <= 4e-15
    assert average_path_length(256) == 10.244770920119917


def test_round_to_float32_boundaries() -> None:
    fmax = float(np.finfo(np.float32).max)
    tie = float.fromhex("0x1.ffffffp+127")
    cases = {fmax: fmax, float(np.nextafter(tie, 0)): fmax, tie: math.inf, -tie: -math.inf, 1e300: math.inf,
             7.006e-46: 0.0, 1e-45: 1.401298464324817e-45, 0.1: 0.10000000149011612}
    got = round_to_float32(np.array(list(cases)))
    assert got.tolist() == list(cases.values())


def test_sigmoid_overflow() -> None:
    assert sigmoid(-1000.0) == 0.0 and sigmoid(1000.0) == 1.0 and sigmoid(0.0) == 0.5


def test_float32_neighbours_and_adversarial_values() -> None:
    for t in (0.1, 0.25000000745058065, -3.3, 1e-40, 123456.789):
        lo, hi = float32_neighbours(t)
        assert lo <= t < hi
        assert float(np.float32(lo)) == lo and float(np.float32(hi)) == hi
        assert float(np.nextafter(np.float32(lo), np.float32(np.inf))) == hi
        values = adversarial_values(t)
        assert t in values and lo in values and hi in values
        assert any(v > t and float(np.float32(v)) <= t for v in values) or float(np.float32(t)) > t
    assert float32_neighbours(1e39) is None


finite = st.floats(min_value=-10.0, max_value=10.0, allow_nan=False)


@settings(max_examples=300, deadline=None)
@given(
    st.lists(st.floats(-5, 5, allow_nan=False), min_size=1, max_size=12, unique=True),
    st.floats(-6, 6, allow_nan=False),
    st.randoms(use_true_random=False),
)
def test_interp_matches_numpy(xs, p, rnd) -> None:
    xs = sorted(xs)
    ys = sorted(rnd.random() for _ in xs)
    for probe in [p, *xs]:
        assert interp_breakpoints(probe, xs, ys) == float(np.interp(probe, xs, ys))


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.stem)
def test_batch_is_bit_identical_to_scalar(path) -> None:
    scorer = PyScorer(parse_pctree(path.read_bytes(), expected_features=NAMES))
    probes = adversarial_probes(scorer.model, max_nodes=64, n_random=32, seed=3)
    batch = scorer.predict_batch(probes)
    raw = scorer.raw_batch(probes)
    scalar = [scorer.predict(row) for row in probes]
    assert batch.tolist() == [s[1] for s in scalar]
    assert raw.tolist() == [s[0] for s in scalar]


def _random_model(rng: np.random.Generator, kind: str) -> TreeModel:
    trees = []
    for _ in range(int(rng.integers(1, 6))):
        n_internal = int(rng.integers(0, 6))
        feature, threshold, left, right, value = [], [], [], [], []
        # complete-ish tree built breadth-first: node i has children 2i+1, 2i+2 when internal
        total = 2 * n_internal + 1
        for i in range(total):
            internal = i < n_internal
            feature.append(int(rng.integers(0, 3)) if internal else -1)
            threshold.append(float(np.round(rng.normal(), 1)) if internal else 0.0)
            left.append(2 * i + 1 if internal else -1)
            right.append(2 * i + 2 if internal else -1)
            value.append(float(rng.random()) if kind != "gb" else float(rng.normal()))
        trees.append(Tree(feature=feature, threshold=threshold, left=left, right=right, value=value))
    return TreeModel(kind=kind, feature_names=NAMES, trees=tuple(trees), base_score=0.3 if kind == "gb" else 0.0,
                     max_samples=64 if kind == "iforest" else 0)


@settings(max_examples=150, deadline=None)
@given(st.integers(0, 2**32 - 1), st.sampled_from(["rf", "gb", "iforest"]), st.lists(finite, min_size=3, max_size=3))
def test_saabas_identity(seed, kind, x) -> None:
    scorer = PyScorer(_random_model(np.random.default_rng(seed), kind))
    raw, _ = scorer.predict(x)
    contrib, bias = scorer.contributions(x)
    assert abs(bias + float(contrib.sum()) - raw) <= 1e-12 * (1.0 + abs(raw) + abs(bias) + float(np.abs(contrib).sum()))


def test_inputs_validated() -> None:
    scorer = _corpus("gb_small")
    with pytest.raises(ValueError, match="finite"):
        scorer.predict([0.0, math.nan, 0.0])
    with pytest.raises(ValueError, match="finite"):
        scorer.predict_batch([[0.0, 0.0, math.inf]])
    with pytest.raises(ValueError, match="shape"):
        scorer.predict([0.0, 0.0])
    with pytest.raises(ValueError, match="shape"):
        scorer.predict_batch(np.zeros((2, 4)))
    assert scorer.predict_batch(np.zeros((0, 3))).shape == (0,)


def test_huge_inputs_saturate_like_float32() -> None:
    scorer = _corpus("gb_small")
    # 1e300 rounds to +inf in float32 and still compares as "greater than every threshold"
    assert scorer.predict([1e300, -1e300, 1e300]) == scorer.predict([3.4e38, -3.4e38, 3.4e38])


def test_negative_zero_and_subnormals() -> None:
    scorer = _corpus("subnormal_values")
    raw, _ = scorer.predict([0.0, 0.0, 0.0])
    assert raw == (-0.5 + -0.2) + 5e-324
    assert struct.pack("<d", scorer.predict([-0.0, -0.0, -0.0])[0]) == struct.pack("<d", raw)
