"""Empirical checks of the scikit-learn 1.9.1 behaviour the exporters depend on.

If a future scikit-learn changes any of these, this file fails first and points at the assumption, before
the (more indirect) parity tests do. Findings are summarised in docs/handoff/serving.md.
"""

from __future__ import annotations

import math

import numpy as np
import paycheck_tests_support as support
import pytest
from scipy.special import expit, logit
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.ensemble._iforest import _average_path_length
from sklearn.isotonic import IsotonicRegression
from sklearn.tree import DecisionTreeClassifier


@pytest.fixture(scope="module")
def data():
    return support.generic_dataset(300, 5, seed=3)


def test_version_under_test() -> None:
    import sklearn

    assert sklearn.__version__.startswith("1.9."), "exporters were verified against scikit-learn 1.9.x"


def test_classifier_tree_value_holds_fractions(data) -> None:
    x, y = data
    rf = RandomForestClassifier(n_estimators=5, class_weight="balanced", random_state=0).fit(x, y)
    for est in rf.estimators_:
        value = est.tree_.value
        assert np.allclose(value[:, 0, :].sum(axis=1), 1.0, atol=1e-12)
        leaves = est.apply(x.astype(np.float32))
        assert np.array_equal(est.predict_proba(x), value[leaves, 0, :])  # returned unnormalised


def test_trees_cast_inputs_to_float32() -> None:
    x = np.array([[0.1], [0.2], [0.3], [0.4]])
    stump = DecisionTreeClassifier(max_depth=1, random_state=0).fit(x, [0, 0, 1, 1])
    threshold = float(stump.tree_.threshold[0])
    assert threshold == (float(np.float32(0.2)) + float(np.float32(0.3))) / 2.0  # midpoint of float32 values
    above = float(np.nextafter(threshold, np.inf))  # > threshold in binary64, but float32(above) == 0.25
    assert float(np.float32(above)) <= threshold
    assert stump.predict([[above]])[0] == 0  # went LEFT: sklearn compares float32(x) <= threshold
    assert stump.apply([[above]])[0] == stump.tree_.children_left[0]


def test_gradient_boosting_raw_prediction_structure(data) -> None:
    x, y = data
    gb = GradientBoostingClassifier(n_estimators=20, max_depth=3, learning_rate=0.2, random_state=0).fit(x, y)
    prior = gb.init_.class_prior_[1]
    eps = np.finfo(np.float64).eps
    clipped = min(max(prior, eps), 1 - eps)
    init = gb._raw_predict_init(x[:2]).ravel()
    # scipy's logit is not the naive log(p / (1 - p)): they differ in the last bits, which is why the
    # exporter reads base_score from _raw_predict_init instead of recomputing the logit.
    assert init.tolist() == [float(logit(clipped))] * 2
    assert abs(init[0] - math.log(clipped / (1 - clipped))) <= 1e-15
    raw = np.full(len(x), gb._raw_predict_init(x[:1])[0, 0])
    x32 = x.astype(np.float32)
    for stage in gb.estimators_[:, 0]:
        raw += gb.learning_rate * stage.tree_.value[stage.apply(x32), 0, 0]
    assert np.array_equal(raw, gb.decision_function(x))
    assert np.array_equal(expit(raw), gb.predict_proba(x)[:, 1])
    # Only leaves are Newton-updated: the root value (mean residual) is not the weighted mean of the leaf
    # values below it, hence the exporter recomputes internal-node values for Saabas contributions. (Stage 0
    # is degenerate: with the prior init every Hessian is equal, so both means are ~0.)
    t = gb.estimators_[1, 0].tree_
    leaves = np.flatnonzero(t.children_left == -1)
    leaf_mean = float(np.sum(t.weighted_n_node_samples[leaves] * t.value[leaves, 0, 0]) / t.weighted_n_node_samples[0])
    assert abs(leaf_mean - t.value[0, 0, 0]) > 1e-3


def test_isolation_forest_score_structure(data) -> None:
    x, _ = data
    for max_features in (1.0, 0.6):
        iforest = IsolationForest(n_estimators=10, max_samples=50, max_features=max_features, random_state=0).fit(x)
        subsample = iforest._max_features != iforest.n_features_in_
        assert subsample == (max_features != 1.0)
        depths = np.zeros(len(x))
        for t, (est, features) in enumerate(zip(iforest.estimators_, iforest.estimators_features_, strict=True)):
            xs = x[:, features] if subsample else x
            leaves = est.apply(xs.astype(np.float32))
            assert np.array_equal(iforest._decision_path_lengths[t], est.tree_.compute_node_depths())
            depths += iforest._decision_path_lengths[t][leaves] + iforest._average_path_length_per_tree[t][leaves] - 1.0
        c = _average_path_length([iforest._max_samples])[0]
        assert np.array_equal(2 ** (-depths / (len(iforest.estimators_) * c)), -iforest.score_samples(x))
        assert iforest._max_samples == iforest.max_samples_


def test_numpy_simd_power_differs_from_libm_by_at_most_one_ulp() -> None:
    """numpy dispatches float64 power to SIMD (SVML) kernels on AVX-512 CPUs, while both PayCheck scorers
    call the C library's exp2. The difference bounds IsolationForest parity at ~1e-16 (CPU-dependent)."""
    z = -np.linspace(0.2, 1.5, 20001)
    numpy_values = 2.0**z
    for libm in (math.pow, lambda _base, v: math.exp2(v)):
        libm_values = np.array([libm(2.0, v) for v in z])
        ulps = np.abs(numpy_values - libm_values) / np.spacing(libm_values)
        assert float(np.max(ulps)) <= 1.0


def test_isotonic_predict_equals_numpy_interp(data) -> None:
    x, y = data
    p = np.clip(x[:, 0] / 4 + 0.5, 0, 1)
    iso = IsotonicRegression(out_of_bounds="clip").fit(p, y)
    probe = np.linspace(-0.5, 1.5, 4001)
    assert np.array_equal(iso.predict(probe), np.interp(probe, iso.X_thresholds_, iso.y_thresholds_))
    assert np.all(np.diff(iso.X_thresholds_) > 0)
