"""Exporter correctness: PCTREE/1 + Python scorer reproduce scikit-learn 1.9.1 to <= 1e-12 (mostly bit-exact).

Probe rows include, for *every* internal node, a path-directed row that reaches the node and varies the
split feature over the threshold, its binary64 neighbours, the bracketing float32 values, their midpoint
and the midpoint's neighbours (``np.nextafter``), plus Gaussian rows and the training data.
"""

from __future__ import annotations

import numpy as np
import paycheck_tests_support as support
import pytest
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression

from paycheck.ml.export import (
    ExportError,
    calibration_from_isotonic,
    export_gradient_boosting,
    export_isolation_forest,
    export_random_forest,
    verify_export_parity,
    with_calibration,
)
from paycheck.ml.model_format import TreeModel, parse_pctree, write_pctree
from paycheck.ml.pyscorer import PyScorer, adversarial_probes

N_FEATURES = 6
NAMES = tuple(f"x{i}" for i in range(N_FEATURES))


@pytest.fixture(scope="module")
def data() -> tuple[np.ndarray, np.ndarray]:
    return support.generic_dataset(400, N_FEATURES, seed=11)


def _probes(model: TreeModel, x: np.ndarray) -> np.ndarray:
    total_nodes = sum(int(np.sum(t.feature >= 0)) for t in model.trees)
    return np.vstack([adversarial_probes(model, max_nodes=total_nodes, n_random=64, seed=5), x[:200]])


def _through_text(model: TreeModel) -> PyScorer:
    """Score from the *serialised* file, as serving does."""
    return PyScorer(parse_pctree(write_pctree(model), expected_features=NAMES))


def _naive_float64_predict(model: TreeModel, rows: np.ndarray) -> np.ndarray:
    """A deliberately wrong scorer (no float32 cast) used to prove the probes are adversarial."""
    out = []
    for row in rows:
        acc = model.base_score if model.kind == "gb" else 0.0
        for tree in model.trees:
            n = 0
            while tree.feature[n] >= 0:
                n = tree.left[n] if row[tree.feature[n]] <= tree.threshold[n] else tree.right[n]
            acc += tree.value[n]
        out.append(acc if model.kind == "gb" else acc / model.n_trees)
    return np.array(out)


RF_CONFIGS = {
    "default": dict(n_estimators=25, random_state=0),
    "shallow_sqrt": dict(n_estimators=40, max_depth=4, max_features="sqrt", random_state=1),
    "balanced_minleaf": dict(n_estimators=20, class_weight="balanced", min_samples_leaf=5, random_state=2),
    "no_bootstrap_maxleaf": dict(n_estimators=15, bootstrap=False, max_leaf_nodes=12, random_state=3),
}


@pytest.mark.parametrize("config", RF_CONFIGS, ids=list(RF_CONFIGS))
def test_random_forest_bit_exact(data, config: str) -> None:
    x, y = data
    rf = RandomForestClassifier(**RF_CONFIGS[config]).fit(x, y)
    model = export_random_forest(rf, feature_names=NAMES)
    probes = _probes(model, x)
    reference = rf.predict_proba(probes)[:, 1]
    ours = _through_text(model).predict_batch(probes)
    assert np.array_equal(ours, reference), float(np.max(np.abs(ours - reference)))
    assert verify_export_parity(rf, model) == 0.0


GB_CONFIGS = {
    "default": dict(n_estimators=40, max_depth=3, random_state=0),
    "zero_init": dict(n_estimators=30, max_depth=3, init="zero", random_state=1),
    "subsample_lr": dict(n_estimators=50, max_depth=4, subsample=0.7, learning_rate=0.3, random_state=2),
    "best_first": dict(n_estimators=25, max_leaf_nodes=6, learning_rate=0.05, random_state=3),
    "stumps_many": dict(n_estimators=150, max_depth=1, learning_rate=0.5, random_state=4),
}


@pytest.mark.parametrize("config", GB_CONFIGS, ids=list(GB_CONFIGS))
def test_gradient_boosting_parity(data, config: str) -> None:
    x, y = data
    weights = np.where(y == 1, 2.0, 1.0) if config == "subsample_lr" else None
    gb = GradientBoostingClassifier(**GB_CONFIGS[config]).fit(x, y, sample_weight=weights)
    model = export_gradient_boosting(gb, feature_names=NAMES)
    probes = _probes(model, x)
    scorer = _through_text(model)
    # Raw log-odds: pure IEEE additions/multiplications in the same order -> bit-exact.
    assert np.array_equal(scorer.raw_batch(probes), gb.decision_function(probes))
    # Probability: scipy expit and our sigmoid both use libm exp -> bit-exact here, <= 1e-12 required.
    gap = float(np.max(np.abs(scorer.predict_batch(probes) - gb.predict_proba(probes)[:, 1])))
    assert gap <= 1e-12
    assert verify_export_parity(gb, model) <= 1e-12


def test_gradient_boosting_base_score_and_internal_values(data) -> None:
    x, y = data
    gb = GradientBoostingClassifier(n_estimators=10, max_depth=3, random_state=0).fit(x, y)
    model = export_gradient_boosting(gb, feature_names=NAMES)
    prior = float(np.mean(y))
    assert model.base_score == pytest.approx(np.log(prior / (1 - prior)), abs=1e-15)
    assert model.base_score == float(gb._raw_predict_init(x[:1])[0, 0])
    for stage, tree in zip(gb.estimators_[:, 0], model.trees, strict=True):
        w = stage.tree_.weighted_n_node_samples
        for node in np.flatnonzero(tree.feature >= 0):
            left, right = tree.left[node], tree.right[node]
            w_left, w_right = _subtree_weight(tree, w, left), _subtree_weight(tree, w, right)
            expected = (w_left * tree.value[left] + w_right * tree.value[right]) / (w_left + w_right)
            assert tree.value[node] == pytest.approx(expected, rel=1e-12, abs=1e-15)


def _subtree_weight(tree, weights, node: int) -> float:
    if tree.feature[node] < 0:
        return float(weights[node])
    return _subtree_weight(tree, weights, tree.left[node]) + _subtree_weight(tree, weights, tree.right[node])


IF_CONFIGS = {
    "all_features": dict(n_estimators=40, max_samples=64, random_state=0),
    "feature_subsample": dict(n_estimators=40, max_samples=64, max_features=0.5, random_state=1),
    "int_features_bootstrap": dict(n_estimators=30, max_samples=100, max_features=3, bootstrap=True, random_state=2),
    "auto_samples_contamination": dict(n_estimators=25, contamination=0.1, random_state=3),
    "tiny_psi": dict(n_estimators=20, max_samples=2, random_state=4),
}


@pytest.mark.parametrize("config", IF_CONFIGS, ids=list(IF_CONFIGS))
def test_isolation_forest_parity(data, config: str) -> None:
    x, _ = data
    iforest = IsolationForest(**IF_CONFIGS[config]).fit(x)
    model = export_isolation_forest(iforest, feature_names=NAMES)
    probes = _probes(model, x)
    ours = _through_text(model).predict_batch(probes)
    reference = -iforest.score_samples(probes)
    # The only difference: numpy's SIMD (SVML) power vs libm pow, at most one ulp (~1.1e-16).
    assert float(np.max(np.abs(ours - reference))) <= 1e-12
    assert np.all((ours > 0.0) & (ours <= 1.0))
    assert verify_export_parity(iforest, model) <= 1e-12


def test_isolation_forest_feature_remap_is_required(data) -> None:
    x, _ = data
    iforest = IsolationForest(n_estimators=30, max_samples=64, max_features=0.5, random_state=1).fit(x)
    model = export_isolation_forest(iforest, feature_names=NAMES)
    # sklearn's per-tree feature ids index X[:, estimators_features_[t]]; using them as global ids is wrong.
    unmapped = TreeModel(
        kind="iforest", feature_names=NAMES, max_samples=model.max_samples,
        trees=tuple(
            type(t)(feature=np.where(t.feature >= 0, est.tree_.feature, -1), threshold=t.threshold, left=t.left,
                    right=t.right, value=t.value)
            for t, est in zip(model.trees, iforest.estimators_, strict=True)
        ),
    )
    probes = _probes(model, x)
    wrong = PyScorer(unmapped).predict_batch(probes)
    assert float(np.max(np.abs(wrong - -iforest.score_samples(probes)))) > 1e-3


@pytest.mark.parametrize("kind", ["rf", "gb"])
def test_probes_defeat_a_naive_float64_scorer(data, kind: str) -> None:
    x, y = data
    estimator = (RandomForestClassifier(n_estimators=10, random_state=0) if kind == "rf"
                 else GradientBoostingClassifier(n_estimators=20, max_depth=3, random_state=0)).fit(x, y)
    model = export_random_forest(estimator, feature_names=NAMES) if kind == "rf" else export_gradient_boosting(
        estimator, feature_names=NAMES)
    probes = _probes(model, x)
    reference = estimator.predict_proba(probes)[:, 1] if kind == "rf" else estimator.decision_function(probes)
    naive = _naive_float64_predict(model, probes)
    mismatches = int(np.sum(naive != reference))
    assert mismatches > 0, "probes must exercise the float32 decision rule"
    assert np.array_equal(PyScorer(model).raw_batch(probes), reference)


def test_isotonic_calibration_parity(data) -> None:
    x, y = data
    gb = GradientBoostingClassifier(n_estimators=30, max_depth=3, random_state=0).fit(x[:250], y[:250])
    iso = IsotonicRegression(out_of_bounds="clip", increasing=True, y_min=0.0, y_max=1.0)
    iso.fit(gb.predict_proba(x[250:])[:, 1], y[250:])
    model = with_calibration(export_gradient_boosting(gb, feature_names=NAMES), calibration_from_isotonic(iso))
    probes = _probes(model, x)
    expected = np.clip(iso.predict(gb.predict_proba(probes)[:, 1]), 0.0, 1.0)
    assert float(np.max(np.abs(_through_text(model).predict_batch(probes) - expected))) <= 1e-12


def test_calibration_export_rejects_unsafe_isotonic(data) -> None:
    _, y = data
    p = np.linspace(0, 1, len(y))
    with pytest.raises(ExportError, match="clip"):
        calibration_from_isotonic(IsotonicRegression().fit(p, y))
    with pytest.raises(ExportError, match="invert"):
        calibration_from_isotonic(IsotonicRegression(out_of_bounds="clip", increasing=False).fit(p, y))


def test_exporters_reject_unsupported_configurations(data) -> None:
    x, y = data
    with pytest.raises(ExportError, match="log-loss"):
        export_gradient_boosting(GradientBoostingClassifier(loss="exponential", n_estimators=3).fit(x, y), feature_names=NAMES)
    y3 = y + (x[:, 1] > 1).astype(int)
    with pytest.raises(ExportError, match="binary"):
        export_random_forest(RandomForestClassifier(n_estimators=3).fit(x, y3), feature_names=NAMES)
    with pytest.raises(ExportError, match="log-loss"):
        export_gradient_boosting(GradientBoostingClassifier(n_estimators=3).fit(x, y3), feature_names=NAMES)
    with pytest.raises(ExportError, match="init"):
        export_gradient_boosting(
            GradientBoostingClassifier(n_estimators=3, init=DummyClassifier(strategy="most_frequent")).fit(x, y),
            feature_names=NAMES,
        )
    with pytest.raises(ExportError, match="number of features"):
        export_random_forest(RandomForestClassifier(n_estimators=3).fit(x, y), feature_names=NAMES[:-1])
    with pytest.raises(ExportError, match="fitted"):
        export_random_forest(RandomForestClassifier(), feature_names=NAMES)
    with pytest.raises(ExportError, match="RandomForestClassifier"):
        export_random_forest(GradientBoostingClassifier(n_estimators=3).fit(x, y), feature_names=NAMES)
    with pytest.raises(ExportError, match="positive class"):
        export_gradient_boosting(GradientBoostingClassifier(n_estimators=3).fit(x, 1 - y), feature_names=NAMES,
                                 positive_class=0)


def test_feature_names_of_dataframe_fits_are_checked(data) -> None:
    pd = pytest.importorskip("pandas")
    x, y = data
    frame = pd.DataFrame(x, columns=[f"col{i}" for i in range(N_FEATURES)])
    rf = RandomForestClassifier(n_estimators=3, random_state=0).fit(frame, y)
    with pytest.raises(ExportError, match="feature names"):
        export_random_forest(rf, feature_names=NAMES)
    good = RandomForestClassifier(n_estimators=3, random_state=0).fit(pd.DataFrame(x, columns=list(NAMES)), y)
    assert export_random_forest(good, feature_names=NAMES).n_trees == 3


def test_parity_check_detects_a_corrupted_export(data) -> None:
    x, y = data
    rf = RandomForestClassifier(n_estimators=5, random_state=0).fit(x, y)
    model = export_random_forest(rf, feature_names=NAMES)
    first = model.trees[0]
    shifted = type(first)(feature=first.feature, threshold=np.where(first.feature >= 0, first.threshold + 1e-3, 0.0),
                          left=first.left, right=first.right, value=first.value)
    corrupted = TreeModel(kind="rf", feature_names=NAMES, trees=(shifted, *model.trees[1:]))
    with pytest.raises(ExportError, match="disagrees"):
        verify_export_parity(rf, corrupted)
