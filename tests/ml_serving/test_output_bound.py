"""B8: accepted models can never produce a non-finite output, and a non-finite output can never pass silently.

Three layers, each tested here: the parse-time output bound (shared with the C++ parser), the score-time checks
of the Python scorer and of ``BundleModel.predict`` (typed ``ModelOutputError``, an ``IntegrityFailure``, so the
ingestion workflow records the invoice as ANALYSIS_FAILED), and the NaN-aware parity comparisons. The crafted
models are installed in real bundles and signed with the suite's test signing key, i.e. they model a compromised
pipeline or a signer tricked into signing (the review's threat model). Native-side counterparts live in
``tests/native``.
"""

from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import paycheck_tests_support as support
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import paycheck.risk
from paycheck.crypto.signing import public_key_bytes
from paycheck.errors import IntegrityFailure
from paycheck.ml import model_format
from paycheck.ml.export import ExportError, export_gradient_boosting, with_calibration
from paycheck.ml.model_format import (
    MAX_OUTPUT_BOUND,
    ModelFormatError,
    Tree,
    TreeModel,
    output_bound,
    parse_pctree,
    write_pctree,
)
from paycheck.ml.pyscorer import ModelOutputError, PyScorer, max_abs_difference
from paycheck.ml.serving import _parity_gap, load_model_bundle

NAMES = support.CORPUS_NAMES
VALID = support.CORPUS_DIR / "valid"
pctree, stump, leaf, install = support.pctree_text, support.stump, support.leaf, support.install_model
OVERFLOW_TREES = support.OVERFLOW_TREES


def load(bundle: Path, key, *, prefer_native: bool):
    return load_model_bundle(bundle, public_key=public_key_bytes(key), prefer_native=prefer_native)


# ---------------------------------------------------------------------------------------------------
# Parse-time bound
# ---------------------------------------------------------------------------------------------------


def test_output_bound_definition_matches_the_spec() -> None:
    # W = |base| + sum_t (2 * internal_t + 1) * max|v| over all nodes, in tree order (same values as test_pctree.cpp)
    corpus = {p.stem: parse_pctree(p.read_bytes(), expected_features=NAMES) for p in VALID.glob("*.pctree")}
    assert output_bound(corpus["gb_small"]) == (0.5 + 3.0 * 0.3) + 5.0 * 0.25
    assert output_bound(corpus["rf_small"]) == (0.0 + 5.0 * 0.9) + 3.0 * 0.75
    assert output_bound(corpus["iforest_small"]) == (0.0 + 3.0 * 5.5) + 1.0 * 3.0
    assert output_bound(corpus["gb_at_output_bound"]) == MAX_OUTPUT_BOUND == 1e30
    assert float(np.finfo(np.float32).max) > MAX_OUTPUT_BOUND  # every output is finite in float32 too
    assert all(output_bound(m) <= MAX_OUTPUT_BOUND for m in corpus.values())


def test_exported_models_are_far_below_the_bound(gb_models, rf_models) -> None:
    from paycheck.ml.export import export_isolation_forest, export_random_forest

    margins = {
        "gb": output_bound(export_gradient_boosting(gb_models.classifier)),
        "rf": output_bound(export_random_forest(rf_models.classifier)),
        "iforest": output_bound(export_isolation_forest(gb_models.anomaly)),
    }
    assert all(0.0 < w < 1e7 for w in margins.values()), margins  # >= 23 orders of magnitude of headroom


@pytest.mark.security
@pytest.mark.parametrize(
    ("trees", "base", "accepted"),
    [
        ([leaf("1e30")], "0.0", True),  # exactly at the limit
        ([leaf("1.0000000000000002e+30")], "0.0", False),  # the next binary64 value
        ([leaf("0.0")], "-1e30", True),
        ([leaf("0.0")], "-1.0000000000000002e+30", False),
        ([leaf("-5e29")], "5e29", True),  # 5e29 + 5e29 == 1e30 exactly
        ([leaf("-5e29"), leaf("5e-324")], "5e29", True),  # absorbed by rounding, identically in C++
        ([leaf("-5e29"), leaf("1e15")], "5e29", False),
        ([stump("0.0", "3.333333333333333e+29", "0.0")], "0.0", True),  # 3 * fl(1e30/3) rounds to 1e30
        ([stump("0.0", "3.333333333333334e+29", "0.0")], "0.0", False),
        ([stump("4e29", "0.0", "0.0")], "0.0", False),  # internal values count
        ([stump("3e29", "0.0", "0.0")], "0.0", True),
        ([leaf("1.2e27")] * 1000, "0.0", False),  # the sum over trees
        (OVERFLOW_TREES, "0.0", False),  # the review's proof of concept
    ],
)
def test_output_bound_boundary(trees, base: str, accepted: bool) -> None:
    data = pctree("gb", trees, base=base, names=NAMES)
    if accepted:
        model = parse_pctree(data, expected_features=NAMES)
        assert output_bound(model) <= MAX_OUTPUT_BOUND
    else:
        with pytest.raises(ModelFormatError, match="output bound") as info:
            parse_pctree(data, expected_features=NAMES)
        assert "e+" not in str(info.value) and "inf" not in str(info.value)  # no derived numbers are echoed


@pytest.mark.security
def test_iforest_sums_are_bounded_too() -> None:
    parse_pctree(pctree("iforest", [leaf("5e29"), leaf("5e29")], names=NAMES), expected_features=NAMES)
    for values in (["1e30", "1e30"], ["1.7976931348623157e+308"] * 2):
        with pytest.raises(ModelFormatError, match="output bound"):
            parse_pctree(pctree("iforest", [leaf(v) for v in values], names=NAMES), expected_features=NAMES)


def test_writer_scorer_and_exporter_refuse_unbounded_models(gb_models) -> None:
    huge = TreeModel(kind="gb", feature_names=NAMES, trees=(Tree(feature=[-1], threshold=[0.0], left=[-1], right=[-1],
                                                                 value=[1e308]),) * 2)
    with pytest.raises(ModelFormatError, match="output bound"):
        write_pctree(huge)  # the writer never produces a file the parsers would refuse
    with pytest.raises(ModelFormatError, match="output bound"):
        PyScorer(huge)  # in-memory models are validated on construction
    with pytest.raises(ExportError, match="output bound"):
        with_calibration(huge, ((0.0, 1.0), (0.0, 1.0)))


@pytest.mark.parametrize("rate", [math.inf, math.nan, 0.0, -0.1])
def test_learning_rate_must_be_finite_and_positive(gb_models, monkeypatch, rate: float) -> None:
    monkeypatch.setattr(gb_models.classifier, "learning_rate", rate)
    with pytest.raises(ExportError, match="learning_rate"):
        export_gradient_boosting(gb_models.classifier)


def test_huge_but_finite_learning_rate_is_caught_by_the_output_bound(gb_models, monkeypatch) -> None:
    monkeypatch.setattr(gb_models.classifier, "learning_rate", 1e29)  # every stored value is pre-multiplied by it
    with pytest.raises(ExportError, match="output bound"):
        export_gradient_boosting(gb_models.classifier)


def _random_tree(rng: np.random.Generator, magnitude: float, *, kind: str) -> Tree:
    n_internal = int(rng.integers(0, 7))
    total = 2 * n_internal + 1  # complete-ish binary tree: node i has children 2i+1, 2i+2 when internal
    values = rng.normal(size=total) * magnitude
    if kind == "iforest":
        values = np.abs(values)
    return Tree(feature=[int(rng.integers(0, 3)) if i < n_internal else -1 for i in range(total)],
                threshold=[float(rng.normal()) if i < n_internal else 0.0 for i in range(total)],
                left=[2 * i + 1 if i < n_internal else -1 for i in range(total)],
                right=[2 * i + 2 if i < n_internal else -1 for i in range(total)], value=values.tolist())


@settings(max_examples=200, deadline=None)
@given(st.integers(0, 2**32 - 1), st.sampled_from(["gb", "iforest"]), st.floats(0.0, 32.0),
       st.lists(st.floats(-1e300, 1e300, allow_nan=False), min_size=3, max_size=3))
def test_the_bound_is_sound_for_every_input(seed, kind, log10_magnitude, x) -> None:
    """|raw|, |bias| and sum|contrib| never exceed W (up to rounding), so an accepted model is always finite."""
    rng = np.random.default_rng(seed)
    magnitude = 10.0 ** log10_magnitude
    model = TreeModel(kind=kind, feature_names=NAMES, trees=tuple(_random_tree(rng, magnitude, kind=kind)
                                                                  for _ in range(int(rng.integers(1, 9)))),
                      base_score=float(rng.normal() * magnitude) if kind == "gb" else 0.0,
                      max_samples=256 if kind == "iforest" else 0)
    try:
        model.validate()
    except ModelFormatError:
        assert output_bound(model) > MAX_OUTPUT_BOUND
        return
    scorer = PyScorer(model)
    bound = output_bound(model) * (1.0 + 1e-9) + 1e-300
    raw, final = scorer.predict(x)
    contributions, bias = scorer.contributions(x)
    assert abs(raw) <= bound and abs(bias) <= bound and float(np.abs(contributions).sum()) <= bound
    assert 0.0 <= final <= 1.0


# ---------------------------------------------------------------------------------------------------
# Signed bundles (the deployment path)
# ---------------------------------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.parametrize(
    ("trees", "fragment"),
    [
        (OVERFLOW_TREES, "output bound"),
        ([stump("4e29", "1e29", "-1e29")] * 3, "output bound"),  # huge but finite, the sum is over the limit
        ([stump("0.0", "nan", "0.1")], "PCTREE/1 validation"),  # NaN leaf: refused by the lexical grammar
        ([stump("0.0", "0.1", "-0.1", threshold="inf")], "PCTREE/1 validation"),  # infinite threshold
        ([stump("0.0", "0.1", "-0.1", threshold="1e309")], "PCTREE/1 validation"),  # overflows to inf
    ],
    ids=["overflow_poc", "huge_finite_over_bound", "nan_leaf", "inf_threshold", "overflowing_threshold"],
)
def test_signed_bundle_with_unbounded_or_non_finite_model_is_refused(bundle: Path, signing_key, trees, fragment) -> None:
    install(bundle, signing_key, "classifier.pctree", pctree("gb", trees))
    for prefer_native in (False, True):
        with pytest.raises(IntegrityFailure) as info:
            load(bundle, signing_key, prefer_native=prefer_native)
        assert "PCTREE/1 validation" in info.value.detail and fragment in info.value.detail
        assert "1e308" not in info.value.detail and "nan" not in info.value.detail.split(":")[-1]


@pytest.mark.security
def test_signed_bundle_with_unbounded_anomaly_model_is_refused(bundle: Path, signing_key) -> None:
    install(bundle, signing_key, "anomaly.pctree", pctree("iforest", [leaf("1.7976931348623157e+308")] * 2))
    with pytest.raises(IntegrityFailure, match="integrity check failed") as info:
        load(bundle, signing_key, prefer_native=False)
    assert "anomaly.pctree failed PCTREE/1 validation" in info.value.detail


def test_signed_bundle_with_huge_but_finite_model_within_the_bound_scores_finitely(bundle: Path, signing_key) -> None:
    install(bundle, signing_key, "classifier.pctree",
            pctree("gb", [stump("-1e20", "1e21", "-1e21"), stump("1e21", "-1e20", "1e20")], base="1e20"))
    model = load(bundle, signing_key, prefer_native=True)  # native if built: the load-time parity check passed
    reference = load(bundle, signing_key, prefer_native=False)
    for spf_pass in (0.0, 1.0):
        out = model.predict(support.vector(spf_pass=spf_pass))
        assert out == reference.predict(support.vector(spf_pass=spf_pass))
        assert out.probability in (0.0, 1.0)  # legitimately saturated: raw is +-1.1e21, a finite value
        assert all(math.isfinite(v) for v in out.contributions.values())


# ---------------------------------------------------------------------------------------------------
# Score-time checks (reachable only with the parse-time bound bypassed)
# ---------------------------------------------------------------------------------------------------


@pytest.fixture
def unbounded(monkeypatch):
    """Disable the *Python* parser's output bound, standing in for a scorer bug or a corrupted model in memory.

    The C++ parser still enforces it, so a native load falls back to Python (tested below)."""
    monkeypatch.setattr(model_format, "MAX_OUTPUT_BOUND", math.inf)


@pytest.mark.security
@pytest.mark.parametrize("spf_pass", [0.0, 1.0], ids=["raw_plus_inf_silent_one", "raw_minus_inf_silent_zero"])
def test_non_finite_output_fails_closed_never_a_silent_zero_or_one(unbounded, bundle: Path, signing_key,
                                                                   spf_pass: float) -> None:
    """The ingestion workflow maps an IntegrityFailure from assess() to ANALYSIS_FAILED, reason model_integrity
    (paycheck.ingest.service.analyse_received); the native path is covered in tests/native."""
    install(bundle, signing_key, "classifier.pctree", pctree("gb", OVERFLOW_TREES))
    model = load(bundle, signing_key, prefer_native=False)
    assert model.scorer_kind == "python"
    vector = support.vector(spf_pass=spf_pass)
    with pytest.raises(ModelOutputError) as info:
        model.predict(vector)
    assert isinstance(info.value, IntegrityFailure) and info.value.code == "INTEGRITY_FAILURE"
    with pytest.raises(ModelOutputError):  # the risk engine never sees a probability of exactly 0 or 1
        paycheck.risk.assess(vector, model, default_hold_threshold=60)
    with pytest.raises(ModelOutputError):
        model.predict_batch(np.asarray([vector.values]))


@pytest.mark.security
def test_python_scorer_checks_every_output(unbounded) -> None:
    gb = PyScorer(parse_pctree(pctree("gb", OVERFLOW_TREES, names=NAMES), expected_features=NAMES))
    left, right = [0.0, 0.0, 0.0], [1.0, 0.0, 0.0]
    for x in (left, right):
        with pytest.raises(ModelOutputError):
            gb.predict(x)  # raw +inf (p = 1.0) or -inf (p = 0.0)
        with pytest.raises(ModelOutputError):
            gb.contributions(x)  # contribution NaN, or bias -inf
    for method in (gb.predict_batch, gb.raw_batch):
        with pytest.raises(ModelOutputError):
            method([left, right])
    iforest = PyScorer(parse_pctree(pctree("iforest", [leaf("1.7976931348623157e+308")] * 2, names=NAMES),
                                    expected_features=NAMES))
    with pytest.raises(ModelOutputError):
        iforest.predict(left)  # the sum is +inf: exp2(-inf) would be a silent anomaly score of 0
    with pytest.raises(ModelOutputError):
        iforest.predict_batch([left])
    finite = PyScorer(parse_pctree(pctree("gb", [stump("0.0", "1e300", "-1e300")], names=NAMES), expected_features=NAMES))
    assert finite.predict(left) == (1e300, 1.0)  # large finite outputs are not errors


def test_model_output_error_is_a_generic_integrity_failure() -> None:
    error = ModelOutputError(detail="scorer produced a non-finite Saabas contribution or bias")
    assert isinstance(error, IntegrityFailure) and error.code == "INTEGRITY_FAILURE" and error.http_status == 500
    assert error.public_message == IntegrityFailure.public_message  # nothing model-specific reaches clients


# ---------------------------------------------------------------------------------------------------
# NaN-aware comparisons
# ---------------------------------------------------------------------------------------------------


def test_builtin_max_hides_nan_but_max_abs_difference_does_not() -> None:
    nan, inf = math.nan, math.inf
    assert max(0.0, abs(nan - 1.0)) == 0.0  # the bug class: a NaN gap disappears
    assert max_abs_difference(0.5, nan) == inf
    assert max_abs_difference(nan, nan) == inf
    assert max_abs_difference(inf, inf) == inf  # equal infinities are not agreement
    assert max_abs_difference(-inf, 1.0) == inf
    assert max_abs_difference([0.0, 1.0], [0.0, nan]) == inf
    assert max_abs_difference([1e308], [-1e308]) == inf  # the difference itself overflows
    assert max_abs_difference(np.zeros(3), np.zeros(1)) == inf  # no silent broadcasting
    assert max_abs_difference(np.zeros(0), np.zeros(0)) == 0.0
    assert max_abs_difference([0.25, -0.5], [0.25, -0.25]) == 0.25


class _Corrupt:
    """Wraps a scorer and corrupts one of its outputs (as a broken native library could)."""

    def __init__(self, inner: PyScorer, what: str) -> None:
        self.inner, self.what, self.n_features = inner, what, inner.n_features

    def predict(self, x):
        raw, final = self.inner.predict(x)
        if self.what == "error":
            raise ModelOutputError(detail="corrupt")
        return (math.nan, final) if self.what == "raw" else (raw, math.nan if self.what == "final" else final)

    def contributions(self, x):
        contrib, bias = self.inner.contributions(x)
        if self.what == "contrib":
            contrib = contrib.copy()
            contrib[-1] = math.nan
        return contrib, (math.inf if self.what == "bias" else bias)

    def predict_batch(self, x):
        out = self.inner.predict_batch(x)
        return np.full_like(out, math.nan) if self.what == "batch" else out


@pytest.mark.security
@pytest.mark.parametrize("what", ["raw", "final", "contrib", "bias", "batch", "error"])
def test_parity_gap_reports_any_nan_or_output_error_as_infinite(what: str) -> None:
    model = parse_pctree((VALID / "gb_random.pctree").read_bytes(), expected_features=NAMES)
    py = PyScorer(model)
    probes = np.asarray([[0.0, 0.0, 0.0], [0.5, -1.0, 2.0]])
    assert _parity_gap(py, PyScorer(model), probes) == 0.0
    assert _parity_gap(py, _Corrupt(py, what), probes) == math.inf
