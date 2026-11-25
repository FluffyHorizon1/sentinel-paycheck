"""B8, native side: the C++ parser enforces the same output bound bit for bit, the binding fails closed on
non-finite outputs (even from a library build without its own checks), and serving's NaN-aware parity check
disables a native scorer that disagrees by a NaN."""

from __future__ import annotations

import logging
import math
import random

import numpy as np
import paycheck_tests_support as support
import pytest

from paycheck.crypto.signing import public_key_bytes
from paycheck.ml import model_format
from paycheck.ml import native as native_module
from paycheck.ml.model_format import MAX_OUTPUT_BOUND, ModelFormatError, output_bound, parse_pctree
from paycheck.ml.native import NativeError, NativeModel
from paycheck.ml.pyscorer import ModelOutputError, PyScorer
from paycheck.ml.serving import load_model_bundle

NAMES = support.CORPUS_NAMES
CORPUS = support.CORPUS_DIR


@pytest.mark.native
@pytest.mark.security
def test_native_parser_enforces_the_output_bound(native_lib) -> None:
    cases = sorted((CORPUS / "malformed").glob("output_bound_*.pctree"))
    assert len(cases) >= 8
    for path in cases:
        with pytest.raises(NativeError, match="output bound"):
            native_lib.load_model(path.read_bytes(), feature_names=NAMES)
    at_bound = native_lib.load_model((CORPUS / "valid" / "gb_at_output_bound.pctree").read_bytes(), feature_names=NAMES)
    assert at_bound.predict([0.0, 0.0, 0.0]) == (3.333333333333333e29, 1.0)  # legitimately saturated, finite
    assert at_bound.predict([1.0, 0.0, 0.0]) == (-3.333333333333333e29, 0.0)
    at_bound.close()


def _jitter(rng: random.Random, value: float) -> float:
    for _ in range(rng.randint(0, 3)):
        value = math.nextafter(value, rng.choice([math.inf, -math.inf]))
    return value


def _boundary_model(rng: random.Random) -> bytes:
    """A gb or iforest model whose output bound lands within a few ulps of 1e30, through every operation of
    the definition: the base score, per-tree scales 1 and 3 (one internal node), internal values, and the
    rounded sum over trees."""
    kind = rng.choice(["gb", "iforest"])
    n_trees = rng.randint(1, 5)
    share = MAX_OUTPUT_BOUND / (n_trees + (1 if kind == "gb" else 0))
    trees = []
    for _ in range(n_trees):
        if rng.random() < 0.5:
            trees.append(support.leaf(repr(_jitter(rng, share))))
        else:
            big = repr(_jitter(rng, share / 3.0))
            small = repr(_jitter(rng, share / 7.0))
            if kind == "gb" and rng.random() < 0.5:
                big = "-" + big
            trees.append(support.stump(*rng.sample([big, small, "0.0"], 3)))
    base = repr(_jitter(rng, share) * rng.choice([1.0, -1.0])) if kind == "gb" else "0.0"
    return support.pctree_text(kind, trees, base=base, names=NAMES)


@pytest.mark.native
@pytest.mark.security
def test_output_bound_verdicts_agree_bit_for_bit_at_the_boundary(native_lib) -> None:
    """CWE-436 at the new rule: both parsers must evaluate W with the same rounded operations in the same order."""
    rng = random.Random(20261125)
    probes = np.array([[0.0, 0.0, 0.0], [1.0, -1.0, 0.5], [0.5, 3.0, -2.0]])
    accepted = rejected = 0
    for _ in range(600):
        data = _boundary_model(rng)
        try:
            model = parse_pctree(data, expected_features=NAMES)
        except ModelFormatError as exc:
            assert "output bound" in str(exc)
            with pytest.raises(NativeError, match="output bound"):
                native_lib.load_model(data, feature_names=NAMES)
            rejected += 1
            continue
        accepted += 1
        nat = native_lib.load_model(data, feature_names=NAMES)  # NativeError here would be a parser differential
        py = PyScorer(model)
        assert output_bound(model) <= MAX_OUTPUT_BOUND
        for row in probes:
            assert py.predict(row) == nat.predict(row)
            contrib_py, bias_py = py.contributions(row)
            contrib_nat, bias_nat = nat.contributions(row)
            assert bias_py == bias_nat and contrib_py.tolist() == contrib_nat.tolist()
        assert py.predict_batch(probes).tolist() == nat.predict_batch(probes).tolist()
        nat.close()
    assert accepted > 100 and rejected > 100, (accepted, rejected)


@pytest.mark.security
def test_status_codes_map_to_typed_errors() -> None:
    with pytest.raises(ModelOutputError) as info:
        NativeModel._check(native_module.PC_ERR_NON_FINITE_OUTPUT)
    assert info.value.code == "INTEGRITY_FAILURE"
    with pytest.raises(ValueError, match="finite"):
        NativeModel._check(native_module.PC_ERR_NON_FINITE)
    with pytest.raises(NativeError):
        NativeModel._check(-5)
    NativeModel._check(native_module.PC_OK)


class _LibraryWithoutOutputChecks:
    """Delegates to the real library but, like a build that predates PC_ERR_NON_FINITE_OUTPUT, returns PC_OK
    together with non-finite results."""

    def __init__(self, real) -> None:
        self._real = real

    def __getattr__(self, name):
        return getattr(self._real, name)

    @staticmethod
    def pc_model_predict(handle, row, n, raw, final) -> int:
        raw._obj.value, final._obj.value = math.inf, 1.0  # a silent probability of 1
        return native_module.PC_OK

    @staticmethod
    def pc_model_contributions(handle, row, n, out, bias) -> int:
        for i in range(n):
            out[i] = 0.0
        out[n - 1] = math.nan
        bias._obj.value = 0.0
        return native_module.PC_OK

    @staticmethod
    def pc_model_predict_batch(handle, x, rows, n, out) -> int:
        for i in range(rows):
            out[i] = math.nan
        return native_module.PC_OK


@pytest.mark.native
@pytest.mark.security
def test_binding_rechecks_outputs_even_when_the_library_reports_success(native_lib) -> None:
    nat = native_lib.load_model((CORPUS / "valid" / "gb_small.pctree").read_bytes(), feature_names=NAMES)
    real = nat._lib
    nat._lib = _LibraryWithoutOutputChecks(real)
    try:
        with pytest.raises(ModelOutputError):
            nat.predict([0.0, 0.0, 0.0])
        with pytest.raises(ModelOutputError):
            nat.contributions([0.0, 0.0, 0.0])
        with pytest.raises(ModelOutputError):
            nat.predict_batch(np.zeros((2, 3)))
    finally:
        nat._lib = real
        nat.close()


@pytest.mark.native
@pytest.mark.security
def test_native_bound_holds_even_if_the_python_bound_is_bypassed(native_lib, tmp_path, monkeypatch, gb_models,
                                                                 signing_key, caplog) -> None:
    """Independent enforcement: with the Python check disabled, the C++ parser still refuses the overflow model,
    serving logs it (without model bytes) and keeps the Python scorer, whose score-time checks fail closed."""
    monkeypatch.setattr(model_format, "MAX_OUTPUT_BOUND", math.inf)
    bundle = support.make_bundle(tmp_path / "models", gb_models, signing_key, model_id="gb-bypass-0001")
    support.install_model(bundle, signing_key, "classifier.pctree", support.pctree_text("gb", support.OVERFLOW_TREES))
    with caplog.at_level(logging.WARNING, logger="paycheck.ml.serving"):
        model = load_model_bundle(bundle, public_key=public_key_bytes(signing_key), prefer_native=True)
    assert model.scorer_kind == "python"
    messages = [r.getMessage() for r in caplog.records]
    assert any("native scorer refused the bundle" in m and "output bound" in m for m in messages), messages
    assert all("1e308" not in m and "node" not in m for m in messages)
    with pytest.raises(ModelOutputError):
        model.predict(support.vector())


@pytest.mark.native
@pytest.mark.security
def test_parity_check_disables_a_native_scorer_that_returns_nan(native_lib, tmp_path, monkeypatch, gb_models,
                                                                signing_key, caplog) -> None:
    """Before B8 the parity check used builtin max(), which drops NaN: this native scorer would have been kept."""
    bundle = support.make_bundle(tmp_path / "models", gb_models, signing_key, model_id="gb-nan-0001")
    original = native_module.NativeModel.contributions

    def nan_contributions(self, x):
        contrib, bias = original(self, x)
        contrib = contrib.copy()
        contrib[7] = math.nan  # bypasses the binding's own check, as a broken binding would
        return contrib, bias

    monkeypatch.setattr(native_module.NativeModel, "contributions", nan_contributions)
    with caplog.at_level(logging.WARNING, logger="paycheck.ml.serving"):
        model = load_model_bundle(bundle, public_key=public_key_bytes(signing_key), prefer_native=True)
    assert model.scorer_kind == "python"
    assert any("parity check failed" in r.getMessage() and "inf" in r.getMessage() for r in caplog.records)
