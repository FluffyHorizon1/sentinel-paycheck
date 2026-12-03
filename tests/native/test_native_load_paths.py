"""Real ``pc_model_load`` (count, not names) and fail-closed calls against the compiled scorer.

Parity is with the Python scorer on the synthetic corpus, not a new table of expected scores.
"""

from __future__ import annotations

import math

import numpy as np
import paycheck_tests_support as support
import pytest

from paycheck.ml.model_format import parse_pctree
from paycheck.ml.native import NativeError
from paycheck.ml.pyscorer import PyScorer

pytestmark = pytest.mark.native

NAMES = support.CORPUS_NAMES
CORPUS = support.CORPUS_DIR / "valid"
PROBES = np.array(
    [[0.0, 0.0, 0.0], [0.1, -1.25, 2.5], [1.0, -2.0, 0.2], [-3.0, 7.0, 0.1]],
    dtype=np.float64,
)
KINDS = {"rf_small.pctree": "rf", "gb_small.pctree": "gb", "iforest_small.pctree": "iforest"}


def test_compiled_version_is_the_abi_the_binding_accepts(native_lib) -> None:
    assert native_lib.version == "pctree/1 libpaycheck_scorer/1.1.0"


def test_load_by_feature_count_matches_python_on_the_corpus(native_lib) -> None:
    """``n_features`` uses ``pc_model_load``; the schema path is covered by the other parity tests."""
    for name, kind in KINDS.items():
        data = (CORPUS / name).read_bytes()
        nat = native_lib.load_model(data, n_features=len(NAMES))
        try:
            assert nat.kind == kind and nat.n_features == len(NAMES)
            py = PyScorer(parse_pctree(data, expected_features=NAMES))
            for row in PROBES:
                assert nat.predict(row) == py.predict(row)
                contrib_nat, bias_nat = nat.contributions(row)
                contrib_py, bias_py = py.contributions(row)
                assert bias_nat == bias_py and contrib_nat.tolist() == contrib_py.tolist()
            assert nat.predict_batch(PROBES).tolist() == py.predict_batch(PROBES).tolist()
            assert nat.predict_batch(np.zeros((0, len(NAMES)))).shape == (0,)
        finally:
            nat.close()


@pytest.mark.security
def test_compiled_scorer_rejects_non_finite_features(native_lib) -> None:
    nat = native_lib.load_model((CORPUS / "gb_small.pctree").read_bytes(), feature_names=NAMES)
    try:
        for bad in ([0.0, math.inf, 0.0], [0.0, math.nan, 0.0]):
            with pytest.raises(ValueError, match="finite"):
                nat.predict(bad)
            with pytest.raises(ValueError, match="finite"):
                nat.contributions(bad)
        with pytest.raises(ValueError, match="finite"):
            nat.predict_batch([[0.0, 0.0, math.nan]])
        nat.close()
        with pytest.raises(NativeError, match="closed"):
            nat.contributions([0.0, 0.0, 0.0])
        with pytest.raises(NativeError, match="closed"):
            nat.predict_batch(PROBES)
    finally:
        nat.close()
