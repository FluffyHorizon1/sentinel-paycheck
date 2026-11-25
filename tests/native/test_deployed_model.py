"""The deployed integration model must load and score bit-identically in both scorers (B8/B9 regression guard).

The bundle is the one pinned by ``PAYCHECK_MODEL_ALLOWED_SHA256`` on the integration host. The parse-time output
bound and the score-time finiteness checks added for B8, and the descriptor-based library loading added for B9,
must not change a single bit of what that model computes. ``GOLDEN_SCORES_SHA256`` is the SHA-256 of every output
of both scorers on a fixed probe set, recorded with the code *before* those changes; the Python and native scorers
must both still reproduce it exactly (``-0.0`` and ``0.0`` count as different).

The probes use only Python's ``random.Random`` (its ``random()`` sequence is guaranteed stable across Python
versions) and IEEE float32 neighbours of the model's own thresholds, never numpy's ``Generator``, whose streams
may change between numpy releases. Skipped cleanly when the integration model directory is absent.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import os
import random
import struct
from collections.abc import Sequence
from pathlib import Path

import numpy as np
import pytest

from paycheck.contracts import FEATURE_NAMES, FeatureVector
from paycheck.ml import native as native_module
from paycheck.ml.model_format import TreeModel
from paycheck.ml.pyscorer import float32_neighbours
from paycheck.ml.serving import BundleModel, Scorer, load_model_bundle

DEPLOYED_ROOT = Path(os.environ.get("PAYCHECK_DEPLOYED_MODEL_DIR", "/home/claude/integration/models"))
DEPLOYED_ID = "rf-20261125-f56be3"
DEPLOYED_MANIFEST_SHA256 = "dec441e6c1659de5962c1cac84918166dfb0111e1baa34e686f3e96e3518070d"
# The integration environment's model-verification key: an Ed25519 *public* key (also in its env.sh).
DEPLOYED_PUBLIC_KEY_B64 = os.environ.get("PAYCHECK_DEPLOYED_MODEL_PUBLIC_KEY",
                                         "WGZRMXHeraU8Pw/APAW3ifBpipoz5j5dXatd2nbakrs=")
# Recorded with the pre-B8/B9 code (Python and native agreed): 299 probe rows x (raw, final, 49 contributions, bias)
# for the classifier and the anomaly model, plus both batch outputs.
GOLDEN_SCORES_SHA256 = "40aa21446beaffa8f74de2265a9a58e7a363e2a63eac6d5b2d7fc7579d54de3f"

BUNDLE = DEPLOYED_ROOT / DEPLOYED_ID
pytestmark = pytest.mark.skipif(not (BUNDLE / "manifest.json").is_file(),
                                reason=f"deployed integration model not present ({BUNDLE})")


def _load(*, prefer_native: bool) -> BundleModel:
    return load_model_bundle(BUNDLE, public_key=base64.b64decode(DEPLOYED_PUBLIC_KEY_B64), prefer_native=prefer_native,
                             allowed_sha256=(DEPLOYED_MANIFEST_SHA256,))


def _parents(model: TreeModel, t: int) -> list[int]:
    tree = model.trees[t]
    parent = [-1] * tree.n_nodes
    for node in np.flatnonzero(tree.feature >= 0).tolist():
        parent[int(tree.left[node])] = node
        parent[int(tree.right[node])] = node
    return parent


def probes(models: Sequence[TreeModel], *, seed: int = 20261125, tree_stride: int = 5) -> np.ndarray:
    """Deterministic probe rows: constants, uniform and 0/1 rows, and path-directed rows that reach a split of
    every ``tree_stride``-th tree with the two float32 values bracketing its threshold."""
    rng = random.Random(seed)
    n = len(FEATURE_NAMES)
    rows = [[0.0] * n, [1.0] * n, [-1.0] * n]
    rows += [[rng.uniform(-3.0, 3.0) for _ in range(n)] for _ in range(48)]
    rows += [[float(rng.random() < 0.3) for _ in range(n)] for _ in range(48)]
    for model in models:
        for t in range(0, model.n_trees, tree_stride):
            tree = model.trees[t]
            internal = np.flatnonzero(tree.feature >= 0).tolist()
            if not internal:
                continue
            node = internal[rng.randrange(len(internal))]
            parent = _parents(model, t)
            path = [node]
            while parent[path[-1]] >= 0:
                path.append(parent[path[-1]])
            path.reverse()
            base = [rng.uniform(-3.0, 3.0) for _ in range(n)]
            for ancestor, child in itertools.pairwise(path):
                bracket = float32_neighbours(float(tree.threshold[ancestor]))
                if bracket is not None:
                    base[int(tree.feature[ancestor])] = bracket[0] if child == int(tree.left[ancestor]) else bracket[1]
            bracket = float32_neighbours(float(tree.threshold[node]))
            for value in bracket or ():
                row = list(base)
                row[int(tree.feature[node])] = value
                rows.append(row)
    return np.ascontiguousarray(rows, dtype=np.float64)


def scores_digest(scorers: Sequence[Scorer], x: np.ndarray) -> str:
    """SHA-256 over the exact bytes of raw, final, contributions and bias per row, then the batch outputs."""
    digest = hashlib.sha256()
    for scorer in scorers:
        for row in x:
            raw, final = scorer.predict(row)
            contrib, bias = scorer.contributions(row)
            digest.update(struct.pack("<dd", raw, final))
            digest.update(np.asarray(contrib, dtype="<f8").tobytes())
            digest.update(struct.pack("<d", bias))
        digest.update(np.asarray(scorer.predict_batch(x), dtype="<f8").tobytes())
    return digest.hexdigest()


def _scorers(model: BundleModel) -> list[Scorer]:
    return [model.classifier] + ([model.anomaly] if model.anomaly is not None else [])


def test_deployed_bundle_loads_pinned_and_signed() -> None:
    python = _load(prefer_native=False)
    assert python.model_id == DEPLOYED_ID and python.sha256 == DEPLOYED_MANIFEST_SHA256
    assert python.scorer_kind == "python" and python.anomaly is not None
    assert python.classifier_model.kind == "rf" and python.anomaly_model is not None


def test_deployed_model_scores_bit_identically_in_both_scorers() -> None:
    python = _load(prefer_native=False)
    models = [python.classifier_model] + ([python.anomaly_model] if python.anomaly_model is not None else [])
    x = probes(models)
    assert scores_digest(_scorers(python), x) == GOLDEN_SCORES_SHA256
    if native_module.load_library() is None:
        pytest.skip("native scorer library not built: Python scorer verified only")
    native = _load(prefer_native=True)
    assert native.scorer_kind == "native"  # the load-time parity probe passed
    assert scores_digest(_scorers(native), x) == GOLDEN_SCORES_SHA256
    for row in x[::9]:
        vector = FeatureVector(values=tuple(float(v) for v in row))
        assert native.predict(vector) == python.predict(vector)
