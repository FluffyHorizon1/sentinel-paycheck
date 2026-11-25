"""Shared helpers for the model-serving, native and risk test-suites.

Loaded by file path from each directory's ``conftest.py`` (``tests/`` has no packages) under the module
name ``paycheck_tests_support``. Training sizes are deliberately small: CI machines are shared.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Literal

import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from paycheck.contracts import FEATURE_INDEX, FEATURE_NAMES, FEATURE_SPECS, FeatureVector
from paycheck.interfaces import ModelOutput

MODULE_NAME = "paycheck_tests_support"
CORPUS_DIR = Path(__file__).resolve().parents[2] / "native" / "tests" / "corpus"
CORPUS_NAMES = ("f0", "f1", "f2")

BINARY = tuple(spec.name for spec in FEATURE_SPECS if spec.binary)  # 0/1 indicators, from the contract


def load_by_path(name: str, path: Path) -> ModuleType:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:  # pragma: no cover
        raise ImportError(name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def generic_dataset(n_rows: int, n_features: int, *, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Continuous features with float32-unfriendly decimals, a few discrete columns and a nonlinear label."""
    rng = np.random.default_rng(seed)
    x = rng.normal(size=(n_rows, n_features))
    x[:, 0] = np.round(x[:, 0], 1)  # many thresholds between decimals such as 0.1/0.2 (not float32-exact)
    if n_features > 2:
        x[:, 2] = rng.integers(0, 3, n_rows)
    logits = 1.5 * x[:, 0] - x[:, 1] + 0.8 * x[:, 0] * x[:, 1] + rng.normal(scale=0.5, size=n_rows)
    return x, (logits > 0.2).astype(int)


def fraud_dataset(n_rows: int, *, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Rows over the serving schema (``FEATURE_NAMES``) with label driven by mandate-fraud indicators."""
    rng = np.random.default_rng(seed)
    x = rng.normal(size=(n_rows, len(FEATURE_NAMES)))
    for name in BINARY:
        x[:, FEATURE_INDEX[name]] = (rng.random(n_rows) < 0.2).astype(float)
    x[:, FEATURE_INDEX["lookalike_score"]] = np.clip(rng.beta(1.0, 6.0, n_rows), 0.0, 1.0)
    x[:, FEATURE_INDEX["extraction_min_conf"]] = np.clip(rng.uniform(0.6, 1.0, n_rows), 0.0, 1.0)
    signal = (
        1.6 * x[:, FEATURE_INDEX["bank_details_changed"]]
        + 1.2 * x[:, FEATURE_INDEX["dmarc_fail"]]
        + 2.0 * x[:, FEATURE_INDEX["lookalike_score"]]
        + 0.8 * x[:, FEATURE_INDEX["urgency_score"]]
        - 0.7 * x[:, FEATURE_INDEX["dkim_aligned_pass"]]
    )
    y = (signal + rng.normal(scale=0.6, size=n_rows) > 1.2).astype(int)
    return x, y


@dataclass
class TrainedModels:
    classifier: Any
    anomaly: Any
    calibration: tuple[tuple[float, ...], tuple[float, ...]]
    x: np.ndarray
    y: np.ndarray


def train_fraud_models(kind: Literal["gb", "rf"] = "gb", *, seed: int = 0, n_rows: int = 500) -> TrainedModels:
    from sklearn.ensemble import GradientBoostingClassifier, IsolationForest, RandomForestClassifier
    from sklearn.isotonic import IsotonicRegression

    x, y = fraud_dataset(n_rows, seed=seed)
    split = int(n_rows * 0.7)
    if kind == "gb":
        classifier = GradientBoostingClassifier(n_estimators=40, max_depth=3, random_state=seed).fit(x[:split], y[:split])
    else:
        classifier = RandomForestClassifier(n_estimators=30, max_depth=6, random_state=seed).fit(x[:split], y[:split])
    iso = IsotonicRegression(out_of_bounds="clip", increasing=True, y_min=0.0, y_max=1.0)
    iso.fit(classifier.predict_proba(x[split:])[:, 1], y[split:])
    anomaly = IsolationForest(n_estimators=40, max_samples=128, random_state=seed).fit(x[:split])
    xs = tuple(float(v) for v in iso.X_thresholds_)
    ys = tuple(float(v) for v in iso.y_thresholds_)
    return TrainedModels(classifier, anomaly, (xs, ys), x, y)


def make_bundle(root: Path, models: TrainedModels, key: Ed25519PrivateKey, *, model_id: str | None = None,
                anomaly_threshold: float | None = 0.6, hold_threshold: int = 55, make_current: bool = True,
                with_anomaly: bool = True) -> Path:
    from paycheck.ml.export import export_bundle

    return export_bundle(
        root,
        classifier=models.classifier,
        calibration=models.calibration,
        anomaly=models.anomaly if with_anomaly else None,
        anomaly_threshold=anomaly_threshold if with_anomaly else None,
        hold_threshold=hold_threshold,
        metrics={"test_recall": "0.9000", "test_fpr": "0.0300"},
        training={"n_train": str(len(models.y)), "seed": "0"},
        signing_key=key,
        model_id=model_id,
        make_current=make_current,
    )


Node = tuple[int, str, int, int, str]  # (feature, threshold, left, right, value), values as canonical tokens
AGGREGATION = {"rf": "mean", "gb": "sum_logit", "iforest": "iforest"}


def pctree_text(kind: str, trees: list[list[Node]], *, base: str = "0.0",
                names: tuple[str, ...] = FEATURE_NAMES) -> bytes:
    """A hand-crafted PCTREE/1 document (no validation: used to build hostile models)."""
    lines = ["PCTREE 1", f"kind {kind}", f"n_features {len(names)}"]
    lines += [f"feature {i} {name}" for i, name in enumerate(names)]
    lines += [f"aggregation {AGGREGATION[kind]}", f"base_score {base}",
              f"max_samples {256 if kind == 'iforest' else 0}", "calibration none 0", f"n_trees {len(trees)}"]
    for t, nodes in enumerate(trees):
        lines.append(f"tree {t} {len(nodes)}")
        lines += [f"node {i} {f} {thr} {left} {right} {v}" for i, (f, thr, left, right, v) in enumerate(nodes)]
    lines.append("end")
    return ("\n".join(lines) + "\n").encode("ascii")


def stump(root: str, left: str, right: str, *, threshold: str = "0.5") -> list[Node]:
    """A split on feature 0 (``spf_pass`` in the serving schema): x0 <= threshold goes left."""
    return [(0, threshold, 1, 2, root), (-1, "0.0", -1, -1, left), (-1, "0.0", -1, -1, right)]


def leaf(value: str) -> list[Node]:
    return [(-1, "0.0", -1, -1, value)]


# Review B8's proof of concept: every value finite, raw = +-inf (probability a silent 1 or 0), contributions NaN.
OVERFLOW_TREES = [stump("-1e308", "1e308", "-1e308"), stump("-1e308", "1e308", "-1e308"), stump("1e308", "-1e308", "1e308")]


def install_model(bundle: Path, key: Ed25519PrivateKey, name: str, data: bytes) -> None:
    """Replace a model file of ``bundle``, re-pin its SHA-256 in the manifest and re-sign with ``key``.

    Models a compromised build pipeline or a signer tricked into signing a hostile model."""
    import base64
    import hashlib
    import json

    from paycheck.canonical import canonical_json
    from paycheck.crypto.signing import sign
    from paycheck.ml.serving import MANIFEST_DOMAIN

    (bundle / name).write_bytes(data)
    manifest = json.loads((bundle / "manifest.json").read_bytes())
    manifest["classifier" if name == "classifier.pctree" else "anomaly"]["sha256"] = hashlib.sha256(data).hexdigest()
    raw = canonical_json(manifest)
    (bundle / "manifest.json").write_bytes(raw)
    (bundle / "manifest.sig").write_bytes(base64.b64encode(sign(key, MANIFEST_DOMAIN, raw)) + b"\n")


def vector(**overrides: float) -> FeatureVector:
    values = [0.0] * len(FEATURE_NAMES)
    values[FEATURE_INDEX["extraction_min_conf"]] = 0.95
    values[FEATURE_INDEX["dkim_present"]] = 1.0
    values[FEATURE_INDEX["dkim_aligned_pass"]] = 1.0
    values[FEATURE_INDEX["sender_domain_known"]] = 1.0
    for name, value in overrides.items():
        values[FEATURE_INDEX[name]] = float(value)
    return FeatureVector(values=tuple(values))


@dataclass
class StubModel:
    """A LoadedModel with fixed outputs (isolates the engine's combination logic from any real model)."""

    probability: float = 0.1
    anomaly_score: float | None = 0.3
    contributions: Mapping[str, float] = field(default_factory=dict)
    model_id: str = "stub-model"
    sha256: str = "0" * 64
    hold_threshold: int = 60
    anomaly_threshold: float | None = 0.7
    scorer_kind: Literal["native", "python"] = "python"
    calls: int = 0

    def predict(self, features: FeatureVector) -> ModelOutput:
        self.calls += 1
        return ModelOutput(probability=self.probability, anomaly_score=self.anomaly_score,
                           contributions=dict(self.contributions))
