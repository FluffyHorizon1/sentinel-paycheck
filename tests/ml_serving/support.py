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

from paycheck.contracts import FEATURE_INDEX, FEATURE_NAMES, FeatureVector
from paycheck.interfaces import ModelOutput

MODULE_NAME = "paycheck_tests_support"
CORPUS_DIR = Path(__file__).resolve().parents[2] / "native" / "tests" / "corpus"
CORPUS_NAMES = ("f0", "f1", "f2")

BINARY = (
    "spf_pass", "spf_fail", "dkim_present", "dkim_aligned_pass", "dmarc_pass", "dmarc_fail", "sender_domain_known",
    "domain_age_unknown", "reply_to_mismatch", "return_path_mismatch", "display_name_spoof", "free_webmail_sender",
    "bank_change_language", "email_missing", "pdf_active_content", "pdf_producer_changed", "pdf_metadata_anomaly",
    "ocr_used", "iban_inconsistent", "vat_invalid", "vat_mismatch_ledger", "phone_mismatch", "bank_details_changed",
    "no_active_mandate", "payee_seen_other_supplier", "amount_near_threshold", "round_amount", "invoice_number_anomaly",
    "duplicate_suspect", "supplier_unmatched", "weekend", "off_hours",
)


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
    """Rows over the 47-feature serving schema with label driven by mandate-fraud indicators."""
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
