"""Fixtures for the risk-engine tests."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


def _support():
    name = "paycheck_tests_support"
    if name not in sys.modules:
        path = Path(__file__).resolve().parents[1] / "ml_serving" / "support.py"
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


support = _support()


@pytest.fixture(scope="session")
def trained_bundle_model(tmp_path_factory):
    """A real signed bundle (GB + isotonic + IsolationForest) loaded through serving."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from paycheck.crypto.signing import public_key_bytes
    from paycheck.ml.serving import load_model_bundle

    key = Ed25519PrivateKey.generate()
    models = support.train_fraud_models("gb", seed=7)
    root = tmp_path_factory.mktemp("risk-models")
    path = support.make_bundle(root, models, key, model_id="gb-risk-0001", anomaly_threshold=0.55, hold_threshold=50)
    return load_model_bundle(path, public_key=public_key_bytes(key)), models
