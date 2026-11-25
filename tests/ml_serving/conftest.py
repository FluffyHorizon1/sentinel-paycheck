"""Fixtures for the model-serving tests (exporters, format, scorers, bundles, explanations)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _support():
    name = "paycheck_tests_support"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / "support.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


support = _support()


@pytest.fixture(scope="session")
def signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def gb_models():
    return support.train_fraud_models("gb", seed=0)


@pytest.fixture(scope="session")
def rf_models():
    return support.train_fraud_models("rf", seed=1)


@pytest.fixture
def bundle(tmp_path: Path, gb_models, signing_key: Ed25519PrivateKey) -> Path:
    return support.make_bundle(tmp_path / "models", gb_models, signing_key, model_id="gb-test-0001")
