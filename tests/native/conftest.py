"""Fixtures for the native scorer tests. Native-dependent tests carry ``@pytest.mark.native`` and are
skipped cleanly when ``libpaycheck_scorer.so`` has not been built (``cmake -S native -B native/build``)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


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
def native_lib():
    from paycheck.ml.native import load_library

    library = load_library()
    if library is None:
        pytest.skip("native scorer library not built (cmake -S native -B native/build && cmake --build native/build)")
    return library


@pytest.fixture(scope="session")
def signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def gb_models():
    return support.train_fraud_models("gb", seed=4)
