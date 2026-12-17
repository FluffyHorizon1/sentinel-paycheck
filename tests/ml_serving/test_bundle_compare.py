"""Comparing two signed bundles before a scikit-learn minor update (#129): paycheck.ml.compare."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import paycheck_tests_support as support
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from paycheck.ml import compare
from paycheck.ml.export import public_key_b64
from paycheck.ml.serving import load_model_bundle


def _load(bundle: Path, key: Ed25519PrivateKey):
    return load_model_bundle(bundle, public_key=base64.b64decode(public_key_b64(key)), prefer_native=False)


def test_retraining_with_the_same_seed_exports_identical_bundles(tmp_path: Path, signing_key: Ed25519PrivateKey) -> None:
    """The baseline a cross-version comparison relies on: same version, same seed, same bytes."""
    first = support.make_bundle(tmp_path / "a", support.train_fraud_models("gb", seed=0), signing_key, model_id="gb-a")
    again = support.make_bundle(tmp_path / "b", support.train_fraud_models("gb", seed=0), signing_key, model_id="gb-b")
    a, b = _load(first, signing_key), _load(again, signing_key)
    x = support.train_fraud_models("gb", seed=0).x
    diff = compare.compare_bundles(a, b, x)
    assert diff.classifier_identical and diff.anomaly_identical
    assert diff.probability_max_abs == 0.0 and diff.probability_mean_abs == 0.0
    assert diff.anomaly_max_abs == 0.0
    assert diff.hold_flips == 0 and diff.anomaly_flips == 0
    assert diff.calibration_knots[0] == diff.calibration_knots[1] > 0
    assert diff.rows == len(x)
    assert diff.sklearn_versions[0] == diff.sklearn_versions[1]


def test_a_different_model_is_reported(tmp_path: Path, gb_models, signing_key: Ed25519PrivateKey) -> None:
    other = support.train_fraud_models("gb", seed=7)
    a = _load(support.make_bundle(tmp_path / "a", gb_models, signing_key, model_id="gb-a"), signing_key)
    b = _load(support.make_bundle(tmp_path / "b", other, signing_key, model_id="gb-b", hold_threshold=40), signing_key)
    diff = compare.compare_bundles(a, b, gb_models.x)
    assert not diff.classifier_identical and not diff.anomaly_identical
    assert diff.probability_max_abs > 0.0
    assert diff.probability_max_abs >= diff.probability_mean_abs > 0.0
    assert diff.anomaly_max_abs is not None and diff.anomaly_max_abs > 0.0
    assert diff.hold_thresholds == (55, 40)
    assert diff.hold_flips > 0  # each bundle decides with its own signed threshold
    report = diff.to_json()
    assert set(report) >= {"probability_max_abs", "hold_flips", "calibration_knots", "sklearn_versions"}


def test_an_empty_matrix_is_refused(tmp_path: Path, gb_models, signing_key: Ed25519PrivateKey) -> None:
    a = _load(support.make_bundle(tmp_path / "a", gb_models, signing_key, model_id="gb-a"), signing_key)
    with pytest.raises(ValueError):
        compare.compare_bundles(a, a, np.zeros((0, gb_models.x.shape[1])))


def test_the_command_gates_on_the_accepted_limits(
    tmp_path: Path, gb_models, signing_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    import paycheck.ml.datasets as datasets

    a = support.make_bundle(tmp_path / "a", gb_models, signing_key, model_id="gb-a")
    same = support.make_bundle(tmp_path / "b", gb_models, signing_key, model_id="gb-b")
    other = support.make_bundle(tmp_path / "c", support.train_fraud_models("gb", seed=7), signing_key, model_id="gb-c")
    key_file = tmp_path / "model.pub.b64"
    key_file.write_text(public_key_b64(signing_key) + "\n", encoding="ascii")
    monkeypatch.setattr(datasets.FeatureDataset, "from_csv", classmethod(lambda cls, path: SimpleNamespace(X=gb_models.x)))
    base = ["--a", str(a), "--public-key", str(key_file), "--csv", str(tmp_path / "features.csv")]

    assert compare.main([*base, "--b", str(same)]) == 0
    assert json.loads(capsys.readouterr().out)["classifier_identical"] is True

    assert compare.main([*base, "--b", str(other)]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["probability_max_abs"] > 0.0
    assert "beyond the accepted limits" in captured.err

    assert compare.main([*base, "--b", str(other), "--max-probability-diff", "1", "--max-hold-flips", str(len(gb_models.x))]) == 0
