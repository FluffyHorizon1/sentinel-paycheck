"""Training protocol: leakage guards, selection, OOF calibration, thresholding, determinism, export, CLI."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from paycheck.contracts import FEATURE_NAMES, FEATURE_SCHEMA_HASH, FeatureVector, FraudClass
from paycheck.ml import train as train_module
from paycheck.ml.datasets import DatasetRecord, FeatureDataset, synthetic_feature_dataset
from paycheck.ml.evaluate import ml_score
from paycheck.ml.train import (
    Candidate,
    CandidateResult,
    TrainConfig,
    choose_hold_threshold,
    grouped_folds,
    load_signing_key,
    select_best,
    temporal_split,
    train_pipeline,
)

# --- leakage guards ------------------------------------------------------------------------------


def test_temporal_split_has_no_overlap(small_dataset):
    split = temporal_split(small_dataset, 0.7)
    train_times = small_dataset.timestamps[split.train]
    test_times = small_dataset.timestamps[split.test]
    assert train_times.max() < test_times.min()
    assert len(split.train) + len(split.test) == len(small_dataset)
    assert not set(split.train.tolist()) & set(split.test.tolist())
    assert abs(len(split.train) / len(small_dataset) - 0.7) < 0.02


def _dataset_with_times(times: list[datetime], labels: list[int]) -> FeatureDataset:
    records = [
        DatasetRecord(
            id=f"R-{i:03d}",
            submitted_at=t,
            supplier=f"S{i % 4}",
            fraud_class=FraudClass.SPOOFED_DOMAIN if y else FraudClass.BENIGN,
            features=FeatureVector(values=(float(i),) * len(FEATURE_NAMES)),
        )
        for i, (t, y) in enumerate(zip(times, labels, strict=True))
    ]
    return FeatureDataset.from_records(records)


def test_temporal_split_never_splits_an_instant():
    t0 = datetime(2025, 1, 1, tzinfo=UTC)
    times = [t0 + timedelta(days=d) for d in (0, 1, 2, 3, 4, 5, 6, 6, 6, 9)]  # cut at 7 lands inside the tie
    ds = _dataset_with_times(times, [1, 0, 0, 1, 0, 0, 0, 1, 0, 1])
    split = temporal_split(ds, 0.7)
    assert len(split.train) == 6  # all three rows at day 6 moved to the test side
    assert ds.timestamps[split.train].max() < ds.timestamps[split.test].min()


def test_temporal_split_requires_both_classes_on_each_side():
    t0 = datetime(2025, 1, 1, tzinfo=UTC)
    ds = _dataset_with_times([t0 + timedelta(days=d) for d in range(10)], [1, 0, 1, 0, 0, 0, 0, 0, 0, 0])
    with pytest.raises(ValueError, match="test block"):
        temporal_split(ds, 0.7)


def test_grouped_folds_have_disjoint_suppliers_and_cover_every_row(small_dataset):
    train = small_dataset.subset(temporal_split(small_dataset).train)
    folds = grouped_folds(train, 5, seed=3)
    seen = np.zeros(len(train), dtype=int)
    for fit_idx, val_idx in folds:
        assert not set(train.groups[fit_idx].tolist()) & set(train.groups[val_idx].tolist())
        assert set(np.unique(train.y[fit_idx])) == {0, 1}
        seen[val_idx] += 1
    assert (seen == 1).all()


def test_grouped_folds_are_reproducible(small_dataset):
    a = grouped_folds(small_dataset, 3, seed=1)
    b = grouped_folds(small_dataset, 3, seed=1)
    assert all(np.array_equal(x[1], y[1]) for x, y in zip(a, b, strict=True))


# --- selection ---------------------------------------------------------------------------------------


def _result(rank: int, ap: float, recall: float) -> CandidateResult:
    return CandidateResult(
        candidate=Candidate("rf", {"rank": rank}, rank),
        oof=np.zeros(1),
        pr_auc=ap,
        roc_auc=0.9,
        recall_at_fpr=recall,
        fold_pr_auc=(ap,),
    )


def test_selection_prefers_pr_auc_then_recall_then_simplicity():
    assert select_best([_result(0, 0.90, 0.9), _result(1, 0.95, 0.5)], 0.005).candidate.rank == 1
    assert select_best([_result(0, 0.950, 0.80), _result(1, 0.953, 0.70)], 0.005).candidate.rank == 0  # tie -> recall
    assert select_best([_result(0, 0.950, 0.80), _result(1, 0.950, 0.80)], 0.005).candidate.rank == 0  # tie -> simpler
    with pytest.raises(ValueError):
        select_best([], 0.005)


# --- threshold rule ------------------------------------------------------------------------------------


def test_threshold_feasible_picks_smallest_feasible():
    y = np.array([0] * 100 + [1] * 20)
    p = np.concatenate([np.linspace(0.0, 0.30, 100), np.linspace(0.6, 0.99, 20)])
    choice = choose_hold_threshold(y, p)
    assert choice.feasible
    # smallest t with FPR <= 5 %: ml_score(p) >= t flags at most 5 benign rows
    flagged = ml_score(p) >= choice.threshold
    assert (flagged[y == 0]).sum() <= 5
    assert (ml_score(p) >= choice.threshold - 1)[y == 0].sum() > 5
    assert choice.recall == 1.0
    assert len(choice.table) == 101


def test_threshold_infeasible_reports_tradeoff_and_maximises_recall(caplog):
    rng = np.random.default_rng(0)
    y = np.array([0] * 200 + [1] * 40)
    p = np.concatenate([rng.uniform(0, 0.7, 200), rng.uniform(0.3, 1.0, 40)])
    with caplog.at_level("WARNING"):
        choice = choose_hold_threshold(y, p, target_recall=0.95, max_fpr=0.05)
    assert not choice.feasible
    assert "infeasible" in caplog.text
    assert choice.fpr <= 0.05
    best = max(row["recall"] for row in choice.table if row["fpr"] <= 0.05)
    assert choice.recall == best
    assert choice.summary()["rule"].startswith("INFEASIBLE")


def test_threshold_needs_both_classes():
    with pytest.raises(ValueError):
        choose_hold_threshold(np.zeros(5), np.zeros(5))


# --- pipeline -------------------------------------------------------------------------------------------


def test_pipeline_smoke(trained, small_dataset):
    result = trained
    assert result.selected in result.models
    fitted = result.model
    assert 0 <= fitted.hold.threshold <= 100
    assert np.all(np.diff(fitted.calibration_x) > 0)
    assert np.all(np.diff(fitted.calibration_y) >= 0)
    assert fitted.calibration_y.min() >= 0.0 and fitted.calibration_y.max() <= 1.0
    metrics = result.test_metrics()
    for key in ("pr_auc", "roc_auc", "recall", "fpr", "precision", "brier", "ece"):
        assert 0.0 <= metrics[key] <= 1.0, key
    assert metrics["pr_auc"] > small_dataset.y.mean()  # better than the no-skill baseline
    manifest = result.manifest_metrics()
    assert all(isinstance(v, str) for v in manifest.values())
    training = result.manifest_training()
    assert training["corpus_sha256"] == small_dataset.sha256()
    assert training["feature_schema_hash"] == FEATURE_SCHEMA_HASH
    assert {"sklearn", "numpy", "scipy", "python"} <= training.keys()
    assert all(isinstance(k, str) and k.isascii() and isinstance(v, str) for k, v in training.items())
    json.dumps(result.report(), allow_nan=False)


def test_test_block_is_never_used_before_evaluation(trained):
    # OOF predictions exist for exactly the training rows; calibration/threshold are functions of them only.
    fitted = trained.model
    assert fitted.cv.oof.shape == (len(trained.split.train),)
    assert fitted.oof_calibrated.shape == (len(trained.split.train),)
    assert fitted.test_raw.shape == (len(trained.split.test),)


def test_isotonic_is_fitted_on_out_of_fold_scores_only(monkeypatch, small_dataset, quick_config):
    captured: list[tuple[np.ndarray, np.ndarray]] = []
    original = train_module.IsotonicRegression.fit

    def spy(self, x, y, sample_weight=None):
        captured.append((np.asarray(x).copy(), np.asarray(y).copy()))
        return original(self, x, y, sample_weight)

    monkeypatch.setattr(train_module.IsotonicRegression, "fit", spy)
    result = train_pipeline(small_dataset, quick_config)
    assert len(captured) == len(result.models)
    for fitted in result.models.values():
        x, y = next((x, y) for x, y in captured if np.array_equal(x, fitted.cv.oof))
        assert np.array_equal(y, result.train.y)
        in_sample = fitted.raw_proba(result.train.X)
        assert not np.allclose(x, in_sample)  # in-sample scores would differ (over-confident)


def test_anomaly_threshold_is_p99_of_oof_benign_scores(trained):
    benign = trained.train.y == 0
    oof = trained.anomaly.oof_scores
    assert np.isfinite(oof).all()
    assert trained.anomaly.threshold == pytest.approx(np.percentile(oof[benign], 99.0))
    assert 0.0 < trained.anomaly.threshold <= 1.0
    assert np.mean(oof[benign] >= trained.anomaly.threshold) <= 0.02


def test_same_seed_gives_identical_metrics(small_dataset, quick_config, trained):
    again = train_pipeline(small_dataset, quick_config)
    assert again.manifest_metrics() == trained.manifest_metrics()
    assert np.array_equal(again.model.test_calibrated, trained.model.test_calibrated)
    assert again.anomaly.threshold == trained.anomaly.threshold


def test_different_seed_changes_the_model(small_dataset):
    a = train_pipeline(small_dataset, TrainConfig.quick(1))
    b = train_pipeline(small_dataset, TrainConfig.quick(2))
    assert not np.array_equal(a.model.test_raw, b.model.test_raw)


def test_fitted_model_scores_full_feature_vectors(trained):
    x = trained.test.X[:5]
    p = trained.model.proba(x)
    assert p.shape == (5,) and ((p >= 0) & (p <= 1)).all()
    assert np.array_equal(trained.model.holds(x), ml_score(p) >= trained.model.hold.threshold)


# --- signing keys and export ----------------------------------------------------------------------


def _pem(key, passphrase: bytes | None = None) -> bytes:
    encryption = serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)


def test_load_signing_key_uses_the_hardened_loader(tmp_path: Path, monkeypatch):
    pytest.importorskip("paycheck.ml.export")
    from paycheck.errors import ConfigurationError

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    plain = tmp_path / "plain.pem"
    plain.write_bytes(_pem(key))
    plain.chmod(0o600)
    loaded = load_signing_key(plain)
    assert loaded.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == public

    encrypted = tmp_path / "encrypted.pem"
    encrypted.write_bytes(_pem(key, b"correct horse battery staple"))
    encrypted.chmod(0o600)
    monkeypatch.setenv(train_module.KEY_UNLOCK_ENV, "correct horse battery staple")
    unlocked = load_signing_key(encrypted)
    assert unlocked.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == public

    plain.chmod(0o644)  # readable by others: refused
    with pytest.raises(ConfigurationError):
        load_signing_key(plain)


def test_load_signing_key_rejects_other_algorithms(tmp_path: Path):
    pytest.importorskip("paycheck.ml.export")
    from paycheck.errors import ConfigurationError

    path = tmp_path / "ec.pem"
    path.write_bytes(_pem(ec.generate_private_key(ec.SECP256R1())))
    path.chmod(0o600)
    with pytest.raises(ConfigurationError):
        load_signing_key(path)


def test_export_bundle_round_trip(trained, tmp_path: Path):
    pytest.importorskip("paycheck.ml.export")
    key = Ed25519PrivateKey.generate()
    train_module.export_model_bundle(trained, tmp_path, signing_key=key, model_id="test-model")
    manifests = list(tmp_path.rglob("manifest.json"))
    assert manifests, "exporter wrote no manifest"
    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))
    assert manifest["hold_threshold"] == trained.model.hold.threshold
    assert manifest["feature_names"] == list(FEATURE_NAMES)
    assert manifest["training"]["corpus_sha256"] == trained.dataset_sha256


# --- CLI ------------------------------------------------------------------------------------------------


def test_cli_trains_and_writes_reports(tmp_path: Path):
    reports = tmp_path / "reports"
    assert train_module.main(["--synthetic", "300", "--quick", "--seed", "4", "--reports", str(reports)]) == 0
    training = json.loads((reports / "training.json").read_text(encoding="utf-8"))
    assert training["dataset"]["meta"]["synthetic"] == "true"
    clusters = json.loads((reports / "clusters.json").read_text(encoding="utf-8"))
    assert {"id", "x", "y", "cluster", "anomaly"} <= set(clusters["points"][0])


def test_cli_refuses_unsigned_bundles(tmp_path: Path):
    with pytest.raises(SystemExit):
        train_module.main(["--synthetic", "300", "--quick", "--reports", str(tmp_path), "--models-root", str(tmp_path / "m")])


def test_cli_never_reads_the_dsn_from_argv(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("PAYCHECK_ML_TEST_DSN", raising=False)
    labels = tmp_path / "manifest.jsonl"
    labels.write_text("", encoding="utf-8")
    with pytest.raises(SystemExit, match="PAYCHECK_ML_TEST_DSN"):
        train_module.main(
            ["--database", "--labels", str(labels), "--dsn-env", "PAYCHECK_ML_TEST_DSN", "--reports", str(tmp_path)]
        )


def test_csv_source_matches_in_memory_training(tmp_path: Path, quick_config):
    ds = synthetic_feature_dataset(300, seed=12)
    path = tmp_path / "f.csv"
    ds.to_csv(path)
    from_csv = train_pipeline(FeatureDataset.from_csv(path), quick_config)
    in_memory = train_pipeline(ds, quick_config)
    assert from_csv.manifest_metrics() == in_memory.manifest_metrics()
