"""Unsupervised analysis: knee detection, purity/ARI, k selection, explorer points (ids only), determinism."""

from __future__ import annotations

import json

import numpy as np
import pytest

from paycheck.ml.unsupervised import cluster_purity, knee_index, run_unsupervised


def test_knee_of_a_hockey_stick():
    curve = np.concatenate([np.linspace(0.0, 1.0, 80), np.linspace(1.5, 20.0, 20)])
    assert 75 <= knee_index(curve) <= 82
    assert knee_index(np.array([1.0, 1.0, 1.0])) == 2  # flat: last point
    assert knee_index(np.array([0.5])) == 0


def test_cluster_purity():
    labels = np.array([0, 0, 0, 1, 1, -1])
    classes = np.array(["a", "a", "b", "b", "b", "a"])
    assert cluster_purity(labels, classes) == pytest.approx(5 / 6)
    assert cluster_purity(labels, classes, exclude=-1) == pytest.approx(4 / 5)
    assert np.isnan(cluster_purity(np.array([-1, -1]), np.array(["a", "b"]), exclude=-1))


@pytest.fixture(scope="module")
def unsupervised(small_dataset, trained):
    return run_unsupervised(small_dataset, seed=7, anomaly=trained.anomaly)


def test_k_is_chosen_by_silhouette(unsupervised):
    assert set(unsupervised.silhouette) <= set(range(2, 9))
    best = max(unsupervised.silhouette.values())
    assert unsupervised.silhouette[unsupervised.kmeans_k] == best
    assert len(np.unique(unsupervised.kmeans_labels)) == unsupervised.kmeans_k


def test_dbscan_parameters_and_agreement_ranges(unsupervised):
    assert unsupervised.dbscan_eps > 0
    assert unsupervised.dbscan_min_samples >= 5
    for name, value in unsupervised.agreement.items():
        assert -1.0 <= value <= 1.0, name
    assert 0.0 <= sum(unsupervised.explained_variance) <= 1.0


def test_explorer_points_carry_only_ids_coordinates_cluster_and_flag(unsupervised, small_dataset):
    points = unsupervised.points()
    assert len(points) == len(small_dataset)
    assert [p["id"] for p in points] == small_dataset.ids.tolist()
    assert all(set(p) == {"id", "x", "y", "cluster", "dbscan_cluster", "anomaly"} for p in points)
    summary = unsupervised.to_dict()
    json.dumps(summary, allow_nan=False)
    assert summary["anomaly_rate"] == pytest.approx(np.mean([p["anomaly"] for p in points]), abs=1e-6)  # rounded to 6 dp


def test_profiles_are_aggregates(unsupervised):
    total = sum(p["size"] for p in unsupervised.profiles)
    assert total == len(unsupervised.ids)
    for profile in unsupervised.profiles:
        assert len(profile["distinguishing_features"]) == 5
        assert sum(profile["class_counts"].values()) == profile["size"]


def test_unsupervised_is_deterministic_and_label_free(small_dataset, unsupervised, trained):
    again = run_unsupervised(small_dataset, seed=7, anomaly=trained.anomaly)
    assert np.array_equal(again.kmeans_labels, unsupervised.kmeans_labels)
    assert np.array_equal(again.dbscan_labels, unsupervised.dbscan_labels)
    relabelled = small_dataset.subset(np.arange(len(small_dataset)))
    # Fitting never reads labels: flipping nothing but y/fraud_class cannot change clusters.
    from paycheck.ml.datasets import FeatureDataset

    benign_only = FeatureDataset(
        X=relabelled.X,
        y=np.zeros(len(relabelled), dtype=np.int8),
        fraud_class=np.full(len(relabelled), "BENIGN"),
        groups=relabelled.groups,
        timestamps=relabelled.timestamps,
        ids=relabelled.ids,
    )
    unlabelled = run_unsupervised(benign_only, seed=7)
    assert np.array_equal(unlabelled.kmeans_labels, unsupervised.kmeans_labels)
    assert not unlabelled.anomaly_flags.any()  # no anomaly model supplied


def test_too_few_rows(small_dataset):
    with pytest.raises(ValueError):
        run_unsupervised(small_dataset.subset(np.arange(5)))
