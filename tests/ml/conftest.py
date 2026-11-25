"""Shared, session-scoped fixtures for the ML tests (small and seeded: 2 CPUs are shared)."""

from __future__ import annotations

import pytest
from ml_helpers import SEED, fake_assess

from paycheck.ml.datasets import FeatureDataset, synthetic_feature_dataset
from paycheck.ml.evaluate import Evaluation, EvaluationConfig, evaluate_pipeline
from paycheck.ml.train import TrainConfig, TrainingResult, train_pipeline


@pytest.fixture(scope="session")
def small_dataset() -> FeatureDataset:
    return synthetic_feature_dataset(420, seed=5)


@pytest.fixture(scope="session")
def quick_config() -> TrainConfig:
    return TrainConfig.quick(SEED)


@pytest.fixture(scope="session")
def trained(small_dataset: FeatureDataset, quick_config: TrainConfig) -> TrainingResult:
    return train_pipeline(small_dataset, quick_config)


@pytest.fixture(scope="session")
def evaluation(small_dataset: FeatureDataset, quick_config: TrainConfig) -> Evaluation:
    """One quick evaluation with a stand-in risk engine, reused by the evaluation/report tests."""
    import paycheck.risk

    config = EvaluationConfig(n_bootstrap=40, permutation_repeats=2)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(paycheck.risk, "assess", fake_assess, raising=False)
        return evaluate_pipeline(small_dataset, quick_config, config)
