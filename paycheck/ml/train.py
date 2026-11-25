"""Model training, selection, calibration and thresholding (CITY2161) - ``python -m paycheck.ml.train``.

Protocol (each step is a defence against a specific way an evaluation can lie)
------------------------------------------------------------------------------
1. **Temporal hold-out.** Rows are ordered by ``submitted_at``; the earliest 70 % train, the latest 30 %
   test, and rows sharing the boundary timestamp all go to the test side so that ``max(train time) <
   min(test time)`` strictly. Fraud is adversarial and non-stationary (concept drift; Gama et al., 2014,
   ACM Comput. Surv. 46(4)), and behavioural features are themselves computed from history, so random
   splits would let the model learn from the future (look-ahead bias; cf. Kapoor & Narayanan, 2023,
   Patterns 4(9), on leakage in ML-based science). Testing on the *latest* block estimates what the
   deployed model will face next.
2. **Model selection by grouped CV inside the training block.** Folds are formed by supplier
   (:class:`~sklearn.model_selection.StratifiedGroupKFold` - a GroupKFold that additionally balances the
   fraud rate across folds): no supplier contributes to both the fitting and the scoring part of a
   fold. Several features (amount scale, DMARC policy, OCR habits, history length) are near-constant
   per supplier, so ungrouped CV would reward memorising supplier identity rather than fraud patterns
   (Roberts et al., 2017, Ecography 40(8), on CV for structured data). Stratification keeps every
   fold's PR-AUC estimable under imbalance (Forman & Scholz, 2010, SIGKDD Explor. 12(1)). Every
   candidate is scored on the *same* folds, so comparisons are paired. Out-of-fold (OOF) predictions are
   pooled across folds and each metric is computed once on the pooled vector (Forman & Scholz's
   recommendation for imbalanced data); per-fold PR-AUC dispersion is reported alongside. Folds are not
   time-ordered (features never look ahead, but drift can flatter CV), so CV only *ranks* candidates;
   the temporal test block provides the reported performance estimate.
3. **Candidates.** Random Forest with balanced class weights (Breiman, 2001, Mach. Learn. 45; Chen, Liaw &
   Breiman, 2004, on weighting for imbalance) over ``max_depth x min_samples_leaf``, and Gradient
   Boosting (Friedman, 2001, Ann. Stat. 29(5); stochastic variant, Friedman, 2002) over
   ``n_estimators x learning_rate x max_depth x subsample``. Both are tree ensembles because the serving
   path evaluates signed PCTREE files in a header-only C++17 scorer without deserialising code
   (``docs/specs/MODEL_FORMAT.md``), and because trees need no feature scaling and handle the mix of
   binary indicators and heavy-tailed statistics directly.
4. **Selection metric.** Pooled OOF PR-AUC (average precision; Saito & Rehmsmeier, 2015). Candidates
   within ``tie_tolerance`` (0.005) of the best are treated as tied - differences that small are well
   inside fold-to-fold noise - and the tie is broken by recall at FPR <= 5 % (the operating region that
   matters to a finance team), then by simplicity (candidate order is simplest first).
5. **Calibration.** Isotonic regression (Zadrozny & Elkan, 2002, KDD) fitted on the pooled *OOF* scores
   of the selected configuration and applied to the final model refitted on the whole training block.
   Calibrating on in-sample scores would learn the forest's over-confidence on its own training data;
   balanced class weights also distort raw RF probabilities, which calibration must undo
   (Niculescu-Mizil & Caruana, 2005, ICML, show RF/boosting are mis-calibrated and that isotonic
   regression corrects them given enough data). The calibrator's breakpoints are exported as PCTREE
   ``cal`` lines and applied with ``numpy.interp`` semantics.
6. **Hold threshold** (integer 0..100 on :func:`~paycheck.ml.evaluate.ml_score`). On calibrated OOF
   scores, the feasible set is ``{t : recall(t) >= 0.95 and FPR(t) <= 0.05}``; the smallest feasible
   ``t`` is chosen (most protective within the false-alarm budget). If the set is empty the trade-off
   table is recorded, a warning is logged, and the threshold with maximum recall subject to
   ``FPR <= 0.05`` (smallest on ties) is used. The threshold is chosen without touching the test block.
   The isotonic map is monotone, so a cut on calibrated OOF scores is a cut on raw OOF scores at one of
   the calibrator's step boundaries: the recall/FPR estimates keep the out-of-fold property, and only
   the set of available cut-points depends on the (in-sample) calibrator.
7. **Anomaly detector.** Isolation Forest (Liu, Ting & Zhou, 2008, ICDM) fitted on *benign* training rows
   only, so that its notion of "normal" is not contaminated by labelled fraud. Its alert threshold is the
   99th percentile of OOF anomaly scores of benign rows (each benign row scored by a forest that did not
   see its supplier), i.e. a ~1 % benign alert rate by construction.
8. **Determinism.** Every estimator and splitter takes the configured seed; RF uses ``n_jobs=1``. The
   SHA-256 of the canonical dataset CSV and the library versions are recorded with the model.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import platform
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import numpy as np
import scipy
import sklearn
from numpy.typing import NDArray
from sklearn.base import ClassifierMixin
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.model_selection import StratifiedGroupKFold

from paycheck.contracts import FEATURE_SCHEMA_HASH
from paycheck.ml.datasets import FeatureDataset, synthetic_feature_dataset
from paycheck.ml.evaluate import (
    average_precision,
    brier_score,
    decision_metrics,
    expected_calibration_error,
    ml_score,
    recall_at_fpr,
    roc_auc,
    round_floats,
)

logger = logging.getLogger(__name__)

__all__ = [
    "AnomalyModel",
    "CandidateResult",
    "FittedModel",
    "ThresholdChoice",
    "TrainConfig",
    "TrainingResult",
    "candidate_grid",
    "choose_hold_threshold",
    "export_model_bundle",
    "grouped_folds",
    "temporal_split",
    "train_pipeline",
]

Family = Literal["rf", "gb"]
DEFAULT_SEED = 20261125


# ---------------------------------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------------------------------


def _grid(**axes: Sequence[Any]) -> tuple[dict[str, Any], ...]:
    """Cartesian product of the axes, in the order given (first axis varies slowest)."""
    combos: list[dict[str, Any]] = [{}]
    for name, values in axes.items():
        combos = [{**c, name: v} for c in combos for v in values]
    return tuple(combos)


@dataclass(frozen=True)
class TrainConfig:
    """Hyper-parameters of the *protocol* (not of the models). Defaults are the full CLI settings."""

    seed: int = DEFAULT_SEED
    train_fraction: float = 0.7
    n_folds: int = 5
    rf_n_estimators: int = 300
    rf_grid: tuple[dict[str, Any], ...] = _grid(max_depth=(6, 12, None), min_samples_leaf=(1, 5))
    gb_grid: tuple[dict[str, Any], ...] = _grid(
        n_estimators=(100, 300), learning_rate=(0.05, 0.1), max_depth=(2, 3), subsample=(0.8, 1.0)
    )
    families: tuple[Family, ...] = ("rf", "gb")
    target_recall: float = 0.95
    max_fpr: float = 0.05
    tie_tolerance: float = 0.005
    iforest_n_estimators: int = 200
    anomaly_percentile: float = 99.0

    @classmethod
    def quick(cls, seed: int = DEFAULT_SEED) -> TrainConfig:
        """Tiny grids for unit tests and smoke runs (2 shared CPUs)."""
        return cls(
            seed=seed,
            n_folds=3,
            rf_n_estimators=25,
            rf_grid=_grid(max_depth=(6, None), min_samples_leaf=(2,)),
            gb_grid=_grid(n_estimators=(40,), learning_rate=(0.1,), max_depth=(2, 3), subsample=(0.8,)),
            iforest_n_estimators=50,
        )

    def describe(self) -> dict[str, str]:
        return {
            "seed": str(self.seed),
            "train_fraction": str(self.train_fraction),
            "n_folds": str(self.n_folds),
            "rf_n_estimators": str(self.rf_n_estimators),
            "rf_grid_size": str(len(self.rf_grid)),
            "gb_grid_size": str(len(self.gb_grid)),
            "target_recall": str(self.target_recall),
            "max_fpr": str(self.max_fpr),
            "tie_tolerance": str(self.tie_tolerance),
            "anomaly_percentile": str(self.anomaly_percentile),
        }


@dataclass(frozen=True)
class Candidate:
    family: Family
    params: Mapping[str, Any]
    rank: int  # position in the candidate list (simplest first): final tie-breaker

    @property
    def key(self) -> str:
        inner = ",".join(f"{k}={v}" for k, v in self.params.items())
        return f"{self.family}({inner})"

    def build(self, config: TrainConfig) -> ClassifierMixin:
        if self.family == "rf":
            return RandomForestClassifier(
                n_estimators=config.rf_n_estimators, class_weight="balanced", random_state=config.seed, n_jobs=1, **self.params
            )
        return GradientBoostingClassifier(random_state=config.seed, **self.params)


def candidate_grid(config: TrainConfig) -> list[Candidate]:
    grids = {"rf": config.rf_grid, "gb": config.gb_grid}
    out: list[Candidate] = []
    for family in config.families:
        for params in grids[family]:
            out.append(Candidate(family=family, params=dict(params), rank=len(out)))
    if not out:
        raise ValueError("empty candidate grid")
    return out


# ---------------------------------------------------------------------------------------------------
# Splits
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class TemporalSplit:
    train: NDArray[np.intp]  # indices into the dataset, chronological
    test: NDArray[np.intp]
    train_end: str  # ISO timestamps (UTC) of the last training row and the first test row
    test_start: str


def temporal_split(ds: FeatureDataset, train_fraction: float = 0.7) -> TemporalSplit:
    """Earliest ``train_fraction`` of rows (by time) for training, the rest for testing; no shared instant."""
    if not 0.0 < train_fraction < 1.0:
        raise ValueError("train_fraction must be in (0, 1)")
    order = ds.time_order()
    stamps = ds.timestamps[order]
    cut = math.floor(train_fraction * len(ds))
    while 0 < cut < len(ds) and stamps[cut - 1] == stamps[cut]:
        cut -= 1  # rows sharing the boundary instant go to the test side
    if cut <= 0 or cut >= len(ds):
        raise ValueError("temporal split produced an empty side")
    train, test = order[:cut], order[cut:]
    for name, idx in (("training", train), ("test", test)):
        labels = ds.y[idx]
        if labels.min() == labels.max():
            raise ValueError(f"the {name} block must contain both benign and fraudulent invoices")
    return TemporalSplit(
        train=train,
        test=test,
        train_end=str(np.datetime_as_string(stamps[cut - 1], unit="s")) + "Z",
        test_start=str(np.datetime_as_string(stamps[cut], unit="s")) + "Z",
    )


def grouped_folds(ds: FeatureDataset, n_folds: int, seed: int) -> list[tuple[NDArray[np.intp], NDArray[np.intp]]]:
    """Supplier-grouped, label-stratified folds; every fold's fitting part contains both classes."""
    n_groups = len(np.unique(ds.groups))
    n_positive_groups = len(np.unique(ds.groups[ds.y == 1]))
    k = min(n_folds, n_groups, n_positive_groups)
    if k < 2:
        raise ValueError("grouped CV needs at least two supplier groups containing fraud")
    splitter = StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=seed)
    folds = [(tr.astype(np.intp), va.astype(np.intp)) for tr, va in splitter.split(ds.X, ds.y, groups=ds.groups)]
    for tr, va in folds:
        if ds.y[tr].min() == ds.y[tr].max():
            raise ValueError("a CV fold lacks one class; use fewer folds")
        if set(ds.groups[tr].tolist()) & set(ds.groups[va].tolist()):  # defence in depth
            raise RuntimeError("grouped folds share a supplier")
    return folds


# ---------------------------------------------------------------------------------------------------
# Cross-validation of candidates
# ---------------------------------------------------------------------------------------------------


def positive_proba(estimator: ClassifierMixin, x: NDArray[np.float64]) -> NDArray[np.float64]:
    classes = list(estimator.classes_)
    return np.asarray(estimator.predict_proba(x)[:, classes.index(1)], dtype=np.float64)


@dataclass(frozen=True)
class CandidateResult:
    candidate: Candidate
    oof: NDArray[np.float64]  # raw OOF P(fraud), aligned with the training block
    pr_auc: float  # pooled OOF average precision
    roc_auc: float
    recall_at_fpr: float
    fold_pr_auc: tuple[float, ...]

    @property
    def family(self) -> Family:
        return self.candidate.family

    def summary(self) -> dict[str, Any]:
        folds = np.asarray(self.fold_pr_auc)
        return {
            "candidate": self.candidate.key,
            "family": self.family,
            "params": {
                k: (v if v is None or isinstance(v, int | float | str) else str(v)) for k, v in self.candidate.params.items()
            },
            "cv_pr_auc": self.pr_auc,
            "cv_roc_auc": self.roc_auc,
            "cv_recall_at_fpr": self.recall_at_fpr,
            "cv_fold_pr_auc_mean": float(np.nanmean(folds)),
            "cv_fold_pr_auc_sd": float(np.nanstd(folds, ddof=1)) if folds.size > 1 else 0.0,
        }


def cross_validate(
    candidate: Candidate,
    train: FeatureDataset,
    folds: Sequence[tuple[NDArray[np.intp], NDArray[np.intp]]],
    config: TrainConfig,
    *,
    columns: NDArray[np.intp] | None = None,
) -> CandidateResult:
    """Pooled out-of-fold predictions for one candidate (optionally on a column subset, for ablation)."""
    x = train.X if columns is None else train.X[:, columns]
    oof = np.full(len(train), np.nan)
    fold_ap = []
    for tr, va in folds:
        model = candidate.build(config)
        model.fit(x[tr], train.y[tr])
        oof[va] = positive_proba(model, x[va])
        fold_ap.append(average_precision(train.y[va], oof[va]))
    if np.isnan(oof).any():
        raise RuntimeError("folds do not cover every training row")
    return CandidateResult(
        candidate=candidate,
        oof=oof,
        pr_auc=average_precision(train.y, oof),
        roc_auc=roc_auc(train.y, oof),
        recall_at_fpr=recall_at_fpr(train.y, oof, config.max_fpr),
        fold_pr_auc=tuple(fold_ap),
    )


def select_best(results: Sequence[CandidateResult], tie_tolerance: float) -> CandidateResult:
    """Max pooled OOF PR-AUC; ties (within tolerance) -> max recall at FPR <= 5 % -> simplest candidate."""
    if not results:
        raise ValueError("no candidates")
    best = max(r.pr_auc for r in results)
    tied = [r for r in results if r.pr_auc >= best - tie_tolerance]
    return max(tied, key=lambda r: (r.recall_at_fpr, -r.candidate.rank))


# ---------------------------------------------------------------------------------------------------
# Threshold choice
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ThresholdChoice:
    threshold: int
    feasible: bool  # True iff recall >= target and FPR <= max_fpr was achievable
    recall: float
    fpr: float
    precision: float
    target_recall: float
    max_fpr: float
    table: tuple[dict[str, float], ...]  # one row per threshold 0..100

    def summary(self) -> dict[str, Any]:
        return {
            "threshold": self.threshold,
            "feasible": self.feasible,
            "oof_recall": self.recall,
            "oof_fpr": self.fpr,
            "oof_precision": self.precision,
            "target_recall": self.target_recall,
            "max_fpr": self.max_fpr,
            "rule": (
                "smallest t with OOF recall >= target and FPR <= max_fpr"
                if self.feasible
                else "INFEASIBLE target: max-recall t with FPR <= max_fpr (smallest on ties)"
            ),
        }


def choose_hold_threshold(
    y: NDArray[Any], calibrated: NDArray[np.float64], *, target_recall: float = 0.95, max_fpr: float = 0.05, warn: bool = True
) -> ThresholdChoice:
    """Choose the integer hold threshold on calibrated OOF probabilities (see module docstring, step 6)."""
    truth = np.asarray(y).astype(bool)
    if truth.all() or not truth.any():
        raise ValueError("threshold selection needs both classes")
    scores = ml_score(calibrated)
    table = []
    for t in range(101):
        m = decision_metrics(truth, scores >= t)
        table.append({"threshold": float(t), "recall": m["recall"], "fpr": m["fpr"], "precision": m["precision"]})
    within_budget = [row for row in table if row["fpr"] <= max_fpr + 1e-12]
    feasible = [row for row in within_budget if row["recall"] >= target_recall - 1e-12]
    if feasible:
        chosen = min(feasible, key=lambda r: r["threshold"])
    elif within_budget:
        top = max(r["recall"] for r in within_budget)
        chosen = min((r for r in within_budget if r["recall"] == top), key=lambda r: r["threshold"])
    else:  # more than max_fpr of benign rows score 100: hold only the maximum score and report it
        chosen = table[100]
    if not feasible and warn:
        logger.warning(
            "hold-threshold target infeasible: recall %.3f at FPR %.3f (threshold %d) vs target recall %.2f at FPR <= %.2f",
            chosen["recall"],
            chosen["fpr"],
            int(chosen["threshold"]),
            target_recall,
            max_fpr,
        )
    return ThresholdChoice(
        threshold=int(chosen["threshold"]),
        feasible=bool(feasible),
        recall=chosen["recall"],
        fpr=chosen["fpr"],
        precision=chosen["precision"],
        target_recall=target_recall,
        max_fpr=max_fpr,
        table=tuple(table),
    )


# ---------------------------------------------------------------------------------------------------
# Final models
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class FittedModel:
    """A refitted, OOF-calibrated classifier with its hold threshold and temporal-test predictions."""

    candidate: Candidate
    cv: CandidateResult
    estimator: ClassifierMixin  # refitted on the whole training block
    calibration_x: NDArray[np.float64]  # isotonic breakpoints (strictly increasing x)
    calibration_y: NDArray[np.float64]
    oof_calibrated: NDArray[np.float64]
    hold: ThresholdChoice
    test_raw: NDArray[np.float64]
    test_calibrated: NDArray[np.float64]
    columns: NDArray[np.intp] | None = None  # feature subset (ablation only); None = full schema

    @property
    def family(self) -> Family:
        return self.candidate.family

    def raw_proba(self, x: NDArray[np.float64]) -> NDArray[np.float64]:
        cols = x if self.columns is None else x[:, self.columns]
        return positive_proba(self.estimator, cols)

    def calibrate(self, raw: NDArray[np.float64]) -> NDArray[np.float64]:
        """Isotonic map with PCTREE semantics: piecewise-linear, clamped to [y_0, y_{K-1}] (``numpy.interp``)."""
        return np.interp(raw, self.calibration_x, self.calibration_y)

    def proba(self, x: NDArray[np.float64]) -> NDArray[np.float64]:
        return self.calibrate(self.raw_proba(x))

    def holds(self, x: NDArray[np.float64]) -> NDArray[np.bool_]:
        return ml_score(self.proba(x)) >= self.hold.threshold


def fit_final(
    cv_result: CandidateResult,
    train: FeatureDataset,
    test: FeatureDataset,
    config: TrainConfig,
    *,
    columns: NDArray[np.intp] | None = None,
    warn: bool = True,
) -> FittedModel:
    """Refit on the full training block; calibrate on OOF scores only; choose the threshold on OOF."""
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0, increasing=True)
    iso.fit(cv_result.oof, train.y)
    cal_x = np.asarray(iso.X_thresholds_, dtype=np.float64)
    cal_y = np.asarray(iso.y_thresholds_, dtype=np.float64)
    if cal_x.size > 1 and not np.all(np.diff(cal_x) > 0):
        raise RuntimeError("isotonic breakpoints are not strictly increasing")
    oof_calibrated = np.interp(cv_result.oof, cal_x, cal_y)
    hold = choose_hold_threshold(train.y, oof_calibrated, target_recall=config.target_recall, max_fpr=config.max_fpr, warn=warn)
    estimator = cv_result.candidate.build(config)
    x_train = train.X if columns is None else train.X[:, columns]
    estimator.fit(x_train, train.y)
    x_test = test.X if columns is None else test.X[:, columns]
    test_raw = positive_proba(estimator, x_test)
    return FittedModel(
        candidate=cv_result.candidate,
        cv=cv_result,
        estimator=estimator,
        calibration_x=cal_x,
        calibration_y=cal_y,
        oof_calibrated=oof_calibrated,
        hold=hold,
        test_raw=test_raw,
        test_calibrated=np.interp(test_raw, cal_x, cal_y),
        columns=columns,
    )


def anomaly_scores(forest: IsolationForest, x: NDArray[np.float64]) -> NDArray[np.float64]:
    """Isolation Forest anomaly score ``s(x) = 2^(-E h(x) / c(psi))`` in (0, 1]; higher = more anomalous."""
    return np.asarray(-forest.score_samples(x), dtype=np.float64)


@dataclass(frozen=True)
class AnomalyModel:
    forest: IsolationForest  # fitted on all benign training rows
    threshold: float  # 99th percentile of OOF benign anomaly scores
    oof_scores: NDArray[np.float64]  # every training row, scored by a forest not fitted on its supplier
    test_scores: NDArray[np.float64]

    def flags(self, scores: NDArray[np.float64]) -> NDArray[np.bool_]:
        return scores >= self.threshold


def fit_anomaly(
    train: FeatureDataset,
    test: FeatureDataset,
    folds: Sequence[tuple[NDArray[np.intp], NDArray[np.intp]]],
    config: TrainConfig,
) -> AnomalyModel:
    def forest() -> IsolationForest:
        return IsolationForest(n_estimators=config.iforest_n_estimators, max_samples="auto", random_state=config.seed)

    benign = train.y == 0
    oof = np.full(len(train), np.nan)
    for tr, va in folds:
        fitted = forest().fit(train.X[tr][benign[tr]])
        oof[va] = anomaly_scores(fitted, train.X[va])
    threshold = float(np.percentile(oof[benign], config.anomaly_percentile))
    final = forest().fit(train.X[benign])
    return AnomalyModel(forest=final, threshold=threshold, oof_scores=oof, test_scores=anomaly_scores(final, test.X))


# ---------------------------------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class TrainingResult:
    config: TrainConfig
    dataset: FeatureDataset
    split: TemporalSplit
    folds: tuple[tuple[NDArray[np.intp], NDArray[np.intp]], ...]
    candidates: tuple[CandidateResult, ...]
    models: Mapping[Family, FittedModel]  # best configuration of each family
    selected: Family  # family of the overall winner (the exported classifier)
    anomaly: AnomalyModel
    dataset_sha256: str
    versions: Mapping[str, str] = field(default_factory=dict)

    @property
    def train(self) -> FeatureDataset:
        return self.dataset.subset(self.split.train)

    @property
    def test(self) -> FeatureDataset:
        return self.dataset.subset(self.split.test)

    @property
    def model(self) -> FittedModel:
        return self.models[self.selected]

    def test_metrics(self, family: Family | None = None) -> dict[str, float]:
        fitted = self.models[family or self.selected]
        y = self.dataset.y[self.split.test]
        flagged = ml_score(fitted.test_calibrated) >= fitted.hold.threshold
        decision = decision_metrics(y, flagged)
        return {
            "pr_auc": average_precision(y, fitted.test_calibrated),
            "roc_auc": roc_auc(y, fitted.test_calibrated),
            "recall": decision["recall"],
            "fpr": decision["fpr"],
            "precision": decision["precision"],
            "f1": decision["f1"],
            "brier": brier_score(y, fitted.test_calibrated),
            "ece": expected_calibration_error(y, fitted.test_calibrated),
        }

    def manifest_metrics(self) -> dict[str, str]:
        """String-valued metrics for the signed manifest (canonical JSON forbids floats)."""
        fitted = self.model
        cv = fitted.cv
        test_y = self.dataset.y[self.split.test]
        out: dict[str, float | str] = {
            "cv_pr_auc": cv.pr_auc,
            "cv_roc_auc": cv.roc_auc,
            "cv_recall_at_fpr_0.05": cv.recall_at_fpr,
            "oof_hold_recall": fitted.hold.recall,
            "oof_hold_fpr": fitted.hold.fpr,
            "hold_threshold_feasible": "true" if fitted.hold.feasible else "false",
            "anomaly_oof_benign_flag_rate": float(
                np.mean(self.anomaly.oof_scores[self.dataset.y[self.split.train] == 0] >= self.anomaly.threshold)
            ),
            "anomaly_test_fraud_flag_rate": float(np.mean(self.anomaly.flags(self.anomaly.test_scores)[test_y == 1])),
        }
        out.update({f"test_{k}": v for k, v in self.test_metrics().items()})
        return {k: (v if isinstance(v, str) else _fmt(v)) for k, v in out.items()}

    def manifest_training(self) -> dict[str, str]:
        train_y = self.dataset.y[self.split.train]
        test_y = self.dataset.y[self.split.test]
        return {
            "corpus_sha256": self.dataset_sha256,
            "dataset_source": _printable(self.dataset.meta.get("source", "unknown")),
            "feature_schema_hash": FEATURE_SCHEMA_HASH,
            "n_train": str(train_y.size),
            "n_test": str(test_y.size),
            "n_train_fraud": str(int(train_y.sum())),
            "n_test_fraud": str(int(test_y.sum())),
            "train_end": self.split.train_end,
            "test_start": self.split.test_start,
            "cv": f"StratifiedGroupKFold(k={len(self.folds)}, groups=supplier, shuffle, seed)",
            "classifier": self.model.candidate.key,
            "calibration": "isotonic on pooled out-of-fold scores",
            "threshold_rule": "smallest t: OOF recall>=0.95 at FPR<=0.05, else max recall at FPR<=0.05",
            "anomaly": f"IsolationForest(benign train rows; threshold=p{self.config.anomaly_percentile:g} of OOF benign scores)",
            **{f"config_{k}": v for k, v in self.config.describe().items()},
            **dict(self.versions),
        }

    def report(self) -> dict[str, Any]:
        """JSON-serialisable training report (aggregates and ids only)."""
        models = {}
        for family, fitted in self.models.items():
            models[family] = {
                "candidate": fitted.candidate.key,
                "hold": fitted.hold.summary(),
                "calibration_breakpoints": int(fitted.calibration_x.size),
                "test": self.test_metrics(family),
            }
        selected = self.model
        tradeoff = [row for row in selected.hold.table if row["fpr"] <= 0.25]
        return round_floats(
            {
                "dataset": {
                    "sha256": self.dataset_sha256,
                    "meta": dict(self.dataset.meta),
                    "n": len(self.dataset),
                    "class_counts": self.dataset.class_counts(),
                    "n_groups": len(np.unique(self.dataset.groups)),
                },
                "split": {
                    "train_end": self.split.train_end,
                    "test_start": self.split.test_start,
                    "n_train": int(self.split.train.size),
                    "n_test": int(self.split.test.size),
                    "n_folds": len(self.folds),
                },
                "config": self.config.describe(),
                "candidates": [c.summary() for c in self.candidates],
                "selected": {"family": self.selected, "candidate": selected.candidate.key},
                "models": models,
                "threshold_tradeoff": tradeoff,
                "anomaly": {
                    "threshold": self.anomaly.threshold,
                    "percentile": self.config.anomaly_percentile,
                    "manifest_metrics": {k: v for k, v in self.manifest_metrics().items() if k.startswith("anomaly")},
                },
                "manifest_metrics": self.manifest_metrics(),
                "manifest_training": self.manifest_training(),
            }
        )


def _printable(text: str, limit: int = 200) -> str:
    """Manifest metadata must be printable and bounded (``paycheck.ml.serving.validate_metadata``)."""
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:limit]


def _fmt(value: float) -> str:
    return "nan" if not math.isfinite(value) else f"{value:.4f}"


def library_versions() -> dict[str, str]:
    return {
        "sklearn": sklearn.__version__,
        "numpy": np.__version__,
        "scipy": scipy.__version__,
        "python": platform.python_version(),
    }


def train_pipeline(ds: FeatureDataset, config: TrainConfig | None = None) -> TrainingResult:
    """Run the full protocol (module docstring) and return every artefact needed for export and evaluation."""
    cfg = config or TrainConfig()
    split = temporal_split(ds, cfg.train_fraction)
    train, test = ds.subset(split.train), ds.subset(split.test)
    folds = tuple(grouped_folds(train, cfg.n_folds, cfg.seed))
    logger.info(
        "training on %d rows (%d fraud), testing on %d; %d grouped folds", len(train), train.n_positive, len(test), len(folds)
    )
    results = []
    for candidate in candidate_grid(cfg):
        result = cross_validate(candidate, train, folds, cfg)
        logger.info(
            "  %-60s OOF PR-AUC %.4f  recall@FPR<=%.2f %.4f", candidate.key, result.pr_auc, cfg.max_fpr, result.recall_at_fpr
        )
        results.append(result)
    overall = select_best(results, cfg.tie_tolerance)
    models: dict[Family, FittedModel] = {}
    for family in cfg.families:
        family_results = [r for r in results if r.family == family]
        if family_results:
            models[family] = fit_final(select_best(family_results, cfg.tie_tolerance), train, test, cfg)
    anomaly = fit_anomaly(train, test, folds, cfg)
    return TrainingResult(
        config=cfg,
        dataset=ds,
        split=split,
        folds=folds,
        candidates=tuple(results),
        models=models,
        selected=overall.family,
        anomaly=anomaly,
        dataset_sha256=ds.sha256(),
        versions=library_versions(),
    )


# ---------------------------------------------------------------------------------------------------
# Export (signed PCTREE bundle) - the only coupling to paycheck.ml.export
# ---------------------------------------------------------------------------------------------------


def export_model_bundle(result: TrainingResult, models_root: Path, *, signing_key: Any, model_id: str | None = None) -> Any:
    """Write the signed bundle via ``paycheck.ml.export.export_bundle`` (signature fixed by the serving owner).

    Kept in one function so that training does not depend on the exporter at import time.
    """
    from paycheck.ml.export import export_bundle

    fitted = result.model
    return export_bundle(
        models_root,
        classifier=fitted.estimator,
        calibration=(tuple(fitted.calibration_x.tolist()), tuple(fitted.calibration_y.tolist())),
        anomaly=result.anomaly.forest,
        anomaly_threshold=result.anomaly.threshold,
        hold_threshold=fitted.hold.threshold,
        metrics=result.manifest_metrics(),
        training=result.manifest_training(),
        signing_key=signing_key,
        model_id=model_id,
    )


KEY_UNLOCK_ENV = "PAYCHECK_MODEL_KEY_PASSPHRASE"


def load_signing_key(path: Path) -> Any:
    """Load the Ed25519 model-signing key with the exporter's hardened loader.

    ``paycheck.ml.export.load_signing_key`` refuses symlinks, non-regular files, oversized files and keys
    readable by group/others, and accepts only PKCS#8 PEM Ed25519 keys (as written by
    ``python -m paycheck.ml.export keygen``). An optional passphrase is read from the environment
    variable :data:`KEY_UNLOCK_ENV` - never from the command line, where it would be visible to other
    users through the process list.
    """
    from paycheck.ml.export import load_signing_key as hardened_loader

    passphrase = os.environ.get(KEY_UNLOCK_ENV)
    return hardened_loader(path, passphrase=passphrase.encode("utf-8") if passphrase else None)


# ---------------------------------------------------------------------------------------------------
# Data loading shared by the CLIs
# ---------------------------------------------------------------------------------------------------


def add_data_arguments(parser: argparse.ArgumentParser) -> None:
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--csv", type=Path, help="feature CSV written by FeatureDataset.to_csv / the replay tool")
    source.add_argument("--database", action="store_true", help="read current assessments from PostgreSQL")
    source.add_argument("--synthetic", type=int, metavar="N", help="TEST-ONLY synthetic feature data with N rows")
    parser.add_argument("--labels", type=Path, help="corpus manifest.jsonl (required with --database)")
    parser.add_argument("--dsn-env", default="PAYCHECK_DATABASE_URL", help="environment variable holding the DSN")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--quick", action="store_true", help="small grids (smoke runs)")


def load_dataset(args: argparse.Namespace) -> FeatureDataset:
    if args.csv is not None:
        return FeatureDataset.from_csv(args.csv)
    if args.synthetic is not None:
        logger.warning("using the TEST-ONLY synthetic feature generator: results are not evidence about real fraud")
        return synthetic_feature_dataset(args.synthetic, seed=args.seed)
    if args.labels is None:
        raise SystemExit("--labels is required with --database")
    dsn = os.environ.get(args.dsn_env)
    if not dsn:
        raise SystemExit(f"environment variable {args.dsn_env} is not set (the DSN is never taken from argv)")
    import psycopg

    from paycheck.ml.datasets import labels_from_manifest

    labels = labels_from_manifest(args.labels)
    with psycopg.connect(dsn) as conn:
        return FeatureDataset.from_database(conn, labels)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m paycheck.ml.train", description=__doc__.splitlines()[0])
    add_data_arguments(parser)
    parser.add_argument("--reports", type=Path, default=Path("reports"), help="directory for training.json / clusters.json")
    parser.add_argument("--models-root", type=Path, help="write a signed bundle under this directory")
    parser.add_argument("--signing-key", type=Path, help="Ed25519 private key (PEM or base64 raw) for the bundle")
    parser.add_argument("--model-id", help="explicit model id (default chosen by the exporter)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    dataset = load_dataset(args)
    config = TrainConfig.quick(args.seed) if args.quick else TrainConfig(seed=args.seed)
    result = train_pipeline(dataset, config)
    args.reports.mkdir(parents=True, exist_ok=True)
    report = result.report()  # no wall-clock stamp: reproducible byte for byte
    (args.reports / "training.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    from paycheck.ml.unsupervised import run_unsupervised

    clusters = run_unsupervised(dataset, seed=args.seed, anomaly=result.anomaly)
    (args.reports / "clusters.json").write_text(json.dumps(clusters.to_dict(), indent=2) + "\n", encoding="utf-8")

    if args.models_root is not None:
        if args.signing_key is None:
            raise SystemExit("--signing-key is required with --models-root (bundles are always signed)")
        bundle = export_model_bundle(
            result, args.models_root, signing_key=load_signing_key(args.signing_key), model_id=args.model_id
        )
        logger.info("signed bundle written: %s", bundle)
    fitted = result.model
    logger.info(
        "selected %s | hold threshold %d (%s) | test PR-AUC %.4f recall %.4f FPR %.4f",
        fitted.candidate.key,
        fitted.hold.threshold,
        "feasible" if fitted.hold.feasible else "INFEASIBLE target",
        result.test_metrics()["pr_auc"],
        result.test_metrics()["recall"],
        result.test_metrics()["fpr"],
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
