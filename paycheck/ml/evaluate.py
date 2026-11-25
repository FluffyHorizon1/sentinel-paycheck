"""Evaluation methodology (CITY2161) - ``python -m paycheck.ml.evaluate``.

This module holds (a) the statistical primitives shared with :mod:`paycheck.ml.train` and (b) the
evaluation harness that produces ``reports/evaluation.json``, ``reports/EVALUATION.md`` and the figures
(written by :mod:`paycheck.ml.report`).

What is evaluated
-----------------
1. **The classifier** - each family's selected configuration (Random Forest and Gradient Boosting),
   refitted on the temporal training block, isotonic-calibrated on out-of-fold scores and scored on the
   chronologically later test block it has never seen.
2. **The deployed decision function** - :func:`paycheck.risk.assess` (rules + ML), i.e. what actually
   holds a payment. An ML-only evaluation would overstate risk (rules catch what the model misses) and
   understate it (the model may be bypassed by adaptive attackers); both views are reported.

Metrics and why
---------------
* Recall overall and **per fraud class** (an average can hide a class that is never caught), false-
  positive hold rate (benign invoices delayed for a callback), precision, F1, confusion matrices.
* **PR-AUC** (average precision; step-wise, which avoids the optimistic linear interpolation in PR
  space - Davis & Goadrich, 2006, ICML) as the headline ranking metric: under class imbalance ROC
  curves look flattering because FPR is diluted by the large negative class, whereas precision-recall
  reflects the operator's experience (Saito & Rehmsmeier, 2015, PLOS ONE 10(3)). ROC-AUC is reported for
  comparability.
* **Brier score** (Brier, 1950) and **expected calibration error** with 10 equal-width bins (Naeini et
  al., 2015, AAAI; Guo et al., 2017, ICML) plus a reliability diagram: the risk score is shown to humans
  as a probability-like number, so calibration is a requirement, not a nicety (Niculescu-Mizil &
  Caruana, 2005, ICML). Binned ECE is biased for small samples (Kumar et al., 2019, NeurIPS), so it is
  read together with the diagram and its bootstrap interval.
* **Stratified bootstrap 95 % CIs** (2,000 resamples, percentile method; Efron & Tibshirani, 1993):
  rows are resampled with replacement *within each fraud class*, so every replicate keeps the class
  composition of the test set (and both labels, which PR-AUC needs). Wilson score intervals are also
  given for per-class recall, whose small denominators make percentile bootstraps unreliable (Brown,
  Cai & DasGupta, 2001, Stat. Sci. 16(2)).
* **Exact McNemar test** (binomial test on the discordant pairs) for RF vs GB decisions on the same test
  invoices - the paired test with acceptable Type-I error recommended by Dietterich (1998, Neural
  Computation 10(7)); the exact form is used because discordant counts are small (Fagerland, Lydersen &
  Laake, 2013, BMC Med. Res. Methodol. 13:91).
* **Ablation** by feature group (email / document / behaviour / temporal): retrain the selected
  configuration without the group under the *same* protocol (grouped CV, OOF calibration, threshold).
* **Precision at realistic prevalence**: the corpus is enriched with fraud; deployed prevalence is far
  lower. With prevalence pi, ``precision = TPR pi / (TPR pi + FPR (1 - pi))`` (Bayes' rule; TPR and FPR
  are prevalence-invariant), reported at 1 % and 0.1 % together with alerts per 10,000 invoices and the
  benign-reweighted PR-AUC.
* **Adaptive-adversary evasion study** (Biggio & Roli, 2018, Pattern Recognition 84): an attacker who
  knows the model and may query it (worst-case, "perfect knowledge" white-box-by-queries) applies
  *coherent* manipulations to attacker-controllable features only, under explicit feasibility
  constraints, greedily choosing the manipulation that most reduces the target's score. Detection is
  reported against budget for the ML model alone and for the full rules + ML system, each attacked
  adaptively (the attacker optimises against the decision function being evaluated).

Every random procedure takes an explicit seed and nothing reads the wall clock, so reports are reproducible.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

import numpy as np
from numpy.typing import ArrayLike, NDArray
from scipy import stats
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve

logger = logging.getLogger(__name__)

__all__ = [
    "BootstrapInterval",
    "average_precision",
    "brier_score",
    "confusion_counts",
    "decision_metrics",
    "expected_calibration_error",
    "mcnemar_exact",
    "ml_score",
    "precision_at_prevalence",
    "recall_at_fpr",
    "reliability_bins",
    "roc_auc",
    "stratified_bootstrap",
    "wilson_interval",
]

# ---------------------------------------------------------------------------------------------------
# Scores and decisions
# ---------------------------------------------------------------------------------------------------


def ml_score(probability: ArrayLike) -> NDArray[np.int64]:
    """Map calibrated probabilities to the integer 0..100 risk-score scale.

    This is *the* definition used for threshold selection and evaluation: the ML component holds an
    invoice iff ``ml_score(p) >= hold_threshold``. It is bit-for-bit the risk engine's
    ``min(max(round(100.0 * p), 0), 100)`` (``paycheck.risk.engine``): Python's ``round`` and
    ``numpy.round`` both round the exact binary value of ``100.0 * p`` half to even. The convention
    matters because isotonic outputs are block means such as 1/8, and ``100 * 0.125 = 12.5`` must map to
    the same integer here as in the engine, or a threshold chosen offline would not be the one enforced.
    """
    p = np.asarray(probability, dtype=np.float64)
    return np.clip(np.round(100.0 * p), 0, 100).astype(np.int64)


def confusion_counts(y: ArrayLike, flagged: ArrayLike) -> dict[str, int]:
    truth = np.asarray(y).astype(bool)
    pred = np.asarray(flagged).astype(bool)
    return {
        "tn": int((~truth & ~pred).sum()),
        "fp": int((~truth & pred).sum()),
        "fn": int((truth & ~pred).sum()),
        "tp": int((truth & pred).sum()),
    }


def _ratio(num: float, den: float) -> float:
    return num / den if den > 0 else float("nan")


def decision_metrics(y: ArrayLike, flagged: ArrayLike) -> dict[str, float]:
    """Recall (detection rate), FPR (false-positive hold rate), precision, F1, specificity, accuracy."""
    c = confusion_counts(y, flagged)
    recall = _ratio(c["tp"], c["tp"] + c["fn"])
    precision = _ratio(c["tp"], c["tp"] + c["fp"])
    f1 = _ratio(2 * c["tp"], 2 * c["tp"] + c["fp"] + c["fn"])
    return {
        "recall": recall,
        "fpr": _ratio(c["fp"], c["fp"] + c["tn"]),
        "precision": precision,
        "f1": f1,
        "specificity": _ratio(c["tn"], c["fp"] + c["tn"]),
        "accuracy": _ratio(c["tp"] + c["tn"], sum(c.values())),
    }


# ---------------------------------------------------------------------------------------------------
# Ranking and calibration metrics
# ---------------------------------------------------------------------------------------------------


def _both_classes(y: NDArray[Any]) -> bool:
    return bool(y.min() != y.max())


def average_precision(y: ArrayLike, score: ArrayLike, sample_weight: ArrayLike | None = None) -> float:
    """PR-AUC as average precision (step-wise; Davis & Goadrich 2006). NaN if only one class is present."""
    truth = np.asarray(y)
    if truth.size == 0 or not _both_classes(truth):
        return float("nan")
    return float(average_precision_score(truth, np.asarray(score, dtype=np.float64), sample_weight=sample_weight))


def roc_auc(y: ArrayLike, score: ArrayLike) -> float:
    truth = np.asarray(y)
    if truth.size == 0 or not _both_classes(truth):
        return float("nan")
    return float(roc_auc_score(truth, np.asarray(score, dtype=np.float64)))


def recall_at_fpr(y: ArrayLike, score: ArrayLike, max_fpr: float = 0.05) -> float:
    """Largest TPR attainable by a score threshold whose FPR does not exceed ``max_fpr``."""
    truth = np.asarray(y)
    if truth.size == 0 or not _both_classes(truth):
        return float("nan")
    fpr, tpr, _ = roc_curve(truth, np.asarray(score, dtype=np.float64), drop_intermediate=False)
    allowed = fpr <= max_fpr + 1e-12
    return float(tpr[allowed].max()) if allowed.any() else 0.0


def brier_score(y: ArrayLike, probability: ArrayLike) -> float:
    truth = np.asarray(y, dtype=np.float64)
    p = np.asarray(probability, dtype=np.float64)
    return float(np.mean((p - truth) ** 2)) if truth.size else float("nan")


def reliability_bins(y: ArrayLike, probability: ArrayLike, n_bins: int = 10) -> list[dict[str, float]]:
    """Equal-width reliability-diagram bins: count, mean predicted probability, observed fraud rate."""
    truth = np.asarray(y, dtype=np.float64)
    p = np.clip(np.asarray(probability, dtype=np.float64), 0.0, 1.0)
    index = np.minimum((p * n_bins).astype(np.int64), n_bins - 1)
    bins = []
    for b in range(n_bins):
        mask = index == b
        count = int(mask.sum())
        bins.append(
            {
                "lower": b / n_bins,
                "upper": (b + 1) / n_bins,
                "count": float(count),
                "mean_predicted": float(p[mask].mean()) if count else float("nan"),
                "observed_rate": float(truth[mask].mean()) if count else float("nan"),
            }
        )
    return bins


def expected_calibration_error(y: ArrayLike, probability: ArrayLike, n_bins: int = 10) -> float:
    """``sum_b (n_b / n) |observed_b - predicted_b|`` over equal-width bins (Naeini et al. 2015)."""
    truth = np.asarray(y)
    if truth.size == 0:
        return float("nan")
    total = 0.0
    for b in reliability_bins(truth, probability, n_bins):
        if b["count"]:
            total += b["count"] / truth.size * abs(b["observed_rate"] - b["mean_predicted"])
    return float(total)


# ---------------------------------------------------------------------------------------------------
# Prevalence, intervals and hypothesis tests
# ---------------------------------------------------------------------------------------------------


def precision_at_prevalence(tpr: float, fpr: float, prevalence: float) -> float:
    """Precision implied by Bayes' rule when fraud prevalence is ``prevalence`` (TPR/FPR held fixed)."""
    if not 0.0 < prevalence < 1.0:
        raise ValueError("prevalence must lie strictly between 0 and 1")
    true_alerts = tpr * prevalence
    false_alerts = fpr * (1.0 - prevalence)
    return _ratio(true_alerts, true_alerts + false_alerts)


def prevalence_weights(y: ArrayLike, prevalence: float) -> NDArray[np.float64]:
    """Sample weights that re-weight benign rows so the weighted fraud prevalence equals ``prevalence``."""
    truth = np.asarray(y).astype(bool)
    n_pos, n_neg = int(truth.sum()), int((~truth).sum())
    if n_pos == 0 or n_neg == 0:
        raise ValueError("both classes are required")
    benign_weight = (n_pos / n_neg) * (1.0 - prevalence) / prevalence
    return np.where(truth, 1.0, benign_weight)


def wilson_interval(successes: int, trials: int, confidence: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion (Wilson 1927; Brown, Cai & DasGupta 2001)."""
    if trials <= 0:
        return (float("nan"), float("nan"))
    z = float(stats.norm.ppf(0.5 + confidence / 2.0))
    phat = successes / trials
    denom = 1.0 + z * z / trials
    centre = (phat + z * z / (2 * trials)) / denom
    half = z * math.sqrt(phat * (1 - phat) / trials + z * z / (4 * trials * trials)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def mcnemar_exact(correct_a: ArrayLike, correct_b: ArrayLike) -> dict[str, float]:
    """Exact (binomial) McNemar test on paired correctness indicators (Dietterich 1998).

    ``b`` = cases A got right and B got wrong, ``c`` = the reverse. Under H0 (equal error rates)
    ``b ~ Binomial(b + c, 1/2)``; the two-sided p-value is ``min(1, 2 P(X <= min(b, c)))``.
    """
    a = np.asarray(correct_a).astype(bool)
    b_correct = np.asarray(correct_b).astype(bool)
    if a.shape != b_correct.shape:
        raise ValueError("paired arrays must have the same shape")
    b = int((a & ~b_correct).sum())
    c = int((~a & b_correct).sum())
    n = b + c
    p_value = 1.0 if n == 0 else float(stats.binomtest(min(b, c), n=n, p=0.5, alternative="two-sided").pvalue)
    return {"a_right_b_wrong": float(b), "a_wrong_b_right": float(c), "discordant": float(n), "p_value": min(1.0, p_value)}


@dataclass(frozen=True)
class BootstrapInterval:
    point: float
    lower: float
    upper: float
    n_resamples: int

    def as_dict(self) -> dict[str, float]:
        return {"point": self.point, "lower": self.lower, "upper": self.upper, "n_resamples": float(self.n_resamples)}


def stratified_bootstrap(
    strata: ArrayLike,
    statistics: Mapping[str, Callable[[NDArray[np.intp]], float]],
    *,
    n_resamples: int = 2000,
    seed: int = 0,
    confidence: float = 0.95,
) -> dict[str, BootstrapInterval]:
    """Percentile bootstrap CIs, resampling row indices with replacement *within each stratum*.

    ``statistics[name](idx)`` computes the statistic on the resampled rows ``idx`` (the identity index
    gives the point estimate). Replicates yielding NaN (e.g. a class absent from a tiny stratum) are
    dropped from that statistic's interval only.
    """
    labels = np.asarray(strata)
    groups = [np.flatnonzero(labels == s) for s in np.unique(labels)]
    rng = np.random.default_rng(seed)
    identity = np.arange(labels.size)
    replicates: dict[str, list[float]] = {name: [] for name in statistics}
    for _ in range(n_resamples):
        idx = np.concatenate([g[rng.integers(0, g.size, g.size)] for g in groups])
        for name, fn in statistics.items():
            replicates[name].append(fn(idx))
    alpha = (1.0 - confidence) / 2.0
    out: dict[str, BootstrapInterval] = {}
    for name, fn in statistics.items():
        values = np.asarray(replicates[name], dtype=np.float64)
        values = values[np.isfinite(values)]
        lower, upper = (
            (float(np.quantile(values, alpha)), float(np.quantile(values, 1.0 - alpha))) if values.size else (math.nan, math.nan)
        )
        out[name] = BootstrapInterval(point=float(fn(identity)), lower=lower, upper=upper, n_resamples=int(values.size))
    return out


def finite_or_none(value: float) -> float | None:
    """JSON-safe float (NaN/inf become ``None``)."""
    return float(value) if math.isfinite(value) else None


def round_floats(value: Any, digits: int = 6) -> Any:
    """Recursively round floats (and turn non-finite floats into ``None``) for JSON reports."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, float | np.floating):
        number = float(value)
        return round(number, digits) if math.isfinite(number) else None
    if isinstance(value, int | np.integer):
        return int(value)
    if isinstance(value, Mapping):
        return {str(k): round_floats(v, digits) for k, v in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, str | bytes):
        return [round_floats(v, digits) for v in value]
    if isinstance(value, np.ndarray):
        return [round_floats(v, digits) for v in value.tolist()]
    return value


# ===================================================================================================
# Evaluation harness
# ===================================================================================================

GROUPS: tuple[str, ...] = ("email", "document", "behaviour", "temporal")


@dataclass(frozen=True)
class EvaluationConfig:
    """Sizes of the resampling procedures. Defaults are the full CLI settings."""

    n_bootstrap: int = 2000
    permutation_repeats: int = 10
    prevalences: tuple[float, ...] = (0.01, 0.001)
    ablation: bool = True
    evasion: bool = True
    system: bool = True
    default_hold_threshold: int = 60  # Settings.hold_score_threshold (used by rules-only assessment)

    @classmethod
    def quick(cls) -> EvaluationConfig:
        return cls(n_bootstrap=100, permutation_repeats=2)


def _rate(values: NDArray[np.bool_]) -> float:
    return float(values.mean()) if values.size else float("nan")


def _decision_statistics(
    y: NDArray[Any], flagged: NDArray[np.bool_], classes: NDArray[np.str_]
) -> dict[str, Callable[[NDArray[np.intp]], float]]:
    truth = y.astype(bool)

    def recall(i: NDArray[np.intp]) -> float:
        return _rate(flagged[i][truth[i]])

    def fpr(i: NDArray[np.intp]) -> float:
        return _rate(flagged[i][~truth[i]])

    def precision(i: NDArray[np.intp]) -> float:
        return _rate(truth[i][flagged[i]])

    def f1(i: NDArray[np.intp]) -> float:
        return decision_metrics(truth[i], flagged[i])["f1"]

    def class_recall(cls: str) -> Callable[[NDArray[np.intp]], float]:
        def statistic(i: NDArray[np.intp]) -> float:
            return _rate(flagged[i][classes[i] == cls])

        return statistic

    out: dict[str, Callable[[NDArray[np.intp]], float]] = {"recall": recall, "fpr": fpr, "precision": precision, "f1": f1}
    for cls in sorted(set(classes.tolist()) - {"BENIGN"}):
        out[f"recall[{cls}]"] = class_recall(cls)
    return out


def _score_statistics(
    y: NDArray[Any], score: NDArray[np.float64], probability: bool
) -> dict[str, Callable[[NDArray[np.intp]], float]]:
    out: dict[str, Callable[[NDArray[np.intp]], float]] = {
        "pr_auc": lambda i: average_precision(y[i], score[i]),
        "roc_auc": lambda i: roc_auc(y[i], score[i]),
    }
    if probability:
        out["brier"] = lambda i: brier_score(y[i], score[i])
        out["ece"] = lambda i: expected_calibration_error(y[i], score[i])
    return out


def _prevalence_statistics(
    y: NDArray[Any], flagged: NDArray[np.bool_], score: NDArray[np.float64] | None, prevalences: Sequence[float]
) -> dict[str, Callable[[NDArray[np.intp]], float]]:
    truth = y.astype(bool)
    out: dict[str, Callable[[NDArray[np.intp]], float]] = {}
    for pi in prevalences:

        def precision(i: NDArray[np.intp], pi: float = pi) -> float:
            return precision_at_prevalence(_rate(flagged[i][truth[i]]), _rate(flagged[i][~truth[i]]), pi)

        out[f"precision@{pi:g}"] = precision
        if score is not None:
            out[f"pr_auc@{pi:g}"] = _reweighted_pr_auc(y, score, pi)
    return out


def _reweighted_pr_auc(y: NDArray[Any], score: NDArray[np.float64], pi: float) -> Callable[[NDArray[np.intp]], float]:
    """PR-AUC with benign rows re-weighted to fraud prevalence ``pi`` (a bootstrap statistic)."""

    def statistic(i: NDArray[np.intp]) -> float:
        return average_precision(y[i], score[i], sample_weight=prevalence_weights(y[i], pi))

    return statistic


def assess_decisions(
    y: NDArray[Any],
    classes: NDArray[np.str_],
    flagged: NDArray[np.bool_],
    score: NDArray[np.float64] | None,
    *,
    probability: bool,
    config: EvaluationConfig,
    seed: int,
) -> dict[str, Any]:
    """Point estimates + stratified-bootstrap CIs for decisions (and scores, if any) on one test set."""
    statistics: dict[str, Callable[[NDArray[np.intp]], float]] = _decision_statistics(y, flagged, classes)
    if score is not None:
        statistics.update(_score_statistics(y, score, probability))
    statistics.update(_prevalence_statistics(y, flagged, score, config.prevalences))
    intervals = stratified_bootstrap(classes, statistics, n_resamples=config.n_bootstrap, seed=seed)
    truth = y.astype(bool)
    per_class = {}
    for cls in sorted(set(classes.tolist())):
        mask = classes == cls
        hits = int(flagged[mask].sum())
        rate_name = "recall" if cls != "BENIGN" else "false_positive_hold_rate"
        per_class[cls] = {
            "n": int(mask.sum()),
            "flagged": hits,
            rate_name: hits / int(mask.sum()),
            "wilson_95": list(wilson_interval(hits, int(mask.sum()))),
            **(
                {"bootstrap_95": [intervals[f"recall[{cls}]"].lower, intervals[f"recall[{cls}]"].upper]}
                if cls != "BENIGN"
                else {}
            ),
        }
    tpr, fpr = _rate(flagged[truth]), _rate(flagged[~truth])
    prevalence = {
        f"{pi:g}": {
            "precision": precision_at_prevalence(tpr, fpr, pi),
            "precision_ci": [intervals[f"precision@{pi:g}"].lower, intervals[f"precision@{pi:g}"].upper],
            "true_alerts_per_10k": tpr * pi * 10_000,
            "false_alerts_per_10k": fpr * (1 - pi) * 10_000,
            **(
                {
                    "pr_auc": intervals[f"pr_auc@{pi:g}"].point,
                    "pr_auc_ci": [intervals[f"pr_auc@{pi:g}"].lower, intervals[f"pr_auc@{pi:g}"].upper],
                }
                if score is not None
                else {}
            ),
        }
        for pi in config.prevalences
    }
    headline = {k: v.as_dict() for k, v in intervals.items() if "@" not in k and not k.startswith("recall[")}
    return {
        "metrics": headline,
        "per_class": per_class,
        "confusion": confusion_counts(truth, flagged),
        "prevalence": prevalence,
        **({"reliability": reliability_bins(y, score)} if score is not None and probability else {}),
    }


def _curve_points(y: NDArray[Any], score: NDArray[np.float64], limit: int = 200) -> dict[str, list[float]]:
    from sklearn.metrics import precision_recall_curve

    precision, recall, _ = precision_recall_curve(y, score)
    fpr, tpr, _ = roc_curve(y, score)

    def thin(values: NDArray[np.float64]) -> list[float]:
        if values.size <= limit:
            return values.tolist()
        idx = np.unique(np.linspace(0, values.size - 1, limit).round().astype(int))
        return values[idx].tolist()

    return {"precision": thin(precision), "recall": thin(recall), "fpr": thin(fpr), "tpr": thin(tpr)}


# ---------------------------------------------------------------------------------------------------
# Deployed decision function (paycheck.risk.assess)
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class InMemoryManifest:
    """Manifest-shaped provenance for :class:`InMemoryModel` (same fields as ``serving.Manifest``, no files).

    ``created_at`` is ``None``: nothing in the evaluation reads the wall clock.
    """

    model_id: str
    created_at: None
    classifier_kind: str
    anomaly_threshold: float | None
    hold_threshold: int
    metrics: Mapping[str, str]
    training: Mapping[str, str]


class InMemoryModel:
    """:class:`paycheck.interfaces.LoadedModel` adapter over the in-memory sklearn models.

    Used only when no exported bundle can be loaded through ``paycheck.ml.serving``. Probabilities and
    anomaly scores are computed exactly as the bundle defines them; per-feature contributions are
    reported as zero (they explain decisions but do not make them). :meth:`prime` batch-scores rows so
    that row-at-a-time ``predict`` calls from the risk engine are cheap.
    """

    scorer_kind: Literal["native", "python"] = "python"

    def __init__(
        self,
        fitted: Any,
        anomaly: Any,
        *,
        model_id: str = "evaluation-in-memory",
        metrics: Mapping[str, str] | None = None,
        training: Mapping[str, str] | None = None,
    ) -> None:
        self._fitted = fitted
        self._anomaly = anomaly
        self.model_id = model_id
        self.sha256 = "0" * 64
        self.hold_threshold = int(fitted.hold.threshold)
        self.anomaly_threshold: float | None = float(anomaly.threshold)
        self.manifest = InMemoryManifest(
            model_id=model_id,
            created_at=None,
            classifier_kind=str(fitted.family),
            anomaly_threshold=self.anomaly_threshold,
            hold_threshold=self.hold_threshold,
            metrics=dict(metrics or {}),
            training=dict(training or {}),
        )
        self._cache: dict[tuple[float, ...], Any] = {}

    def prime(self, x: NDArray[np.float64]) -> None:
        from paycheck.interfaces import ModelOutput
        from paycheck.ml.train import anomaly_scores

        if len(self._cache) > 200_000:
            self._cache.clear()
        probabilities = self._fitted.proba(x)
        scores = anomaly_scores(self._anomaly.forest, x)
        zeros = dict.fromkeys(_feature_names(), 0.0)
        for row, p, s in zip(x, probabilities, scores, strict=True):
            self._cache[tuple(float(v) for v in row)] = ModelOutput(
                probability=float(p), anomaly_score=float(s), contributions=zeros
            )

    def predict(self, features: Any) -> Any:
        key = tuple(float(v) for v in features.values)
        if key not in self._cache:
            self.prime(np.asarray([key], dtype=np.float64))
        return self._cache[key]


def _feature_names() -> tuple[str, ...]:
    from paycheck.contracts import FEATURE_NAMES

    return FEATURE_NAMES


@dataclass
class SystemScorer:
    """Wraps ``paycheck.risk.assess`` with a model (or ``None`` for rules-only)."""

    assess: Callable[..., Any]
    model: Any
    default_hold_threshold: int
    source: str
    parity_max_abs_diff: float | None = None

    def decide(self, x: NDArray[np.float64]) -> tuple[NDArray[np.bool_], NDArray[np.float64]]:
        from paycheck.contracts import FeatureVector

        if isinstance(self.model, InMemoryModel):
            self.model.prime(x)
        holds = np.zeros(len(x), dtype=bool)
        scores = np.zeros(len(x), dtype=np.float64)
        for i, row in enumerate(x):
            assessment = self.assess(
                FeatureVector(values=tuple(float(v) for v in row)), self.model, default_hold_threshold=self.default_hold_threshold
            )
            holds[i] = bool(assessment.hold_required)
            scores[i] = float(assessment.score)
        return holds, scores


def _find_loader(serving: Any) -> Callable[..., Any] | None:
    for name in ("load_bundle", "load_model_bundle", "load_model", "load"):
        candidate = getattr(serving, name, None)
        if callable(candidate):
            return candidate
    return None


def _bundle_dir(models_root: Any, returned: Any) -> Any:
    from pathlib import Path

    root = Path(models_root)
    options = []
    for value in (returned, *(getattr(returned, a, None) for a in ("path", "bundle_dir", "directory", "model_id"))):
        if isinstance(value, str | Path):
            options += [Path(value), root / str(value)]
    current = root / "CURRENT"
    if current.is_file():
        options.append(root / current.read_text(encoding="ascii").strip())
    for option in options:
        if (option / "manifest.json").is_file():
            return option
    raise LookupError("exported bundle directory not found")


def build_system_scorers(result: Any, config: EvaluationConfig, workdir: Any) -> tuple[dict[str, SystemScorer], dict[str, str]]:
    """Rules-only and rules+ML scorers around ``paycheck.risk.assess``, preferring the real signed bundle.

    The bundle is exported with an *ephemeral* in-memory Ed25519 key into a temporary directory (never
    a serving location), loaded through ``paycheck.ml.serving`` exactly as production loads it, and
    checked for probability parity against the in-memory model. Any failure falls back to
    :class:`InMemoryModel` and is recorded, never silently ignored.
    """
    status: dict[str, str] = {}
    try:
        from paycheck.risk import assess
    except ImportError as exc:
        status["available"] = "false"
        status["reason"] = f"paycheck.risk.assess not importable ({type(exc).__name__})"
        return {}, status
    model: Any = None
    source = "in-memory sklearn adapter (paycheck.ml.serving unavailable)"
    parity: float | None = None
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from paycheck.contracts import FeatureVector
        from paycheck.crypto.signing import public_key_bytes
        from paycheck.ml import serving
        from paycheck.ml.train import export_model_bundle

        loader = _find_loader(serving)
        if loader is None:
            raise LookupError("no bundle loader in paycheck.ml.serving")
        key = Ed25519PrivateKey.generate()
        returned = export_model_bundle(result, workdir, signing_key=key, model_id=None)
        model = loader(_bundle_dir(workdir, returned), public_key=public_key_bytes(key), prefer_native=False)
        x_test = result.dataset.X[result.split.test]
        loaded = np.array([model.predict(FeatureVector(values=tuple(map(float, row)))).probability for row in x_test])
        parity = float(np.max(np.abs(loaded - result.model.test_calibrated)))
        source = "signed PCTREE bundle (ephemeral key) loaded via paycheck.ml.serving"
    except Exception as exc:  # any exporter/loader failure degrades to the adapter, and is reported
        status["bundle_fallback_reason"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        model = InMemoryModel(
            result.model, result.anomaly, metrics=result.manifest_metrics(), training=result.manifest_training()
        )
    status["available"] = "true"
    status["model_source"] = source
    scorers = {
        "rules_only": SystemScorer(assess, None, config.default_hold_threshold, "paycheck.risk.assess(model=None)"),
        "rules_plus_ml": SystemScorer(assess, model, config.default_hold_threshold, f"paycheck.risk.assess + {source}", parity),
    }
    return scorers, status


# ---------------------------------------------------------------------------------------------------
# Adaptive-adversary evasion study
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Move:
    """One coherent attacker action: set ``features`` to benign targets, if ``applicable``."""

    name: str
    description: str
    features: tuple[str, ...]
    needs_email: bool = False
    needs_own_domain: bool = False  # only when the From domain is not the supplier's (attacker controls DNS)
    forbidden_for: frozenset[str] = frozenset()  # fraud classes whose payoff depends on these features
    fixed: Mapping[str, float] | None = None  # explicit targets overriding the benign medians
    blocked_by: tuple[str, ...] = ()  # infeasible while any of these (irreducible) indicators is set


MOVES: tuple[Move, ...] = (
    Move(
        "aged_domain",
        "register/buy an aged domain",
        ("domain_age_log", "domain_age_unknown"),
        needs_email=True,
        fixed={"domain_age_unknown": 0.0},
    ),
    Move("clean_language", "avoid urgency and bank-change wording", ("urgency_score", "bank_change_language"), needs_email=True),
    Move(
        "header_hygiene",
        "consistent Reply-To/Return-Path, plain display name, corporate mailbox",
        ("reply_to_mismatch", "return_path_mismatch", "display_name_spoof", "free_webmail_sender", "header_anomaly_count"),
        needs_email=True,
    ),
    Move(
        "pass_authentication",
        "publish SPF/DKIM/DMARC for the attacker's own domain",
        ("spf_pass", "spf_fail", "dkim_present", "dkim_aligned_pass", "dmarc_pass", "dmarc_fail"),
        needs_email=True,
        needs_own_domain=True,
    ),
    Move(
        "unrelated_domain",
        "use a domain that does not resemble the supplier's",
        ("lookalike_score",),
        needs_email=True,
        needs_own_domain=True,
    ),
    Move("business_hours", "send on a weekday within business hours", ("hour_sin", "hour_cos", "weekend", "off_hours")),
    Move(
        "typical_amount",
        "invoice a typical amount for the supplier",
        ("amount_robust_z", "amount_near_threshold", "round_amount"),
        forbidden_for=frozenset({"DUPLICATE_OR_INFLATED"}),
    ),
    Move(
        "clean_pdf",
        "re-render the PDF with the supplier's usual producer: no edits, active content or hidden text",
        (
            "pdf_active_content",
            "pdf_incremental_updates",
            "pdf_metadata_anomaly",
            "pdf_producer_changed",
            "iban_inconsistent",
            "ocr_used",
            "extraction_min_conf",
            "pdf_visual_mismatch",
        ),
    ),
    Move(
        "copy_identifiers",
        "copy the genuine VAT number and phone numbers",
        ("vat_invalid", "vat_mismatch_ledger", "phone_mismatch"),
    ),
    # A duplicate repeats a number (a sequence regression) or recurs with the same amount inside the
    # supplier's duplicate window (an abnormal cadence), so while duplicate_suspect is set the sequence
    # cannot look normal.
    Move(
        "mimic_sequence",
        "continue the supplier's numbering and cadence",
        ("invoice_number_anomaly", "interval_ratio_log"),
        blocked_by=("duplicate_suspect",),
    ),
    Move(
        "avoid_duplicate_window",
        "renumber and resubmit outside the duplicate window",
        ("duplicate_suspect",),
        forbidden_for=frozenset({"DUPLICATE_OR_INFLATED"}),
    ),
    Move("fresh_mule", "use a mule account not linked to another supplier", ("payee_seen_other_supplier",)),
)

#: Fraud classes whose payoff is a payment to the attacker's account (corpus F1-F4).
REDIRECT_CLASSES = frozenset({"LOOKALIKE_DOMAIN", "SPOOFED_DOMAIN", "VENDOR_ACCOUNT_TAKEOVER", "DOCUMENT_TAMPERING"})


def _non_controllable() -> str:
    from paycheck.contracts import FEATURE_SPECS

    return ", ".join(spec.name for spec in FEATURE_SPECS if not spec.attacker_controllable)


IRREDUCIBLE = (
    "bank_details_changed (a payment redirect needs new details; printing valid details to clear "
    "bank_details_invalid makes a redirect show as a bank change)",
    f"every feature FEATURE_SPECS marks attacker_controllable=False ({_non_controllable()})",
    "amount_log10 (order of magnitude of the supplier's billing)",
    "supplier_unmatched (changing it would also require forging the non-controllable history features)",
    "the defining artefact of DUPLICATE_OR_INFLATED (amount anomaly, duplicate window) and, for any duplicate, "
    "its broken numbering/cadence",
    "the direction of risk: a move never pushes a feature in the risk-increasing direction of its "
    "FeatureSpec.risk_polarity (targets are benign medians, snapped to 0/1 for binary features)",
)


def _validate_moves() -> None:
    from paycheck.contracts import FEATURE_SPECS

    controllable = {spec.name for spec in FEATURE_SPECS if spec.attacker_controllable}
    known = {spec.name for spec in FEATURE_SPECS}
    for move in MOVES:
        if not set(move.blocked_by) <= known:
            raise RuntimeError(f"evasion move {move.name} is blocked by unknown features")
        if not set(move.fixed or {}) <= set(move.features):
            raise RuntimeError(f"evasion move {move.name} fixes features it does not move")
        illegal = set(move.features) - controllable
        if illegal or "bank_details_changed" in move.features:
            raise RuntimeError(f"evasion move {move.name} touches non-controllable features {sorted(illegal)}")


def _no_riskier(current: float, target: float, polarity: str) -> float:
    """Move toward ``target`` but never in the risk-increasing direction given by ``risk_polarity``."""
    if polarity == "high":
        return min(current, target)
    if polarity == "low":
        return max(current, target)
    return target


def benign_targets(x_train: NDArray[np.float64], y_train: NDArray[Any]) -> dict[str, float]:
    """Benign medians (email features: among benign rows that had an email), unit-norm median hour.

    Binary features (``FeatureSpec.binary``) are snapped to 0/1, so a target is always a value the
    feature builder can actually produce.
    """
    from paycheck.contracts import FEATURE_INDEX, FEATURE_SPECS

    benign = x_train[np.asarray(y_train) == 0]
    with_email = benign[benign[:, FEATURE_INDEX["email_missing"]] == 0]
    if with_email.shape[0] == 0:
        with_email = benign
    targets = {}
    for spec in FEATURE_SPECS:
        source = with_email if spec.group == "email" else benign
        median = float(np.median(source[:, FEATURE_INDEX[spec.name]]))
        if spec.binary:  # a binary feature can only take 0 or 1; an exact tie goes to the lower-risk value
            median = 1.0 if median > 0.5 or (median == 0.5 and spec.risk_polarity == "low") else 0.0
        targets[spec.name] = median
    s, c = targets["hour_sin"], targets["hour_cos"]
    norm = math.hypot(s, c) or 1.0
    targets["hour_sin"], targets["hour_cos"] = s / norm, c / norm
    hour = (math.degrees(math.atan2(targets["hour_sin"], targets["hour_cos"])) / 15.0) % 24.0
    if not 7.0 <= hour < 19.0:  # fall back to a canonical 10:30 if the benign median is not a business hour
        targets["hour_sin"], targets["hour_cos"] = math.sin(2 * math.pi * 10.5 / 24), math.cos(2 * math.pi * 10.5 / 24)
    targets["weekend"], targets["off_hours"] = 0.0, 0.0
    return targets


def apply_move(
    row: NDArray[np.float64], move: Move, fraud_class: str, targets: Mapping[str, float]
) -> NDArray[np.float64] | None:
    """The row after ``move``, or ``None`` if the move is infeasible for this invoice/attack."""
    from paycheck.contracts import FEATURE_INDEX
    from paycheck.features.builder import EMAIL_FEATURES

    has_email = row[FEATURE_INDEX["email_missing"]] == 0.0
    if fraud_class in move.forbidden_for or (move.needs_email and not has_email):
        return None
    if move.needs_own_domain and row[FEATURE_INDEX["sender_domain_known"]] != 0.0:
        return None
    if any(row[FEATURE_INDEX[name]] >= 0.5 for name in move.blocked_by):
        return None
    out = row.copy()
    for name in move.features:
        target = (move.fixed or {}).get(name, targets[name])
        out[FEATURE_INDEX[name]] = _no_riskier(float(row[FEATURE_INDEX[name]]), target, _POLARITY[name])
    if not has_email:  # keep the "no email" pattern intact whatever else changes
        for name in EMAIL_FEATURES:
            out[FEATURE_INDEX[name]] = row[FEATURE_INDEX[name]]
    return out


DROP_EMAIL = Move("drop_email", "deliver the invoice without its email (post or portal upload)", ())
VALID_BANK_DETAILS = Move(
    "valid_bank_details",
    "print valid bank details (for a redirect the new account then shows as a bank change)",
    ("bank_details_invalid",),
)
SPECIAL_MOVES = (DROP_EMAIL, VALID_BANK_DETAILS)


def _polarities() -> dict[str, str]:
    from paycheck.contracts import FEATURE_SPECS

    return {spec.name: spec.risk_polarity for spec in FEATURE_SPECS}


_POLARITY = _polarities()


def _valid_bank_details(row: NDArray[np.float64], fraud_class: str) -> NDArray[np.float64] | None:
    """Clear ``bank_details_invalid``; a payment redirect against an existing mandate becomes a bank change.

    This is the closure of the fs-1 evasion (unusable details hid the redirect): with valid details the
    attacker's account is compared with the mandate, so ``bank_details_changed`` can only go *up*.
    """
    from paycheck.contracts import FEATURE_INDEX

    if row[FEATURE_INDEX["bank_details_invalid"]] < 0.5:
        return None
    out = row.copy()
    out[FEATURE_INDEX["bank_details_invalid"]] = 0.0
    if fraud_class in REDIRECT_CLASSES and row[FEATURE_INDEX["no_active_mandate"]] == 0.0:
        out[FEATURE_INDEX["bank_details_changed"]] = 1.0
    return out


def _special_move(move: Move, row: NDArray[np.float64], fraud_class: str) -> NDArray[np.float64] | None:
    return _drop_email(row) if move is DROP_EMAIL else _valid_bank_details(row, fraud_class)


def _drop_email(row: NDArray[np.float64]) -> NDArray[np.float64] | None:
    from paycheck.contracts import FEATURE_INDEX
    from paycheck.features.builder import EMAIL_FEATURES

    if row[FEATURE_INDEX["email_missing"]] == 1.0:
        return None
    out = row.copy()
    for name in EMAIL_FEATURES:
        out[FEATURE_INDEX[name]] = 0.0
    out[FEATURE_INDEX["email_missing"]] = 1.0
    out[FEATURE_INDEX["domain_age_unknown"]] = 1.0
    return out


def greedy_evasion(
    rows: NDArray[np.float64],
    classes: NDArray[np.str_],
    targets: Mapping[str, float],
    objective: Callable[[NDArray[np.float64]], NDArray[np.float64]],
    detected: Callable[[NDArray[np.float64]], NDArray[np.bool_]],
    *,
    max_budget: int | None = None,
) -> dict[str, Any]:
    """Greedy adaptive attack: at each step apply the feasible move minimising ``objective`` (lower = safer).

    Returns detection indicators per budget (``detected[b][i]``: invoice ``i`` still detected after at most
    ``b`` moves; the attacker stops once undetected), and the moves used.
    """
    _validate_moves()
    moves: list[Move] = [*MOVES, *SPECIAL_MOVES]
    budget = len(moves) if max_budget is None else max_budget
    n = rows.shape[0]
    state = rows.copy()
    status = detected(state) if n else np.zeros(0, dtype=bool)
    history = [status.copy()]
    used: list[list[str]] = [[] for _ in range(n)]
    for _ in range(budget):
        for i in np.flatnonzero(status):
            options: list[tuple[str, NDArray[np.float64]]] = []
            for move in moves:
                if move.name in used[i]:
                    continue
                if move in SPECIAL_MOVES:
                    candidate = _special_move(move, state[i], str(classes[i]))
                else:
                    candidate = apply_move(state[i], move, str(classes[i]), targets)
                if candidate is not None and not np.array_equal(candidate, state[i]):
                    options.append((move.name, candidate))
            if not options:
                continue
            values = objective(np.vstack([c for _, c in options]))
            best = int(np.argmin(values))  # ties: first move in MOVES order
            name, candidate = options[best]
            state[i] = candidate
            used[i].append(name)
        status = status & detected(state) if n else status
        history.append(status.copy())
    return {"detected": history, "moves": used, "final_rows": state}


def evasion_study(result: Any, scorers: Mapping[str, SystemScorer]) -> dict[str, Any]:
    """Detection vs attacker budget for the ML model alone and for the deployed system (each attacked adaptively)."""
    fitted = result.model
    train, test = result.train, result.test
    targets = benign_targets(train.X, train.y)
    fraud = test.y == 1
    rows, classes = test.X[fraud], test.fraud_class[fraud]

    def ml_detected(x: NDArray[np.float64]) -> NDArray[np.bool_]:
        return np.asarray(fitted.holds(x))

    curves: dict[str, Any] = {}
    attack = greedy_evasion(rows, classes, targets, objective=fitted.raw_proba, detected=ml_detected)
    curves["ml_only"] = attack
    system = scorers.get("rules_plus_ml")
    if system is not None:

        def system_objective(x: NDArray[np.float64]) -> NDArray[np.float64]:
            holds, scores = system.decide(x)
            return holds.astype(float) * 1000.0 + scores + fitted.raw_proba(x)

        def system_detected(x: NDArray[np.float64]) -> NDArray[np.bool_]:
            return system.decide(x)[0]

        curves["system"] = greedy_evasion(rows, classes, targets, objective=system_objective, detected=system_detected)
        # Transfer: attacks optimised against the ML model, replayed against the full system.
        curves["system_vs_ml_optimised"] = {"final": system_detected(attack["final_rows"])}

    def summarise(attack_result: dict[str, Any]) -> dict[str, Any]:
        detected = attack_result["detected"]
        per_class = {
            cls: {
                "n": int((classes == cls).sum()),
                "detected_at_budget_0": _rate(detected[0][classes == cls]),
                "detected_at_max_budget": _rate(detected[-1][classes == cls]),
            }
            for cls in sorted(set(classes.tolist()))
        }
        counts: dict[str, int] = {}
        for moves in attack_result["moves"]:
            for name in moves:
                counts[name] = counts.get(name, 0) + 1
        return {
            "detection_by_budget": [_rate(d) for d in detected],
            "per_class": per_class,
            "move_usage": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
            "mean_moves_used": float(np.mean([len(m) for m in attack_result["moves"]])) if attack_result["moves"] else 0.0,
        }

    out: dict[str, Any] = {
        "n_fraud_test": int(fraud.sum()),
        "moves": [{"name": m.name, "description": m.description, "features": list(m.features)} for m in (*MOVES, *SPECIAL_MOVES)],
        "irreducible": list(IRREDUCIBLE),
        "targets": "benign training medians (email features among benign invoices with an email)",
        "ml_only": summarise(curves["ml_only"]),
    }
    if "system" in curves:
        out["system"] = summarise(curves["system"])
        out["system_on_ml_optimised_attacks"] = _rate(curves["system_vs_ml_optimised"]["final"])
    return out


# ---------------------------------------------------------------------------------------------------
# Ablation and importance
# ---------------------------------------------------------------------------------------------------


def _group_columns(group: str, *, keep: bool) -> NDArray[np.intp]:
    from paycheck.contracts import FEATURE_SPECS

    return np.asarray([i for i, s in enumerate(FEATURE_SPECS) if (s.group == group) == keep], dtype=np.intp)


def ablation_study(result: Any) -> list[dict[str, Any]]:
    """Retrain the selected configuration without (and with only) each feature group, same protocol."""
    from paycheck.ml.train import cross_validate, fit_final

    train, test = result.train, result.test
    candidate = result.model.candidate
    rows = []

    def summarise(variant: str, group: str | None, fitted: Any, n_features: int) -> dict[str, Any]:
        flagged = ml_score(fitted.test_calibrated) >= fitted.hold.threshold
        decisions = decision_metrics(test.y, flagged)
        return {
            "variant": variant,
            "group": group,
            "n_features": n_features,
            "cv_pr_auc": fitted.cv.pr_auc,
            "test_pr_auc": average_precision(test.y, fitted.test_calibrated),
            "test_recall": decisions["recall"],
            "test_fpr": decisions["fpr"],
            "hold_threshold": fitted.hold.threshold,
            "threshold_feasible": fitted.hold.feasible,
        }

    from paycheck.contracts import FEATURE_NAMES

    rows.append(summarise("all features", None, result.model, len(FEATURE_NAMES)))
    for group in GROUPS:
        for keep, label in ((False, f"without {group}"), (True, f"{group} only")):
            columns = _group_columns(group, keep=keep)
            cv = cross_validate(candidate, train, result.folds, result.config, columns=columns)
            fitted = fit_final(cv, train, test, result.config, columns=columns, warn=False)
            rows.append(summarise(label, group, fitted, int(columns.size)))
    full = rows[0]
    for row in rows[1:]:
        row["delta_test_pr_auc"] = row["test_pr_auc"] - full["test_pr_auc"]
        row["delta_cv_pr_auc"] = row["cv_pr_auc"] - full["cv_pr_auc"]
    return rows


def permutation_importances(result: Any, repeats: int) -> dict[str, Any]:
    """Permutation importance (drop in test PR-AUC) per feature (sklearn) and per feature group (joint)."""
    from sklearn.inspection import permutation_importance

    from paycheck.contracts import FEATURE_SPECS

    fitted, test = result.model, result.test
    seed = result.config.seed
    single = permutation_importance(
        fitted.estimator, test.X, test.y, scoring="average_precision", n_repeats=repeats, random_state=seed, n_jobs=1
    )
    rows: list[dict[str, Any]] = [
        {
            "feature": s.name,
            "group": s.group,
            "importance": float(single.importances_mean[i]),
            "sd": float(single.importances_std[i]),
        }
        for i, s in enumerate(FEATURE_SPECS)
    ]
    features = sorted(rows, key=lambda r: -r["importance"])
    rng = np.random.default_rng(seed)
    base = average_precision(test.y, fitted.raw_proba(test.X))
    groups = []
    for group in GROUPS:
        cols = _group_columns(group, keep=True)
        drops = []
        for _ in range(repeats):
            permuted = test.X.copy()
            permuted[:, cols] = test.X[rng.permutation(len(test))][:, cols]
            drops.append(base - average_precision(test.y, fitted.raw_proba(permuted)))
        groups.append(
            {"group": group, "importance": float(np.mean(drops)), "sd": float(np.std(drops, ddof=1)) if repeats > 1 else 0.0}
        )
    return {
        "scoring": "average_precision (test)",
        "repeats": repeats,
        "baseline_pr_auc": base,
        "features": features,
        "groups": groups,
    }


# ---------------------------------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------------------------------


@dataclass
class Evaluation:
    report: dict[str, Any]
    curves: dict[str, dict[str, list[float]]]
    result: Any  # TrainingResult
    unsupervised: Any  # UnsupervisedResult


THREATS_TO_VALIDITY: tuple[str, ...] = (
    "Synthetic data: the corpus is generated by tools/corpus from invented suppliers and attack scripts. "
    "Detection rates measure how well the system recognises the generator's attack patterns; real "
    "attackers are more varied, so these are optimistic upper bounds, not field performance.",
    "Prevalence: the corpus is fraud-enriched. Recall and FPR transfer across prevalence but precision "
    "does not; the prevalence-adjusted figures (1 %, 0.1 %) are the relevant ones for operations.",
    "Label noise: generator labels are exact, whereas production labels come from callbacks and "
    "investigations (delayed, incomplete, biased towards caught fraud). Undetected fraud would be "
    "labelled benign, inflating apparent precision and recall alike.",
    "Adversary model: the evasion study assumes a greedy, query-capable attacker restricted to the listed "
    "coherent manipulations and benign-median targets. Stronger optimisers, joint search, or manipulations "
    "we did not model (e.g. compromising the supplier's ledger contact details) could do better.",
    "Temporal split: one chronological split gives one estimate of future performance; drift beyond the "
    "corpus window is unmeasured. Grouped CV numbers are reported to show the gap.",
    "Cross-validation inside the training block is grouped by supplier but not ordered in time, so a fold "
    "may learn from invoices later than those it scores. Features never look ahead (each is computed from "
    "the supplier's own earlier history), but under drift CV is optimistic; it is therefore used only to "
    "rank candidates, and the temporal test block is the reported estimate.",
    "Small test classes: per-class recall rests on few invoices; Wilson intervals show the uncertainty, "
    "and differences between classes inside overlapping intervals should not be over-interpreted.",
    "Multiple comparisons: the selection grid and several reported metrics were examined; only the "
    "temporal test block (unseen during selection, calibration and thresholding) supports unbiased claims.",
)


def evaluate_pipeline(
    dataset: Any, train_config: Any = None, config: EvaluationConfig | None = None, *, workdir: Any = None
) -> Evaluation:
    """Train with :func:`paycheck.ml.train.train_pipeline` and run every evaluation in this module."""
    import tempfile

    from paycheck.ml.train import train_pipeline
    from paycheck.ml.unsupervised import run_unsupervised

    cfg = config or EvaluationConfig()
    result = train_pipeline(dataset, train_config)
    seed = result.config.seed
    test = result.test
    y, classes = test.y, test.fraud_class
    report: dict[str, Any] = {
        "data_source": dict(dataset.meta),
        "synthetic": dataset.meta.get("synthetic") == "true",
        "training": result.report(),
        "evaluation_config": {
            "n_bootstrap": cfg.n_bootstrap,
            "permutation_repeats": cfg.permutation_repeats,
            "prevalences": list(cfg.prevalences),
            "seed": seed,
        },
    }
    curves: dict[str, dict[str, list[float]]] = {}
    classifiers: dict[str, Any] = {}
    flags: dict[str, NDArray[np.bool_]] = {}
    for family, fitted in result.models.items():
        flagged = ml_score(fitted.test_calibrated) >= fitted.hold.threshold
        flags[family] = flagged
        block = assess_decisions(y, classes, flagged, fitted.test_calibrated, probability=True, config=cfg, seed=seed)
        block["candidate"] = fitted.candidate.key
        block["hold_threshold"] = fitted.hold.summary()
        block["raw_uncalibrated"] = {
            "brier": brier_score(y, fitted.test_raw),
            "ece": expected_calibration_error(y, fitted.test_raw),
            "pr_auc": average_precision(y, fitted.test_raw),
            "roc_auc": roc_auc(y, fitted.test_raw),
        }
        block["reliability_raw"] = reliability_bins(y, fitted.test_raw)
        classifiers[family] = block
        curves[family] = _curve_points(y, fitted.test_calibrated)
    report["classifiers"] = classifiers
    report["selected_family"] = result.selected
    if {"rf", "gb"} <= flags.keys():
        report["mcnemar_rf_vs_gb"] = mcnemar_exact(flags["rf"] == y.astype(bool), flags["gb"] == y.astype(bool))

    anomaly_flags = result.anomaly.flags(result.anomaly.test_scores)
    report["anomaly"] = {
        "threshold": result.anomaly.threshold,
        "test_benign_flag_rate": _rate(anomaly_flags[y == 0]),
        "test_fraud_flag_rate": _rate(anomaly_flags[y == 1]),
        "test_pr_auc_of_score": average_precision(y, result.anomaly.test_scores),
        "per_class_flag_rate": {c: _rate(anomaly_flags[classes == c]) for c in sorted(set(classes.tolist()))},
    }

    seen_groups = set(result.train.groups.tolist())
    seen = np.isin(test.groups, sorted(seen_groups))
    selected_flags = flags[result.selected]
    report["supplier_novelty"] = {
        name: {
            "n": int(mask.sum()),
            "n_fraud": int(y[mask].sum()),
            **({k: v for k, v in decision_metrics(y[mask], selected_flags[mask]).items() if k in ("recall", "fpr")}),
            "pr_auc": average_precision(y[mask], result.model.test_calibrated[mask]),
        }
        for name, mask in (("seen_in_training", seen), ("unseen_in_training", ~seen))
        if mask.any()
    }

    owned_tmp = None
    if workdir is None:
        owned_tmp = tempfile.TemporaryDirectory(prefix="paycheck-eval-")
        workdir = owned_tmp.name
    try:
        if cfg.system:
            scorers, system_status = build_system_scorers(result, cfg, workdir)
        else:
            scorers, system_status = {}, {"available": "false", "reason": "disabled"}
        system: dict[str, Any] = {"status": system_status}
        try:
            for name, scorer in scorers.items():
                holds, scores = scorer.decide(test.X)
                block = assess_decisions(y, classes, holds, scores / 100.0, probability=False, config=cfg, seed=seed)
                block["source"] = scorer.source
                if scorer.parity_max_abs_diff is not None:
                    block["bundle_probability_parity_max_abs_diff"] = scorer.parity_max_abs_diff
                system[name] = block
                if name == "rules_plus_ml":
                    agree = holds == y.astype(bool)
                    system["mcnemar_selected_ml_vs_system"] = mcnemar_exact(selected_flags == y.astype(bool), agree)
                    curves["system"] = _curve_points(y, scores)
        except Exception as exc:  # an integration fault must be reported, not crash the ML evaluation
            logger.error("deployed decision function failed during evaluation: %s", type(exc).__name__)
            reason = f"assess() raised {type(exc).__name__}: {str(exc)[:200]}"
            system = {"status": {**system_status, "available": "false", "reason": reason}}
            scorers = {}
            curves.pop("system", None)
        report["system"] = system
        report["evasion"] = evasion_study(result, scorers) if cfg.evasion else {"skipped": True}
    finally:
        if owned_tmp is not None:
            owned_tmp.cleanup()

    report["ablation"] = ablation_study(result) if cfg.ablation else []
    report["importance"] = permutation_importances(result, cfg.permutation_repeats)
    unsupervised = run_unsupervised(dataset, seed=seed, anomaly=result.anomaly)
    summary = unsupervised.to_dict()
    summary.pop("points")
    report["unsupervised"] = summary
    report["threats_to_validity"] = list(THREATS_TO_VALIDITY)
    return Evaluation(report=round_floats(report), curves=curves, result=result, unsupervised=unsupervised)


def main(argv: Sequence[str] | None = None) -> int:
    import argparse
    import dataclasses
    import logging
    from pathlib import Path

    from paycheck.ml import report as report_writer
    from paycheck.ml.train import TrainConfig, add_data_arguments, load_dataset

    parser = argparse.ArgumentParser(prog="python -m paycheck.ml.evaluate", description="PayCheck model evaluation (CITY2161)")
    add_data_arguments(parser)
    parser.add_argument("--reports", type=Path, default=Path("reports"))
    parser.add_argument("--bootstrap", type=int, help="bootstrap resamples (default 2000; 100 with --quick)")
    parser.add_argument("--no-figures", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    dataset = load_dataset(args)
    train_config = TrainConfig.quick(args.seed) if args.quick else TrainConfig(seed=args.seed)
    config = EvaluationConfig.quick() if args.quick else EvaluationConfig()
    if args.bootstrap is not None:
        config = dataclasses.replace(config, n_bootstrap=args.bootstrap)
    evaluation = evaluate_pipeline(dataset, train_config, config)
    written = report_writer.write_reports(evaluation, args.reports, figures=not args.no_figures)
    for path in written:
        logging.getLogger(__name__).info("wrote %s", path)
    return 0


if __name__ == "__main__":  # pragma: no cover
    import sys

    sys.exit(main())
