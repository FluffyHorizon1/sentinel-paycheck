"""Operational analytics for the console (CITY2161): summary counts, cluster explorer, model card.

* :func:`analytics_summary` - invoice counts by state and band, value currently held, 30-day volume, the deployed
  model and hold threshold (uploaded invoices only; historical imports are ledger baseline, not workload);
* :func:`cluster_explorer` - the most recent :data:`MAX_POINTS` current assessments (current feature schema only):
  features standardised (z-scores), projected with PCA(2), clustered with k-means and screened with an Isolation
  Forest - unsupervised views that need no labels. Seeds are fixed (reproducible) and the result is cached for
  :data:`CACHE_SECONDS` keyed by the newest assessment id, so repeated page loads cost nothing. scikit-learn is
  an optional (training/evaluation) dependency that the serving image does not ship: it is imported only when the
  explorer runs, and without it the explorer raises :class:`~paycheck.errors.OptionalDependencyUnavailable`
  (``503 FEATURE_UNAVAILABLE``) while the summary and the model card keep working;
* :func:`model_card` - identity, kind, scorer and hold threshold of the *verified, loaded* model with the metrics
  and training provenance from its signed manifest, plus feature importances measured on live traffic: the mean
  absolute Saabas contribution per feature over the most recent assessments scored by that model (split
  frequency in the model's trees when it has scored nothing yet). Rules-only mode is reported explicitly.

The PII-free assessment features are the only input; no bank details, names or addresses are touched.
"""

from __future__ import annotations

import time
from datetime import timedelta
from typing import Any

import numpy as np
import psycopg

from paycheck.api.schemas import AnalyticsSummary, ClusterExplorerView, ClusterPoint, FeatureImportanceView, ModelCardView
from paycheck.contracts import FEATURE_NAMES, FEATURE_SCHEMA_HASH, FEATURE_SPECS, InvoiceState, RiskBand
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import OptionalDependencyUnavailable
from paycheck.policy.context import WorkflowContext

MAX_POINTS = 2000
CACHE_SECONDS = 60.0
KMEANS_K = 5
RANDOM_STATE = 20261125
IMPORTANCE_WINDOW = 2000
_GROUPS = {spec.name: spec.group for spec in FEATURE_SPECS}


def analytics_summary(conn: psycopg.Connection[Any], context: WorkflowContext) -> AnalyticsSummary:
    states = {state.value: 0 for state in InvoiceState}
    for row in fetch_all(conn, "SELECT state, count(*) AS n FROM invoice WHERE source = 'UPLOAD' GROUP BY state"):
        states[str(row["state"])] = int(row["n"])
    bands = {band.value: 0 for band in RiskBand}
    for row in fetch_all(conn, "SELECT risk_band, count(*) AS n FROM invoice WHERE source = 'UPLOAD' "
                               "AND risk_band IS NOT NULL GROUP BY risk_band"):
        bands[str(row["risk_band"])] = int(row["n"])
    held = fetch_one(conn, "SELECT coalesce(sum(amount_pence), 0) AS v FROM invoice WHERE source = 'UPLOAD' AND state = 'HELD'")
    recent = fetch_one(conn, "SELECT count(*) AS n FROM invoice WHERE source = 'UPLOAD' AND submitted_at >= %s",
                       (context.clock.now() - timedelta(days=30),))
    return AnalyticsSummary(
        counts_by_state=states,
        counts_by_band=bands,
        held_value_pence=int(held["v"]) if held else 0,
        invoices_last_30d=int(recent["n"]) if recent else 0,
        model_id=context.model.model_id if context.model is not None else None,
        hold_threshold=context.hold_threshold,
    )


# ------------------------------------------------------------------------------------------------- clusters
def _feature_matrix(conn: psycopg.Connection[Any]) -> tuple[list[str], list[str | None], np.ndarray, int]:
    rows = fetch_all(
        conn,
        "WITH recent AS (SELECT i.public_id::text AS public_id, i.risk_band, i.current_assessment_id AS aid "
        "  FROM invoice i JOIN risk_assessment ra ON ra.assessment_id = i.current_assessment_id "
        "  WHERE i.source = 'UPLOAD' AND ra.feature_schema_hash = %s ORDER BY i.submitted_at DESC, i.invoice_id DESC "
        "  LIMIT %s) "
        "SELECT r.public_id, r.risk_band, r.aid, af.feature_name, af.value FROM recent r "
        "JOIN assessment_feature af ON af.assessment_id = r.aid ORDER BY r.aid",
        (FEATURE_SCHEMA_HASH, MAX_POINTS),
    )
    index = {name: k for k, name in enumerate(FEATURE_NAMES)}
    order: list[str] = []
    bands: dict[str, str | None] = {}
    values: dict[str, np.ndarray] = {}
    newest = 0
    for row in rows:
        public_id = str(row["public_id"])
        if public_id not in values:
            order.append(public_id)
            bands[public_id] = row["risk_band"]
            values[public_id] = np.full(len(FEATURE_NAMES), np.nan)
            newest = max(newest, int(row["aid"]))
        k = index.get(str(row["feature_name"]))
        if k is not None:
            values[public_id][k] = float(row["value"])
    complete = [pid for pid in order if np.all(np.isfinite(values[pid]))]
    matrix = np.vstack([values[pid] for pid in complete]) if complete else np.zeros((0, len(FEATURE_NAMES)))
    return complete, [bands[pid] for pid in complete], matrix, newest


CLUSTERING_UNAVAILABLE = "Clustering unavailable: optional dependency not installed."


def _sklearn() -> tuple[Any, Any, Any, Any]:
    """``(KMeans, PCA, IsolationForest, StandardScaler)``, imported on first use only (scikit-learn is optional)."""
    try:
        from sklearn.cluster import KMeans
        from sklearn.decomposition import PCA
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler
    except ImportError as exc:
        detail = f"cluster explorer: scikit-learn import failed ({type(exc).__name__})"
        raise OptionalDependencyUnavailable(CLUSTERING_UNAVAILABLE, detail=detail) from exc
    return KMeans, PCA, IsolationForest, StandardScaler


def _cluster(ids: list[str], bands: list[str | None], matrix: np.ndarray) -> ClusterExplorerView:
    KMeans, PCA, IsolationForest, StandardScaler = _sklearn()  # noqa: N806 - class names
    n = matrix.shape[0]
    if n < 3:
        return ClusterExplorerView(method="Not enough analysed invoices for the cluster explorer (need 3).",
                                   points=[], explained_variance=[])
    scaled = StandardScaler().fit_transform(matrix)
    pca = PCA(n_components=2, random_state=RANDOM_STATE)
    projected = pca.fit_transform(scaled)
    k = min(KMEANS_K, n)
    labels = KMeans(n_clusters=k, n_init=10, random_state=RANDOM_STATE).fit_predict(scaled)
    forest = IsolationForest(n_estimators=100, contamination="auto", random_state=RANDOM_STATE).fit(scaled)
    outliers = forest.predict(scaled) == -1
    points = [
        ClusterPoint(invoice_id=pid, x=round(float(projected[i, 0]), 6), y=round(float(projected[i, 1]), 6),
                     cluster=int(labels[i]), anomaly=bool(outliers[i]), band=bands[i])  # type: ignore[arg-type]
        for i, pid in enumerate(ids)
    ]
    method = (f"PCA(2) of standardised features ({len(FEATURE_NAMES)}, schema {FEATURE_SCHEMA_HASH[:12]}); "
              f"k-means k={k}; Isolation Forest (100 trees); {n} most recent analysed invoices")
    return ClusterExplorerView(method=method, points=points,
                               explained_variance=[round(float(v), 6) for v in pca.explained_variance_ratio_])


def cluster_explorer(context: WorkflowContext) -> ClusterExplorerView:
    with context.database.connection() as conn:
        latest = fetch_one(conn, "SELECT coalesce(max(assessment_id), 0) AS a, count(*) AS n FROM risk_assessment")
    key = (int(latest["a"]), int(latest["n"])) if latest else (0, 0)
    cached = context.caches.get("clusters")
    if cached is not None and cached[0] == key and time.monotonic() - cached[1] < CACHE_SECONDS:
        result: ClusterExplorerView = cached[2]
        return result
    with context.database.connection() as conn:
        ids, bands, matrix, _ = _feature_matrix(conn)
    view = _cluster(ids, bands, matrix)
    context.caches["clusters"] = (key, time.monotonic(), view)
    return view


# ------------------------------------------------------------------------------------------------- model card
def _live_importances(conn: psycopg.Connection[Any], model_id: str) -> tuple[dict[str, float], int]:
    rows = fetch_all(
        conn,
        "WITH recent AS (SELECT assessment_id FROM risk_assessment WHERE model_id = %s AND feature_schema_hash = %s "
        "  ORDER BY assessment_id DESC LIMIT %s) "
        "SELECT af.feature_name, avg(abs(af.contribution)) AS importance, count(DISTINCT af.assessment_id) AS n "
        "FROM assessment_feature af JOIN recent r ON r.assessment_id = af.assessment_id "
        "WHERE af.contribution IS NOT NULL GROUP BY af.feature_name",
        (model_id, FEATURE_SCHEMA_HASH, IMPORTANCE_WINDOW),
    )
    return ({str(r["feature_name"]): float(r["importance"]) for r in rows}, max((int(r["n"]) for r in rows), default=0))


def _split_frequency(model: Any) -> dict[str, float]:
    tree_model = getattr(model, "classifier_model", None)
    counts = np.zeros(len(FEATURE_NAMES))
    for tree in getattr(tree_model, "trees", ()) or ():
        features = np.asarray(tree.feature)
        for feature in features[features >= 0]:
            if int(feature) < len(counts):
                counts[int(feature)] += 1
    return {name: float(counts[k]) for k, name in enumerate(FEATURE_NAMES)}


def _normalised(raw: dict[str, float]) -> list[FeatureImportanceView]:
    total = sum(v for v in raw.values() if v > 0)
    if total <= 0:
        return []
    ranked = sorted(((name, value / total) for name, value in raw.items() if value > 0), key=lambda item: (-item[1], item[0]))
    return [FeatureImportanceView(feature=name, group=_GROUPS.get(name, "unknown"), importance=round(value, 6))
            for name, value in ranked]


def model_card(context: WorkflowContext) -> ModelCardView:
    model = context.model
    if model is None:
        return ModelCardView(model_id=None, created_at=None, kind=None, scorer="rules-only",
                             hold_threshold=context.settings.hold_score_threshold,
                             metrics={}, feature_importances=[],
                             training={"mode": "rules-only", "model_state": context.model_state})
    manifest = getattr(model, "manifest", None)
    with context.database.connection() as conn:
        live, scored = _live_importances(conn, model.model_id)
    if scored:
        importances = _normalised(live)
        basis = f"mean |Saabas contribution| over the {scored} most recent assessments by this model"
    else:
        importances = _normalised(_split_frequency(model))
        basis = "share of tree splits per feature (no live assessments yet)"
    training = {str(k): str(v) for k, v in dict(getattr(manifest, "training", {}) or {}).items()}
    training["feature_importance_basis"] = basis
    return ModelCardView(
        model_id=model.model_id,
        created_at=getattr(manifest, "created_at", None),
        kind=getattr(manifest, "classifier_kind", None),
        scorer=model.scorer_kind,
        hold_threshold=int(model.hold_threshold),
        metrics={str(k): str(v) for k, v in dict(getattr(manifest, "metrics", {}) or {}).items()},
        feature_importances=importances,
        training=training,
    )
