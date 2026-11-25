"""Unsupervised structure of the invoice feature space (CITY2161) and the cluster-explorer summary.

Labels are *not* used to fit anything here; they are used afterwards to ask whether the unsupervised
structure aligns with fraud classes (cluster purity, Adjusted Rand Index). This answers a different
question from the supervised model: could an analyst without labels have found these frauds, and do
the frauds form coherent families or scatter among benign invoices?

Pipeline
--------
1. **Standardisation** (zero mean, unit variance per feature): k-means and DBSCAN use Euclidean
   distance, so unscaled features with large ranges (log amounts, day counts) would dominate binary
   indicators. Constant columns keep scale 1.
2. **PCA(2)** of the standardised matrix (exact SVD solver, deterministic) for the 2-D projection shown in
   the cluster explorer; the explained-variance ratios are reported so that readers can judge how much
   of the structure the picture can show. Clustering itself runs in the full standardised space.
3. **k-means** (k-means++ initialisation, 10 restarts; Arthur & Vassilvitskii, 2007) for k = 2..8, with
   k chosen by the mean silhouette coefficient (Rousseeuw, 1987, J. Comput. Appl. Math. 20); ties go to
   the smaller k. Silhouettes are computed on a seeded sample of at most 2,000 rows (O(n^2) cost).
4. **DBSCAN** (Ester et al., 1996, KDD) - density-based, finds arbitrarily shaped clusters and labels
   sparse points as noise, a natural complement to k-means' convex partitions. ``min_samples`` follows
   the 2 x dimensionality heuristic (Sander et al., 1998; Schubert et al., 2017, ACM TODS 42(3)) bounded
   to [5, n/10] for small samples, and ``eps`` is the knee of the sorted k-distance curve (Ester et al.'s
   heuristic), located as the point of maximum distance below the chord of the normalised curve
   (Kneedle; Satopaa et al., 2011, ICDCS Workshops).
5. **Agreement with labels**: purity = sum over clusters of the majority-class count / n (noise excluded
   for DBSCAN, and the noise fraction reported); Adjusted Rand Index (Hubert & Arabie, 1985) against the
   six-way fraud class and against the binary label. ARI is chance-corrected (0 = random partition).

Output is aggregate statistics plus, for the UI, one point per invoice with only an opaque id, the 2-D
coordinates, the cluster, and the Isolation Forest anomaly flag - no features, labels or PII.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import numpy as np
from numpy.typing import NDArray
from sklearn.cluster import DBSCAN, KMeans
from sklearn.decomposition import PCA
from sklearn.metrics import adjusted_rand_score, silhouette_score
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler

from paycheck.contracts import FEATURE_NAMES
from paycheck.ml.datasets import FeatureDataset
from paycheck.ml.evaluate import round_floats

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.ml.train import AnomalyModel

__all__ = ["UnsupervisedResult", "cluster_purity", "knee_index", "run_unsupervised"]

SILHOUETTE_SAMPLE = 2000


def knee_index(sorted_values: NDArray[np.float64]) -> int:
    """Index of the knee of an increasing curve: max vertical distance below the normalised chord."""
    y = np.asarray(sorted_values, dtype=np.float64)
    if y.size < 3:
        return int(y.size - 1)
    x = np.linspace(0.0, 1.0, y.size)
    span = y[-1] - y[0]
    if span <= 0:
        return int(y.size - 1)
    yn = (y - y[0]) / span
    return int(np.argmax(x - yn))


def cluster_purity(labels: NDArray[np.int64], classes: NDArray[np.str_], *, exclude: int | None = None) -> float:
    """Fraction of (non-excluded) points belonging to their cluster's majority class."""
    keep = np.ones(labels.size, dtype=bool) if exclude is None else labels != exclude
    if not keep.any():
        return float("nan")
    total = 0
    for cluster in np.unique(labels[keep]):
        members = classes[keep][labels[keep] == cluster]
        _, counts = np.unique(members, return_counts=True)
        total += int(counts.max())
    return total / int(keep.sum())


@dataclass(frozen=True)
class UnsupervisedResult:
    method: str
    explained_variance: tuple[float, float]
    coordinates: NDArray[np.float64]  # [n, 2] PCA projection
    silhouette: Mapping[int, float]
    kmeans_k: int
    kmeans_labels: NDArray[np.int64]
    dbscan_eps: float
    dbscan_min_samples: int
    dbscan_labels: NDArray[np.int64]
    anomaly_flags: NDArray[np.bool_]
    ids: NDArray[np.str_]
    agreement: Mapping[str, float]
    profiles: tuple[dict[str, Any], ...]

    @property
    def dbscan_clusters(self) -> int:
        return len(set(self.dbscan_labels.tolist()) - {-1})

    def points(self) -> list[dict[str, Any]]:
        return [
            {
                "id": str(self.ids[i]),
                "x": float(self.coordinates[i, 0]),
                "y": float(self.coordinates[i, 1]),
                "cluster": int(self.kmeans_labels[i]),
                "dbscan_cluster": int(self.dbscan_labels[i]),
                "anomaly": bool(self.anomaly_flags[i]),
            }
            for i in range(self.ids.size)
        ]

    def to_dict(self) -> dict[str, Any]:
        """Full summary (aggregates + UI points); ``explorer`` mirrors ``ClusterExplorerView`` minus ``band``."""
        return round_floats(
            {
                "method": self.method,
                "explained_variance": list(self.explained_variance),
                "kmeans": {"k": self.kmeans_k, "silhouette_by_k": {str(k): v for k, v in self.silhouette.items()}},
                "dbscan": {
                    "eps": self.dbscan_eps,
                    "min_samples": self.dbscan_min_samples,
                    "n_clusters": self.dbscan_clusters,
                    "noise_fraction": float(np.mean(self.dbscan_labels == -1)),
                },
                "agreement": dict(self.agreement),
                "profiles": list(self.profiles),
                "anomaly_rate": float(np.mean(self.anomaly_flags)),
                "points": self.points(),
            }
        )


def _choose_min_samples(n: int, d: int) -> int:
    return int(max(5, min(2 * d, max(5, n // 10))))


def run_unsupervised(
    ds: FeatureDataset,
    *,
    seed: int = 0,
    anomaly: AnomalyModel | None = None,
    k_range: tuple[int, int] = (2, 8),
    min_samples: int | None = None,
) -> UnsupervisedResult:
    """Standardise, project, cluster (k-means by silhouette; DBSCAN by k-distance knee) and summarise."""
    n = len(ds)
    if n < 10:
        raise ValueError("unsupervised analysis needs at least 10 rows")
    z = StandardScaler().fit_transform(ds.X)
    pca = PCA(n_components=2, svd_solver="full", random_state=seed)
    coords = pca.fit_transform(z)

    silhouettes: dict[int, float] = {}
    labelings: dict[int, NDArray[np.int64]] = {}
    sample = min(n, SILHOUETTE_SAMPLE)
    for k in range(k_range[0], min(k_range[1], n - 1) + 1):
        labels = KMeans(n_clusters=k, n_init=10, random_state=seed).fit_predict(z).astype(np.int64)
        if len(np.unique(labels)) < 2:
            continue
        silhouettes[k] = float(silhouette_score(z, labels, sample_size=sample, random_state=seed))
        labelings[k] = labels
    if not silhouettes:
        raise ValueError("k-means found no partition with at least two clusters")
    best_k = max(silhouettes, key=lambda k: (silhouettes[k], -k))
    kmeans_labels = labelings[best_k]

    m = min_samples or _choose_min_samples(n, z.shape[1])
    m = min(m, n - 1)
    distances, _ = NearestNeighbors(n_neighbors=m).fit(z).kneighbors(z)
    kdist = np.sort(distances[:, -1])  # distance to the (m-1)-th neighbour other than the point itself
    eps = float(kdist[knee_index(kdist)])
    if eps <= 0.0:
        positive = kdist[kdist > 0]
        eps = float(positive.min()) if positive.size else 1e-6
    dbscan_labels = DBSCAN(eps=eps, min_samples=m).fit_predict(z).astype(np.int64)

    classes = ds.fraud_class
    binary = ds.y.astype(str)
    agreement = {
        "kmeans_purity_fraud_class": cluster_purity(kmeans_labels, classes),
        "kmeans_purity_binary": cluster_purity(kmeans_labels, binary),
        "kmeans_ari_fraud_class": float(adjusted_rand_score(classes, kmeans_labels)),
        "kmeans_ari_binary": float(adjusted_rand_score(binary, kmeans_labels)),
        "dbscan_purity_fraud_class_excl_noise": cluster_purity(dbscan_labels, classes, exclude=-1),
        "dbscan_ari_fraud_class": float(adjusted_rand_score(classes, dbscan_labels)),
        "dbscan_ari_binary": float(adjusted_rand_score(binary, dbscan_labels)),
        "majority_class_rate": float(np.unique(classes, return_counts=True)[1].max() / n),
    }

    profiles = []
    for cluster in range(best_k):
        mask = kmeans_labels == cluster
        if not mask.any():
            continue
        centre = z[mask].mean(axis=0)
        top = np.argsort(-np.abs(centre))[:5]
        values, counts = np.unique(classes[mask], return_counts=True)
        profiles.append(
            {
                "cluster": cluster,
                "size": int(mask.sum()),
                "fraud_rate": float(ds.y[mask].mean()),
                "class_counts": {str(v): int(c) for v, c in zip(values, counts, strict=True)},
                "distinguishing_features": [{"feature": FEATURE_NAMES[j], "mean_z": float(centre[j])} for j in top],
            }
        )

    if anomaly is not None:
        from paycheck.ml.train import anomaly_scores

        flags = anomaly_scores(anomaly.forest, ds.X) >= anomaly.threshold
    else:
        flags = np.zeros(n, dtype=bool)
    method = (
        f"PCA(2) of standardised features; k-means k={best_k} (silhouette over k={k_range[0]}..{k_range[1]}); "
        f"DBSCAN eps={eps:.3f} min_samples={m} (k-distance knee); Isolation Forest anomaly flag"
    )
    ratio = pca.explained_variance_ratio_
    return UnsupervisedResult(
        method=method,
        explained_variance=(float(ratio[0]), float(ratio[1])),
        coordinates=np.asarray(coords, dtype=np.float64),
        silhouette=silhouettes,
        kmeans_k=best_k,
        kmeans_labels=kmeans_labels,
        dbscan_eps=eps,
        dbscan_min_samples=m,
        dbscan_labels=dbscan_labels,
        anomaly_flags=np.asarray(flags, dtype=bool),
        ids=ds.ids,
        agreement=agreement,
        profiles=tuple(profiles),
    )
