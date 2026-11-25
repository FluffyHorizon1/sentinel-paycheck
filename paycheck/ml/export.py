"""Export scikit-learn 1.9 tree ensembles to PCTREE/1 and publish signed model bundles.

This is the *only* place that touches scikit-learn objects; serving never imports scikit-learn and never
unpickles anything. Every exporter verifies its assumptions about scikit-learn internals at export time
and then re-checks the exported model against the live estimator on adversarial probes
(:func:`verify_export_parity`), so a future scikit-learn release that changes semantics makes the export
fail loudly instead of silently producing a different model.

scikit-learn 1.9.1 internals relied upon (each verified by ``tests/ml_serving``)
------------------------------------------------------------------------------------------
* ``tree_.value`` of a classifier holds weighted class *fractions* (rows sum to 1), and
  ``DecisionTreeClassifier.predict_proba`` returns them unnormalised; ``RandomForestClassifier`` sums the
  per-tree fractions in estimator order and divides by ``T``.
* Trees cast ``X`` to float32 and go left iff ``X[i, f] <= threshold`` (float64 threshold); leaves have
  ``children_left == -1``; node ids are assigned depth-first, so children have larger ids.
* ``GradientBoostingClassifier`` (``loss="log_loss"``, two classes): raw = ``_raw_predict_init`` (the
  logit of the clipped class prior for ``DummyClassifier(strategy="prior")``, 0 for ``init="zero"``)
  plus, stage by stage, ``learning_rate * tree_.value[leaf]`` (``predict_stages``); ``predict_proba`` is
  ``scipy.special.expit(raw)``. Only leaf values are Newton-updated, so internal-node values are
  recomputed here as the sample-weighted mean of their subtree leaves (needed for Saabas contributions).
* ``IsolationForest``: per tree ``depths += decision_path_lengths[leaf] + c(n_node_samples[leaf]) - 1``
  (root depth 1 in ``compute_node_depths``), score = ``2 ** -(depths / (T * c(_max_samples)))``;
  trees index ``X[:, estimators_features_[t]]`` only when ``_max_features != n_features_in_``.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import math
import os
import secrets
import shutil
import stat
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import numpy as np
import numpy.typing as npt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from paycheck.canonical import canonical_json
from paycheck.contracts import FEATURE_NAMES, FEATURE_SCHEMA_HASH
from paycheck.crypto.signing import key_fingerprint, public_key_bytes, sign
from paycheck.errors import ConfigurationError, IntegrityFailure
from paycheck.ml.model_format import MAX_FILE_BYTES, ModelFormatError, Tree, TreeModel, parse_pctree, write_pctree
from paycheck.ml.pyscorer import PyScorer, adversarial_probes, max_abs_difference
from paycheck.ml.serving import (
    ANOMALY_FILE,
    CLASSIFIER_FILE,
    CURRENT_FILE,
    FORMAT_ID,
    MANIFEST_DOMAIN,
    MANIFEST_FILE,
    MODEL_ID_RE,
    SIGNATURE_FILE,
    parse_anomaly_threshold,
    parse_manifest,
    validate_metadata,
)

__all__ = [
    "PARITY_TOLERANCE",
    "ExportError",
    "calibration_from_isotonic",
    "export_bundle",
    "export_classifier",
    "export_gradient_boosting",
    "export_isolation_forest",
    "export_random_forest",
    "generate_model_signing_key",
    "load_signing_key",
    "public_key_b64",
    "save_signing_key",
    "verify_export_parity",
    "with_calibration",
    "write_bundle",
]

PARITY_TOLERANCE: Final = 1e-12
EXPORTER_ID: Final = "paycheck.ml.export/1"
MAX_KEY_FILE_BYTES: Final = 16 * 1024
_TREE_LEAF: Final = -1

FloatArray = npt.NDArray[np.float64]


class ExportError(ValueError):
    """The estimator cannot be exported faithfully (unsupported configuration or failed parity check)."""


# ---------------------------------------------------------------------------------------------------
# Tree conversion helpers
# ---------------------------------------------------------------------------------------------------


def _check_fitted_features(estimator: Any, feature_names: Sequence[str]) -> None:
    n_in = getattr(estimator, "n_features_in_", None)
    if n_in != len(feature_names):
        raise ExportError("estimator was fitted on a different number of features than the schema")
    names_in = getattr(estimator, "feature_names_in_", None)
    if names_in is not None and tuple(str(n) for n in names_in) != tuple(feature_names):
        raise ExportError("estimator was fitted with feature names that differ from the schema")


def _convert_tree(sk_tree: Any, values: FloatArray, feature_map: npt.NDArray[np.intp] | None = None) -> Tree:
    """sklearn ``Tree`` -> :class:`Tree` (leaf markers normalised, features optionally remapped)."""
    left = np.asarray(sk_tree.children_left, dtype=np.int64)
    right = np.asarray(sk_tree.children_right, dtype=np.int64)
    feature = np.asarray(sk_tree.feature, dtype=np.int64)
    threshold = np.asarray(sk_tree.threshold, dtype=np.float64)
    leaf = left == _TREE_LEAF
    if not np.array_equal(leaf, right == _TREE_LEAF):
        raise ExportError("tree has a node with exactly one child")
    internal = ~leaf
    if np.any(feature[internal] < 0):
        raise ExportError("internal tree node without a split feature")
    if feature_map is not None:
        feature = feature.copy()
        feature[internal] = np.asarray(feature_map, dtype=np.int64)[feature[internal]]
    if not np.all(np.isfinite(threshold[internal])):
        raise ExportError("non-finite split threshold (trees trained with missing values are not supported)")
    return Tree(
        feature=np.where(leaf, -1, feature),
        threshold=np.where(leaf, 0.0, threshold),
        left=np.where(leaf, -1, left),
        right=np.where(leaf, -1, right),
        value=np.asarray(values, dtype=np.float64),
    )


def _subtree_weighted_means(sk_tree: Any, leaf_values: FloatArray) -> FloatArray:
    """Internal value = sum(w_l * v_l) / sum(w_l) over the subtree's leaves (w = weighted_n_node_samples)."""
    left = np.asarray(sk_tree.children_left)
    right = np.asarray(sk_tree.children_right)
    weight = np.asarray(sk_tree.weighted_n_node_samples, dtype=np.float64)
    n = left.shape[0]
    total_w = np.zeros(n)
    total_s = np.zeros(n)
    values = np.array(leaf_values, dtype=np.float64, copy=True)
    for node in range(n - 1, -1, -1):  # children have larger ids, so they are finished first
        if left[node] == _TREE_LEAF:
            if not weight[node] > 0.0:
                raise ExportError("tree leaf without positive sample weight")
            total_w[node] = weight[node]
            total_s[node] = weight[node] * values[node]
        else:
            total_w[node] = total_w[left[node]] + total_w[right[node]]
            total_s[node] = total_s[left[node]] + total_s[right[node]]
            values[node] = total_s[node] / total_w[node]
    return values


def _finish(model: TreeModel) -> TreeModel:
    try:
        model.validate()
    except ModelFormatError as exc:
        raise ExportError(f"exported model violates PCTREE/1: {exc}") from exc
    return model


# ---------------------------------------------------------------------------------------------------
# Exporters
# ---------------------------------------------------------------------------------------------------


def export_random_forest(rf: Any, *, feature_names: Sequence[str] = FEATURE_NAMES, positive_class: Any = 1) -> TreeModel:
    """``RandomForestClassifier`` (binary) -> ``kind rf``; node value = weighted fraction of ``positive_class``."""
    from sklearn.ensemble import RandomForestClassifier

    if not isinstance(rf, RandomForestClassifier):
        raise ExportError("expected a fitted RandomForestClassifier")
    if not hasattr(rf, "estimators_"):
        raise ExportError("RandomForestClassifier is not fitted")
    _check_fitted_features(rf, feature_names)
    classes = list(rf.classes_)
    if rf.n_outputs_ != 1 or len(classes) != 2 or positive_class not in classes:
        raise ExportError("only single-output binary forests containing the positive class are supported")
    positive = classes.index(positive_class)
    trees = []
    for estimator in rf.estimators_:
        sk_tree = estimator.tree_
        value = np.asarray(sk_tree.value, dtype=np.float64)
        if value.shape != (sk_tree.node_count, 1, 2):
            raise ExportError("unexpected tree_.value shape")
        if not np.allclose(value[:, 0, :].sum(axis=1), 1.0, rtol=0.0, atol=1e-9):
            raise ExportError("tree_.value does not hold class fractions (unsupported scikit-learn version)")
        trees.append(_convert_tree(sk_tree, value[:, 0, positive]))
    return _finish(TreeModel(kind="rf", feature_names=tuple(feature_names), trees=tuple(trees)))


def export_gradient_boosting(gb: Any, *, feature_names: Sequence[str] = FEATURE_NAMES, positive_class: Any = 1) -> TreeModel:
    """``GradientBoostingClassifier`` (binary log-loss) -> ``kind gb`` (values pre-multiplied by the learning rate)."""
    from sklearn.dummy import DummyClassifier
    from sklearn.ensemble import GradientBoostingClassifier

    if not isinstance(gb, GradientBoostingClassifier):
        raise ExportError("expected a fitted GradientBoostingClassifier")
    if not hasattr(gb, "estimators_"):
        raise ExportError("GradientBoostingClassifier is not fitted")
    _check_fitted_features(gb, feature_names)
    if gb.loss != "log_loss" or gb.n_classes_ != 2 or gb.estimators_.shape[1] != 1:
        raise ExportError("only binary log-loss gradient boosting is supported")
    if gb.classes_[1] != positive_class:
        raise ExportError("the positive class must be classes_[1] (the class whose log-odds are boosted)")
    init = gb.init_
    if isinstance(init, str) and init == "zero":
        base_score = 0.0
    elif isinstance(init, DummyClassifier) and init.strategy == "prior":
        probe = np.zeros((2, len(feature_names)), dtype=np.float32)
        probe[1] = 1.0
        try:
            raw_init = np.asarray(gb._raw_predict_init(probe), dtype=np.float64)
        except AttributeError as exc:
            raise ExportError("unsupported scikit-learn version (no _raw_predict_init)") from exc
        if raw_init.shape != (2, 1) or raw_init[0, 0] != raw_init[1, 0] or not math.isfinite(raw_init[0, 0]):
            raise ExportError("initial raw prediction is not a finite constant")
        base_score = float(raw_init[0, 0])
    else:
        raise ExportError("only init=None (class prior) or init='zero' can be exported")
    learning_rate = float(gb.learning_rate)
    if not (math.isfinite(learning_rate) and learning_rate > 0.0):
        # PCTREE has no learning-rate field: it is folded into every stored value, which the output bound then covers.
        raise ExportError("learning_rate must be finite and positive")
    trees = []
    for stage in gb.estimators_[:, 0]:
        sk_tree = stage.tree_
        value = np.asarray(sk_tree.value, dtype=np.float64)
        if value.shape != (sk_tree.node_count, 1, 1):
            raise ExportError("unexpected regression tree_.value shape")
        leaf_values = learning_rate * value[:, 0, 0]  # bit-identical to predict_stages' scale * value
        trees.append(_convert_tree(sk_tree, _subtree_weighted_means(sk_tree, leaf_values)))
    return _finish(TreeModel(kind="gb", feature_names=tuple(feature_names), trees=tuple(trees), base_score=base_score))


def export_isolation_forest(iforest: Any, *, feature_names: Sequence[str] = FEATURE_NAMES) -> TreeModel:
    """``IsolationForest`` -> ``kind iforest``; node value = depth + c(n_node_samples), global feature ids."""
    from sklearn.ensemble import IsolationForest
    from sklearn.ensemble._iforest import _average_path_length

    if not isinstance(iforest, IsolationForest):
        raise ExportError("expected a fitted IsolationForest")
    if not hasattr(iforest, "estimators_"):
        raise ExportError("IsolationForest is not fitted")
    _check_fitted_features(iforest, feature_names)
    psi = int(getattr(iforest, "_max_samples", iforest.max_samples_))
    if psi != int(iforest.max_samples_) or psi < 2:
        raise ExportError("IsolationForest max_samples must be >= 2 and consistent")
    n_features = len(feature_names)
    subsample = int(getattr(iforest, "_max_features", n_features)) != n_features
    path_lengths = getattr(iforest, "_decision_path_lengths", None)
    corrections = getattr(iforest, "_average_path_length_per_tree", None)
    trees = []
    for index, (estimator, features) in enumerate(zip(iforest.estimators_, iforest.estimators_features_, strict=True)):
        sk_tree = estimator.tree_
        depth = np.asarray(path_lengths[index] if path_lengths is not None else sk_tree.compute_node_depths(), np.float64)
        correction = np.asarray(
            corrections[index] if corrections is not None else _average_path_length(sk_tree.n_node_samples), np.float64
        )
        values = (depth + correction) - 1.0  # sklearn's exact per-tree increment (root depth 1 -> 0)
        mapping = np.asarray(features, dtype=np.intp) if subsample else None
        trees.append(_convert_tree(sk_tree, values, mapping))
    return _finish(TreeModel(kind="iforest", feature_names=tuple(feature_names), trees=tuple(trees), max_samples=psi))


def export_classifier(estimator: Any, *, feature_names: Sequence[str] = FEATURE_NAMES) -> TreeModel:
    """Dispatch to :func:`export_random_forest` or :func:`export_gradient_boosting`."""
    from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier

    if isinstance(estimator, RandomForestClassifier):
        return export_random_forest(estimator, feature_names=feature_names)
    if isinstance(estimator, GradientBoostingClassifier):
        return export_gradient_boosting(estimator, feature_names=feature_names)
    raise ExportError("the classifier must be a RandomForestClassifier or GradientBoostingClassifier")


def calibration_from_isotonic(iso: Any) -> tuple[tuple[float, ...], tuple[float, ...]]:
    """Breakpoints of a fitted ``IsotonicRegression`` (must be increasing, ``out_of_bounds='clip'``).

    The x axis is the *uncalibrated probability* of the classifier (rf: mean leaf fraction, gb: expit of
    the raw score), i.e. fit with ``iso.fit(clf.predict_proba(X_cal)[:, 1], y_cal)``.
    """
    from sklearn.isotonic import IsotonicRegression

    if not isinstance(iso, IsotonicRegression) or not hasattr(iso, "X_thresholds_"):
        raise ExportError("expected a fitted IsotonicRegression")
    if iso.out_of_bounds != "clip":
        raise ExportError("IsotonicRegression must use out_of_bounds='clip' (PCTREE clamps like numpy.interp)")
    if not bool(iso.increasing_):
        raise ExportError("a decreasing calibration map would invert the fraud ranking")
    xs = tuple(float(v) for v in np.asarray(iso.X_thresholds_, dtype=np.float64))
    ys = tuple(float(v) for v in np.asarray(iso.y_thresholds_, dtype=np.float64))
    return xs, ys


def with_calibration(model: TreeModel, calibration: tuple[Sequence[float], Sequence[float]] | None) -> TreeModel:
    """A copy of ``model`` carrying isotonic breakpoints (validated: see the PCTREE/1 calibration rules)."""
    if calibration is None:
        return model
    xs, ys = calibration
    return _finish(
        TreeModel(
            kind=model.kind,
            feature_names=model.feature_names,
            trees=model.trees,
            base_score=model.base_score,
            max_samples=model.max_samples,
            calibration=(tuple(float(x) for x in xs), tuple(float(y) for y in ys)),
        )
    )


def _sklearn_reference(estimator: Any, x: FloatArray) -> tuple[FloatArray, FloatArray | None]:
    """``(final, raw)`` as scikit-learn computes them (raw only where it is observable)."""
    from sklearn.ensemble import GradientBoostingClassifier, IsolationForest, RandomForestClassifier

    if isinstance(estimator, IsolationForest):
        return -estimator.score_samples(x), None
    if isinstance(estimator, GradientBoostingClassifier):
        return estimator.predict_proba(x)[:, 1], estimator.decision_function(x)
    if isinstance(estimator, RandomForestClassifier):
        positive = list(estimator.classes_).index(1)
        proba = estimator.predict_proba(x)[:, positive]
        return proba, proba
    raise ExportError("unsupported estimator for parity verification")


def verify_export_parity(estimator: Any, model: TreeModel, x: FloatArray | None = None) -> float:
    """Max |scikit-learn - PCTREE| over ``x`` (default: :func:`adversarial_probes`); raises above 1e-12.

    ``model`` must be uncalibrated (scikit-learn has no notion of our calibration step). Pass the
    evaluation corpus as ``x`` to extend the check to real data.
    """
    if model.calibration is not None:
        raise ExportError("verify parity before attaching calibration")
    probes = adversarial_probes(model, max_nodes=512, n_random=64, seed=7) if x is None else np.asarray(x, np.float64)
    scorer = PyScorer(model)
    reference, reference_raw = _sklearn_reference(estimator, probes)
    # NaN-aware: a NaN on either side is an infinite gap (a plain max(gap, nan) would keep the finite gap).
    gap = max_abs_difference(scorer.predict_batch(probes), reference)
    if reference_raw is not None:
        gap = max(gap, max_abs_difference(scorer.raw_batch(probes), reference_raw))
    if not gap <= PARITY_TOLERANCE:
        raise ExportError(f"exported model disagrees with scikit-learn (max |delta| = {gap:.3g})")
    return gap


# ---------------------------------------------------------------------------------------------------
# Bundle writer
# ---------------------------------------------------------------------------------------------------


def _model_bytes(model: TreeModel) -> bytes:
    text = write_pctree(model)
    data = text.encode("ascii")
    if len(data) > MAX_FILE_BYTES:
        raise ExportError("serialised model exceeds 64 MiB")
    if not parse_pctree(data, expected_features=FEATURE_NAMES).same_as(model):  # writer/parser round trip
        raise ExportError("PCTREE/1 round trip changed the model")
    return data


def _write_new(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _set_current(models_root: Path, model_id: str) -> None:
    """Atomically point ``CURRENT`` at ``model_id`` (write a temporary file, fsync, rename over)."""
    temporary = models_root / f".{CURRENT_FILE}.{secrets.token_hex(8)}.tmp"
    _write_new(temporary, model_id.encode("ascii") + b"\n", 0o640)
    os.replace(temporary, models_root / CURRENT_FILE)
    _fsync_dir(models_root)


def write_bundle(
    models_root: Path,
    *,
    classifier: TreeModel,
    anomaly: TreeModel | None,
    anomaly_threshold: float | None,
    hold_threshold: int,
    metrics: Mapping[str, str],
    training: Mapping[str, str],
    signing_key: Ed25519PrivateKey,
    model_id: str | None = None,
    created_at: datetime | None = None,
    make_current: bool = True,
) -> Path:
    """Write a signed bundle from already-exported models (see :func:`export_bundle`) and return its path.

    The bundle is assembled in a private temporary directory and published with an atomic rename over a
    freshly reserved (``mkdir``-exclusive) name, so a reader can never observe a partial bundle and an
    existing bundle is never overwritten. ``CURRENT`` is switched afterwards, also atomically.
    """
    if classifier.kind not in ("rf", "gb") or classifier.feature_names != FEATURE_NAMES:
        raise ExportError("the classifier must be an rf/gb model over the serving feature schema")
    if anomaly is not None and (anomaly.kind != "iforest" or anomaly.feature_names != FEATURE_NAMES):
        raise ExportError("the anomaly model must be an iforest model over the serving feature schema")
    if anomaly is None and anomaly_threshold is not None:
        raise ExportError("an anomaly threshold requires an anomaly model")
    if type(hold_threshold) is not int or not 0 <= hold_threshold <= 100:
        raise ExportError("hold_threshold must be an integer in 0..100")
    threshold_text: str | None = None
    if anomaly_threshold is not None:
        threshold_text = repr(float(anomaly_threshold))
        try:
            parse_anomaly_threshold(threshold_text)
        except IntegrityFailure as exc:
            raise ExportError("anomaly_threshold must be a finite number in (0, 1]") from exc
    if not isinstance(signing_key, Ed25519PrivateKey):
        raise ExportError("signing_key must be an Ed25519 private key")
    try:
        metrics_dict = validate_metadata(metrics, what="metrics")
        training_dict = validate_metadata(dict(training), what="training")
    except IntegrityFailure as exc:
        raise ExportError(str(exc.detail)) from exc
    import sklearn

    training_dict.setdefault("sklearn", sklearn.__version__)
    training_dict.setdefault("exporter", EXPORTER_ID)
    created = created_at if created_at is not None else datetime.now(UTC)
    if created.tzinfo is None:
        raise ExportError("created_at must be timezone-aware")
    created_text = created.astimezone(UTC).isoformat(timespec="seconds")
    if model_id is None:
        model_id = f"{classifier.kind}-{created.astimezone(UTC):%Y%m%d}-{secrets.token_hex(3)}"
    if not isinstance(model_id, str) or not MODEL_ID_RE.fullmatch(model_id):
        raise ExportError("model_id must match ^[a-z0-9][a-z0-9-]{2,63}$")

    files: dict[str, bytes] = {CLASSIFIER_FILE: _model_bytes(classifier)}
    if anomaly is not None:
        files[ANOMALY_FILE] = _model_bytes(anomaly)
    manifest = {
        "format": FORMAT_ID,
        "model_id": model_id,
        "created_at": created_text,
        "feature_schema_hash": FEATURE_SCHEMA_HASH,
        "feature_names": list(FEATURE_NAMES),
        "classifier": {"file": CLASSIFIER_FILE, "sha256": hashlib.sha256(files[CLASSIFIER_FILE]).hexdigest(),
                       "kind": classifier.kind},
        "anomaly": None if anomaly is None else {
            "file": ANOMALY_FILE, "sha256": hashlib.sha256(files[ANOMALY_FILE]).hexdigest(), "threshold": threshold_text
        },
        "hold_threshold": hold_threshold,
        "metrics": metrics_dict,
        "training": training_dict,
    }
    manifest_bytes = canonical_json(manifest)
    parse_manifest(manifest_bytes, expected_model_id=model_id)  # never sign what serving would refuse
    files[MANIFEST_FILE] = manifest_bytes
    files[SIGNATURE_FILE] = base64.b64encode(sign(signing_key, MANIFEST_DOMAIN, manifest_bytes)) + b"\n"

    models_root = Path(models_root)
    models_root.mkdir(mode=0o750, parents=True, exist_ok=True)
    final = models_root / model_id
    os.mkdir(final, 0o750)  # exclusive reservation: fails if the bundle already exists
    staging = models_root / f".{model_id}.{secrets.token_hex(8)}.staging"  # unpredictable, created exclusively
    try:
        os.mkdir(staging, 0o750)
        for name, data in files.items():
            _write_new(staging / name, data, 0o640)
        _fsync_dir(staging)
        os.replace(staging, final)  # atomically replaces the empty reserved directory
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        with contextlib.suppress(OSError):
            final.rmdir()  # only succeeds while the reservation is still empty
        raise
    _fsync_dir(models_root)
    if make_current:
        _set_current(models_root, model_id)
    return final


def export_bundle(
    models_root: Path,
    *,
    classifier: Any,
    calibration: tuple[Sequence[float], Sequence[float]] | None,
    anomaly: Any,
    anomaly_threshold: float | None,
    hold_threshold: int,
    metrics: Mapping[str, str],
    training: Mapping[str, str],
    signing_key: Ed25519PrivateKey,
    model_id: str | None = None,
    created_at: datetime | None = None,
    make_current: bool = True,
) -> Path:
    """Export fitted scikit-learn estimators as a signed PCTREE/1 bundle under ``models_root``.

    ``classifier``: fitted binary ``RandomForestClassifier`` or ``GradientBoostingClassifier`` over
    :data:`paycheck.contracts.FEATURE_NAMES`; ``calibration``: isotonic breakpoints on the classifier's
    uncalibrated probability (e.g. :func:`calibration_from_isotonic`) or ``None``; ``anomaly``: fitted
    ``IsolationForest`` or ``None``; ``anomaly_threshold``: flag threshold on the anomaly score in (0, 1];
    ``hold_threshold``: 0..100 ML score at or above which invoices are held; ``metrics``/``training``:
    ``str -> str`` provenance recorded in the signed manifest. Each exported model is checked against the
    estimator on adversarial probes (|delta| <= 1e-12) before anything is written.
    """
    classifier_model = export_classifier(classifier)
    verify_export_parity(classifier, classifier_model)
    classifier_model = with_calibration(classifier_model, calibration)
    anomaly_model = None
    if anomaly is not None:
        anomaly_model = export_isolation_forest(anomaly)
        verify_export_parity(anomaly, anomaly_model)
    return write_bundle(
        models_root,
        classifier=classifier_model,
        anomaly=anomaly_model,
        anomaly_threshold=anomaly_threshold,
        hold_threshold=hold_threshold,
        metrics=metrics,
        training=training,
        signing_key=signing_key,
        model_id=model_id,
        created_at=created_at,
        make_current=make_current,
    )


# ---------------------------------------------------------------------------------------------------
# Signing keys
# ---------------------------------------------------------------------------------------------------


def generate_model_signing_key() -> Ed25519PrivateKey:
    """A fresh Ed25519 model-signing key (keep it offline; serving only needs the public key)."""
    return Ed25519PrivateKey.generate()


def save_signing_key(key: Ed25519PrivateKey, path: Path, *, passphrase: bytes | None = None) -> None:
    """Write ``key`` as PKCS#8 PEM to a *new* file with mode 0600 (optionally passphrase-encrypted)."""
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
    )
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    _write_new(Path(path), pem, 0o600)


def load_signing_key(path: Path, *, passphrase: bytes | None = None) -> Ed25519PrivateKey:
    """Load a key written by :func:`save_signing_key`; refuses files readable by group or others."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ConfigurationError(detail="model signing key file could not be opened safely") from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ConfigurationError(detail="model signing key is not a regular file")
        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ConfigurationError(detail="model signing key file must not be accessible by group or others")
        data = handle.read(MAX_KEY_FILE_BYTES + 1)
    if len(data) > MAX_KEY_FILE_BYTES:
        raise ConfigurationError(detail="model signing key file is too large")
    try:
        key = serialization.load_pem_private_key(data, password=passphrase)
    except (ValueError, TypeError) as exc:
        raise ConfigurationError(detail="model signing key could not be decoded") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigurationError(detail="model signing key is not an Ed25519 key")
    return key


def public_key_b64(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    """Base64 of the raw 32-byte public key: the value of ``PAYCHECK_MODEL_PUBLIC_KEY``."""
    if isinstance(key, Ed25519PrivateKey):
        raw = public_key_bytes(key)
    else:
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def main(argv: Sequence[str] | None = None) -> int:
    """``python -m paycheck.ml.export keygen --out KEY`` | ``pubkey --key KEY`` (never prints private material)."""
    parser = argparse.ArgumentParser(prog="python -m paycheck.ml.export", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen", help="create a new model signing key (PKCS#8 PEM, mode 0600)")
    keygen.add_argument("--out", type=Path, required=True)
    pub = sub.add_parser("pubkey", help="print the base64 public key of an existing signing key")
    pub.add_argument("--key", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "keygen":
        key = generate_model_signing_key()
        save_signing_key(key, args.out)
    else:
        key = load_signing_key(args.key)
    encoded = public_key_b64(key)
    print(f"PAYCHECK_MODEL_PUBLIC_KEY={encoded}")
    print(f"fingerprint {key_fingerprint(base64.b64decode(encoded))}", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
