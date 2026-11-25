"""Signed model bundles: verify-then-parse loading and the :class:`~paycheck.interfaces.LoadedModel` implementation.

Load order (each step fails closed with :class:`~paycheck.errors.IntegrityFailure`)
-----------------------------------------------------------------------------------
1. ``manifest.json`` and ``manifest.sig`` are read with bounded, non-following, non-blocking opens.
2. The Ed25519 signature over ``b"PAYCHECK-MODEL-MANIFEST-V1\\x00" + manifest bytes`` is verified
   *before a single byte is parsed* - JSON included - so the JSON parser only ever sees signed input.
   If an allow-list of manifest digests is configured (``Settings.model_allowed_sha256`` /
   ``PAYCHECK_MODEL_ALLOWED_SHA256``), the manifest's SHA-256 must be on it: rollback protection against an
   attacker who rewrites ``CURRENT`` to select an older, weaker - but validly signed - bundle.
3. The manifest is parsed strictly: no duplicate keys, no floats/NaN, byte-for-byte canonical encoding,
   exact key sets, ``model_id`` equal to the directory name, ``feature_schema_hash`` and the feature-name
   list equal to :data:`paycheck.contracts.FEATURE_SCHEMA_HASH` / ``FEATURE_NAMES``.
4. Each model file is read once into memory and its SHA-256 compared with the signed manifest; the very
   bytes that were hashed are the bytes parsed (no time-of-check/time-of-use window), by the Python
   parser and, if enabled, by the C++ parser.
5. If the native scorer is preferred and available, it is cross-checked against the Python scorer on
   deterministic adversarial probes; any difference above 1e-12 (none is expected: the two agree bit for
   bit), any non-finite value and any output error of the native scorer disables it for this bundle and is
   logged. The comparison is NaN-aware (:func:`paycheck.ml.pyscorer.max_abs_difference`): Python's builtin
   ``max(0.0, nan)`` is ``0.0``, so a plain ``max`` would report a NaN as perfect agreement.

At score time both scorers refuse non-finite results with :class:`~paycheck.ml.pyscorer.ModelOutputError` (an
``IntegrityFailure``: the invoice becomes ``ANALYSIS_FAILED``), and :meth:`BundleModel.predict` checks the
assembled :class:`~paycheck.interfaces.ModelOutput` once more, whichever scorer produced it. The PCTREE/1 output
bound makes all of this unreachable for a model that loaded; it is defence in depth against a silent 0 or 1.

``CURRENT`` is deliberately unsigned (it only *selects* among signed bundles); its content must match
``^[a-z0-9][a-z0-9-]{2,63}$`` so it can never name a path outside the model directory, and the selected
bundle's signed manifest must carry the same id. Nothing in this module unpickles anything (CWE-502).

Configuration read by :func:`load_current_model`: ``model_dir`` (``PAYCHECK_MODEL_DIR``),
``model_public_key`` (``PAYCHECK_MODEL_PUBLIC_KEY``, base64 raw Ed25519), ``model_allowed_sha256``
(``PAYCHECK_MODEL_ALLOWED_SHA256``, comma-separated hex digests; empty = no allow-list) and
``prefer_native_scorer`` (``PAYCHECK_PREFER_NATIVE_SCORER``). The native library itself is located by
:mod:`paycheck.ml.native`: ``PAYCHECK_NATIVE_LIB`` (absolute path to ``libpaycheck_scorer.so``) or, when
unset, ``native/build/libpaycheck_scorer.so`` in the source tree; if it is absent or refused, the Python
scorer is used.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import math
import os
import re
import stat
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol

import numpy as np
import numpy.typing as npt

from paycheck.canonical import CanonicalEncodingError, canonical_json
from paycheck.contracts import FEATURE_NAMES, FEATURE_SCHEMA_HASH, FeatureVector
from paycheck.crypto.signing import verify
from paycheck.errors import ConfigurationError, IntegrityFailure
from paycheck.interfaces import ModelOutput
from paycheck.ml import native as native_scorer
from paycheck.ml.model_format import MAX_FILE_BYTES, ModelFormatError, TreeModel, parse_pctree
from paycheck.ml.pyscorer import ModelOutputError, PyScorer, adversarial_probes, max_abs_difference

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.config import Settings

__all__ = [
    "ANOMALY_FILE",
    "CLASSIFIER_FILE",
    "CURRENT_FILE",
    "FORMAT_ID",
    "MANIFEST_DOMAIN",
    "MANIFEST_FILE",
    "MODEL_ID_RE",
    "SIGNATURE_FILE",
    "BundleModel",
    "Manifest",
    "ManifestEntry",
    "load_current_model",
    "load_model_bundle",
    "normalise_allowed_sha256",
    "parse_manifest",
    "read_bounded",
    "read_current_model_id",
    "read_optional",
]

log = logging.getLogger(__name__)

FORMAT_ID: Final = "PCTREE/1"
MANIFEST_DOMAIN: Final = b"PAYCHECK-MODEL-MANIFEST-V1"
CLASSIFIER_FILE: Final = "classifier.pctree"
ANOMALY_FILE: Final = "anomaly.pctree"
MANIFEST_FILE: Final = "manifest.json"
SIGNATURE_FILE: Final = "manifest.sig"
CURRENT_FILE: Final = "CURRENT"
MODEL_ID_RE: Final = re.compile(r"[a-z0-9][a-z0-9-]{2,63}")
MAX_MANIFEST_BYTES: Final = 1024 * 1024
MAX_SIGNATURE_BYTES: Final = 1024
MAX_CURRENT_BYTES: Final = 128
MAX_METADATA_ENTRIES: Final = 64
MAX_METADATA_VALUE: Final = 512
PARITY_TOLERANCE: Final = 1e-12
METADATA_KEY_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}")
_SHA256_RE: Final = re.compile(r"[0-9a-f]{64}")
_DECIMAL_RE: Final = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_MANIFEST_KEYS: Final = frozenset(
    {"format", "model_id", "created_at", "feature_schema_hash", "feature_names", "classifier", "anomaly",
     "hold_threshold", "metrics", "training"}
)
_CLASSIFIER_KEYS: Final = frozenset({"file", "sha256", "kind"})
_ANOMALY_KEYS: Final = frozenset({"file", "sha256", "threshold"})

FloatArray = npt.NDArray[np.float64]


# ---------------------------------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    file: str
    sha256: str


@dataclass(frozen=True, slots=True)
class Manifest:
    """The validated content of a signed ``manifest.json``."""

    model_id: str
    created_at: datetime
    classifier: ManifestEntry
    classifier_kind: Literal["rf", "gb"]
    anomaly: ManifestEntry | None
    anomaly_threshold: float | None
    hold_threshold: int
    metrics: Mapping[str, str]
    training: Mapping[str, str]


def _reject(detail: str) -> IntegrityFailure:
    return IntegrityFailure(detail=detail)


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _reject("manifest contains a duplicate key")
        result[key] = value
    return result


def _no_floats(_token: str) -> Any:
    raise _reject("manifest contains a float or non-finite number")


def validate_metadata(value: object, *, what: str) -> dict[str, str]:
    """``metrics`` / ``training``: at most 64 printable ``str -> str`` entries with bounded lengths."""
    if not isinstance(value, Mapping) or len(value) > MAX_METADATA_ENTRIES:
        raise _reject(f"manifest {what} must be an object with at most {MAX_METADATA_ENTRIES} entries")
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not METADATA_KEY_RE.fullmatch(key):
            raise _reject(f"manifest {what} key is invalid")
        if not isinstance(item, str) or len(item) > MAX_METADATA_VALUE or not item.isprintable():
            raise _reject(f"manifest {what} values must be printable strings of at most {MAX_METADATA_VALUE} chars")
        result[key] = item
    return result


def _entry(value: object, *, keys: frozenset[str], file: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise _reject(f"manifest entry for {file} has an unexpected shape")
    if value["file"] != file:
        raise _reject(f"manifest names an unexpected file instead of {file}")
    if not isinstance(value["sha256"], str) or not _SHA256_RE.fullmatch(value["sha256"]):
        raise _reject(f"manifest sha256 for {file} is not 64 lowercase hex digits")
    return value


def parse_anomaly_threshold(text: object) -> float | None:
    """A decimal string in (0, 1] (canonical JSON carries no floats), or ``None``."""
    if text is None:
        return None
    if not isinstance(text, str) or len(text) > 32 or not _DECIMAL_RE.fullmatch(text):
        raise _reject("manifest anomaly threshold is not a decimal string")
    threshold = float(text)
    if not (math.isfinite(threshold) and 0.0 < threshold <= 1.0):
        raise _reject("manifest anomaly threshold must lie in (0, 1]")
    return threshold


def parse_manifest(data: bytes, *, expected_model_id: str | None = None) -> Manifest:
    """Strictly parse and validate *already signature-verified* manifest bytes."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise _reject("manifest exceeds the size limit")
    try:
        text = data.decode("utf-8")
        obj = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_float=_no_floats, parse_constant=_no_floats)
    except (ValueError, RecursionError) as exc:  # JSONDecodeError, UnicodeDecodeError, int digit limits
        raise _reject("manifest is not valid UTF-8 JSON") from exc
    try:
        canonical = canonical_json(obj)
    except CanonicalEncodingError as exc:
        raise _reject("manifest is outside the canonical JSON domain") from exc
    if canonical != data:
        raise _reject("manifest is not canonically encoded")
    if not isinstance(obj, dict) or set(obj) != _MANIFEST_KEYS:
        raise _reject("manifest has an unexpected set of keys")
    if obj["format"] != FORMAT_ID:
        raise _reject("manifest format is not PCTREE/1")
    model_id = obj["model_id"]
    if not isinstance(model_id, str) or not MODEL_ID_RE.fullmatch(model_id):
        raise _reject("manifest model_id is invalid")
    if expected_model_id is not None and model_id != expected_model_id:
        raise _reject("manifest model_id does not match the bundle directory")
    created_text = obj["created_at"]
    try:
        created_at = datetime.fromisoformat(created_text) if isinstance(created_text, str) and len(created_text) <= 64 else None
    except ValueError:
        created_at = None
    if created_at is None or created_at.tzinfo is None:
        raise _reject("manifest created_at is not a timezone-aware ISO-8601 timestamp")
    if obj["feature_schema_hash"] != FEATURE_SCHEMA_HASH:
        raise _reject("manifest feature_schema_hash does not match the serving feature schema")
    if obj["feature_names"] != list(FEATURE_NAMES):
        raise _reject("manifest feature_names do not match the serving feature schema")
    classifier = _entry(obj["classifier"], keys=_CLASSIFIER_KEYS, file=CLASSIFIER_FILE)
    if classifier["kind"] not in ("rf", "gb"):
        raise _reject("manifest classifier kind must be rf or gb")
    anomaly_obj = obj["anomaly"]
    anomaly: ManifestEntry | None = None
    anomaly_threshold: float | None = None
    if anomaly_obj is not None:
        entry = _entry(anomaly_obj, keys=_ANOMALY_KEYS, file=ANOMALY_FILE)
        anomaly = ManifestEntry(file=entry["file"], sha256=entry["sha256"])
        anomaly_threshold = parse_anomaly_threshold(entry["threshold"])
    hold = obj["hold_threshold"]
    if type(hold) is not int or not 0 <= hold <= 100:
        raise _reject("manifest hold_threshold must be an integer in 0..100")
    return Manifest(
        model_id=model_id,
        created_at=created_at,
        classifier=ManifestEntry(file=classifier["file"], sha256=classifier["sha256"]),
        classifier_kind=classifier["kind"],
        anomaly=anomaly,
        anomaly_threshold=anomaly_threshold,
        hold_threshold=hold,
        metrics=MappingProxyType(validate_metadata(obj["metrics"], what="metrics")),
        training=MappingProxyType(validate_metadata(obj["training"], what="training")),
    )


# ---------------------------------------------------------------------------------------------------
# File access
# ---------------------------------------------------------------------------------------------------

_OPEN_FLAGS: Final = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)


def _read(path: Path, limit: int, *, missing_ok: bool) -> bytes | None:
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise _reject(f"bundle file {path.name} is missing") from None
    except OSError as exc:  # ELOOP for a symlink, EACCES, ...
        raise _reject(f"bundle file {path.name} could not be opened safely") from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise _reject(f"bundle file {path.name} is not a regular file")
        if info.st_size > limit:
            raise _reject(f"bundle file {path.name} exceeds its size limit")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise _reject(f"bundle file {path.name} exceeds its size limit")
    return data


def read_bounded(path: Path, limit: int) -> bytes:
    """Read a regular file of at most ``limit`` bytes without following a final symlink or blocking on a FIFO."""
    data = _read(path, limit, missing_ok=False)
    if data is None:  # pragma: no cover - _read raises instead when missing_ok is False
        raise _reject(f"bundle file {path.name} is missing")
    return data


def read_optional(path: Path, limit: int) -> bytes | None:
    """As :func:`read_bounded`, but ``None`` when the file does not exist."""
    return _read(path, limit, missing_ok=True)


def _require_directory(path: Path) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise _reject("model bundle directory does not exist") from None
    if not stat.S_ISDIR(info.st_mode):
        raise _reject("model bundle path is not a directory (symlinks are refused)")


def _decode_signature(raw: bytes) -> bytes:
    text = raw[:-1] if raw.endswith(b"\n") else raw
    try:
        signature = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise _reject("manifest.sig is not strict base64") from exc
    if len(signature) != 64:
        raise _reject("manifest.sig does not hold a 64-byte Ed25519 signature")
    return signature


def _read_pinned(bundle_dir: Path, entry: ManifestEntry) -> bytes:
    data = read_bounded(bundle_dir / entry.file, MAX_FILE_BYTES)
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), entry.sha256):
        raise _reject(f"{entry.file} SHA-256 does not match the signed manifest")
    return data


def _parse_model(data: bytes, *, file: str, kinds: frozenset[str]) -> TreeModel:
    try:
        model = parse_pctree(data, expected_features=FEATURE_NAMES)
    except ModelFormatError as exc:
        raise _reject(f"{file} failed PCTREE/1 validation: {exc}") from exc
    if model.kind not in kinds:
        raise _reject(f"{file} kind does not match the signed manifest")
    return model


# ---------------------------------------------------------------------------------------------------
# Loaded model
# ---------------------------------------------------------------------------------------------------


class Scorer(Protocol):
    n_features: int

    def predict(self, x: Sequence[float] | FloatArray) -> tuple[float, float]: ...

    def contributions(self, x: Sequence[float] | FloatArray) -> tuple[FloatArray, float]: ...

    def predict_batch(self, x: Sequence[Sequence[float]] | FloatArray) -> FloatArray: ...


@dataclass(frozen=True, slots=True, eq=False)
class BundleModel:
    """A verified bundle ready for scoring (implements :class:`paycheck.interfaces.LoadedModel`)."""

    model_id: str
    sha256: str  # SHA-256 (hex) of the signed manifest bytes
    hold_threshold: int
    anomaly_threshold: float | None
    scorer_kind: Literal["native", "python"]
    manifest: Manifest = field(repr=False)
    classifier: Scorer = field(repr=False)
    anomaly: Scorer | None = field(repr=False)
    classifier_model: TreeModel = field(repr=False)
    anomaly_model: TreeModel | None = field(repr=False)

    def predict(self, features: FeatureVector) -> ModelOutput:
        """Calibrated P(fraud), anomaly score and per-feature Saabas contributions for one invoice.

        Raises :class:`~paycheck.ml.pyscorer.ModelOutputError` (an ``IntegrityFailure``) rather than return a
        non-finite raw output, bias or contribution, or a probability or anomaly score outside [0, 1]. Both
        scorers already refuse such values; this re-check is scorer-agnostic, so it also covers a native
        library build that predates its own output checks.
        """
        if not isinstance(features, FeatureVector):
            raise TypeError("features must be a FeatureVector")
        if features.schema_hash != FEATURE_SCHEMA_HASH:
            raise IntegrityFailure(detail="feature vector schema hash does not match the model")
        x = np.asarray(features.values, dtype=np.float64)
        raw, probability = self.classifier.predict(x)
        contributions, bias = self.classifier.contributions(x)
        anomaly = self.anomaly.predict(x) if self.anomaly is not None else None
        anomaly_score = anomaly[1] if anomaly is not None else None
        # Chained comparisons are False for NaN, so each test below also rejects NaN.
        if not (math.isfinite(raw) and 0.0 <= probability <= 1.0):
            raise ModelOutputError(detail="scorer produced a non-finite raw output or a probability outside [0, 1]")
        if not (math.isfinite(bias) and bool(np.isfinite(contributions).all())):
            raise ModelOutputError(detail="scorer produced a non-finite Saabas contribution or bias")
        if anomaly is not None and not (math.isfinite(anomaly[0]) and 0.0 <= anomaly[1] <= 1.0):
            raise ModelOutputError(detail="scorer produced a non-finite path length or an anomaly score outside [0, 1]")
        return ModelOutput(
            probability=probability,
            anomaly_score=anomaly_score,
            contributions=MappingProxyType(dict(zip(FEATURE_NAMES, contributions.tolist(), strict=True))),
        )

    def predict_batch(self, x: Sequence[Sequence[float]] | FloatArray) -> tuple[FloatArray, FloatArray | None]:
        """Probabilities (and anomaly scores, if an anomaly model is present) for a feature matrix."""
        probabilities = self.classifier.predict_batch(x)
        anomaly = self.anomaly.predict_batch(x) if self.anomaly is not None else None
        return probabilities, anomaly


def _parity_gap(py: PyScorer, other: Scorer, probes: FloatArray) -> float:
    """Largest difference between the Python scorer and ``other`` over every output on ``probes``.

    NaN-aware: each comparison goes through :func:`max_abs_difference`, so a NaN or an infinity on either side
    (or a shape mismatch) is an infinite gap; a plain ``max(worst, abs(a - b))`` would drop a NaN, because
    ``max(0.0, nan) == 0.0``. A :class:`ModelOutputError` raised by ``other`` is an infinite gap as well, whereas
    one raised by the Python scorer propagates: then the model itself is broken and must not load.
    """
    expected = [(py.predict(row), py.contributions(row)) for row in probes]
    expected_batch = py.predict_batch(probes)
    gaps = [0.0]
    try:
        for row, ((raw_a, final_a), (contrib_a, bias_a)) in zip(probes, expected, strict=True):
            raw_b, final_b = other.predict(row)
            contrib_b, bias_b = other.contributions(row)
            gaps += (max_abs_difference(raw_a, raw_b), max_abs_difference(final_a, final_b),
                     max_abs_difference(bias_a, bias_b), max_abs_difference(contrib_a, contrib_b))
        gaps.append(max_abs_difference(expected_batch, other.predict_batch(probes)))
    except ModelOutputError:
        return math.inf
    return max(gaps)  # every entry is a finite float or +inf, never NaN


def _close_all(models: Sequence[native_scorer.NativeModel]) -> None:
    for model in models:
        model.close()


def _native_scorers(model_id: str, pairs: Sequence[tuple[bytes, TreeModel, PyScorer]]) -> list[Scorer] | None:
    """Native scorers for every model in ``pairs`` that agree with the Python scorer, else ``None``."""
    library = native_scorer.load_library()
    if library is None:
        return None
    loaded: list[native_scorer.NativeModel] = []
    try:
        for data, _model, _py in pairs:
            loaded.append(library.load_model(data, feature_names=FEATURE_NAMES))
        gaps = [
            _parity_gap(py, nat, adversarial_probes(model, max_nodes=48, n_random=16, seed=20261125))
            for (_data, model, py), nat in zip(pairs, loaded, strict=True)
        ]
    except native_scorer.NativeError as exc:
        log.warning("model %s: native scorer refused the bundle (%s); using the Python scorer", model_id, exc)
        _close_all(loaded)
        return None
    except BaseException:  # e.g. ModelOutputError from the *Python* scorer: the bundle must not load at all
        _close_all(loaded)
        raise
    worst = math.inf if any(not math.isfinite(gap) for gap in gaps) else max(gaps)  # NaN-aware, never max(0, nan)
    if not worst <= PARITY_TOLERANCE:
        log.warning("model %s: native/Python parity check failed (max |delta| %.3g); using the Python scorer",
                    model_id, worst)
        _close_all(loaded)
        return None
    return list(loaded)


def normalise_allowed_sha256(entries: Iterable[str]) -> frozenset[str]:
    """Validate an allow-list of manifest digests (64 hex digits each; case and surrounding space ignored).

    A malformed entry is a configuration error rather than something to skip: silently ignoring it could
    hide a typo that leaves the intended bundle unloadable or, worse, an allow-list that is not what the
    operator believes it is.
    """
    normalised = set()
    for entry in entries:
        digest = entry.strip().lower() if isinstance(entry, str) else ""
        if not _SHA256_RE.fullmatch(digest):
            raise ConfigurationError(detail="model_allowed_sha256 entries must be 64 hexadecimal digits")
        normalised.add(digest)
    return frozenset(normalised)


def load_model_bundle(bundle_dir: Path, *, public_key: bytes, prefer_native: bool = True,
                      allowed_sha256: Collection[str] = ()) -> BundleModel:
    """Verify and load ``bundle_dir`` (see the module docstring for the exact order of checks).

    ``allowed_sha256``: if non-empty, the SHA-256 of the (signed) manifest must be one of these digests.
    """
    if not isinstance(public_key, bytes | bytearray) or len(public_key) != 32:
        raise ConfigurationError(detail="the model public key must be 32 raw Ed25519 bytes")
    allowed = normalise_allowed_sha256(allowed_sha256)
    bundle_dir = Path(bundle_dir)
    _require_directory(bundle_dir)
    manifest_bytes = read_bounded(bundle_dir / MANIFEST_FILE, MAX_MANIFEST_BYTES)
    signature_file = read_bounded(bundle_dir / SIGNATURE_FILE, MAX_SIGNATURE_BYTES)
    if not verify(bytes(public_key), MANIFEST_DOMAIN, manifest_bytes, _decode_signature(signature_file)):
        raise _reject("model manifest signature verification failed")
    digest = hashlib.sha256(manifest_bytes).hexdigest()
    if allowed and digest not in allowed:
        raise _reject(f"model manifest SHA-256 {digest[:16]}... is not in model_allowed_sha256 "
                      "(rollback protection: only allow-listed bundles may load)")
    manifest = parse_manifest(manifest_bytes, expected_model_id=bundle_dir.name)
    classifier_bytes = _read_pinned(bundle_dir, manifest.classifier)
    anomaly_bytes = _read_pinned(bundle_dir, manifest.anomaly) if manifest.anomaly is not None else None
    classifier_model = _parse_model(classifier_bytes, file=CLASSIFIER_FILE, kinds=frozenset({manifest.classifier_kind}))
    anomaly_model = (
        _parse_model(anomaly_bytes, file=ANOMALY_FILE, kinds=frozenset({"iforest"})) if anomaly_bytes is not None else None
    )
    pairs: list[tuple[bytes, TreeModel, PyScorer]] = [(classifier_bytes, classifier_model, PyScorer(classifier_model))]
    if anomaly_bytes is not None and anomaly_model is not None:
        pairs.append((anomaly_bytes, anomaly_model, PyScorer(anomaly_model)))
    scorers: list[Scorer] = [py for _data, _model, py in pairs]
    scorer_kind: Literal["native", "python"] = "python"
    if prefer_native:
        native = _native_scorers(manifest.model_id, pairs)
        if native is not None:
            scorers, scorer_kind = native, "native"
    log.info("model bundle %s loaded (manifest sha256 %s..., scorer %s)", manifest.model_id, digest[:16], scorer_kind)
    return BundleModel(
        model_id=manifest.model_id,
        sha256=digest,
        hold_threshold=manifest.hold_threshold,
        anomaly_threshold=manifest.anomaly_threshold,
        scorer_kind=scorer_kind,
        manifest=manifest,
        classifier=scorers[0],
        anomaly=scorers[1] if len(scorers) > 1 else None,
        classifier_model=classifier_model,
        anomaly_model=anomaly_model,
    )


def read_current_model_id(model_dir: Path) -> str | None:
    """The model id named by ``model_dir/CURRENT``, ``None`` if no model is deployed yet."""
    data = read_optional(Path(model_dir) / CURRENT_FILE, MAX_CURRENT_BYTES)
    if data is None:
        return None
    text = data[:-1] if data.endswith(b"\n") else data
    try:
        model_id = text.decode("ascii")
    except UnicodeDecodeError:
        raise _reject("CURRENT does not contain a valid model id") from None
    if not MODEL_ID_RE.fullmatch(model_id):  # path traversal defence: no '/', '.', '..' or whitespace
        raise _reject("CURRENT does not contain a valid model id")
    return model_id


def load_current_model(settings: Settings) -> BundleModel | None:
    """Load the bundle selected by ``settings.model_dir/CURRENT``; ``None`` when no model is deployed.

    A deployed model without a configured verification key is a configuration error (fail closed): an
    unverifiable bundle is never loaded. ``settings.model_allowed_sha256`` (when non-empty) restricts the
    loadable manifests; ``settings.prefer_native_scorer`` selects the C++ scorer when it is available.
    """
    allowed = normalise_allowed_sha256(settings.model_allowed_sha256)  # validate even before a model exists
    model_id = read_current_model_id(settings.model_dir)
    if model_id is None:
        return None
    if settings.model_public_key is None:
        raise ConfigurationError(detail="a model bundle is deployed but PAYCHECK_MODEL_PUBLIC_KEY is not configured")
    return load_model_bundle(
        Path(settings.model_dir) / model_id,
        public_key=settings.model_public_key,
        prefer_native=settings.prefer_native_scorer,
        allowed_sha256=allowed,
    )
