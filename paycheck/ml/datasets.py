"""Feature datasets for model training and evaluation (CITY2161).

A :class:`FeatureDataset` is the only thing the learning code sees: a float64 design matrix whose columns
are exactly :data:`paycheck.contracts.FEATURE_NAMES`, binary labels, the fine-grained
:class:`~paycheck.contracts.FraudClass`, a *group* (supplier identity, used for grouped cross-validation),
the submission timestamp (used for the temporal hold-out) and an opaque identifier.

Sources
-------
* :meth:`FeatureDataset.from_csv` - the interchange format written by :meth:`FeatureDataset.to_csv`
  (also the format the corpus-replay tool exports; see ``docs/handoff/ml.md``).
* :meth:`FeatureDataset.from_database` - the *current* risk assessment of every uploaded invoice
  (``invoice.current_assessment_id -> assessment_feature``), joined to ground-truth labels keyed by the
  document's SHA-256 (``stored_file.sha256``), which is how ``data/corpus/manifest.jsonl`` identifies
  documents. Reading persisted features - rather than recomputing them - evaluates precisely what the
  deployed pipeline computed.
* :func:`synthetic_feature_dataset` - a **test-only** generator in feature space.

Privacy: a dataset holds features, labels, opaque ids and supplier ids only. Identifiers are validated
against a conservative character set (no ``@``, no spaces), so an e-mail address or a personal name
cannot be smuggled into a report through the id column.

Determinism: :meth:`FeatureDataset.sha256` hashes the canonical CSV of the rows in (timestamp, id)
order, so the same content always yields the same digest whatever order it was loaded in; floats are
written with ``repr`` (shortest round-trip form), so ``from_csv(to_csv(d))`` is bit-exact.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import numpy as np
from numpy.typing import NDArray

from paycheck.contracts import FEATURE_INDEX, FEATURE_NAMES, FEATURE_SCHEMA_HASH, FeatureVector, FraudClass

if TYPE_CHECKING:  # pragma: no cover
    import psycopg

__all__ = [
    "CSV_HEADER",
    "DatasetRecord",
    "FeatureDataset",
    "labels_from_manifest",
    "synthetic_feature_dataset",
]

CSV_META_COLUMNS: tuple[str, ...] = ("id", "submitted_at", "supplier", "label", "fraud_class")
CSV_HEADER: tuple[str, ...] = CSV_META_COLUMNS + FEATURE_NAMES
MAX_ROWS = 2_000_000
_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:~-]{1,128}$")
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_UUID_TEXT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_MANIFEST_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_FRAUD_CLASSES = frozenset(c.value for c in FraudClass)
_TIME_UNIT = "datetime64[us]"


def _utc_naive(moment: datetime) -> np.datetime64:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    return np.datetime64(moment.astimezone(UTC).replace(tzinfo=None), "us")


def _iso_utc(moment: np.datetime64) -> str:
    text = np.datetime_as_string(moment, unit="us")
    whole = datetime.fromisoformat(text).replace(tzinfo=UTC)
    return whole.isoformat()


@dataclass(frozen=True)
class DatasetRecord:
    """One labelled invoice, e.g. as produced by the corpus-replay tool."""

    id: str
    submitted_at: datetime
    supplier: str | None
    fraud_class: FraudClass
    features: FeatureVector


@dataclass(frozen=True, eq=False)
class FeatureDataset:
    """Validated, immutable feature dataset (arrays are copied and made read-only)."""

    X: NDArray[np.float64]
    y: NDArray[np.int8]
    fraud_class: NDArray[np.str_]
    groups: NDArray[np.str_]
    timestamps: NDArray[np.datetime64]
    ids: NDArray[np.str_]
    meta: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        x = np.array(self.X, dtype=np.float64, copy=True)
        n = x.shape[0] if x.ndim == 2 else -1
        if x.ndim != 2 or x.shape[1] != len(FEATURE_NAMES):
            raise ValueError(f"X must have shape [n, {len(FEATURE_NAMES)}]")
        if n == 0:
            raise ValueError("a dataset needs at least one row")
        if n > MAX_ROWS:
            raise ValueError("dataset too large")
        if not np.isfinite(x).all():
            raise ValueError("X contains non-finite values")
        y = np.array(self.y, copy=True)
        if y.shape != (n,) or not np.isin(y, (0, 1)).all():
            raise ValueError("y must be a vector of 0/1 labels")
        fraud_class = np.array(self.fraud_class, dtype=np.str_, copy=True)
        groups = np.array(self.groups, dtype=np.str_, copy=True)
        ids = np.array(self.ids, dtype=np.str_, copy=True)
        timestamps = np.array(self.timestamps, dtype=_TIME_UNIT, copy=True)
        for name, column in (("fraud_class", fraud_class), ("groups", groups), ("ids", ids), ("timestamps", timestamps)):
            if column.shape != (n,):
                raise ValueError(f"{name} must have one entry per row")
        unknown = set(np.unique(fraud_class)) - _FRAUD_CLASSES
        if unknown:
            raise ValueError("unknown fraud_class value(s)")
        if not np.array_equal(y.astype(bool), fraud_class != FraudClass.BENIGN.value):
            raise ValueError("label must be 1 exactly when fraud_class is not BENIGN")
        if np.isnat(timestamps).any():
            raise ValueError("timestamps contain NaT")
        for name, column in (("ids", ids), ("groups", groups)):
            if not all(_IDENTIFIER.match(str(v)) for v in column):
                raise ValueError(f"{name} must match {_IDENTIFIER.pattern} (opaque identifiers only)")
        if len(set(ids.tolist())) != n:
            raise ValueError("ids must be unique")
        arrays: dict[str, NDArray[Any]] = {
            "X": x,
            "y": y.astype(np.int8),
            "fraud_class": fraud_class,
            "groups": groups,
            "timestamps": timestamps,
            "ids": ids,
        }
        for name, array in arrays.items():
            array.flags.writeable = False
            object.__setattr__(self, name, array)
        object.__setattr__(self, "meta", dict(self.meta))

    # ----------------------------------------------------------------------------------------------
    # Basic accessors
    # ----------------------------------------------------------------------------------------------

    def __len__(self) -> int:
        return int(self.X.shape[0])

    @property
    def feature_names(self) -> tuple[str, ...]:
        return FEATURE_NAMES

    @property
    def schema_hash(self) -> str:
        return FEATURE_SCHEMA_HASH

    @property
    def n_positive(self) -> int:
        return int(self.y.sum())

    def class_counts(self) -> dict[str, int]:
        values, counts = np.unique(self.fraud_class, return_counts=True)
        return {str(v): int(c) for v, c in zip(values, counts, strict=True)}

    def column(self, name: str) -> NDArray[np.float64]:
        return self.X[:, FEATURE_INDEX[name]]

    def time_order(self) -> NDArray[np.intp]:
        """Row indices sorted by (timestamp, id): a total, reproducible chronological order."""
        return np.lexsort((self.ids, self.timestamps.astype(np.int64)))

    def subset(self, index: Sequence[int] | NDArray[np.integer[Any]] | NDArray[np.bool_]) -> FeatureDataset:
        idx = np.asarray(index)
        return FeatureDataset(
            X=self.X[idx],
            y=self.y[idx],
            fraud_class=self.fraud_class[idx],
            groups=self.groups[idx],
            timestamps=self.timestamps[idx],
            ids=self.ids[idx],
            meta=self.meta,
        )

    def sorted_by_time(self) -> FeatureDataset:
        return self.subset(self.time_order())

    def sha256(self) -> str:
        """SHA-256 of the canonical CSV (rows in chronological order) - the dataset's content identity."""
        return hashlib.sha256(self.sorted_by_time().to_csv_bytes()).hexdigest()

    # ----------------------------------------------------------------------------------------------
    # CSV interchange
    # ----------------------------------------------------------------------------------------------

    def to_csv_bytes(self) -> bytes:
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(CSV_HEADER)
        for i in range(len(self)):
            writer.writerow(
                [
                    str(self.ids[i]),
                    _iso_utc(self.timestamps[i]),
                    str(self.groups[i]),
                    int(self.y[i]),
                    str(self.fraud_class[i]),
                    *(repr(float(v)) for v in self.X[i]),
                ]
            )
        return buffer.getvalue().encode("utf-8")

    def to_csv(self, path: str | Path) -> None:
        Path(path).write_bytes(self.to_csv_bytes())

    @classmethod
    def from_csv(cls, path: str | Path) -> FeatureDataset:
        """Load and validate a CSV written by :meth:`to_csv` (header must match the feature schema exactly)."""
        source = Path(path)
        with source.open("r", encoding="utf-8", newline="") as handle:
            dataset = cls.from_csv_text(handle)
        object.__setattr__(dataset, "meta", {**dataset.meta, "source": f"csv:{source.name}"})
        return dataset

    @classmethod
    def from_csv_text(cls, handle: Iterable[str]) -> FeatureDataset:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header is None or tuple(header) != CSV_HEADER:
            raise ValueError("CSV header does not match the feature schema (columns or order differ)")
        ids: list[str] = []
        stamps: list[np.datetime64] = []
        groups: list[str] = []
        labels: list[int] = []
        classes: list[str] = []
        rows: list[list[float]] = []
        width = len(CSV_HEADER)
        for line_no, row in enumerate(reader, start=2):
            if len(rows) >= MAX_ROWS:
                raise ValueError("CSV has too many rows")
            if len(row) != width:
                raise ValueError(f"line {line_no}: expected {width} columns")
            try:
                stamp = _utc_naive(datetime.fromisoformat(row[1]))
                values = [float(v) for v in row[len(CSV_META_COLUMNS) :]]
            except ValueError as exc:
                raise ValueError(f"line {line_no}: malformed timestamp or feature value") from exc
            if row[3] not in ("0", "1"):
                raise ValueError(f"line {line_no}: label must be 0 or 1")
            if not all(math.isfinite(v) for v in values):
                raise ValueError(f"line {line_no}: non-finite feature value")
            ids.append(row[0])
            stamps.append(stamp)
            groups.append(row[2])
            labels.append(int(row[3]))
            classes.append(row[4])
            rows.append(values)
        if not rows:
            raise ValueError("CSV contains no rows")
        return cls(
            X=np.asarray(rows, dtype=np.float64),
            y=np.asarray(labels, dtype=np.int8),
            fraud_class=np.asarray(classes),
            groups=np.asarray(groups),
            timestamps=np.asarray(stamps, dtype=_TIME_UNIT),
            ids=np.asarray(ids),
            meta={"source": "csv"},
        )

    # ----------------------------------------------------------------------------------------------
    # Other constructors
    # ----------------------------------------------------------------------------------------------

    @classmethod
    def from_records(cls, records: Iterable[DatasetRecord], *, source: str = "records") -> FeatureDataset:
        """Assemble a dataset from :class:`DatasetRecord` objects (feature schema hash is verified)."""
        rows = list(records)
        if not rows:
            raise ValueError("no records")
        for record in rows:
            if record.features.schema_hash != FEATURE_SCHEMA_HASH:
                raise ValueError("record built with a different feature schema")
        return cls(
            X=np.asarray([r.features.values for r in rows], dtype=np.float64),
            y=np.asarray([r.fraud_class != FraudClass.BENIGN for r in rows], dtype=np.int8),
            fraud_class=np.asarray([FraudClass(r.fraud_class).value for r in rows]),
            groups=np.asarray([r.supplier if r.supplier is not None else f"~{r.id}" for r in rows]),
            timestamps=np.asarray([_utc_naive(r.submitted_at) for r in rows], dtype=_TIME_UNIT),
            ids=np.asarray([r.id for r in rows]),
            meta={"source": source},
        )

    @classmethod
    def from_database(
        cls,
        conn: psycopg.Connection[Any],
        labels: Mapping[str, FraudClass | str],
        *,
        key: Literal["document_sha256", "invoice_id"] = "document_sha256",
        on_invalid: Literal["raise", "skip"] = "raise",
    ) -> FeatureDataset:
        """Read the current assessment's features for every uploaded invoice and attach ground truth.

        ``labels`` maps either the lower-case hex SHA-256 of the invoice *document* (``key=
        "document_sha256"``, see :func:`labels_from_manifest`) or the invoice ``public_id`` UUID
        (``key="invoice_id"``, see :func:`labels_for_invoices`) to its fraud class. Keying by invoice is
        required whenever the same document bytes legitimately appear under two labels - e.g. corpus
        class F5 re-submits a previously paid (benign) PDF as a duplicate-payment fraud, so one SHA-256
        maps to both BENIGN and DUPLICATE_OR_INFLATED. Invoices without a label are skipped (live traffic has no ground
        truth). An assessment computed under a different feature schema, or with missing/extra
        features, raises (``on_invalid="raise"``, the default: training on mixed schemas would be
        silently wrong) or is skipped. Ids are invoice ``public_id`` UUIDs, groups are
        ``supplier:<id>``; an unmatched invoice forms its own group. Counts of skipped rows are
        recorded in ``meta``.
        """
        from psycopg.rows import tuple_row

        normalised = {k.lower(): FraudClass(v) for k, v in labels.items()}
        if key == "document_sha256" and not all(_SHA256_HEX.match(k) for k in normalised):
            raise ValueError("label keys must be hex SHA-256 digests")
        if key == "invoice_id" and not all(_UUID_TEXT.match(k) for k in normalised):
            raise ValueError("label keys must be invoice public_id UUIDs")
        invoices: dict[str, dict[str, Any]] = {}
        with conn.cursor(row_factory=tuple_row) as cursor:
            cursor.execute(_DB_QUERY)
            for public_id, supplier_id, submitted_at, sha_hex, schema_hash, feature_name, value in cursor.fetchall():
                entry = invoices.setdefault(
                    str(public_id),
                    {
                        "supplier": supplier_id,
                        "submitted_at": submitted_at,
                        "sha": str(sha_hex),
                        "schema": schema_hash,
                        "values": {},
                    },
                )
                entry["values"][str(feature_name)] = float(value)
        records: list[DatasetRecord] = []
        skipped: defaultdict[str, int] = defaultdict(int)
        for public_id, entry in invoices.items():
            label = normalised.get(entry["sha"] if key == "document_sha256" else public_id.lower())
            if label is None:
                skipped["unlabelled"] += 1
                continue
            values: dict[str, float] = entry["values"]
            problem = None
            if entry["schema"] != FEATURE_SCHEMA_HASH:
                problem = "schema_mismatch"
            elif values.keys() != set(FEATURE_NAMES):
                problem = "incomplete_features"
            elif not all(math.isfinite(v) for v in values.values()):
                problem = "non_finite"
            if problem is not None:
                if on_invalid == "raise":
                    raise ValueError(f"invoice assessment rejected: {problem}")
                skipped[problem] += 1
                continue
            supplier = entry["supplier"]
            records.append(
                DatasetRecord(
                    id=public_id,
                    submitted_at=entry["submitted_at"],
                    supplier=f"supplier:{supplier}" if supplier is not None else None,
                    fraud_class=label,
                    features=FeatureVector(values=tuple(values[name] for name in FEATURE_NAMES)),
                )
            )
        dataset = cls.from_records(records, source="database")
        meta = {"source": "database", **{f"skipped_{k}": str(v) for k, v in sorted(skipped.items())}}
        object.__setattr__(dataset, "meta", meta)
        return dataset.sorted_by_time()


# Every table is schema-qualified so the query does not depend on the connection's search_path.
_DB_QUERY = """
SELECT i.public_id::text, i.supplier_id, i.submitted_at, encode(f.sha256, 'hex'),
       ra.feature_schema_hash, af.feature_name, af.value
FROM paycheck.invoice AS i
JOIN paycheck.risk_assessment AS ra ON ra.assessment_id = i.current_assessment_id
JOIN paycheck.stored_file AS f ON f.file_id = i.file_id
JOIN paycheck.assessment_feature AS af ON af.assessment_id = ra.assessment_id
WHERE i.source = 'UPLOAD'
ORDER BY i.submitted_at, i.invoice_id, af.feature_name
"""


def labels_from_manifest(path: str | Path) -> dict[str, FraudClass]:
    """Map document SHA-256 -> :class:`FraudClass` from ``data/corpus/manifest.jsonl`` (FIXTURES.md).

    Every line is validated: the digest must be 64 lower-case hex characters, ``fraud_class`` a known
    class, and ``label`` (``BENIGN``/``FRAUD``) consistent with it.
    """
    labels: dict[str, FraudClass] = {}
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            entry = json.loads(line)
            digest = str(entry.get("document_sha256", "")).lower()
            if not _SHA256_HEX.match(digest):
                raise ValueError(f"manifest line {line_no}: invalid document_sha256")
            fraud_class = FraudClass(entry["fraud_class"])
            expected = "BENIGN" if fraud_class == FraudClass.BENIGN else "FRAUD"
            if entry.get("label", expected) != expected:
                raise ValueError(f"manifest line {line_no}: label contradicts fraud_class")
            if labels.get(digest, fraud_class) != fraud_class:
                raise ValueError(f"manifest line {line_no}: conflicting labels for one document")
            labels[digest] = fraud_class
    return labels


def labels_by_manifest_id(path: str | Path) -> dict[str, FraudClass]:
    """Map manifest ``id`` (e.g. ``INV-0042``) -> :class:`FraudClass`. Ids are unique per manifest."""
    labels: dict[str, FraudClass] = {}
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            entry = json.loads(line)
            manifest_id = str(entry.get("id", ""))
            if not _MANIFEST_ID.match(manifest_id):
                raise ValueError(f"manifest line {line_no}: invalid id")
            if manifest_id in labels:
                raise ValueError(f"manifest line {line_no}: duplicate id")
            fraud_class = FraudClass(entry["fraud_class"])
            expected = "BENIGN" if fraud_class == FraudClass.BENIGN else "FRAUD"
            if entry.get("label", expected) != expected:
                raise ValueError(f"manifest line {line_no}: label contradicts fraud_class")
            labels[manifest_id] = fraud_class
    return labels


def labels_for_invoices(manifest_path: str | Path, invoice_map: Mapping[str, str]) -> dict[str, FraudClass]:
    """Join manifest labels to invoice ``public_id`` UUIDs via the replay's ``manifest id -> invoice id`` map.

    Use with ``FeatureDataset.from_database(conn, labels, key="invoice_id")``. Every mapped manifest id
    must exist in the manifest (a dangling mapping means the replay and the manifest disagree).
    """
    by_id = labels_by_manifest_id(manifest_path)
    joined: dict[str, FraudClass] = {}
    for manifest_id, invoice_id in invoice_map.items():
        if manifest_id not in by_id:
            raise ValueError(f"replay map references unknown manifest id {manifest_id!r}")
        if not _UUID_TEXT.match(invoice_id.lower()):
            raise ValueError("replay map invoice ids must be UUIDs")
        joined[invoice_id.lower()] = by_id[manifest_id]
    return joined


# ---------------------------------------------------------------------------------------------------
# Synthetic feature-space data (TEST-ONLY)
# ---------------------------------------------------------------------------------------------------

_FRAUD_MIX: tuple[tuple[FraudClass, float], ...] = (
    (FraudClass.LOOKALIKE_DOMAIN, 0.24),
    (FraudClass.SPOOFED_DOMAIN, 0.16),
    (FraudClass.VENDOR_ACCOUNT_TAKEOVER, 0.22),
    (FraudClass.DOCUMENT_TAMPERING, 0.18),
    (FraudClass.DUPLICATE_OR_INFLATED, 0.20),
)


def synthetic_feature_dataset(
    n: int = 600,
    seed: int = 0,
    *,
    fraud_rate: float = 0.15,
    n_suppliers: int = 30,
    days: int = 540,
) -> FeatureDataset:
    """**Test-only** synthetic dataset drawn directly in feature space - never used for reported results.

    It exists so that unit tests and CLI smoke runs can exercise the training/evaluation code without
    the document corpus. Rows are benign or one of the five fraud classes with deliberately overlapping
    distributions (genuine mandate changes, forwarded mail breaking SPF, e-signed PDFs with incremental
    updates, retainer invoices with round amounts, sophisticated frauds that pass authentication), and
    supplier-level effects (DMARC policy, OCR use, email habits, amount scale) that make supplier
    identity predictive - exactly the leakage that grouped cross-validation must neutralise. A mild
    temporal drift makes later frauds more evasive, so the temporal hold-out is harder than CV.
    The marginals are plausible but **invented**; nothing here is evidence about real fraud.
    """
    if n < 20 or not 0.0 < fraud_rate < 1.0 or n_suppliers < 4:
        raise ValueError("invalid synthetic dataset parameters")
    rng = np.random.default_rng(seed)
    policy = rng.choice([0.0, 0.5, 1.0], size=n_suppliers, p=[0.3, 0.3, 0.4])
    email_missing_rate = rng.uniform(0.05, 0.35, n_suppliers)
    ocr_rate = rng.uniform(0.0, 0.3, n_suppliers)
    amount_scale = rng.normal(3.0, 0.5, n_suppliers)
    domain_age = np.log1p(rng.uniform(800.0, 9000.0, n_suppliers))
    weights = rng.dirichlet(np.full(n_suppliers, 2.0))
    history = rng.integers(0, 30, n_suppliers).astype(float)

    offsets = np.sort(rng.uniform(0.0, float(days), n))
    suppliers = rng.choice(n_suppliers, size=n, p=weights)
    is_fraud = rng.random(n) < fraud_rate
    mix_classes = [c for c, _ in _FRAUD_MIX]
    mix_p = np.array([p for _, p in _FRAUD_MIX])
    classes = [mix_classes[int(rng.choice(len(mix_classes), p=mix_p))] if f else FraudClass.BENIGN for f in is_fraud]

    x = np.zeros((n, len(FEATURE_NAMES)), dtype=np.float64)
    groups: list[str] = []
    ids: list[str] = []
    stamps: list[np.datetime64] = []
    start = datetime(2025, 1, 6, tzinfo=UTC)
    for i in range(n):
        s = int(suppliers[i])
        drift = offsets[i] / days  # 0 -> 1 across the timeline: later frauds are more evasive
        row = _synthetic_row(
            rng, classes[i], drift, policy[s], email_missing_rate[s], ocr_rate[s], amount_scale[s], domain_age[s], history[s]
        )
        history[s] = min(history[s] + 1.0, 100.0)
        x[i] = [row[name] for name in FEATURE_NAMES]
        ids.append(f"SYN-{i:06d}")
        groups.append(f"~SYN-{i:06d}" if row["supplier_unmatched"] else f"S{s:03d}")
        hour = math.degrees(math.atan2(row["hour_sin"], row["hour_cos"])) / 15.0 % 24.0
        moment = start + timedelta(days=math.floor(offsets[i]), hours=hour)
        stamps.append(_utc_naive(moment))
    return FeatureDataset(
        X=x,
        y=is_fraud.astype(np.int8),
        fraud_class=np.asarray([c.value for c in classes]),
        groups=np.asarray(groups),
        timestamps=np.asarray(stamps, dtype=_TIME_UNIT),
        ids=np.asarray(ids),
        meta={"source": f"synthetic(n={n},seed={seed},fraud_rate={fraud_rate})", "synthetic": "true"},
    )


def _bern(rng: np.random.Generator, p: float) -> float:
    return 1.0 if rng.random() < p else 0.0


def _synthetic_row(
    rng: np.random.Generator,
    fraud_class: FraudClass,
    drift: float,
    policy: float,
    email_missing_rate: float,
    ocr_rate: float,
    amount_scale: float,
    domain_age: float,
    history_count: float,
) -> dict[str, float]:
    c = fraud_class
    benign = c == FraudClass.BENIGN
    r: dict[str, float] = dict.fromkeys(FEATURE_NAMES, 0.0)

    # --- email -------------------------------------------------------------------------------------
    p_missing = {FraudClass.DOCUMENT_TAMPERING: 0.5, FraudClass.SPOOFED_DOMAIN: 0.0, FraudClass.LOOKALIKE_DOMAIN: 0.05}.get(
        c, email_missing_rate if benign else 0.2
    )
    if rng.random() < p_missing:
        r["email_missing"] = 1.0
        r["domain_age_unknown"] = 1.0
    else:
        own_domain = c == FraudClass.LOOKALIKE_DOMAIN
        spoof = c == FraudClass.SPOOFED_DOMAIN
        spf_ok = {FraudClass.SPOOFED_DOMAIN: 0.08, FraudClass.LOOKALIKE_DOMAIN: 0.85}.get(c, 0.93)
        r["spf_pass"] = _bern(rng, spf_ok)
        r["spf_fail"] = 0.0 if r["spf_pass"] else _bern(rng, 0.85 if spoof else 0.5)
        r["dkim_present"] = _bern(rng, 0.3 if spoof else 0.7 if own_domain else 0.95)
        r["dkim_aligned_pass"] = r["dkim_present"] * _bern(rng, 0.1 if spoof else 0.92)
        r["dmarc_pass"] = 1.0 if (r["dkim_aligned_pass"] or (r["spf_pass"] and rng.random() < 0.9)) else 0.0
        r["dmarc_fail"] = 0.0 if r["dmarc_pass"] else _bern(rng, 0.85 if spoof else 0.6)
        r["dmarc_policy_strength"] = float(rng.choice([0.0, 0.0, 0.5])) if own_domain else policy
        r["sender_domain_known"] = 0.0 if own_domain else _bern(rng, 0.97)
        if own_domain:
            r["lookalike_score"] = float(rng.beta(8, 2))
        elif benign and rng.random() < 0.02:
            r["lookalike_score"] = float(rng.uniform(0.3, 0.7))  # similarly named, unrelated company
        if own_domain and rng.random() > 0.15 + 0.45 * drift:
            r["domain_age_log"] = math.log1p(rng.uniform(2.0, 120.0))
        elif own_domain:
            r["domain_age_log"] = math.log1p(rng.uniform(400.0, 3000.0))  # bought an aged domain
        else:
            r["domain_age_log"] = domain_age + float(rng.normal(0.0, 0.05))
        if rng.random() < (0.1 if own_domain else 0.05):
            r["domain_age_log"], r["domain_age_unknown"] = 0.0, 1.0
        reply = {FraudClass.SPOOFED_DOMAIN: 0.75, FraudClass.LOOKALIKE_DOMAIN: 0.3, FraudClass.VENDOR_ACCOUNT_TAKEOVER: 0.25}
        r["reply_to_mismatch"] = _bern(rng, reply.get(c, 0.03))
        r["return_path_mismatch"] = _bern(rng, 0.8 if spoof else 0.08)
        r["display_name_spoof"] = _bern(rng, 0.3 if own_domain else 0.1 if spoof else 0.01)
        r["free_webmail_sender"] = _bern(rng, 0.04 if benign else 0.05)
        r["header_anomaly_count"] = float(min(5, rng.poisson(1.2 if spoof else 0.5 if own_domain else 0.15)))
        pressure = c in (FraudClass.LOOKALIKE_DOMAIN, FraudClass.SPOOFED_DOMAIN, FraudClass.VENDOR_ACCOUNT_TAKEOVER)
        r["urgency_score"] = float(rng.beta(3.0 - 1.5 * drift, 4.0)) if pressure else float(rng.beta(1, 12))
        change_lang = {FraudClass.LOOKALIKE_DOMAIN: 0.75, FraudClass.SPOOFED_DOMAIN: 0.8, FraudClass.VENDOR_ACCOUNT_TAKEOVER: 0.6}
        r["bank_change_language"] = _bern(rng, change_lang.get(c, 0.02) * (1.0 - 0.3 * drift if not benign else 1.0))

    # --- document ----------------------------------------------------------------------------------
    tamper = c == FraudClass.DOCUMENT_TAMPERING
    r["ocr_used"] = _bern(rng, 0.3 if tamper else ocr_rate)
    r["pdf_active_content"] = _bern(rng, 0.03 if tamper else 0.005)
    if rng.random() < (0.7 if tamper else 0.25 if c == FraudClass.VENDOR_ACCOUNT_TAKEOVER else 0.06):
        r["pdf_incremental_updates"] = float(rng.integers(1, 4))
    producer = {FraudClass.LOOKALIKE_DOMAIN: 0.6, FraudClass.SPOOFED_DOMAIN: 0.5, FraudClass.VENDOR_ACCOUNT_TAKEOVER: 0.25}
    r["pdf_producer_changed"] = _bern(rng, 0.7 if tamper else producer.get(c, 0.04))
    r["pdf_metadata_anomaly"] = _bern(rng, 0.6 if tamper else 0.2 if not benign else 0.03)
    if rng.random() > 0.02:
        r["extraction_min_conf"] = float(rng.beta(6, 2) if tamper or r["ocr_used"] else rng.beta(30, 1.5))
    r["iban_inconsistent"] = _bern(rng, 0.35 if tamper else 0.05 if not benign else 0.003)
    r["vat_invalid"] = _bern(rng, 0.05 if not benign else 0.01)
    r["vat_mismatch_ledger"] = _bern(rng, 0.15 if c == FraudClass.LOOKALIKE_DOMAIN else 0.01)
    phone = {FraudClass.LOOKALIKE_DOMAIN: 0.6, FraudClass.SPOOFED_DOMAIN: 0.5, FraudClass.VENDOR_ACCOUNT_TAKEOVER: 0.3}
    r["phone_mismatch"] = _bern(rng, 0.2 if tamper else phone.get(c, 0.04))

    # --- behaviour ---------------------------------------------------------------------------------
    duplicate = c == FraudClass.DUPLICATE_OR_INFLATED
    unmatched = rng.random() < (0.05 if c == FraudClass.LOOKALIKE_DOMAIN else 0.01)
    r["supplier_unmatched"] = 1.0 if unmatched else 0.0
    r["history_count_log"] = 0.0 if unmatched else math.log1p(history_count)
    r["no_active_mandate"] = 1.0 if unmatched else _bern(rng, 0.02)
    redirect = not benign and not duplicate
    if not r["no_active_mandate"]:
        r["bank_details_changed"] = _bern(rng, 0.92 if redirect else 0.02)
    recent_change = rng.random() < (0.1 if redirect else 0.04)
    r["days_since_mandate_change_log"] = (
        math.log1p(3650.0)
        if r["no_active_mandate"]
        else math.log1p(rng.uniform(0.0, 45.0) if recent_change else rng.uniform(60.0, 2500.0))
    )
    r["mandate_changes_180d"] = float(min(5, rng.poisson(0.4 if redirect else 0.06)))
    r["payee_seen_other_supplier"] = _bern(rng, 0.1 if redirect else 0.003)
    if duplicate and rng.random() < 0.5:
        z = float(rng.normal(4.0, 2.5))
    elif redirect:
        z = float(rng.normal(0.5, 1.3))
    else:
        z = float(rng.standard_t(4))
    pounds = 10.0 ** (amount_scale + 0.15 * float(rng.normal())) - 1.0
    if duplicate and rng.random() < 0.35:
        pounds = float(rng.uniform(9000.0, 9999.0))  # just below the GBP 10,000 approval threshold
        z = max(z, float(rng.normal(3.0, 1.0)))
    r["amount_robust_z"] = float(np.clip(z, -10.0, 10.0)) if history_count >= 3 else 0.0
    r["amount_log10"] = math.log10(max(pounds, 0.0) + 1.0)
    r["amount_near_threshold"] = 1.0 if 9000.0 <= pounds < 10000.0 else 0.0
    r["round_amount"] = _bern(rng, 0.4 if duplicate else 0.08)
    if history_count >= 3:
        r["interval_ratio_log"] = float(rng.normal(-1.2, 0.8) if duplicate else rng.normal(0.0, 0.35 if benign else 0.6))
        r["invoice_number_anomaly"] = _bern(
            rng, 0.45 if duplicate else 0.4 if c == FraudClass.LOOKALIKE_DOMAIN else 0.15 if redirect else 0.03
        )
    r["duplicate_suspect"] = _bern(rng, 0.55 if duplicate else 0.02 if redirect else 0.01)

    # --- temporal -----------------------------------------------------------------------------------
    p_business = 0.92 if benign or duplicate else 0.6 + 0.25 * drift
    hour = float(np.clip(rng.normal(11.5, 2.5), 7.0, 18.99)) if rng.random() < p_business else float(rng.uniform(0.0, 24.0))
    r["hour_sin"] = math.sin(2.0 * math.pi * hour / 24.0)
    r["hour_cos"] = math.cos(2.0 * math.pi * hour / 24.0)
    r["weekend"] = _bern(rng, 0.04 if benign or duplicate else 0.12)
    r["off_hours"] = 0.0 if 7.0 <= hour < 19.0 else 1.0

    # --- fs-2 document features (drawn last so earlier draws keep their meaning) ---------------------------
    visual = {FraudClass.DOCUMENT_TAMPERING: 0.3, FraudClass.VENDOR_ACCOUNT_TAKEOVER: 0.08}
    r["pdf_visual_mismatch"] = _bern(rng, visual.get(c, 0.004 if benign else 0.03))
    r["bank_details_invalid"] = _bern(rng, 0.08 if tamper else 0.04 if redirect else 0.005)
    if r["bank_details_invalid"] and rng.random() < 0.7:
        r["bank_details_changed"] = 0.0  # no usable account identity: nothing to compare with the mandate
    return r
