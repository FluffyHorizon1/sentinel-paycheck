"""FeatureDataset validation, CSV interchange, database loading and the synthetic generator."""

from __future__ import annotations

import io
import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pytest

from paycheck.contracts import FEATURE_NAMES, FEATURE_SCHEMA_HASH, FEATURE_SPECS, FeatureVector, FraudClass
from paycheck.ml.datasets import CSV_HEADER, DatasetRecord, FeatureDataset, labels_from_manifest, synthetic_feature_dataset

T0 = datetime(2025, 3, 1, 9, 0, tzinfo=UTC)


def _record(
    i: int, fraud_class: FraudClass = FraudClass.BENIGN, supplier: str | None = "S001", value: float = 0.0
) -> DatasetRecord:
    return DatasetRecord(
        id=f"INV-{i:04d}",
        submitted_at=T0 + timedelta(hours=i),
        supplier=supplier,
        fraud_class=fraud_class,
        features=FeatureVector(values=tuple([value] * len(FEATURE_NAMES))),
    )


def _tiny() -> FeatureDataset:
    records = [_record(i, FraudClass.BENIGN if i % 3 else FraudClass.LOOKALIKE_DOMAIN, value=i / 10) for i in range(6)]
    return FeatureDataset.from_records(records)


# --- synthetic generator --------------------------------------------------------------------------


def test_synthetic_dataset_shape_and_classes():
    ds = synthetic_feature_dataset(600, seed=1)
    assert ds.X.shape == (600, len(FEATURE_NAMES))
    assert ds.X.dtype == np.float64 and ds.y.dtype == np.int8
    assert set(ds.class_counts()) == {c.value for c in FraudClass}
    assert 0.08 < ds.y.mean() < 0.25
    assert np.isfinite(ds.X).all()
    assert ds.meta["synthetic"] == "true"
    # binary features (FeatureSpec.binary) stay binary; the cyclical hour stays on the unit circle
    for spec in FEATURE_SPECS:
        if spec.binary:
            assert set(np.unique(ds.column(spec.name))) <= {0.0, 1.0}, spec.name
    assert np.allclose(ds.column("hour_sin") ** 2 + ds.column("hour_cos") ** 2, 1.0)


def test_synthetic_dataset_is_deterministic():
    a, b = synthetic_feature_dataset(200, seed=9), synthetic_feature_dataset(200, seed=9)
    assert np.array_equal(a.X, b.X) and np.array_equal(a.ids, b.ids)
    assert a.sha256() == b.sha256()
    assert synthetic_feature_dataset(200, seed=10).sha256() != a.sha256()


def test_synthetic_unusable_payee_is_rarely_also_changed():
    ds = synthetic_feature_dataset(3000, seed=3)
    invalid = ds.column("bank_details_invalid") == 1.0
    assert invalid.any()
    assert ds.column("bank_details_changed")[invalid].mean() < ds.column("bank_details_changed")[ds.y == 1].mean()


def test_synthetic_missing_email_pattern_is_consistent():
    ds = synthetic_feature_dataset(400, seed=2)
    missing = ds.column("email_missing") == 1.0
    assert missing.any()
    assert (ds.column("domain_age_unknown")[missing] == 1.0).all()
    assert (ds.column("spf_pass")[missing] == 0.0).all()


@pytest.mark.parametrize("kwargs", [{"n": 5}, {"fraud_rate": 0.0}, {"fraud_rate": 1.0}, {"n_suppliers": 2}])
def test_synthetic_rejects_bad_parameters(kwargs):
    with pytest.raises(ValueError):
        synthetic_feature_dataset(**{"n": 100, **kwargs})


# --- validation -------------------------------------------------------------------------------------


def test_arrays_are_read_only_copies():
    ds = _tiny()
    with pytest.raises(ValueError):
        ds.X[0, 0] = 99.0
    with pytest.raises(ValueError):
        ds.y[0] = 1


def _kwargs(ds: FeatureDataset, **override):
    base = {"X": ds.X, "y": ds.y, "fraud_class": ds.fraud_class, "groups": ds.groups, "timestamps": ds.timestamps, "ids": ds.ids}
    base.update(override)
    return base


@pytest.mark.parametrize(
    "mutation",
    [
        lambda d: {"X": d.X[:, :-1]},
        lambda d: {"X": np.where(np.arange(d.X.size).reshape(d.X.shape) == 0, np.nan, d.X)},
        lambda d: {"y": np.zeros(len(d), dtype=np.int8)},  # contradicts fraud_class
        lambda d: {"y": np.full(len(d), 2, dtype=np.int8)},
        lambda d: {"fraud_class": np.asarray(["BENIGN", "NOT_A_CLASS", "BENIGN", "LOOKALIKE_DOMAIN", "BENIGN", "BENIGN"])},
        lambda d: {"ids": np.asarray(["A"] * len(d))},
        lambda d: {"ids": np.asarray(["alice@example.com", *d.ids[1:]])},
        lambda d: {"groups": np.asarray(["Jo Bloggs", *d.groups[1:]])},
        lambda d: {"timestamps": d.timestamps[:-1]},
    ],
)
def test_validation_rejects_bad_data(mutation):
    ds = _tiny()
    with pytest.raises(ValueError):
        FeatureDataset(**_kwargs(ds, **mutation(ds)))


def test_records_need_aware_timestamps_and_matching_schema():
    naive = DatasetRecord("X-1", datetime(2025, 1, 1), "S1", FraudClass.BENIGN, FeatureVector(values=(0.0,) * len(FEATURE_NAMES)))
    with pytest.raises(ValueError, match="timezone-aware"):
        FeatureDataset.from_records([naive])
    other = FeatureVector(values=(0.0,) * len(FEATURE_NAMES), schema_hash="0" * 64)
    with pytest.raises(ValueError, match="schema"):
        FeatureDataset.from_records([DatasetRecord("X-1", T0, "S1", FraudClass.BENIGN, other)])


def test_unmatched_supplier_forms_its_own_group():
    ds = FeatureDataset.from_records([_record(1, supplier=None), _record(2, supplier=None), _record(3)])
    assert list(ds.groups) == ["~INV-0001", "~INV-0002", "S001"]


def test_time_order_is_total_and_stable():
    records = [_record(i) for i in range(5)]
    same_time = [DatasetRecord(f"B-{i}", T0, "S1", FraudClass.BENIGN, records[0].features) for i in (3, 1, 2)]
    ds = FeatureDataset.from_records([*records, *same_time])
    ordered = ds.sorted_by_time()
    assert list(ordered.ids[:4]) == ["B-1", "B-2", "B-3", "INV-0000"]  # ties broken by id


# --- CSV ------------------------------------------------------------------------------------------------


def test_csv_round_trip_is_bit_exact(tmp_path: Path):
    ds = synthetic_feature_dataset(150, seed=4)
    path = tmp_path / "features.csv"
    ds.to_csv(path)
    back = FeatureDataset.from_csv(path)
    for name in ("X", "y", "fraud_class", "groups", "timestamps", "ids"):
        assert np.array_equal(getattr(ds, name), getattr(back, name)), name
    assert back.sha256() == ds.sha256()
    assert back.meta["source"] == "csv:features.csv"
    assert path.read_text(encoding="utf-8").splitlines()[0] == ",".join(CSV_HEADER)


def test_sha256_ignores_row_order():
    ds = synthetic_feature_dataset(120, seed=6)
    shuffled = ds.subset(np.random.default_rng(0).permutation(len(ds)))
    assert shuffled.sha256() == ds.sha256()
    assert ds.subset(np.arange(len(ds) - 1)).sha256() != ds.sha256()


def _csv(rows: list[list[str]], header: tuple[str, ...] = CSV_HEADER) -> io.StringIO:
    lines = [",".join(header)] + [",".join(r) for r in rows]
    return io.StringIO("\n".join(lines) + "\n")


def _row(**override: str) -> list[str]:
    values = {"id": "INV-1", "submitted_at": "2025-03-01T09:00:00+00:00", "supplier": "S1", "label": "0", "fraud_class": "BENIGN"}
    values.update(override)
    return [values["id"], values["submitted_at"], values["supplier"], values["label"], values["fraud_class"]] + ["0.0"] * len(
        FEATURE_NAMES
    )


def test_csv_accepts_valid_text_and_converts_offsets_to_utc():
    ds = FeatureDataset.from_csv_text(_csv([_row(submitted_at="2025-06-01T10:00:00+01:00")]))
    assert str(ds.timestamps[0]) == "2025-06-01T09:00:00.000000"


@pytest.mark.parametrize(
    "bad",
    [
        _csv([_row()], header=tuple(reversed(CSV_HEADER))),
        _csv([_row(label="2")]),
        _csv([_row(label="1")]),  # contradicts BENIGN
        _csv([_row(submitted_at="yesterday")]),
        _csv([_row(submitted_at="2025-03-01T09:00:00")]),  # no offset
        _csv([_row()[:-1]]),
        _csv([[*_row()[:5], "nan", *_row()[6:]]]),
        _csv([[*_row()[:5], "inf", *_row()[6:]]]),
        _csv([]),
    ],
)
def test_csv_rejects_malformed_input(bad):
    with pytest.raises(ValueError):
        FeatureDataset.from_csv_text(bad)


# --- manifest labels -----------------------------------------------------------------------------------


def _manifest(tmp_path: Path, entries: list[dict]) -> Path:
    path = tmp_path / "manifest.jsonl"
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return path


def test_labels_from_manifest(tmp_path: Path):
    entries = [
        {"id": "INV-0001", "document_sha256": "AB" * 32, "label": "BENIGN", "fraud_class": "BENIGN"},
        {"id": "INV-0002", "document_sha256": "cd" * 32, "label": "FRAUD", "fraud_class": "SPOOFED_DOMAIN"},
    ]
    labels = labels_from_manifest(_manifest(tmp_path, entries))
    assert labels == {"ab" * 32: FraudClass.BENIGN, "cd" * 32: FraudClass.SPOOFED_DOMAIN}


@pytest.mark.parametrize(
    "entries",
    [
        [{"document_sha256": "xyz", "label": "BENIGN", "fraud_class": "BENIGN"}],
        [{"document_sha256": "ab" * 32, "label": "BENIGN", "fraud_class": "SPOOFED_DOMAIN"}],
        [{"document_sha256": "ab" * 32, "label": "BENIGN", "fraud_class": "UNKNOWN"}],
        [
            {"document_sha256": "ab" * 32, "label": "BENIGN", "fraud_class": "BENIGN"},
            {"document_sha256": "ab" * 32, "label": "FRAUD", "fraud_class": "DOCUMENT_TAMPERING"},
        ],
    ],
)
def test_labels_from_manifest_rejects_bad_entries(tmp_path: Path, entries):
    with pytest.raises(ValueError):
        labels_from_manifest(_manifest(tmp_path, entries))


# --- database ---------------------------------------------------------------------------------------------


class _FakeCursor:
    def __init__(self, rows):
        self._rows = rows
        self.executed: list[str] = []

    def execute(self, query, params=None):
        self.executed.append(query)

    def fetchall(self):
        return list(self._rows)


class _FakeConnection:
    def __init__(self, rows):
        self.cursor_obj = _FakeCursor(rows)

    @contextmanager
    def cursor(self, row_factory=None):
        assert row_factory is not None  # the loader must not depend on the connection's row factory
        yield self.cursor_obj


def _db_rows(public_id: str, supplier, submitted, sha: str, schema: str = FEATURE_SCHEMA_HASH, drop: str | None = None):
    return [
        (public_id, supplier, submitted, sha, schema, name, float(i % 2)) for i, name in enumerate(FEATURE_NAMES) if name != drop
    ]


UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"
UUID_C = "33333333-3333-4333-8333-333333333333"


def test_from_database_reads_current_assessments_and_joins_labels():
    rows = (
        _db_rows(UUID_B, 7, T0 + timedelta(days=1), "bb" * 32)
        + _db_rows(UUID_A, None, T0, "aa" * 32)
        + _db_rows(UUID_C, 7, T0 + timedelta(days=2), "cc" * 32)  # unlabelled: skipped
    )
    conn = _FakeConnection(rows)
    labels = {"AA" * 32: "LOOKALIKE_DOMAIN", "bb" * 32: FraudClass.BENIGN}
    ds = FeatureDataset.from_database(conn, labels)
    assert list(ds.ids) == [UUID_A, UUID_B]  # chronological
    assert list(ds.groups) == [f"~{UUID_A}", "supplier:7"]
    assert list(ds.y) == [1, 0]
    assert ds.meta == {"source": "database", "skipped_unlabelled": "1"}
    assert ds.X[0, 1] == 1.0  # values placed by name, in FEATURE_NAMES order
    query = conn.cursor_obj.executed[0]
    assert "current_assessment_id" in query and "paycheck.assessment_feature" in query and "%" not in query


def test_from_database_schema_mismatch_raises_or_skips():
    rows = _db_rows(UUID_A, 7, T0, "aa" * 32, schema="0" * 64) + _db_rows(UUID_B, 7, T0, "bb" * 32)
    labels = {"aa" * 32: "BENIGN", "bb" * 32: "SPOOFED_DOMAIN"}
    with pytest.raises(ValueError, match="schema_mismatch"):
        FeatureDataset.from_database(_FakeConnection(rows), labels)
    ds = FeatureDataset.from_database(_FakeConnection(rows), labels, on_invalid="skip")
    assert list(ds.ids) == [UUID_B]
    assert ds.meta["skipped_schema_mismatch"] == "1"


def test_from_database_incomplete_features():
    rows = _db_rows(UUID_A, 7, T0, "aa" * 32, drop="weekend") + _db_rows(UUID_B, 7, T0, "bb" * 32)
    labels = {"aa" * 32: "BENIGN", "bb" * 32: "SPOOFED_DOMAIN"}
    with pytest.raises(ValueError, match="incomplete_features"):
        FeatureDataset.from_database(_FakeConnection(rows), labels)


def test_from_database_rejects_non_digest_labels():
    with pytest.raises(ValueError):
        FeatureDataset.from_database(_FakeConnection([]), {"INV-0001": "BENIGN"})


@pytest.mark.db
def test_from_database_against_postgres(owner_conn):
    """End-to-end against the real schema (skipped without PostgreSQL)."""
    import hashlib

    user = owner_conn.execute(
        "INSERT INTO app_user (username, display_name, password_hash) VALUES ('ml.loader', 'ML Loader', '$argon2id$x')"
        " RETURNING user_id"
    ).fetchone()["user_id"]
    supplier = owner_conn.execute("INSERT INTO supplier (legal_name) VALUES ('Fictional Ltd') RETURNING supplier_id").fetchone()[
        "supplier_id"
    ]
    labels = {}
    for i, fraud in enumerate(("BENIGN", "SPOOFED_DOMAIN")):
        digest = hashlib.sha256(f"doc-{i}".encode()).digest()
        labels[digest.hex()] = fraud
        file_id = owner_conn.execute(
            "INSERT INTO stored_file (sha256, media_type, size_bytes, storage_name, uploaded_by)"
            " VALUES (%s, 'application/pdf', 100, %s, %s) RETURNING file_id",
            (digest, digest.hex(), user),
        ).fetchone()["file_id"]
        invoice = owner_conn.execute(
            "INSERT INTO invoice (source, supplier_id, file_id, uploaded_by, submitted_at)"
            " VALUES ('UPLOAD', %s, %s, %s, %s) RETURNING invoice_id",
            (supplier, file_id, user, T0 + timedelta(days=i)),
        ).fetchone()["invoice_id"]
        for version in (1, 2):  # an older, superseded assessment must be ignored
            assessment = owner_conn.execute(
                "INSERT INTO risk_assessment (invoice_id, score, band, rule_floor, hold_required, scorer, feature_schema_hash)"
                " VALUES (%s, 10, 'LOW', 0, false, 'python', %s) RETURNING assessment_id",
                (invoice, FEATURE_SCHEMA_HASH),
            ).fetchone()["assessment_id"]
            with owner_conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO assessment_feature (assessment_id, feature_name, value) VALUES (%s, %s, %s)",
                    [(assessment, name, float(version)) for name in FEATURE_NAMES],
                )
        owner_conn.execute("UPDATE invoice SET current_assessment_id = %s WHERE invoice_id = %s", (assessment, invoice))
    ds = FeatureDataset.from_database(owner_conn, labels)
    assert len(ds) == 2
    assert (ds.X == 2.0).all()  # the current (second) assessment
    assert list(ds.y) == [0, 1]
    assert set(ds.groups) == {f"supplier:{supplier}"}
