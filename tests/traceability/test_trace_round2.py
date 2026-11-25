"""Traceability: elements of the second review's controls that no component suite exercises (docs/TRACEABILITY.md §2).

* **C71** (variant A, "paid before" for policy P-2): ``paycheck.ledger.repository.mandate_paid_before`` examines at
  most ``PAID_PROOF_CANDIDATES`` (100) batch items per mandate, in batch order, and treats a mandate whose only proof
  lies beyond them as *unproven* - the fail-safe direction (two more call-backs, never fewer). The workflow suite tests
  that a fabricated batch never counts and a genuine export does; this test shows the cap and its direction: the same
  genuine, signature-verified item proves the payment behind one fabricated item, and does not behind a hundred.
* **C72** (finding N2, migration 0015): a checkpoint row is either format 1 (no ``since_seq``, no anomalies) or format
  2 with ``0 <= since_seq <= seq`` and a JSON array of at most 64 KiB. The application role may insert checkpoint
  rows, so these bounds are the database's only say over them (authenticity is the signature, checked in Python);
  the rows are inserted as the superuser with triggers off, because the CHECK holds regardless.

State is arranged with the ``Scene`` of ``test_trace_db_backstops.py`` (superuser, ``session_replication_role =
replica``); nothing here sends a statement the application would not send in production except the arrangement.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from datetime import date
from typing import Any

import psycopg
import pytest
from psycopg import sql

from paycheck.export.manifest import build_manifest, sign_manifest
from paycheck.ledger.repository import PAID_PROOF_CANDIDATES, mandate_paid_before
from tests.traceability.test_trace_db_backstops import AMOUNT, T0, Scene

pytestmark = [pytest.mark.db, pytest.mark.security]


@pytest.fixture
def scene(database: Any) -> Iterator[Scene]:
    built = Scene(database)
    try:
        yield built
    finally:
        built.su.close()


def _historical_invoice(scene: Scene) -> tuple[int, str]:
    """An invoice row that is neither BATCHED nor paying any mandate itself - only a batch item will reference it."""
    row = scene.one("INSERT INTO invoice (source, supplier_id, amount_pence, state, submitted_at) "
                    "VALUES ('HISTORICAL_IMPORT', %s, %s, 'AUTHORISED', %s) RETURNING invoice_id, public_id::text",
                    (scene.supplier, AMOUNT, T0))
    return int(row["invoice_id"]), str(row["public_id"])


def _batch(scene: Scene, manifest: bytes, signature: bytes, key_id: str, item_count: int) -> tuple[int, str]:
    digest = os.urandom(32)
    row = scene.one(
        "INSERT INTO payment_batch (created_by, payment_date, item_count, total_pence, file_sha256, manifest, signature, "
        "signing_key_id, storage_name) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING batch_id, public_id::text",
        (scene.user["approver1"], date(2026, 11, 4), item_count, AMOUNT * item_count, digest, manifest, signature,
         key_id, digest.hex()),
    )
    return int(row["batch_id"]), str(row["public_id"])


def _paid_mandate(scene: Scene, keyring: Any, *, fabricated_items: int) -> int:
    """An ACTIVE mandate with ``fabricated_items`` items in a batch whose signature is garbage, followed (later batch,
    so later in batch order) by one item listed in a genuinely signed manifest."""
    supplier = scene.one("INSERT INTO supplier (legal_name) VALUES (%s) RETURNING supplier_id",
                         (f"Ledger Test Supplier {fabricated_items} Ltd",))["supplier_id"]  # one ACTIVE mandate each
    mandate = scene.mandate("ACTIVE", "MANUAL", proposed_by=scene.user["clerk1"], activated_by=scene.user["approver1"],
                            supplier=supplier)
    fake_batch, _ = _batch(scene, b"{}", os.urandom(64), keyring.active_key_id, fabricated_items)
    for _ in range(fabricated_items):
        invoice_id, _ = _historical_invoice(scene)
        scene.su.execute("INSERT INTO payment_batch_item (batch_id, invoice_id, mandate_id, amount_pence) "
                         "VALUES (%s, %s, %s, %s)", (fake_batch, invoice_id, mandate, AMOUNT))
    invoice_id, invoice_public = _historical_invoice(scene)
    ids = scene.one("SELECT public_id::text AS mandate, encode(account_bidx, 'hex') AS mac FROM bank_mandate "
                    "WHERE mandate_id = %s", (mandate,))
    # The genuine batch row is created first so that its public id can be signed into its own manifest.
    batch, batch_public = _batch(scene, b"{}", os.urandom(64), keyring.active_key_id, 1)
    manifest = build_manifest({"batch_id": batch_public, "items": [
        {"invoice": invoice_public, "mandate": ids["mandate"], "payee_mac": ids["mac"], "amount_pence": AMOUNT}]})
    signature, key_id = sign_manifest(keyring, manifest)
    scene.su.execute("UPDATE payment_batch SET manifest = %s, signature = %s, signing_key_id = %s WHERE batch_id = %s",
                     (manifest, signature, key_id, batch))
    scene.su.execute("INSERT INTO payment_batch_item (batch_id, invoice_id, mandate_id, amount_pence) "
                     "VALUES (%s, %s, %s, %s)", (batch, invoice_id, mandate, AMOUNT))
    return mandate


def test_c71_paid_before_examines_at_most_100_items_and_fails_safe(scene, database, keyring):
    assert PAID_PROOF_CANDIDATES == 100
    proven = _paid_mandate(scene, keyring, fabricated_items=1)
    beyond_the_cap = _paid_mandate(scene, keyring, fabricated_items=PAID_PROOF_CANDIDATES)
    with psycopg.connect(database.app_dsn, autocommit=True) as app:
        app.execute("SET search_path = paycheck, pg_temp")
        # Positive control: a signature-verified manifest listing the item proves the payment...
        assert mandate_paid_before(app, keyring, proven, excluding_invoice_id=None) is True
        # ...but not when a hundred fabricated items come first: unproven, so P-2 holds for two call-backs.
        assert mandate_paid_before(app, keyring, beyond_the_cap, excluding_invoice_id=None) is False


def _checkpoint(scene: Scene, **extra: Any) -> None:
    """A checkpoint row at seq 5 with the given format-2 columns (triggers off: only the CHECK constraint applies)."""
    columns = ["seq", "head_hash", "key_id", "public_key", "signature", *extra]
    values = [5, os.urandom(32), "k1", os.urandom(32), os.urandom(64), *extra.values()]
    scene.su.execute(sql.SQL("INSERT INTO audit_checkpoint ({}) VALUES ({})").format(
        sql.SQL(", ").join(map(sql.Identifier, columns)), sql.SQL(", ").join(sql.Placeholder() * len(values))), values)


def test_c72_a_checkpoint_row_is_format_1_or_a_bounded_format_2(scene):
    # Positive controls: a format-1 row (the default) and a format-2 row with since <= seq and an anomaly array.
    _checkpoint(scene)
    _checkpoint(scene, format_version=2, since_seq=3, anomalies=json.dumps([[4, 4, "mac_invalid"]]))
    for extra in (
        {"format_version": 1, "since_seq": 0},                                   # format 1 carries no since_seq
        {"format_version": 1, "anomalies": "[]"},                                # ... and no anomaly list
        {"format_version": 2, "since_seq": 0},                                   # format 2 needs its anomaly list
        {"format_version": 2, "anomalies": "[]"},                                # ... and its since_seq
        {"format_version": 2, "since_seq": 6, "anomalies": "[]"},                # since beyond the head it certifies
        {"format_version": 2, "since_seq": -1, "anomalies": "[]"},               # a negative since
        {"format_version": 2, "since_seq": 0, "anomalies": '{"runs": []}'},      # not an array
        {"format_version": 2, "since_seq": 0, "anomalies": json.dumps([["x" * 70_000]])},  # over 64 KiB
    ):
        with pytest.raises(psycopg.errors.CheckViolation, match="audit_checkpoint_format"):
            _checkpoint(scene, **extra)
