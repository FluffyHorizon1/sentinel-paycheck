"""Root-key retirement (#45) against a real database: a ring is rotated, ``paycheck rekey run`` moves everything it can,
and the data still decrypts, verifies and is served with the retired id removed from the ring.

The blind-index key lives on its own id (``kb``): the retiring id can never be the blind-index id (OPERATIONS 3.3).
"""

from __future__ import annotations

import csv
import io
from datetime import timedelta

import pytest

from paycheck.audit.verify import verify_chain
from paycheck.auth.core import SecurityCore
from paycheck.config import settings_for_tests
from paycheck.contracts import ApprovalDecision, FieldName
from paycheck.crypto import signing as crypto_signing
from paycheck.crypto.aead import ciphertext_key_id
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.db.repositories import signing_keys as keys_repo
from paycheck.errors import IntegrityFailure
from paycheck.export.service import create_batch, download
from paycheck.ingest.service import ingest_invoice
from paycheck.policy import approvals, corrections
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from paycheck.rekey import RekeyRefused, check, inventory, retirement_ring, run
from paycheck.rekey.registry import COLUMNS
from tests.workflow.workflow_kit import (
    KIT_PASSWORD,
    SHARED_ANALYSER,
    add_verified_number,
    invoice_pdf,
    monthly_history,
    seed_supplier,
)

pytestmark = [pytest.mark.db, pytest.mark.security]

KEYS = {"k1": b"\x11" * 32, "k2": b"\x22" * 32, "kb": b"\x33" * 32}
BLOCKERS = {"user_signing_key.cert_key_id", "mandate_activation.import_key_id", "contact_verification.import_key_id",
            "payment_batch.signing_key_id", "audit_checkpoint.key_id", "audit_event.mac"}


def _settings(request, tmp_path, *, ids, active):
    overrides: dict[str, object] = {
        "data_dir": tmp_path / "var", "model_dir": tmp_path / "models", "active_key_id": active,
        "blind_index_key_id": "kb", "root_keys": {k: KEYS[k] for k in ids},
        "database_url": request.getfixturevalue("database").app_dsn,
    }
    return settings_for_tests(**overrides)


@pytest.fixture
def settings(request, tmp_path):
    """Before the rotation: ring {k1, kb}, active k1 (shadows the root fixture)."""
    return _settings(request, tmp_path, ids=("k1", "kb"), active="k1")


@pytest.fixture
def rotated(request, tmp_path, db, clock):
    """After the rotation: ring {k1, k2, kb}, active k2, over the same database and data directory."""
    settings = _settings(request, tmp_path, ids=("k1", "k2", "kb"), active="k2")
    core = SecurityCore.build(settings, db, clock=clock)
    return core, WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER)


def _user_triggers_enabled(owner_conn, table):
    rows = fetch_all(owner_conn, "SELECT tgenabled FROM pg_trigger WHERE tgrelid = %s::regclass AND NOT tgisinternal",
                     (table,))
    return bool(rows) and all(r["tgenabled"] == "O" for r in rows)


@pytest.fixture
def populated(workflow, db, owner_conn, keyring, clerk, approver, approver2, clock):
    """Every kind of artefact, all sealed under k1: mandate, call-back number (+ verification note), extracted fields,
    a correction, an approval comment, TOTP secrets, approval keys and an encrypted payment file."""
    from tests.workflow.test_workflow_flows import _required

    ledger = seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    add_verified_number(workflow, ledger.public_id, clerk, [approver, approver2], clock, phone="+442079460001")
    result = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf())
    with db.connection() as conn:
        invoice = get_invoice(conn, result.invoice_public_id)
    corrections.correct_field(workflow, clerk.principal(), invoice.public_id, FieldName.TOTAL_AMOUNT, value="131250",
                              reason="Total re-keyed after reading the PDF again", state_version=invoice.state_version)
    with db.connection() as conn:
        invoice = get_invoice(conn, result.invoice_public_id)
    approvals.approve(workflow, clerk.principal(), invoice.public_id, stage=1, decision=ApprovalDecision.APPROVE,
                      password=clerk.password, totp_code=clerk.next_totp(clock), acknowledged=[],
                      comment="Checked against the purchase order", state_version=invoice.state_version)
    with db.connection() as conn:
        invoice = get_invoice(conn, result.invoice_public_id)
    approvals.approve(workflow, approver.principal(), invoice.public_id, stage=2, decision=ApprovalDecision.APPROVE,
                      password=approver.password, totp_code=approver.next_totp(clock),
                      acknowledged=list(_required(workflow, invoice.public_id)), comment=None,
                      state_version=invoice.state_version)
    batch_id = create_batch(workflow, approver.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=2),
                            password=approver.password, totp_code=approver.next_totp(clock))
    return ledger, batch_id


def test_run_moves_everything_it_can_and_those_columns_no_longer_need_the_id(
        populated, workflow, rotated, db, owner_conn, settings, approver):
    _ledger, batch_id = populated
    core2, workflow2 = rotated
    ring = core2.keyring
    exports = settings.exports_dir
    _name, before = download(workflow, approver.principal(), batch_id)

    plan = inventory(owner_conn, ring, "k1", exports_dir=exports)
    assert plan.rekeyable > 0
    for label in ("bank_mandate.iban_ct", "bank_mandate.account_number_ct", "supplier_contact.phone_ct",
                  "extracted_field.value_ct", "field_correction.new_value_ct", "approval.comment_ct",
                  "mfa_totp.secret_ct", "contact_verification.source_note_ct", "field_correction.reason_ct"):
        assert plan.columns[label].get("k1", 0) > 0, label
    assert plan.payment_files == {"k1": 1} and plan.signing_key_wraps.get("k1", 0) >= 3
    assert set(plan.blockers) == BLOCKERS
    assert plan.blockers["audit_event.mac"] > 0 and plan.blockers["user_signing_key.cert_key_id"] > 0

    dry = run(owner_conn, ring, "k1", exports_dir=exports, dry_run=True)
    assert dry.dry_run and dry.total == plan.rekeyable
    assert inventory(owner_conn, ring, "k1", exports_dir=exports).rekeyable == plan.rekeyable  # nothing written

    report = run(owner_conn, ring, "k1", exports_dir=exports, audit=core2.audit)
    assert report.total == plan.rekeyable and report.old_files_left == []
    after = inventory(owner_conn, ring, "k1", exports_dir=exports)
    assert after.rekeyable == 0
    assert all(set(counts) <= {"k2"} for counts in after.columns.values())
    assert after.payment_files == {"k2": 1}
    assert run(owner_conn, ring, "k1", exports_dir=exports).total == 0  # idempotent

    # Every value, the payment file and every live approval key opens with k1 gone from the ring.
    verdict = check(owner_conn, ring, "k1", exports_dir=exports)
    assert verdict.failures == {} and verdict.checked > 0
    assert not verdict.ok and set(verdict.blockers) == BLOCKERS  # certificates, import activations, MACs: still k1
    only_new = retirement_ring(ring, "k1")
    with db.connection() as conn:
        for user in fetch_all(conn, "SELECT user_id FROM app_user"):
            row = keys_repo.get_active(conn, user["user_id"])
            if row is not None:
                assert row.wrap_key_id == "k2" and row.cert_key_id == "k1"  # certificate untouched
                crypto_signing.unwrap_signing_key(row.envelope(), password=KIT_PASSWORD, user_ref=row.owner_public_id or "",
                                                  keyring=only_new)

    # The application, now on the new ring, serves the same payment file and the chain still verifies.
    _name, after_file = download(workflow2, approver.principal(), batch_id)
    assert after_file == before and list(csv.reader(io.StringIO(after_file.decode())))[1][0]
    with db.connection() as conn:
        chain = verify_chain(conn, ring)
        event = fetch_one(conn, "SELECT count(*) AS n FROM audit_event WHERE action = 'keys.rekey.completed'")
    assert chain.ok and event["n"] == 1


def test_refuses_the_active_blind_index_and_unknown_ids(rotated, owner_conn, settings):
    ring = rotated[0].keyring
    for retire in ("k2", "kb", "k9"):
        with pytest.raises(RekeyRefused):
            run(owner_conn, ring, retire, exports_dir=settings.exports_dir)
        with pytest.raises(RekeyRefused):
            inventory(owner_conn, ring, retire, exports_dir=settings.exports_dir)


def test_a_value_that_fails_authentication_aborts_with_nothing_written_and_the_guards_still_on(
        db, owner_conn, keyring, clock, rotated, database, settings):
    import psycopg

    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 2))
    ring = rotated[0].keyring
    with psycopg.connect(database.admin_dsn, autocommit=True) as admin:  # a superuser plants a damaged ciphertext
        admin.execute("SET search_path = paycheck")
        admin.execute("SET session_replication_role = replica")  # skip the guards for this one write
        admin.execute("UPDATE supplier_contact SET phone_ct = substring(phone_ct FROM 1 FOR octet_length(phone_ct) - 1) "
                      "|| '\\x00'::bytea")
    before = fetch_all(owner_conn, "SELECT contact_id, phone_ct FROM supplier_contact ORDER BY contact_id")
    with pytest.raises(IntegrityFailure):
        run(owner_conn, ring, "k1", exports_dir=settings.exports_dir)
    assert fetch_all(owner_conn, "SELECT contact_id, phone_ct FROM supplier_contact ORDER BY contact_id") == before
    for table in sorted({c.table for c in COLUMNS}):
        assert _user_triggers_enabled(owner_conn, table), table
    assert all(ciphertext_key_id(bytes(r["phone_ct"])) == "k1" for r in before)


def test_a_payment_file_that_was_altered_stops_the_run(populated, rotated, owner_conn, settings):
    ring = rotated[0].keyring
    (path,) = sorted(settings.exports_dir.iterdir())
    path.write_bytes(path.read_bytes()[:-1] + b"\x00")
    with pytest.raises(IntegrityFailure):
        run(owner_conn, ring, "k1", exports_dir=settings.exports_dir)
    assert check(owner_conn, ring, "k1", exports_dir=settings.exports_dir).failures.get("payment_batch.file") == 1
