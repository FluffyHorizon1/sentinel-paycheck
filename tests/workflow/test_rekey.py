"""Root-key retirement (#45) against a real database: a ring is rotated, ``paycheck rekey run`` moves everything it can,
and the data still decrypts, verifies and is served with the retired id removed from the ring.

The blind-index key lives on its own id (``kb``): the retiring id can never be the blind-index id (OPERATIONS 3.3).
"""

from __future__ import annotations

import csv
import io
from datetime import timedelta

import psycopg
import pytest

from paycheck.audit.verify import verify_chain
from paycheck.auth.core import SecurityCore
from paycheck.config import settings_for_tests
from paycheck.contracts import ApprovalDecision, FieldName
from paycheck.crypto import signing as crypto_signing
from paycheck.crypto.aead import FieldContext, ciphertext_key_id, encrypt_field
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.db.repositories import signing_keys as keys_repo
from paycheck.errors import IntegrityFailure
from paycheck.export.service import create_batch, download
from paycheck.ingest.service import ingest_invoice
from paycheck.policy import approvals, corrections
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from paycheck.rekey import RekeyRefused, check, cleanup, inventory, retirement_ring, run
from paycheck.rekey import service as rekey_service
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
RESIDUAL = ("retiring_key.columns", "retiring_key.signing_key_wraps", "retiring_key.payment_files",
            "payment_files.unreferenced")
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
    return all(r["tgenabled"] == "O" for r in rows)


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
        populated, workflow, rotated, db, owner_conn, settings, approver, approver2, clock):
    _ledger, batch_id = populated
    core2, workflow2 = rotated
    ring = core2.keyring
    exports = settings.exports_dir
    _name, before = download(workflow, approver.principal(), batch_id)
    assert keys_repo.revoke_active(owner_conn, approver2.user_id, now=clock.now()) is not None  # covered too
    revoked = fetch_one(owner_conn, "SELECT count(*) AS n FROM user_signing_key WHERE revoked_at IS NOT NULL")["n"]
    assert revoked >= 1

    early = check(owner_conn, ring, "k1", exports_dir=exports)  # before the run: every residual is reported
    assert not early.ok and early.failures
    assert all(early.blockers[label] > 0 for label in RESIDUAL[:3]) and early.blockers["payment_files.unreferenced"] == 0

    plan = inventory(owner_conn, ring, "k1", exports_dir=exports)
    assert plan.rekeyable > 0
    for label in ("bank_mandate.account_number_ct", "supplier_contact.phone_ct",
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
    assert not verdict.ok and set(verdict.blockers) == BLOCKERS | set(RESIDUAL)  # certificates, activations, MACs
    assert all(verdict.blockers[label] == 0 for label in RESIDUAL)
    wraps = fetch_all(owner_conn, "SELECT wrap_key_id, revoked_at IS NOT NULL AS revoked FROM user_signing_key")
    assert {r["wrap_key_id"] for r in wraps} == {"k2"} and any(r["revoked"] for r in wraps)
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


# ---------------------------------------------------------------------------------------------- payment-file storage
def _files(exports):
    return sorted(p.name for p in exports.iterdir() if not p.name.startswith("."))


def _batch_file(owner_conn):
    return fetch_one(owner_conn, "SELECT storage_name FROM payment_batch")["storage_name"]


def test_check_reports_unreferenced_files_and_cleanup_removes_them(populated, rotated, owner_conn, settings):
    ring = rotated[0].keyring
    exports = settings.exports_dir
    (original,) = _files(exports)
    stray_old = exports / ("a" * 64)  # an unreferenced copy under the retiring id
    stray_old.write_bytes((exports / original).read_bytes())
    stray_new = exports / ("b" * 64)  # an unreferenced file under the active id (as an export still committing)
    stray_new.write_bytes(encrypt_field(ring, b"x", FieldContext("payment_batch", "file", "unreferenced")))

    verdict = check(owner_conn, ring, "k1", exports_dir=exports)
    assert verdict.blockers["payment_files.unreferenced"] == 2 and verdict.blockers["retiring_key.payment_files"] == 2

    first = cleanup(owner_conn, ring, "k1", exports_dir=exports)  # default minimum age keeps the young active-id file
    assert first.deleted == [stray_old.name] and first.kept_recent == [stray_new.name] and not first.complete
    dry = cleanup(owner_conn, ring, "k1", exports_dir=exports, min_age_seconds=0, dry_run=True)
    assert dry.deleted == [stray_new.name] and stray_new.exists()
    second = cleanup(owner_conn, ring, "k1", exports_dir=exports, min_age_seconds=0)
    assert second.deleted == [stray_new.name] and second.complete
    assert cleanup(owner_conn, ring, "k1", exports_dir=exports, min_age_seconds=0).deleted == []  # idempotent
    assert _files(exports) == [original] == [_batch_file(owner_conn)]
    assert check(owner_conn, ring, "k1", exports_dir=exports).blockers["payment_files.unreferenced"] == 0


def test_interruption_between_commit_and_delete_is_resumed_by_the_next_run(populated, rotated, owner_conn, settings,
                                                                           monkeypatch):
    ring = rotated[0].keyring
    exports = settings.exports_dir
    (old,) = _files(exports)
    real_remove = rekey_service._remove

    def interrupted(directory, name):
        raise RuntimeError("simulated interruption")

    monkeypatch.setattr(rekey_service, "_remove", interrupted)
    with pytest.raises(RuntimeError):
        run(owner_conn, ring, "k1", exports_dir=exports)
    new = _batch_file(owner_conn)
    assert new != old and set(_files(exports)) == {old, new}  # the row points at the new file; the old one remains
    stuck = check(owner_conn, ring, "k1", exports_dir=exports)
    assert stuck.blockers["retiring_key.payment_files"] == 1 and stuck.blockers["payment_files.unreferenced"] == 1

    monkeypatch.setattr(rekey_service, "_remove", real_remove)
    resumed = run(owner_conn, ring, "k1", exports_dir=exports)
    assert resumed.complete and resumed.payment_files == 0
    assert _files(exports) == [new]
    after = check(owner_conn, ring, "k1", exports_dir=exports)
    assert after.blockers["retiring_key.payment_files"] == 0 and after.blockers["payment_files.unreferenced"] == 0


def test_a_failed_delete_is_a_blocker_until_cleanup_succeeds(populated, rotated, owner_conn, settings, monkeypatch):
    ring = rotated[0].keyring
    exports = settings.exports_dir
    (old,) = _files(exports)
    monkeypatch.setattr(rekey_service, "_remove", lambda directory, name: False)
    report = run(owner_conn, ring, "k1", exports_dir=exports)
    assert report.payment_files == 1 and report.old_files_left == [old] and not report.complete
    assert check(owner_conn, ring, "k1", exports_dir=exports).blockers["retiring_key.payment_files"] == 1
    failed = cleanup(owner_conn, ring, "k1", exports_dir=exports)
    assert failed.failed == [old] and not failed.complete

    monkeypatch.undo()
    done = cleanup(owner_conn, ring, "k1", exports_dir=exports)
    assert done.deleted == [old] and done.complete
    assert check(owner_conn, ring, "k1", exports_dir=exports).blockers["retiring_key.payment_files"] == 0


def test_interruption_before_commit_leaves_only_an_unreferenced_new_file(populated, rotated, owner_conn, settings,
                                                                          monkeypatch):
    ring = rotated[0].keyring
    exports = settings.exports_dir
    (old,) = _files(exports)
    real_unguarded = rekey_service._unguarded

    def failing(conn, table):
        if table == "payment_batch":
            raise RuntimeError("simulated interruption")
        return real_unguarded(conn, table)

    monkeypatch.setattr(rekey_service, "_unguarded", failing)
    with pytest.raises(RuntimeError):
        run(owner_conn, ring, "k1", exports_dir=exports)
    assert _batch_file(owner_conn) == old and len(_files(exports)) == 2
    assert check(owner_conn, ring, "k1", exports_dir=exports).blockers["payment_files.unreferenced"] == 1

    monkeypatch.setattr(rekey_service, "_unguarded", real_unguarded)
    assert cleanup(owner_conn, ring, "k1", exports_dir=exports, min_age_seconds=0).complete
    assert _files(exports) == [old]
    assert run(owner_conn, ring, "k1", exports_dir=exports).complete
    final = check(owner_conn, ring, "k1", exports_dir=exports)
    assert final.blockers["retiring_key.payment_files"] == 0 and final.blockers["payment_files.unreferenced"] == 0


def _reported(verdict, *labels: str) -> bool:
    return any(verdict.failures.get(label, 0) >= 1 or verdict.blockers.get(label, 0) >= 1 for label in labels)


def test_covers_revoked_rows(populated, rotated, owner_conn, settings, approver2, clock):
    """A completed run covers revoked rows."""
    ring = rotated[0].keyring
    assert keys_repo.revoke_active(owner_conn, approver2.user_id, now=clock.now()) is not None
    run(owner_conn, ring, "k1", exports_dir=settings.exports_dir)
    rows = fetch_all(owner_conn, "SELECT wrap_key_id, revoked_at IS NOT NULL AS revoked FROM user_signing_key")
    assert any(row["revoked"] for row in rows)
    assert all(row["wrap_key_id"] != "k1" for row in rows)


def test_check_reports_rows_still_on_the_retiring_id(
        populated, rotated, owner_conn, settings, approver2, clock, database):
    """check reports an envelope row that still names the retiring id."""
    ring = rotated[0].keyring
    assert keys_repo.revoke_active(owner_conn, approver2.user_id, now=clock.now()) is not None
    run(owner_conn, ring, "k1", exports_dir=settings.exports_dir)
    with psycopg.connect(database.admin_dsn, autocommit=True) as admin:
        admin.execute("SET search_path = paycheck")
        admin.execute("SET session_replication_role = replica")
        admin.execute("UPDATE user_signing_key SET wrap_key_id = 'k1' WHERE revoked_at IS NOT NULL")
    verdict = check(owner_conn, ring, "k1", exports_dir=settings.exports_dir)
    assert _reported(verdict, "user_signing_key.wrapped_private_key", "retiring_key.signing_key_wraps")


def test_run_removes_previous_payment_files(populated, rotated, owner_conn, settings):
    """After a run, the previous file for each row is gone."""
    ring = rotated[0].keyring
    exports = settings.exports_dir
    (old,) = _files(exports)
    report = run(owner_conn, ring, "k1", exports_dir=exports)
    current = _batch_file(owner_conn)
    assert report.old_files_left == []
    assert old not in _files(exports) and _files(exports) == [current]


@pytest.mark.xfail(strict=True, reason="pending #91 update")
def test_check_reports_leftover_files(populated, rotated, owner_conn, settings, monkeypatch):
    """When removing the previous file fails, check reports the leftover file."""
    ring = rotated[0].keyring
    exports = settings.exports_dir
    (old,) = _files(exports)
    monkeypatch.setattr(rekey_service, "_remove", lambda directory, name: False)
    run(owner_conn, ring, "k1", exports_dir=exports)
    assert old in _files(exports)
    verdict = check(owner_conn, ring, "k1", exports_dir=exports)
    assert _reported(verdict, "retiring_key.payment_files", "payment_files.unreferenced")


@pytest.mark.xfail(strict=True, reason="pending #91 update")
def test_uncommitted_payment_file_is_cleaned_or_reported(populated, rotated, owner_conn, settings, monkeypatch):
    """A file written and not committed is cleaned up on the next run, or check reports it."""
    ring = rotated[0].keyring
    exports = settings.exports_dir
    (old,) = _files(exports)
    real_unguarded = rekey_service._unguarded

    def failing(conn, table):
        if table == "payment_batch":
            raise RuntimeError("simulated interruption")
        return real_unguarded(conn, table)

    monkeypatch.setattr(rekey_service, "_unguarded", failing)
    with pytest.raises(RuntimeError):
        run(owner_conn, ring, "k1", exports_dir=exports)
    assert _batch_file(owner_conn) == old and len(_files(exports)) == 2

    monkeypatch.setattr(rekey_service, "_unguarded", real_unguarded)
    run(owner_conn, ring, "k1", exports_dir=exports)
    current = _batch_file(owner_conn)
    leftover = [name for name in _files(exports) if name != current]
    verdict = check(owner_conn, ring, "k1", exports_dir=exports)
    assert leftover == [] or _reported(verdict, "payment_files.unreferenced", "retiring_key.payment_files")
