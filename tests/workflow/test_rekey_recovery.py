"""Failure-mode coverage for root-key retirement (#45).

``test_rekey.py`` covers a finished run, a second run that finds nothing left to move, refusal of the active,
blind-index and unknown ids, and a single damaged ciphertext. It does not cover a failure after a successful
update in the same batch, a resume from a committed prefix of a column or of the live approval-key envelopes, or a
ring whose retiring id is present but holds different key bytes.

These tests call the real ``run`` on PostgreSQL 16. A failed batch rolls back (earlier committed batches stay).
A later ``run`` continues from the rows still sealed under the retiring id.
"""

from __future__ import annotations

from datetime import UTC, datetime

import psycopg
import pytest

from paycheck.auth.core import SecurityCore
from paycheck.config import settings_for_tests
from paycheck.crypto.aead import FieldContext, ciphertext_key_id, decrypt_field
from paycheck.crypto.keys import Keyring
from paycheck.crypto.signing import unwrap_signing_key
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.db.repositories import signing_keys as keys_repo
from paycheck.errors import ConfigurationError, IntegrityFailure
from paycheck.policy.contact_statement import import_contact
from paycheck.rekey import check, retirement_ring, run
from paycheck.rekey import service as rekey_service
from paycheck.rekey.registry import COLUMNS
from tests.workflow.workflow_kit import KIT_PASSWORD, seed_supplier

pytestmark = [pytest.mark.db, pytest.mark.security]

KEYS = {"k1": b"\x11" * 32, "k2": b"\x22" * 32, "kb": b"\x33" * 32}
PHONE = "supplier_contact.phone_ct"
NAME = "supplier_contact.contact_name_ct"
EXTRA_CONTACTS = (
    ("Warehouse", "+441632960102", "Sam Example"),
    ("Dispatch", "+441632960103", "Ned Example"),
)


def _settings(request, tmp_path, *, ids, active):
    overrides: dict[str, object] = {
        "data_dir": tmp_path / "var", "model_dir": tmp_path / "models", "active_key_id": active,
        "blind_index_key_id": "kb", "root_keys": {k: KEYS[k] for k in ids},
        "database_url": request.getfixturevalue("database").app_dsn,
    }
    return settings_for_tests(**overrides)


@pytest.fixture
def settings(request, tmp_path):
    """Ring before the rotation: {k1, kb}, active k1."""
    return _settings(request, tmp_path, ids=("k1", "kb"), active="k1")


@pytest.fixture
def rotated(request, tmp_path, db, clock):
    """Ring after the rotation: {k1, k2, kb}, active k2, over the same database."""
    settings = _settings(request, tmp_path, ids=("k1", "k2", "kb"), active="k2")
    return SecurityCore.build(settings, db, clock=clock)


def _triggers_enabled(owner_conn) -> None:
    tables = sorted({column.table for column in COLUMNS} | {"user_signing_key"})
    for table in tables:
        rows = fetch_all(owner_conn,
                         "SELECT tgenabled FROM pg_trigger WHERE tgrelid = %s::regclass AND NOT tgisinternal",
                         (table,))
        assert all(row["tgenabled"] == "O" for row in rows), table


def _rekey_events(owner_conn) -> int:
    row = fetch_one(owner_conn, "SELECT count(*) AS n FROM audit_event WHERE action = 'keys.rekey.completed'")
    return int(row["n"]) if row else 0


def _column_bytes(owner_conn) -> dict[str, tuple[tuple[object, ...], ...]]:
    found: dict[str, tuple[tuple[object, ...], ...]] = {}
    for column in COLUMNS:
        rows = fetch_all(owner_conn, column.select_sql(key_id_filter=False, limit=False))
        found[column.label] = tuple((column.row_key(row), bytes(row["ct"])) for row in rows)
    return found


def _contacts(owner_conn):
    return fetch_all(owner_conn,
                     "SELECT contact_id, public_id::text AS public_id, phone_ct, contact_name_ct "
                     "FROM supplier_contact ORDER BY contact_id")


def _mandates(owner_conn):
    return fetch_all(owner_conn,
                     "SELECT mandate_id, public_id::text AS public_id, account_number_ct "
                     "FROM bank_mandate ORDER BY mandate_id")


def _wraps(owner_conn):
    """Every approval-key envelope, revoked rows included."""
    return fetch_all(
        owner_conn,
        "SELECT k.signing_key_id, k.wrap_key_id, k.wrapped_private_key, "
        "k.revoked_at IS NOT NULL AS revoked, u.public_id::text AS owner "
        "FROM user_signing_key k JOIN app_user u ON u.user_id = k.user_id "
        "ORDER BY k.signing_key_id",
    )


def _field(ring, blob, table: str, column: str, owner: str) -> str:
    return decrypt_field(ring, bytes(blob), FieldContext(table, column, owner))


def _seed_three_contacts(db, owner_conn, keyring):
    seeded = seed_supplier(db, owner_conn, keyring)
    imported = datetime(2024, 1, 3, 9, 0, tzinfo=UTC)
    for label, phone, name in EXTRA_CONTACTS:
        with owner_conn.transaction():
            import_contact(owner_conn, keyring, supplier_id=seeded.supplier_id, label=label, phone=phone,
                           contact_name=name, imported_at=imported)
    contacts = _contacts(owner_conn)
    assert len(contacts) == 3
    assert all(ciphertext_key_id(bytes(row["phone_ct"])) == "k1" for row in contacts)
    return seeded, contacts


def _phone_column():
    return next(column for column in COLUMNS if column.label == PHONE)


# ---------------------------------------------------------------------------------------------- rollback
def test_failure_inside_a_batch_rolls_back_and_the_old_key_still_opens_what_did_not_commit(
        db, owner_conn, keyring, rotated, database, settings):
    """Three phones share one batch. The last ciphertext is damaged after the first two would have been rewritten.

    The phone batch rolls back, so every phone byte is unchanged and the undamaged phones still open under k1.
    The contact-name batch has already committed, so those values open under k2. The mandate column, which ``run``
    has not reached, still opens under k1. User triggers are enabled again and no retirement audit event is written.
    """
    ring = rotated.keyring
    _seed_three_contacts(db, owner_conn, keyring)
    contacts = _contacts(owner_conn)
    phones_before = {row["contact_id"]: bytes(row["phone_ct"]) for row in contacts}
    names_before = {row["contact_id"]: bytes(row["contact_name_ct"]) for row in contacts}
    phone_plain = {row["contact_id"]: _field(keyring, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"])
                   for row in contacts}
    name_plain = {row["contact_id"]: _field(keyring, row["contact_name_ct"], "supplier_contact", "contact_name_ct",
                                            row["public_id"]) for row in contacts}
    mandates = _mandates(owner_conn)
    mandate_before = {row["mandate_id"]: bytes(row["account_number_ct"]) for row in mandates}
    mandate_plain = {row["mandate_id"]: _field(keyring, row["account_number_ct"], "bank_mandate", "account_number_ct",
                                               row["public_id"]) for row in mandates}

    last_id = contacts[-1]["contact_id"]
    phone_column = _phone_column()
    selected = fetch_all(owner_conn, phone_column.select_sql(key_id_filter=True, limit=False), ("k1",))
    assert [phone_column.row_key(row)[0] for row in selected][-1] == last_id
    assert len(selected) == 3

    with psycopg.connect(database.admin_dsn, autocommit=True) as admin:
        admin.execute("SET search_path = paycheck")
        admin.execute("SET session_replication_role = replica")
        admin.execute(
            "UPDATE supplier_contact SET phone_ct = substring(phone_ct FROM 1 FOR octet_length(phone_ct) - 1) "
            "|| '\\x00'::bytea WHERE contact_id = %s",
            (last_id,),
        )
    planted = {row["contact_id"]: bytes(row["phone_ct"]) for row in _contacts(owner_conn)}
    assert planted[last_id] != phones_before[last_id]
    assert all(planted[cid] == phones_before[cid] for cid in planted if cid != last_id)

    with pytest.raises(IntegrityFailure) as caught:
        run(owner_conn, ring, "k1", exports_dir=settings.exports_dir, audit=rotated.audit)
    assert caught.value.detail is not None and "authentication failed" in caught.value.detail
    assert PHONE in caught.value.detail

    assert {row["contact_id"]: bytes(row["phone_ct"]) for row in _contacts(owner_conn)} == planted
    only_new = retirement_ring(ring, "k1")
    for row in _contacts(owner_conn):
        cid = row["contact_id"]
        assert bytes(row["contact_name_ct"]) != names_before[cid]
        assert ciphertext_key_id(bytes(row["contact_name_ct"])) == "k2"
        assert _field(only_new, row["contact_name_ct"], "supplier_contact", "contact_name_ct",
                      row["public_id"]) == name_plain[cid]
        if cid == last_id:
            with pytest.raises(IntegrityFailure):
                _field(keyring, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"])
            continue
        assert ciphertext_key_id(bytes(row["phone_ct"])) == "k1"
        assert _field(keyring, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"]) == phone_plain[cid]
        with pytest.raises(ConfigurationError):
            _field(only_new, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"])

    mandates_after = _mandates(owner_conn)
    assert {row["mandate_id"]: bytes(row["account_number_ct"]) for row in mandates_after} == mandate_before
    for row in mandates_after:
        assert ciphertext_key_id(bytes(row["account_number_ct"])) == "k1"
        assert _field(keyring, row["account_number_ct"], "bank_mandate", "account_number_ct",
                      row["public_id"]) == mandate_plain[row["mandate_id"]]
    _triggers_enabled(owner_conn)
    assert _rekey_events(owner_conn) == 0


# ---------------------------------------------------------------------------------------------- resume
def test_interrupted_field_batch_resumes_without_rewriting_done_rows_or_skipping_the_rest(
        db, owner_conn, keyring, rotated, settings, monkeypatch):
    """batch_size 2 commits the first two phones, then the third batch raises before it writes.

    The resumed run moves only the remaining phone. The two ciphertext values already stored are byte-for-byte
    unchanged, every original plaintext is still present, and a third run moves nothing.
    """
    ring = rotated.keyring
    _seed_three_contacts(db, owner_conn, keyring)
    plain = {row["contact_id"]: _field(keyring, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"])
             for row in _contacts(owner_conn)}

    real = rekey_service._reseal
    seen = {"n": 0}

    def fail_on_the_third_phone(keyring, blob, context):
        if context.column == "phone_ct":
            if seen["n"] >= 2:
                raise IntegrityFailure(detail="injected interruption before the third phone")
            seen["n"] += 1
        return real(keyring, blob, context)

    monkeypatch.setattr(rekey_service, "_reseal", fail_on_the_third_phone)
    with pytest.raises(IntegrityFailure) as caught:
        run(owner_conn, ring, "k1", exports_dir=settings.exports_dir, audit=rotated.audit, batch_size=2)
    assert caught.value.detail == "injected interruption before the third phone"
    assert seen["n"] == 2

    mid = _contacts(owner_conn)
    moved = [row for row in mid if ciphertext_key_id(bytes(row["phone_ct"])) == "k2"]
    stayed = [row for row in mid if ciphertext_key_id(bytes(row["phone_ct"])) == "k1"]
    assert [row["contact_id"] for row in moved] == [row["contact_id"] for row in mid[:2]]
    assert [row["contact_id"] for row in stayed] == [mid[-1]["contact_id"]]
    moved_bytes = {row["contact_id"]: bytes(row["phone_ct"]) for row in moved}
    only_new = retirement_ring(ring, "k1")
    for row in moved:
        assert _field(only_new, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"]) == plain[row["contact_id"]]
    for row in stayed:
        assert _field(keyring, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"]) == plain[row["contact_id"]]
    assert _rekey_events(owner_conn) == 0
    _triggers_enabled(owner_conn)
    names_before_resume = {row["contact_id"]: bytes(row["contact_name_ct"]) for row in mid}

    monkeypatch.undo()
    resumed = run(owner_conn, ring, "k1", exports_dir=settings.exports_dir, audit=rotated.audit, batch_size=2)
    assert resumed.fields[PHONE] == 1
    assert resumed.signing_key_wraps == 0
    done = _contacts(owner_conn)
    assert {row["contact_id"] for row in done} == set(plain)
    for row in done:
        assert ciphertext_key_id(bytes(row["phone_ct"])) == "k2"
        assert _field(only_new, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"]) == plain[row["contact_id"]]
        if row["contact_id"] in moved_bytes:
            assert bytes(row["phone_ct"]) == moved_bytes[row["contact_id"]]
        assert bytes(row["contact_name_ct"]) == names_before_resume[row["contact_id"]]
    assert _rekey_events(owner_conn) == 1
    verdict = check(owner_conn, ring, "k1", exports_dir=settings.exports_dir)
    assert PHONE not in verdict.failures and NAME not in verdict.failures

    again = run(owner_conn, ring, "k1", exports_dir=settings.exports_dir, batch_size=2)
    assert again.fields[PHONE] == 0 and again.total == 0
    assert {row["contact_id"]: bytes(row["phone_ct"]) for row in _contacts(owner_conn)} == {
        row["contact_id"]: bytes(row["phone_ct"]) for row in done}


def test_interrupted_wrap_batch_resumes_without_rewrapping_the_key_already_moved(
        clerk, approver, approver2, db, owner_conn, rotated, settings, monkeypatch, clock):
    """One batch per envelope, including a revoked row. The second re-wrap raises before its update commits.

    The first envelope stays byte-for-byte as the resumed run moves the others, revoked row included. Each live key
    still unwraps with the user's password under the ring that no longer holds k1, and a further run wraps nothing.
    """
    ring = rotated.keyring
    assert keys_repo.revoke_active(owner_conn, approver2.user_id, now=clock.now()) is not None
    before = _wraps(owner_conn)
    assert len(before) == 3 and any(row["revoked"] for row in before)
    assert all(row["wrap_key_id"] == "k1" for row in before)
    before_bytes = {row["signing_key_id"]: bytes(row["wrapped_private_key"]) for row in before}

    real = rekey_service.crypto_signing.rewrap_server_layer
    seen = {"n": 0}

    def fail_on_the_second_wrap(*args, **kwargs):
        seen["n"] += 1
        if seen["n"] > 1:
            raise IntegrityFailure(detail="injected interruption before the second wrap")
        return real(*args, **kwargs)

    monkeypatch.setattr(rekey_service.crypto_signing, "rewrap_server_layer", fail_on_the_second_wrap)
    with pytest.raises(IntegrityFailure) as caught:
        run(owner_conn, ring, "k1", exports_dir=settings.exports_dir, audit=rotated.audit, batch_size=1)
    assert caught.value.detail == "injected interruption before the second wrap"

    mid = _wraps(owner_conn)
    assert [row["wrap_key_id"] for row in mid] == ["k2", "k1", "k1"]
    assert bytes(mid[0]["wrapped_private_key"]) != before_bytes[mid[0]["signing_key_id"]]
    assert bytes(mid[1]["wrapped_private_key"]) == before_bytes[mid[1]["signing_key_id"]]
    assert bytes(mid[2]["wrapped_private_key"]) == before_bytes[mid[2]["signing_key_id"]]
    kept = bytes(mid[0]["wrapped_private_key"])
    totp_mid = _column_bytes(owner_conn)["mfa_totp.secret_ct"]
    only_new = retirement_ring(ring, "k1")
    users = {user.public_id: user for user in (clerk, approver, approver2)}
    if not mid[0]["revoked"]:
        _open_wrap(db, users[str(mid[0]["owner"])], only_new)
    for row in mid[1:]:
        if row["revoked"]:
            continue
        stayed = users[str(row["owner"])]
        _open_wrap(db, stayed, ring)
        with pytest.raises(ConfigurationError):
            _open_wrap(db, stayed, only_new)
    assert _rekey_events(owner_conn) == 0
    _triggers_enabled(owner_conn)

    monkeypatch.undo()
    resumed = run(owner_conn, ring, "k1", exports_dir=settings.exports_dir, audit=rotated.audit, batch_size=1)
    assert resumed.signing_key_wraps == 2
    done = _wraps(owner_conn)
    assert all(row["wrap_key_id"] == "k2" for row in done)
    assert any(row["revoked"] for row in done)
    assert bytes(done[0]["wrapped_private_key"]) == kept
    assert _column_bytes(owner_conn)["mfa_totp.secret_ct"] == totp_mid
    for row in done:
        if not row["revoked"]:
            assert _open_wrap(db, users[str(row["owner"])], only_new) == "k2"
    assert _rekey_events(owner_conn) == 1
    verdict = check(owner_conn, ring, "k1", exports_dir=settings.exports_dir)
    assert "user_signing_key.wrapped_private_key" not in verdict.failures
    assert verdict.blockers["retiring_key.signing_key_wraps"] == 0

    again = run(owner_conn, ring, "k1", exports_dir=settings.exports_dir, batch_size=1)
    assert again.signing_key_wraps == 0
    assert [bytes(row["wrapped_private_key"]) for row in _wraps(owner_conn)] == [
        bytes(row["wrapped_private_key"]) for row in done]


def _open_wrap(db, user, ring) -> str:
    with db.connection() as conn:
        row = keys_repo.get_active(conn, user.user_id)
        assert row is not None
        unwrap_signing_key(row.envelope(), password=KIT_PASSWORD, user_ref=row.owner_public_id or "", keyring=ring)
        return row.wrap_key_id


# ---------------------------------------------------------------------------------------------- wrong key
def test_wrong_missing_or_still_active_key_fails_with_a_clear_error_and_writes_nothing(
        db, owner_conn, keyring, rotated, settings):
    """A missing id, the id that is still active, and the right id with the wrong bytes all leave every ciphertext
    untouched. The refusal names the reason. Wrong bytes fail closed on authentication of the first value."""
    ring = rotated.keyring
    _seed_three_contacts(db, owner_conn, keyring)
    snap = _column_bytes(owner_conn)
    wraps = [(row["signing_key_id"], row["wrap_key_id"], bytes(row["wrapped_private_key"])) for row in _wraps(owner_conn)]
    plain = {row["contact_id"]: _field(keyring, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"])
             for row in _contacts(owner_conn)}

    with pytest.raises(rekey_service.RekeyRefused, match="not in the ring"):
        run(owner_conn, ring, "kmissing", exports_dir=settings.exports_dir, audit=rotated.audit)
    with pytest.raises(rekey_service.RekeyRefused, match="active id"):
        run(owner_conn, keyring, "k1", exports_dir=settings.exports_dir, audit=rotated.audit)
    with pytest.raises(rekey_service.RekeyRefused, match="blind-index"):
        run(owner_conn, ring, "kb", exports_dir=settings.exports_dir, audit=rotated.audit)
    assert _column_bytes(owner_conn) == snap
    assert _rekey_events(owner_conn) == 0

    wrong = Keyring(root_keys={"k1": b"\x9a" * 32, "k2": KEYS["k2"], "kb": KEYS["kb"]},
                    active_key_id="k2", blind_index_key_id="kb")
    with pytest.raises(IntegrityFailure) as caught:
        run(owner_conn, wrong, "k1", exports_dir=settings.exports_dir, audit=rotated.audit)
    assert caught.value.detail is not None
    assert "authentication failed" in caught.value.detail and NAME in caught.value.detail
    assert _column_bytes(owner_conn) == snap
    assert [(row["signing_key_id"], row["wrap_key_id"], bytes(row["wrapped_private_key"])) for row in _wraps(owner_conn)] == wraps
    _triggers_enabled(owner_conn)
    assert _rekey_events(owner_conn) == 0
    for row in _contacts(owner_conn):
        assert _field(keyring, row["phone_ct"], "supplier_contact", "phone_ct", row["public_id"]) == plain[row["contact_id"]]
