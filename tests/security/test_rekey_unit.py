"""Root-key retirement (#45), parts that need no database: the signing-key outer re-seal, the ring rules, the registry's
completeness against the migrations, and the CLI wiring. The database behaviour is in ``tests/workflow/test_rekey.py``."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from paycheck.cli import build_registry
from paycheck.config import Argon2Params
from paycheck.crypto.aead import FieldContext, ciphertext_key_id, decrypt_field, encrypt_field
from paycheck.crypto.keys import Keyring
from paycheck.crypto.signing import generate_signing_key, rewrap_server_layer, unwrap_signing_key
from paycheck.errors import ConfigurationError, IntegrityFailure
from paycheck.rekey import RekeyRefused, retirement_ring
from paycheck.rekey.registry import COLUMNS, correction_micros
from paycheck.rekey.service import (
    CleanupReport,
    RunReport,
    StoredFile,
    _header_key_id,
    _remove,
    _reseal,
    deletable,
    stored_files,
)

pytestmark = pytest.mark.security

FAST = Argon2Params(time_cost=1, memory_cost_kib=8, parallelism=1)
OLD, NEW, BIDX = b"\x01" * 32, b"\x02" * 32, b"\x03" * 32
MIGRATIONS = Path(__file__).resolve().parents[2] / "db" / "migrations"


def ring(active: str, *ids: str) -> Keyring:
    keys = {"kold": OLD, "knew": NEW, "kbidx": BIDX}
    return Keyring(root_keys={k: keys[k] for k in ids}, active_key_id=active, blind_index_key_id="kbidx")


# ---------------------------------------------------------------------------------------------- outer re-seal
def test_rewrap_server_layer_moves_only_the_outer_layer():
    old_ring = ring("kold", "kold", "kbidx")
    both = ring("knew", "kold", "knew", "kbidx")
    only_new = ring("knew", "knew", "kbidx")
    wrapped = generate_signing_key(password="correct horse", user_ref="user-1", keyring=old_ring, params=FAST)
    assert wrapped.wrap_key_id == "kold"

    moved = rewrap_server_layer(wrapped, user_ref="user-1", keyring=both)

    assert moved.wrap_key_id == "knew"
    assert (moved.public_key, moved.kdf_salt, moved.kdf_params) == (wrapped.public_key, wrapped.kdf_salt, wrapped.kdf_params)
    assert moved.wrapped_private_key != wrapped.wrapped_private_key
    # the user's password still opens it, and no longer needs the retired id
    key = unwrap_signing_key(moved, password="correct horse", user_ref="user-1", keyring=only_new)
    original = unwrap_signing_key(wrapped, password="correct horse", user_ref="user-1", keyring=old_ring)
    assert key.private_bytes_raw() == original.private_bytes_raw()
    with pytest.raises(ConfigurationError):
        unwrap_signing_key(wrapped, password="correct horse", user_ref="user-1", keyring=only_new)


def test_rewrap_server_layer_is_bound_to_the_user_and_fails_closed():
    old_ring = ring("kold", "kold", "kbidx")
    both = ring("knew", "kold", "knew", "kbidx")
    wrapped = generate_signing_key(password="pw-pw-pw-pw", user_ref="user-1", keyring=old_ring, params=FAST)
    with pytest.raises(IntegrityFailure):  # another user's reference: the outer layer does not authenticate
        rewrap_server_layer(wrapped, user_ref="user-2", keyring=both)
    flipped = bytearray(wrapped.wrapped_private_key)
    flipped[-1] ^= 1
    tampered = type(wrapped)(wrapped.public_key, bytes(flipped), wrapped.kdf_salt, wrapped.kdf_params, wrapped.wrap_key_id)
    with pytest.raises(IntegrityFailure):
        rewrap_server_layer(tampered, user_ref="user-1", keyring=both)


# ---------------------------------------------------------------------------------------------- the ring
def test_retirement_ring_drops_only_the_retiring_id():
    both = ring("knew", "kold", "knew", "kbidx")
    remaining = retirement_ring(both, "kold")
    assert set(remaining.root_keys) == {"knew", "kbidx"}
    assert remaining.active_key_id == "knew"


@pytest.mark.parametrize("retire", ["knew", "kbidx", "kmissing"])
def test_retirement_refuses_the_active_blind_index_and_unknown_ids(retire):
    with pytest.raises(RekeyRefused):
        retirement_ring(ring("knew", "kold", "knew", "kbidx"), retire)


# ---------------------------------------------------------------------------------------------- re-encryption
def test_reseal_moves_a_value_to_the_active_id_and_keeps_its_binding():
    context = FieldContext("bank_mandate", "iban_ct", "11111111-1111-1111-1111-111111111111")
    blob = encrypt_field(ring("kold", "kold", "kbidx"), "GB82WEST12345698765432", context)
    assert ciphertext_key_id(blob) == "kold"
    fresh = _reseal(ring("knew", "kold", "knew", "kbidx"), blob, context)
    assert ciphertext_key_id(fresh) == "knew" and fresh != blob
    assert decrypt_field(ring("knew", "knew", "kbidx"), fresh, context) == "GB82WEST12345698765432"
    other = FieldContext("bank_mandate", "iban_ct", "22222222-2222-2222-2222-222222222222")
    with pytest.raises(IntegrityFailure):  # a value sealed for another row is refused, not silently moved
        _reseal(ring("knew", "kold", "knew", "kbidx"), blob, other)


def test_header_key_id_tolerates_garbage():
    assert _header_key_id(b"nope") == "?"
    assert _header_key_id(encrypt_field(ring("knew", "knew", "kbidx"), "x", FieldContext("t", "c", "o"))) == "knew"


# ---------------------------------------------------------------------------------------------- registry
def test_registry_lists_every_encrypted_column_in_the_migrations():
    declared: set[str] = set()
    for path in sorted(MIGRATIONS.glob("*.sql")):
        text = re.sub(r"--[^\n]*", "", path.read_text(encoding="utf-8"))
        declared |= set(re.findall(r"\b([a-z_]+_ct)\s+bytea\b", text))
    registered = {column.column for column in COLUMNS}
    assert declared == registered, f"add to paycheck/rekey/registry.py: {sorted(declared - registered)}"
    assert len({column.label for column in COLUMNS}) == len(COLUMNS)


def test_registry_owner_ids_match_the_writers():
    by_label = {column.label: column for column in COLUMNS}
    stamp = datetime(2026, 11, 3, 10, 0, 0, 123456, tzinfo=UTC)
    micros = correction_micros(stamp)
    assert micros == int(stamp.timestamp() * 1_000_000)
    row = {"invoice_public_id": "inv", "field_name": "total_amount", "corrected_at": stamp}
    assert by_label["field_correction.new_value_ct"].context(row) == FieldContext(
        "field_correction", "new_value_ct", f"inv.total_amount.{micros}")
    assert by_label["extracted_field.value_ct"].context({"invoice_public_id": "inv", "rk_field_name": "iban"}) == \
        FieldContext("extracted_field", "value_ct", "inv.iban")
    assert by_label["contact_verification.source_note_ct"].context(
        {"contact_public_id": "c", "verifier_public_id": "v"}) == FieldContext("contact_verification", "source_note_ct", "c/v")
    assert by_label["bank_mandate.iban_ct"].context({"owner_public_id": "m"}) == FieldContext("bank_mandate", "iban_ct", "m")


# ---------------------------------------------------------------------------------------------- CLI
def test_cli_registers_rekey_commands():
    parser = build_registry().build_parser()
    for sub in ("plan", "run", "check"):
        args = parser.parse_args(["rekey", sub, "--retire", "kold"])
        assert args.retire == "kold" and callable(args._handler)
    assert parser.parse_args(["rekey", "run", "--retire", "kold", "--dry-run"]).dry_run is True
    with pytest.raises(SystemExit):
        parser.parse_args(["rekey", "run"])


# ---------------------------------------------------------------------------------------------- payment-file storage
def test_stored_files_reads_header_key_ids_and_references(tmp_path):
    old, new = ring("kold", "kold", "kbidx"), ring("knew", "kold", "knew", "kbidx")
    context = FieldContext("payment_batch", "file", "batch")
    (tmp_path / ("1" * 64)).write_bytes(encrypt_field(old, b"a,b\n" * 100, context))
    (tmp_path / ("2" * 64)).write_bytes(encrypt_field(new, b"a,b\n", context))
    (tmp_path / ("3" * 64)).write_bytes(b"plain,legacy,file\n")
    (tmp_path / (".tmp-" + "4" * 32)).write_bytes(b"partial")
    (tmp_path / "README").write_text("not a stored file")
    (tmp_path / ("5" * 64)).mkdir()
    (tmp_path / ("6" * 64)).symlink_to(tmp_path / ("1" * 64))
    found = stored_files(tmp_path, {"1" * 64}, now=10**12)
    assert [(f.name[:5], f.key_id, f.referenced) for f in found] == [
        (".tmp-", "?", False), ("11111", "kold", True), ("22222", "knew", False), ("33333", "?", False)]
    assert all(f.age_seconds > 0 for f in found)
    assert stored_files(tmp_path / "missing", set()) == []


@pytest.mark.parametrize(("file", "expected"), [
    (StoredFile("r", "kold", True, 10**6), False),  # referenced: never
    (StoredFile("o", "kold", False, 0), True),  # superseded under the retiring id: at once
    (StoredFile("y", "knew", False, 5), False),  # young unreferenced file: may be an export still committing
    (StoredFile("a", "knew", False, 7200), True),
    (StoredFile("t", "?", False, 7200), True),
])
def test_deletable(file, expected):
    assert deletable(file, "kold", min_age_seconds=3600) is expected


def test_remove_is_idempotent_and_reports_failures(tmp_path):
    target = tmp_path / ("7" * 64)
    target.write_bytes(b"x")
    assert _remove(tmp_path, target.name) and not target.exists()
    assert _remove(tmp_path, target.name)  # already gone counts as removed
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "f").write_bytes(b"x")
    assert _remove(tmp_path, "dir") is False  # unlink of a non-empty directory fails


def test_reports_are_incomplete_while_files_remain():
    assert RunReport("kold", "knew", False).complete
    assert not RunReport("kold", "knew", False, old_files_left=["x"]).as_dict()["complete"]
    assert CleanupReport("kold", False).complete
    assert not CleanupReport("kold", False, kept_recent=["y"]).complete
    assert not CleanupReport("kold", False, failed=["z"]).as_dict()["complete"]


def test_cli_registers_rekey_cleanup():
    parser = build_registry().build_parser()
    args = parser.parse_args(["rekey", "cleanup", "--retire", "kold"])
    assert args.min_age_seconds == 3600.0 and args.dry_run is False and callable(args._handler)
    assert parser.parse_args(["rekey", "cleanup", "--retire", "kold", "--min-age-seconds", "0", "--dry-run"]).dry_run
