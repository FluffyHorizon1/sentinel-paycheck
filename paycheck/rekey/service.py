"""Root-key retirement: re-encrypt and re-wrap everything a key id protects, then prove it is no longer needed.

Why (issue #45, docs/SECURITY.md section 14, R16): every ``PCE1`` value, payment file and signing-key envelope names
the root key id it was sealed under, so an id could never leave the ring (docs/OPERATIONS.md section 3.3). This
module moves that data to the active id so a suspected-compromised id can be removed.

Three operations, all run as ``paycheck_owner`` (``PAYCHECK_ADMIN_DSN``) with a ring that holds both the retiring id
and a different active id:

``inventory`` (``paycheck rekey plan``)
    Read-only. Counts, per column and artefact, what still names the retiring id: what ``run`` will move
    (``rekeyable``) and what it cannot move yet (``blockers``).
``run`` (``paycheck rekey run``)
    * **Field ciphertexts** - every column in :data:`paycheck.rekey.registry.COLUMNS`. Each batch is one
      transaction: ``LOCK TABLE ... ACCESS EXCLUSIVE``, the table's enabled user triggers disabled (the guards
      forbid in-place rewrites even for the owner), each value decrypted under its own context, re-encrypted under
      the active id, verified by decrypting the new value, and written with ``UPDATE ... WHERE key AND column =
      old value``; then the same triggers are enabled again and the transaction commits. DDL is transactional and
      the lock is held to the end, so no other session ever sees the table unguarded, and a failure anywhere rolls
      the batch back *with* the triggers still enabled. Only the ciphertext column changes, to a re-encryption of
      the same plaintext under the same associated data, so DB-1 to DB-12 and ``mandate_guard`` hold before and
      after. The owner role could drop the triggers anyway; this is no new capability.
    * **Payment files** - decrypted, checked against ``file_sha256``, re-encrypted, stored under the new
      ciphertext digest and the batch's ``storage_name`` switched (the signed manifest does not name the file, it
      names ``file_sha256``, which does not change). The old file is removed after commit; files an
      interrupted run leaves behind are removed by the next ``run`` or by ``cleanup``.
    * **Approval-key envelopes** (revoked keys included) - only the server (outer) layer is re-sealed
      (:func:`paycheck.crypto.signing.rewrap_server_layer`); no password is needed and the key pair is unchanged.
    One ``keys.rekey.completed`` audit event records the counts (MAC'd under the active id).
``cleanup`` (``paycheck rekey cleanup``)
    Removes payment files no batch references: superseded files under the retiring id at once, any other
    unreferenced file once it is older than ``--min-age-seconds`` (default one hour). Idempotent; ``run`` performs the
    first part itself at the end, so an interrupted run is resumed by running it again.
``check`` (``paycheck rekey check``)
    Read-only, with the *retirement ring* (the ring minus the retiring id): every field ciphertext and payment
    file must decrypt and every envelope's outer layer (revoked keys included) must open. Blockers also include any
    value, envelope or stored file that still names the retiring id, and any stored file no batch references. Only
    with no failures and no blockers is it safe to remove the id from ``PAYCHECK_ROOT_KEYS``.

Not moved yet (reported as ``blockers``; a follow-up must design each before an id that signed them can go):
key **certificates** (``user_signing_key.cert_key_id``), ledger-import **activations**
(``mandate_activation.import_key_id``) and imported **number verifications** (``contact_verification.import_key_id``),
payment **manifests** (``payment_batch.signing_key_id``) and audit **checkpoints** (``audit_checkpoint.key_id``).
Audit-event MACs can never be rewritten (the chain is append-only), so events MAC'd under the id are counted as a
blocker too (``audit_event.mac``): until a design for retiring a key id from the audit trail exists, ``check`` stays
red for any database whose chain holds events from that id.

The blind-index key id is out of scope (OPERATIONS section 3.3): it can never be retired with this tool.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql

from paycheck.audit.chain import event_mac, parse_payload
from paycheck.crypto import signing as crypto_signing
from paycheck.crypto.aead import FieldContext, ciphertext_key_id, decrypt_field_bytes, encrypt_field
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import execute, fetch_all
from paycheck.db.repositories import signing_keys as keys_repo
from paycheck.errors import ConfigurationError, IntegrityFailure, ValidationFailed
from paycheck.ingest.storage import ContentStore, sha256_hex
from paycheck.interfaces import AuditLog
from paycheck.rekey.registry import COLUMNS, EncryptedColumn

BATCH_SIZE = 500
MAX_PAYMENT_FILE_BYTES = 8 * 1024 * 1024  # = paycheck.export.service.MAX_EXPORT_BYTES
AUDIT_ACTION = "keys.rekey.completed"

# Artefacts signed or MAC'd under a key id that ``run`` does not move yet: label -> count query (one parameter).
_BLOCKERS: tuple[tuple[str, sql.SQL], ...] = (
    ("user_signing_key.cert_key_id", sql.SQL("SELECT count(*) AS n FROM user_signing_key WHERE cert_key_id = %s")),
    ("mandate_activation.import_key_id",
     sql.SQL("SELECT count(*) AS n FROM mandate_activation WHERE import_key_id = %s")),
    ("contact_verification.import_key_id",
     sql.SQL("SELECT count(*) AS n FROM contact_verification WHERE import_key_id = %s")),
    ("payment_batch.signing_key_id", sql.SQL("SELECT count(*) AS n FROM payment_batch WHERE signing_key_id = %s")),
    ("audit_checkpoint.key_id", sql.SQL("SELECT count(*) AS n FROM audit_checkpoint WHERE key_id = %s")),
)

# Every approval-key envelope, revoked keys included: each names the root key id of its outer layer.
_WRAPS = sql.SQL(
    "SELECT k.signing_key_id, k.public_key, k.wrapped_private_key, k.kdf_salt, k.kdf_params, k.wrap_key_id, "
    "u.public_id::text AS owner_public_id FROM user_signing_key k JOIN app_user u ON u.user_id = k.user_id "
    "WHERE k.wrap_key_id = %s ORDER BY k.signing_key_id LIMIT %s"
)
_ALL_WRAPS = sql.SQL(
    "SELECT k.public_key, k.wrapped_private_key, k.kdf_salt, k.kdf_params, k.wrap_key_id, "
    "u.public_id::text AS owner_public_id FROM user_signing_key k JOIN app_user u ON u.user_id = k.user_id "
    "ORDER BY k.signing_key_id"
)
_WRAP_COUNTS = sql.SQL("SELECT wrap_key_id AS key_id, count(*) AS n FROM user_signing_key GROUP BY 1 ORDER BY 1")
_ENCRYPTED_FILES = sql.SQL(
    "SELECT batch_id, public_id::text AS public_id, file_sha256, storage_name FROM payment_batch "
    "WHERE file_purged_at IS NULL AND storage_name <> encode(file_sha256, 'hex') ORDER BY batch_id"
)
_REFERENCED_FILES = sql.SQL("SELECT storage_name FROM payment_batch WHERE file_purged_at IS NULL")
_STORED_NAME = re.compile(r"[a-f0-9]{64}|\.tmp-[a-f0-9]{32}")  # ContentStore names and its temporary files
_HEADER_BYTES = 128  # enough for any PCE1 header (magic, key id, nonce) plus the minimum ciphertext and tag
CLEANUP_MIN_AGE_SECONDS = 3600  # unreferenced files younger than this may belong to an export still committing
_UPDATE_FILE = sql.SQL("UPDATE payment_batch SET storage_name = %s WHERE batch_id = %s AND storage_name = %s")
_USER_TRIGGERS = sql.SQL(
    "SELECT tgname FROM pg_trigger WHERE tgrelid = %s::regclass AND NOT tgisinternal AND tgenabled <> 'D' "
    "ORDER BY tgname"
)


class RekeyRefused(ValidationFailed):
    """The ring or the requested key id does not allow a retirement."""


# ===================================================================================== the ring
def validate_retirement(keyring: Keyring, retire_id: str) -> None:
    if retire_id not in keyring.root_keys:
        raise RekeyRefused(f"Key id {retire_id!r} is not in the ring; nothing to retire.")
    if retire_id == keyring.active_key_id:
        raise RekeyRefused("The key id to retire is the active id: add a new id and make it active first (OPERATIONS 3.2).")
    if retire_id == keyring.blind_index_key_id:
        raise RekeyRefused("The blind-index key id cannot be retired (OPERATIONS 3.3).")


def retirement_ring(keyring: Keyring, retire_id: str) -> Keyring:
    """The ring as it will be once ``retire_id`` is removed (raises :class:`RekeyRefused` if it cannot be)."""
    validate_retirement(keyring, retire_id)
    remaining = {k: v for k, v in keyring.root_keys.items() if k != retire_id}
    try:
        return Keyring(root_keys=remaining, active_key_id=keyring.active_key_id,
                       blind_index_key_id=keyring.blind_index_key_id)
    except ConfigurationError as exc:  # pragma: no cover - excluded by validate_retirement
        raise RekeyRefused(str(exc)) from exc


# ===================================================================================== reports
@dataclass
class Inventory:
    retire_id: str
    active_id: str
    columns: dict[str, dict[str, int]] = field(default_factory=dict)  # label -> key id ("?" = not PCE1) -> count
    payment_files: dict[str, int] = field(default_factory=dict)
    signing_key_wraps: dict[str, int] = field(default_factory=dict)  # every key, revoked included
    blockers: dict[str, int] = field(default_factory=dict)  # label -> rows under the retiring id

    @property
    def rekeyable(self) -> int:
        fields = sum(counts.get(self.retire_id, 0) for counts in self.columns.values())
        return fields + self.payment_files.get(self.retire_id, 0) + self.signing_key_wraps.get(self.retire_id, 0)

    @property
    def blocking(self) -> int:
        return sum(self.blockers.values())

    def as_dict(self) -> dict[str, Any]:
        return {"retire_id": self.retire_id, "active_id": self.active_id, "columns": self.columns,
                "payment_files": self.payment_files, "signing_key_wraps": self.signing_key_wraps,
                "blockers": self.blockers, "rekeyable": self.rekeyable, "blocking": self.blocking}


@dataclass
class RunReport:
    retire_id: str
    active_id: str
    dry_run: bool
    fields: dict[str, int] = field(default_factory=dict)
    payment_files: int = 0
    signing_key_wraps: int = 0
    old_files_left: list[str] = field(default_factory=list)  # old payment files that could not be removed

    @property
    def total(self) -> int:
        return sum(self.fields.values()) + self.payment_files + self.signing_key_wraps

    @property
    def complete(self) -> bool:
        """``False`` while superseded payment files are still in storage (run ``rekey cleanup``)."""
        return not self.old_files_left

    def as_dict(self) -> dict[str, Any]:
        return {"retire_id": self.retire_id, "active_id": self.active_id, "dry_run": self.dry_run,
                "fields": self.fields, "payment_files": self.payment_files,
                "signing_key_wraps": self.signing_key_wraps, "total": self.total,
                "old_files_left": self.old_files_left, "complete": self.complete}


@dataclass
class CleanupReport:
    retire_id: str
    dry_run: bool
    deleted: list[str] = field(default_factory=list)
    kept_recent: list[str] = field(default_factory=list)  # unreferenced but younger than the minimum age
    failed: list[str] = field(default_factory=list)  # could not be removed

    @property
    def complete(self) -> bool:
        return not self.kept_recent and not self.failed

    def as_dict(self) -> dict[str, Any]:
        return {"retire_id": self.retire_id, "dry_run": self.dry_run, "deleted": self.deleted,
                "kept_recent": self.kept_recent, "failed": self.failed, "complete": self.complete}


@dataclass
class CheckReport:
    retire_id: str
    checked: int = 0
    failures: dict[str, int] = field(default_factory=dict)  # label -> values that fail under the retirement ring
    blockers: dict[str, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.failures and not any(self.blockers.values())

    def as_dict(self) -> dict[str, Any]:
        return {"retire_id": self.retire_id, "checked": self.checked, "failures": self.failures,
                "blockers": self.blockers, "ok": self.ok}


# ===================================================================================== helpers
def _store(exports_dir: Path) -> ContentStore:
    return ContentStore(exports_dir, max_bytes=MAX_PAYMENT_FILE_BYTES)


def _file_context(batch_public_id: str) -> FieldContext:
    return FieldContext("payment_batch", "file", batch_public_id)  # = paycheck.export.service.file_context


def _header_key_id(blob: bytes) -> str:
    try:
        return ciphertext_key_id(blob)
    except (IntegrityFailure, UnicodeDecodeError):
        return "?"


AUDIT_MAC_BLOCKER = "audit_event.mac"
AUDIT_PAGE = 1000
_AUDIT_PAGE = sql.SQL("SELECT seq, payload FROM audit_event WHERE seq > %s ORDER BY seq LIMIT %s")


def _audit_events_macd_under(conn: psycopg.Connection[Any], keyring: Keyring, retire_id: str) -> int:
    """Audit events whose MAC verifies under ``retire_id``'s key. The chain is append-only, so these cannot be
    re-MAC'd: once the id leaves the ring they fail ``paycheck audit verify`` as ``mac_invalid``."""
    found, last = 0, 0
    while True:
        rows = fetch_all(conn, _AUDIT_PAGE, (last, AUDIT_PAGE))
        if not rows:
            return found
        for row in rows:
            body = parse_payload(bytes(row["payload"]))
            if not isinstance(body, str):
                mac = body.get("mac")
                rest = {k: v for k, v in body.items() if k != "mac"}
                if isinstance(mac, str) and hmac.compare_digest(event_mac(keyring, rest, key_id=retire_id), mac):
                    found += 1
        last = int(rows[-1]["seq"])


def _blockers(conn: psycopg.Connection[Any], keyring: Keyring, retire_id: str) -> dict[str, int]:
    found: dict[str, int] = {}
    for label, query in _BLOCKERS:
        rows = fetch_all(conn, query, (retire_id,))
        found[label] = int(rows[0]["n"]) if rows else 0
    found[AUDIT_MAC_BLOCKER] = _audit_events_macd_under(conn, keyring, retire_id)
    return found


def _payment_files(conn: psycopg.Connection[Any], exports_dir: Path) -> Iterator[tuple[dict[str, Any], bytes | None]]:
    store = _store(exports_dir)
    for row in fetch_all(conn, _ENCRYPTED_FILES):
        try:
            sealed: bytes | None = store.get_named(str(row["storage_name"]), expected_sha256=str(row["storage_name"]))
        except (OSError, IntegrityFailure):
            sealed = None
        yield row, sealed


@dataclass(frozen=True)
class StoredFile:
    name: str
    key_id: str  # key id in the PCE1 header; "?" when the file is not PCE1 or cannot be read
    referenced: bool  # named by a payment batch whose file has not been purged
    age_seconds: float


def stored_files(exports_dir: Path, referenced: set[str], *, now: float | None = None) -> list[StoredFile]:
    """Every payment file (and leftover temporary file) in ``exports_dir``, with its header key id."""
    if not exports_dir.is_dir():
        return []
    clock = time.time() if now is None else now
    found: list[StoredFile] = []
    for path in sorted(exports_dir.iterdir()):
        if path.is_symlink() or not path.is_file() or _STORED_NAME.fullmatch(path.name) is None:
            continue
        try:
            with path.open("rb") as handle:
                head = handle.read(_HEADER_BYTES)
            modified = path.stat().st_mtime
        except OSError:
            continue
        found.append(StoredFile(path.name, _header_key_id(head), path.name in referenced, clock - modified))
    return found


def _referenced(conn: psycopg.Connection[Any]) -> set[str]:
    return {str(r["storage_name"]) for r in fetch_all(conn, _REFERENCED_FILES)}


def deletable(file: StoredFile, retire_id: str, *, min_age_seconds: float) -> bool:
    """An unreferenced file is removed at once if it names the retiring id (nothing writes new files under it) and
    otherwise only after ``min_age_seconds`` (an export writes its file before its row commits)."""
    if file.referenced:
        return False
    return file.key_id == retire_id or file.age_seconds >= min_age_seconds


def _remove(directory: Path, name: str) -> bool:
    try:
        os.unlink(directory / name)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _sweep(conn: psycopg.Connection[Any], retire_id: str, exports_dir: Path, *, min_age_seconds: float,
           dry_run: bool, report: CleanupReport) -> None:
    """Delete unreferenced files that :func:`deletable` allows. The batch table is share-locked while the references
    are read and the files removed, so a file cannot become referenced in between."""
    with conn.transaction():
        execute(conn, sql.SQL("LOCK TABLE payment_batch IN SHARE MODE"))
        for file in stored_files(exports_dir, _referenced(conn)):
            if file.referenced:
                continue
            if not deletable(file, retire_id, min_age_seconds=min_age_seconds):
                report.kept_recent.append(file.name)
            elif dry_run or _remove(exports_dir, file.name):
                report.deleted.append(file.name)
            else:
                report.failed.append(file.name)


def cleanup(conn: psycopg.Connection[Any], keyring: Keyring, retire_id: str, *, exports_dir: Path,
            min_age_seconds: float = CLEANUP_MIN_AGE_SECONDS, dry_run: bool = False) -> CleanupReport:
    """Remove payment files no batch references: superseded files under ``retire_id`` (left by a failed delete or an
    interrupted ``run``) and, once older than ``min_age_seconds``, any other unreferenced file. Idempotent."""
    validate_retirement(keyring, retire_id)
    report = CleanupReport(retire_id=retire_id, dry_run=dry_run)
    _sweep(conn, retire_id, exports_dir, min_age_seconds=min_age_seconds, dry_run=dry_run, report=report)
    return report


def _reseal(keyring: Keyring, blob: bytes, context: FieldContext) -> bytes:
    """Decrypt under the id the value names, encrypt under the active id, and prove the new value round-trips."""
    plaintext = decrypt_field_bytes(keyring, blob, context)
    fresh = encrypt_field(keyring, plaintext, context)
    if ciphertext_key_id(fresh) != keyring.active_key_id or not hmac.compare_digest(
            decrypt_field_bytes(keyring, fresh, context), plaintext):  # pragma: no cover - defensive
        raise IntegrityFailure(detail=f"re-encrypted value failed its round trip for {context.table}.{context.column}")
    return fresh


@contextmanager
def _unguarded(conn: psycopg.Connection[Any], table: str) -> Iterator[None]:
    """Inside the caller's transaction: lock ``table`` exclusively and disable its enabled user triggers until the
    block ends. On an exception the transaction rolls back, which restores the triggers with it."""
    execute(conn, sql.SQL("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE").format(sql.Identifier(table)))
    names = [str(r["tgname"]) for r in fetch_all(conn, _USER_TRIGGERS, (table,))]
    for name in names:
        execute(conn, sql.SQL("ALTER TABLE {} DISABLE TRIGGER {}").format(sql.Identifier(table), sql.Identifier(name)))
    yield
    for name in names:
        execute(conn, sql.SQL("ALTER TABLE {} ENABLE TRIGGER {}").format(sql.Identifier(table), sql.Identifier(name)))


# ===================================================================================== plan
def inventory(conn: psycopg.Connection[Any], keyring: Keyring, retire_id: str, *, exports_dir: Path) -> Inventory:
    validate_retirement(keyring, retire_id)
    report = Inventory(retire_id=retire_id, active_id=keyring.active_key_id)
    for column in COLUMNS:
        report.columns[column.label] = {str(r["key_id"] or "?"): int(r["n"])
                                        for r in fetch_all(conn, column.count_sql())}
    for _row, sealed in _payment_files(conn, exports_dir):
        kid = _header_key_id(sealed) if sealed is not None else "missing"
        report.payment_files[kid] = report.payment_files.get(kid, 0) + 1
    report.signing_key_wraps = {str(r["key_id"]): int(r["n"]) for r in fetch_all(conn, _WRAP_COUNTS)}
    report.blockers = _blockers(conn, keyring, retire_id)
    return report


def _remaining(conn: psycopg.Connection[Any], retire_id: str, exports_dir: Path) -> dict[str, int]:
    """Anything that still names ``retire_id`` - every registered column, every envelope (revoked included) and every
    stored file whether referenced or not - plus files no batch references."""
    columns = 0
    for column in COLUMNS:
        columns += sum(int(r["n"]) for r in fetch_all(conn, column.count_sql()) if r["key_id"] == retire_id)
    wraps = sum(int(r["n"]) for r in fetch_all(conn, _WRAP_COUNTS) if r["key_id"] == retire_id)
    files = stored_files(exports_dir, _referenced(conn))
    return {
        "retiring_key.columns": columns,
        "retiring_key.signing_key_wraps": wraps,
        "retiring_key.payment_files": sum(1 for f in files if f.key_id == retire_id),
        "payment_files.unreferenced": sum(1 for f in files if not f.referenced),
    }


# ===================================================================================== run
def _rekey_column(conn: psycopg.Connection[Any], keyring: Keyring, column: EncryptedColumn, retire_id: str, *,
                  dry_run: bool, batch_size: int) -> int:
    if dry_run:  # prove every value decrypts; write nothing
        rows = fetch_all(conn, column.select_sql(key_id_filter=True, limit=True), (retire_id, None))
        for row in rows:
            decrypt_field_bytes(keyring, bytes(row["ct"]), column.context(row))
        return len(rows)
    moved = 0
    query = column.select_sql(key_id_filter=True, limit=True)
    while True:
        with conn.transaction():
            rows = fetch_all(conn, query, (retire_id, batch_size))
            if not rows:
                return moved
            with _unguarded(conn, column.table):
                for row in rows:
                    old = bytes(row["ct"])
                    fresh = _reseal(keyring, old, column.context(row))
                    if execute(conn, column.update_sql(), (fresh, *column.row_key(row), old)) != 1:
                        raise IntegrityFailure(detail=f"{column.label} changed during re-encryption; nothing written")
            moved += len(rows)


def _rekey_wraps(conn: psycopg.Connection[Any], keyring: Keyring, retire_id: str, *, dry_run: bool,
                 batch_size: int) -> int:
    moved = 0
    while True:
        with conn.transaction():
            rows = fetch_all(conn, _WRAPS, (retire_id, None if dry_run else batch_size))
            if not rows:
                return moved
            for row in rows:
                wrapped = crypto_signing.WrappedSigningKey(
                    public_key=bytes(row["public_key"]), wrapped_private_key=bytes(row["wrapped_private_key"]),
                    kdf_salt=bytes(row["kdf_salt"]), kdf_params=str(row["kdf_params"]),
                    wrap_key_id=str(row["wrap_key_id"]))
                fresh = crypto_signing.rewrap_server_layer(wrapped, user_ref=str(row["owner_public_id"]),
                                                           keyring=keyring)
                if dry_run:
                    continue
                if not keys_repo.swap_server_layer(conn, int(row["signing_key_id"]), old=wrapped, new=fresh):
                    raise IntegrityFailure(detail="a signing key changed during re-wrapping; nothing written")
            moved += len(rows)
            if dry_run:
                return moved


def _rekey_files(conn: psycopg.Connection[Any], keyring: Keyring, retire_id: str, exports_dir: Path, *,
                 dry_run: bool, report: RunReport) -> None:
    store = _store(exports_dir)
    for row, sealed in list(_payment_files(conn, exports_dir)):
        if sealed is None:
            raise IntegrityFailure(detail=f"payment file of batch {row['public_id']} is missing or altered")
        if _header_key_id(sealed) != retire_id:
            continue
        context = _file_context(str(row["public_id"]))
        plaintext = decrypt_field_bytes(keyring, sealed, context)
        if not hmac.compare_digest(hashlib.sha256(plaintext).digest(), bytes(row["file_sha256"])):
            raise IntegrityFailure(detail=f"payment file of batch {row['public_id']} does not match its digest")
        if dry_run:
            report.payment_files += 1
            continue
        fresh = _reseal(keyring, sealed, context)
        new_name, old_name = sha256_hex(fresh), str(row["storage_name"])
        store.put_named(new_name, fresh)  # before the commit: a crash leaves an unreferenced new file, never a gap
        with conn.transaction(), _unguarded(conn, "payment_batch"):
            if execute(conn, _UPDATE_FILE, (new_name, row["batch_id"], old_name)) != 1:
                raise IntegrityFailure(detail="a payment batch changed during re-encryption; nothing written")
        report.payment_files += 1
        _remove(exports_dir, old_name)  # anything left behind is swept below (and by ``rekey cleanup``)
    if not dry_run:  # resume: superseded files under the retiring id that an earlier run could not remove
        swept = CleanupReport(retire_id=retire_id, dry_run=False)
        _sweep(conn, retire_id, exports_dir, min_age_seconds=float("inf"), dry_run=False, report=swept)
        report.old_files_left.extend(swept.failed)


def run(conn: psycopg.Connection[Any], keyring: Keyring, retire_id: str, *, exports_dir: Path,
        audit: AuditLog | None = None, dry_run: bool = False, batch_size: int = BATCH_SIZE) -> RunReport:
    """Move everything ``run`` can move from ``retire_id`` to the active id (``conn``: autocommit, owner role)."""
    validate_retirement(keyring, retire_id)
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    report = RunReport(retire_id=retire_id, active_id=keyring.active_key_id, dry_run=dry_run)
    for column in COLUMNS:
        report.fields[column.label] = _rekey_column(conn, keyring, column, retire_id, dry_run=dry_run,
                                                    batch_size=batch_size)
    _rekey_files(conn, keyring, retire_id, exports_dir, dry_run=dry_run, report=report)
    report.signing_key_wraps = _rekey_wraps(conn, keyring, retire_id, dry_run=dry_run, batch_size=batch_size)
    if audit is not None and not dry_run:
        audit.append(conn, action=AUDIT_ACTION, actor_user_id=None,
                     details={"retired_key_id": retire_id, "target_key_id": keyring.active_key_id, "role": "owner",
                              "fields": sum(report.fields.values()), "payment_files": report.payment_files,
                              "signing_key_wraps": report.signing_key_wraps})
    return report


# ===================================================================================== check
def check(conn: psycopg.Connection[Any], keyring: Keyring, retire_id: str, *, exports_dir: Path) -> CheckReport:
    """Prove the data no longer needs ``retire_id``: everything must open under the retirement ring."""
    ring = retirement_ring(keyring, retire_id)
    report = CheckReport(retire_id=retire_id)

    def fail(label: str) -> None:
        report.failures[label] = report.failures.get(label, 0) + 1

    for column in COLUMNS:
        for row in fetch_all(conn, column.select_sql(key_id_filter=False, limit=False)):
            report.checked += 1
            try:
                decrypt_field_bytes(ring, bytes(row["ct"]), column.context(row))
            except (IntegrityFailure, ConfigurationError, UnicodeDecodeError):
                fail(column.label)
    for row, sealed in _payment_files(conn, exports_dir):
        report.checked += 1
        try:
            if sealed is None:
                raise IntegrityFailure(detail="missing payment file")
            plaintext = decrypt_field_bytes(ring, sealed, _file_context(str(row["public_id"])))
            if not hmac.compare_digest(hashlib.sha256(plaintext).digest(), bytes(row["file_sha256"])):
                raise IntegrityFailure(detail="payment file digest mismatch")
        except (IntegrityFailure, ConfigurationError, UnicodeDecodeError):
            fail("payment_batch.file")
    for row in fetch_all(conn, _ALL_WRAPS):
        report.checked += 1
        wrapped = crypto_signing.WrappedSigningKey(
            public_key=bytes(row["public_key"]), wrapped_private_key=bytes(row["wrapped_private_key"]),
            kdf_salt=bytes(row["kdf_salt"]), kdf_params=str(row["kdf_params"]), wrap_key_id=str(row["wrap_key_id"]))
        try:
            crypto_signing.rewrap_server_layer(wrapped, user_ref=str(row["owner_public_id"]), keyring=ring)
        except (IntegrityFailure, ConfigurationError):
            fail("user_signing_key.wrapped_private_key")
    report.blockers = _blockers(conn, keyring, retire_id)
    report.blockers.update(_remaining(conn, retire_id, exports_dir))
    return report
