"""Signed audit checkpoints and the external witness file.

A checkpoint commits to the entire chain up to ``seq``: it records the chained hash ``head_hash`` of event
``seq`` and an Ed25519 signature over

    canonical_json({"seq": seq, "head_hash": <hex>, "created_at": <ISO-8601 UTC, microseconds>, "key_id": kid})

under domain ``b"PAYCHECK-AUDIT-CHECKPOINT-V1"`` with the server key
``keyring.signing_key("audit-checkpoint-signing", kid)``. Because the key is derived from the key ring and never
stored in the database, a database superuser can rewrite events and even recompute every hash, but cannot
produce a checkpoint that vouches for the rewritten history.

Witness file
------------
Every checkpoint is also appended as one canonical-JSON line to ``Settings.checkpoints_dir / "witness.jsonl"``
(``O_APPEND``, then ``fsync``; directory ``fsync`` on creation). The file stands in for external WORM storage
(an S3 Object Lock bucket, a transparency log, a syslog sink owned by another team): it survives a database
superuser deleting both events and checkpoint rows, which is what lets the verifier detect *truncation*.

Checkpoints only ever cover **committed** events (see :mod:`paycheck.audit.chain`), so a witness line is true
from the moment it is written - a later rollback of the transaction that created it cannot make it lie. That
is why the verifier may treat any disagreement between a witness line and the chain as tampering.

Forged rows
-----------
``paycheck_app`` must be able to INSERT into ``audit_checkpoint`` (the application signs checkpoints), and the
``checkpoint_guard`` trigger can only check ``head_hash`` against the stored event hash, not the signature. A row
is therefore authentic only if :func:`checkpoint_signature_problem` returns ``None``; readers that act on rows
(``ChainedAuditLog``, the verifier) check every row they use and ignore - and report - the rest. Since migration
0012 several rows may share a ``seq``, so a forged row cannot keep the authentic one out.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from paycheck.canonical import canonical_json
from paycheck.crypto import signing
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import fetch_all
from paycheck.errors import ConfigurationError

CHECKPOINT_DOMAIN = b"PAYCHECK-AUDIT-CHECKPOINT-V1"
SIGNING_PURPOSE = "audit-checkpoint-signing"
WITNESS_FILENAME = "witness.jsonl"
WITNESS_VERSION = 1


def isoformat_utc(moment: datetime) -> str:
    """The single textual form of timestamps in hashed/signed audit structures."""
    if moment.tzinfo is None:
        raise ValueError("audit timestamps must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def checkpoint_message(*, seq: int, head_hash: bytes, created_at: datetime, key_id: str) -> bytes:
    return canonical_json(
        {"seq": seq, "head_hash": head_hash.hex(), "created_at": isoformat_utc(created_at), "key_id": key_id}
    )


@dataclass(frozen=True)
class Checkpoint:
    seq: int
    head_hash: bytes
    created_at: datetime
    key_id: str
    public_key: bytes
    signature: bytes
    source: str = "database"  # "database" or "witness"
    checkpoint_id: int | None = None  # database rows only

    @property
    def key_fingerprint(self) -> str:
        return signing.key_fingerprint(self.public_key)


def sign_checkpoint(keyring: Keyring, *, seq: int, head_hash: bytes, created_at: datetime) -> Checkpoint:
    key_id = keyring.active_key_id
    private_key = keyring.signing_key(SIGNING_PURPOSE, key_id)
    message = checkpoint_message(seq=seq, head_hash=head_hash, created_at=created_at, key_id=key_id)
    return Checkpoint(
        seq=seq,
        head_hash=head_hash,
        created_at=created_at,
        key_id=key_id,
        public_key=signing.public_key_bytes(private_key),
        signature=signing.sign(private_key, CHECKPOINT_DOMAIN, message),
    )


def checkpoint_signature_problem(keyring: Keyring, checkpoint: Checkpoint) -> str | None:
    """``None`` if the signature is valid under the key ring's key for ``key_id``; otherwise the reason.

    The stored ``public_key`` is *not* trusted on its own: it must equal the key ring's public key for the
    stated key id, otherwise an attacker could sign a forged checkpoint with a key of their own choosing.
    """
    try:
        expected_public = signing.public_key_bytes(keyring.signing_key(SIGNING_PURPOSE, checkpoint.key_id))
    except ConfigurationError:
        return f"signed with unknown key id {checkpoint.key_id!r}"
    if checkpoint.public_key != expected_public:
        return "public key does not belong to the server key ring"
    message = checkpoint_message(
        seq=checkpoint.seq, head_hash=checkpoint.head_hash, created_at=checkpoint.created_at, key_id=checkpoint.key_id
    )
    if not signing.verify(expected_public, CHECKPOINT_DOMAIN, message, checkpoint.signature):
        return "signature does not verify"
    return None


# --- database --------------------------------------------------------------------------------------------


def _from_row(row: dict[str, Any]) -> Checkpoint:
    return Checkpoint(
        seq=int(row["seq"]),
        head_hash=bytes(row["head_hash"]),
        created_at=row["created_at"],
        key_id=row["key_id"],
        public_key=bytes(row["public_key"]),
        signature=bytes(row["signature"]),
        checkpoint_id=int(row["checkpoint_id"]),
    )


def insert_checkpoint(conn: psycopg.Connection[Any], checkpoint: Checkpoint) -> None:
    """Insert (the ``checkpoint_guard`` trigger re-checks that ``head_hash`` is the stored hash at ``seq``)."""
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO audit_checkpoint (seq, head_hash, created_at, key_id, public_key, signature) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (checkpoint.seq, checkpoint.head_hash, checkpoint.created_at, checkpoint.key_id, checkpoint.public_key,
             checkpoint.signature),
        )


def checkpoints_at(conn: psycopg.Connection[Any], seq: int, *, limit: int) -> list[Checkpoint]:
    """The newest ``limit`` rows at ``seq`` - authentic or not: the application role can INSERT rows, so callers
    must check each with :func:`checkpoint_signature_problem` (migration 0012 lets an authentic checkpoint coexist
    with forged rows at the same seq)."""
    rows = fetch_all(
        conn,
        "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature FROM audit_checkpoint "
        "WHERE seq = %s ORDER BY checkpoint_id DESC LIMIT %s",
        (seq, limit),
    )
    return [_from_row(row) for row in rows]


def newest_checkpoints(conn: psycopg.Connection[Any], *, limit: int) -> list[Checkpoint]:
    """The ``limit`` rows with the highest ``seq`` (newest first), authentic or not."""
    rows = fetch_all(
        conn,
        "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature FROM audit_checkpoint "
        "ORDER BY seq DESC, checkpoint_id DESC LIMIT %s",
        (limit,),
    )
    return [_from_row(row) for row in rows]


def list_checkpoints(conn: psycopg.Connection[Any], *, newest_first: bool = True) -> list[Checkpoint]:
    query = (
        "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature FROM audit_checkpoint "
        "ORDER BY seq DESC, checkpoint_id DESC"
        if newest_first
        else "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature FROM audit_checkpoint "
        "ORDER BY seq, checkpoint_id"
    )
    return [_from_row(row) for row in fetch_all(conn, query)]


# --- witness file ----------------------------------------------------------------------------------------


def witness_path_for(checkpoints_dir: Path) -> Path:
    return checkpoints_dir / WITNESS_FILENAME


def witness_line(checkpoint: Checkpoint) -> bytes:
    return (
        canonical_json(
            {
                "v": WITNESS_VERSION,
                "seq": checkpoint.seq,
                "head_hash": checkpoint.head_hash.hex(),
                "created_at": isoformat_utc(checkpoint.created_at),
                "key_id": checkpoint.key_id,
                "public_key": checkpoint.public_key.hex(),
                "signature": checkpoint.signature.hex(),
            }
        )
        + b"\n"
    )


def append_witness(path: Path, checkpoint: Checkpoint) -> None:
    """Durably append one line (``O_APPEND`` makes concurrent appends from several processes interleave by
    whole writes on local file systems; the chain lock serialises checkpoint creation anyway)."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    created = not path.exists()
    data = witness_line(checkpoint)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    if created:
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


@dataclass(frozen=True)
class WitnessReadResult:
    entries: list[Checkpoint]
    malformed_lines: list[int]  # 1-based line numbers


def read_witness(path: Path) -> WitnessReadResult:
    """Parse the witness file. A missing file yields no entries (fresh installation)."""
    entries: list[Checkpoint] = []
    malformed: list[int] = []
    try:
        handle = path.open("rb")
    except FileNotFoundError:
        return WitnessReadResult(entries, malformed)
    with handle:
        for number, raw in enumerate(handle, start=1):
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
                if not isinstance(obj, dict) or obj.get("v") != WITNESS_VERSION:
                    raise ValueError("unsupported witness record")
                entries.append(
                    Checkpoint(
                        seq=int(obj["seq"]),
                        head_hash=bytes.fromhex(obj["head_hash"]),
                        created_at=datetime.fromisoformat(obj["created_at"]),
                        key_id=str(obj["key_id"]),
                        public_key=bytes.fromhex(obj["public_key"]),
                        signature=bytes.fromhex(obj["signature"]),
                        source="witness",
                    )
                )
            except (ValueError, KeyError, TypeError):
                malformed.append(number)
    return WitnessReadResult(entries, malformed)
