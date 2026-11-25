"""Signed audit checkpoints and the external witness file.

A checkpoint commits to the entire chain up to ``seq``: it records the chained hash ``head_hash`` of event ``seq``
and an Ed25519 signature by the server key ``keyring.signing_key("audit-checkpoint-signing", kid)``. Because the key
is derived from the key ring and never stored in the database, a database superuser can rewrite events and even
recompute every hash, but cannot produce a checkpoint that vouches for the rewritten history.

Formats
-------
* **v2** (written since review round 2, finding N2) - domain ``b"PAYCHECK-AUDIT-CHECKPOINT-V1"`` over::

      canonical_json({"v": 2, "seq": seq, "head_hash": <hex>, "created_at": <ISO-8601 UTC, microseconds>,
                      "key_id": kid, "since": s, "anomalies": [[first_seq, last_seq, kind], ...]})

  ``since`` is the authentic checkpoint (0 = genesis) from which events ``since+1 .. seq`` were re-verified before
  signing; ``anomalies`` lists, sorted and non-overlapping, the runs of consecutive **event-authenticity** anomalies
  found among them (``kind`` is the verifier's problem kind, ``mac_invalid`` or ``hash_mismatch``; ``mixed`` only for
  a final run that absorbed the rest when more than :data:`MAX_ANOMALY_RUNS` runs were found). A checkpoint is
  signed over such anomalies instead of being refused (see :mod:`paycheck.audit.chain`), so the statement "seq N was
  found forged when the checkpoint at seq M was signed" is itself signed and witnessed, and the verifier can tell
  recorded anomalies from new ones. The anomaly list never launders anything: the anomalous events stay in the chain
  and are reported by every verification.
* **v1** (rounds 1-4) - the same domain over ``canonical_json({"seq", "head_hash", "created_at", "key_id"})``.
  Still verified (database rows with ``format_version = 1`` and witness lines with ``"v": 1``), no longer written.
  Both are the same statement type, so they share the registered domain; the version is part of the signed bytes.
  Canonical JSON is injective and the verifier rebuilds the message of the claimed version - four keys for v1,
  seven (with ``"v": 2``) for v2 - so a signature over one format can never verify as the other: stripping the
  anomaly list from a v2 checkpoint, or presenting a v1 one as v2, fails the signature check.

Witness file
------------
Every checkpoint is also appended as one canonical-JSON line to ``Settings.checkpoints_dir / "witness.jsonl"``
(``O_APPEND``, then ``fsync``; directory ``fsync`` on creation). The file stands in for external WORM storage
(an S3 Object Lock bucket, a transparency log, a syslog sink owned by another team): it survives a database
superuser deleting both events and checkpoint rows, which is what lets the verifier detect *truncation*, and the
application role cannot write to it, which is what lets ``ChainedAuditLog`` seed its checkpoint anchor from its last
authentic line (:func:`newest_witness_entry`, review N6) instead of trusting a table that role can flood.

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

import hashlib
import json
import os
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

import psycopg
from psycopg.types.json import Jsonb

from paycheck.canonical import canonical_json
from paycheck.crypto import signing
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import ConfigurationError

CHECKPOINT_DOMAIN = b"PAYCHECK-AUDIT-CHECKPOINT-V1"  # the statement type; the format version is in the message
CHECKPOINT_FORMAT = 2  # the format written
SIGNING_PURPOSE = "audit-checkpoint-signing"
WITNESS_FILENAME = "witness.jsonl"
WITNESS_VERSION = CHECKPOINT_FORMAT
WITNESS_VERSIONS = frozenset({1, 2})
ANOMALY_KINDS = frozenset({"mac_invalid", "hash_mismatch", "mixed"})
# Runs recorded per checkpoint. The runs of a segment are separated by genuine events, and a segment holds about
# ``audit_checkpoint_every`` events, so this is only reached by a pathological segment; the last run then absorbs the
# rest (an over-approximation that can only label an event "recorded", never hide a problem).
MAX_ANOMALY_RUNS = 256
# Bytes of the witness file read backwards when looking for its newest authentic line.
WITNESS_TAIL_LIMIT = 4 * 1024 * 1024
_TAIL_CHUNK = 8192

AnomalyRun = tuple[int, int, str]  # (first seq, last seq, kind)


def isoformat_utc(moment: datetime) -> str:
    """The single textual form of timestamps in hashed/signed audit structures."""
    if moment.tzinfo is None:
        raise ValueError("audit timestamps must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def checkpoint_message(*, seq: int, head_hash: bytes, created_at: datetime, key_id: str) -> bytes:
    """The v1 message (verified, no longer written)."""
    return canonical_json(
        {"seq": seq, "head_hash": head_hash.hex(), "created_at": isoformat_utc(created_at), "key_id": key_id}
    )


def checkpoint_message_v2(
    *, seq: int, head_hash: bytes, created_at: datetime, key_id: str, since: int, anomalies: Sequence[AnomalyRun]
) -> bytes:
    return canonical_json(
        {
            "v": 2,
            "seq": seq,
            "head_hash": head_hash.hex(),
            "created_at": isoformat_utc(created_at),
            "key_id": key_id,
            "since": since,
            "anomalies": [[first, last, kind] for first, last, kind in anomalies],
        }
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
    version: int = 1
    since: int | None = None  # v2: events since+1 .. seq were re-verified before signing
    anomalies: tuple[AnomalyRun, ...] | None = ()  # v2: recorded anomaly runs; None = malformed (never authentic)

    @property
    def key_fingerprint(self) -> str:
        return signing.key_fingerprint(self.public_key)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def anomaly_runs(value: object) -> tuple[AnomalyRun, ...] | None:
    """Parse a JSON anomaly list (``[[first, last, kind], ...]``); ``None`` if it is not one."""
    if not isinstance(value, list):
        return None
    runs: list[AnomalyRun] = []
    for item in value:
        if not isinstance(item, list | tuple) or len(item) != 3:
            return None
        first, last, kind = item
        if not (_is_int(first) and _is_int(last) and isinstance(kind, str)):
            return None
        runs.append((first, last, kind))
    return tuple(runs)


def anomalies_problem(*, seq: int, since: object, anomalies: tuple[AnomalyRun, ...] | None) -> str | None:
    """Why the v2 fields are not well formed, else ``None`` (``since <= seq``; runs sorted, disjoint, inside
    ``since+1 .. seq``, known kinds, at most :data:`MAX_ANOMALY_RUNS`)."""
    if not _is_int(since) or not 0 <= since <= seq:  # type: ignore[operator]
        return "malformed since"
    if anomalies is None or len(anomalies) > MAX_ANOMALY_RUNS:
        return "malformed anomaly list"
    previous = since
    for first, last, kind in anomalies:
        if not previous < first <= last <= seq or kind not in ANOMALY_KINDS:  # type: ignore[operator]
            return "malformed anomaly list"
        previous = last
    return None


def sign_checkpoint(
    keyring: Keyring,
    *,
    seq: int,
    head_hash: bytes,
    created_at: datetime,
    since: int,
    anomalies: Sequence[AnomalyRun] = (),
) -> Checkpoint:
    """A v2 checkpoint over events ``since+1 .. seq`` with the given anomaly runs."""
    runs = tuple((int(first), int(last), str(kind)) for first, last, kind in anomalies)
    problem = anomalies_problem(seq=seq, since=since, anomalies=runs)
    if problem is not None:
        raise ValueError(f"cannot sign checkpoint: {problem}")
    key_id = keyring.active_key_id
    private_key = keyring.signing_key(SIGNING_PURPOSE, key_id)
    message = checkpoint_message_v2(seq=seq, head_hash=head_hash, created_at=created_at, key_id=key_id, since=since,
                                    anomalies=runs)
    return Checkpoint(
        seq=seq,
        head_hash=head_hash,
        created_at=created_at,
        key_id=key_id,
        public_key=signing.public_key_bytes(private_key),
        signature=signing.sign(private_key, CHECKPOINT_DOMAIN, message),
        version=2,
        since=since,
        anomalies=runs,
    )


def checkpoint_signature_problem(keyring: Keyring, checkpoint: Checkpoint) -> str | None:
    """``None`` if the signature is valid under the key ring's key for ``key_id``; otherwise the reason.

    The stored ``public_key`` is *not* trusted on its own: it must equal the key ring's public key for the
    stated key id, otherwise an attacker could sign a forged checkpoint with a key of their own choosing. The
    message and domain follow the checkpoint's format version (v1 or v2).
    """
    try:
        expected_public = signing.public_key_bytes(keyring.signing_key(SIGNING_PURPOSE, checkpoint.key_id))
    except ConfigurationError:
        return f"signed with unknown key id {checkpoint.key_id!r}"
    if checkpoint.public_key != expected_public:
        return "public key does not belong to the server key ring"
    if checkpoint.version == 1:
        if checkpoint.since is not None or checkpoint.anomalies:
            return "v1 checkpoint carries v2 fields"
        message = checkpoint_message(seq=checkpoint.seq, head_hash=checkpoint.head_hash,
                                     created_at=checkpoint.created_at, key_id=checkpoint.key_id)
    elif checkpoint.version == 2:
        problem = anomalies_problem(seq=checkpoint.seq, since=checkpoint.since, anomalies=checkpoint.anomalies)
        if problem is not None:
            return problem
        message = checkpoint_message_v2(seq=checkpoint.seq, head_hash=checkpoint.head_hash,
                                        created_at=checkpoint.created_at, key_id=checkpoint.key_id,
                                        since=checkpoint.since,  # type: ignore[arg-type]
                                        anomalies=checkpoint.anomalies or ())
    else:
        return f"unsupported checkpoint format {checkpoint.version!r}"
    if not signing.verify(expected_public, CHECKPOINT_DOMAIN, message, checkpoint.signature):
        return "signature does not verify"
    return None


# --- database --------------------------------------------------------------------------------------------


def _from_row(row: dict[str, Any]) -> Checkpoint:
    version = int(row["format_version"])
    return Checkpoint(
        seq=int(row["seq"]),
        head_hash=bytes(row["head_hash"]),
        created_at=row["created_at"],
        key_id=row["key_id"],
        public_key=bytes(row["public_key"]),
        signature=bytes(row["signature"]),
        checkpoint_id=int(row["checkpoint_id"]),
        version=version,
        since=None if row["since_seq"] is None else int(row["since_seq"]),
        anomalies=() if row["anomalies"] is None else anomaly_runs(row["anomalies"]),
    )


def insert_checkpoint(conn: psycopg.Connection[Any], checkpoint: Checkpoint) -> None:
    """Insert (the ``checkpoint_guard`` trigger re-checks that ``head_hash`` is the stored hash at ``seq``)."""
    v2 = checkpoint.version == 2
    anomalies = Jsonb([list(run) for run in checkpoint.anomalies or ()]) if v2 else None
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO audit_checkpoint (seq, head_hash, created_at, key_id, public_key, signature, format_version, "
            "since_seq, anomalies) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (checkpoint.seq, checkpoint.head_hash, checkpoint.created_at, checkpoint.key_id, checkpoint.public_key,
             checkpoint.signature, checkpoint.version, checkpoint.since if v2 else None, anomalies),
        )


def checkpoints_at(conn: psycopg.Connection[Any], seq: int, *, limit: int) -> list[Checkpoint]:
    """The newest ``limit`` rows at ``seq`` - authentic or not: the application role can INSERT rows, so callers
    must check each with :func:`checkpoint_signature_problem` (migration 0012 lets an authentic checkpoint coexist
    with forged rows at the same seq)."""
    rows = fetch_all(
        conn,
        "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature, format_version, since_seq, "
        "anomalies FROM audit_checkpoint WHERE seq = %s ORDER BY checkpoint_id DESC LIMIT %s",
        (seq, limit),
    )
    return [_from_row(row) for row in rows]


def checkpoint_with_signature(conn: psycopg.Connection[Any], seq: int, signature: bytes) -> Checkpoint | None:
    """The row at ``seq`` carrying exactly ``signature`` (e.g. the row of a witness line), authentic or not.

    Forged rows cannot hide it: a row with the same signature over the same message *is* the authentic statement."""
    row = fetch_one(
        conn,
        "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature, format_version, since_seq, "
        "anomalies FROM audit_checkpoint WHERE seq = %s AND signature = %s ORDER BY checkpoint_id LIMIT 1",
        (seq, signature),
    )
    return _from_row(row) if row is not None else None


def newest_checkpoints(conn: psycopg.Connection[Any], *, limit: int, above_seq: int | None = None) -> list[Checkpoint]:
    """The ``limit`` rows with the highest ``seq`` (newest first), authentic or not - only rows with
    ``seq > above_seq`` when given (index ``audit_checkpoint_seq``: bounded work however many rows exist)."""
    rows = fetch_all(
        conn,
        "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature, format_version, since_seq, "
        "anomalies FROM audit_checkpoint WHERE seq > %s ORDER BY seq DESC, checkpoint_id DESC LIMIT %s",
        (-1 if above_seq is None else above_seq, limit),
    )
    return [_from_row(row) for row in rows]


def list_checkpoints(conn: psycopg.Connection[Any], *, newest_first: bool = True) -> list[Checkpoint]:
    query = (
        "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature, format_version, since_seq, "
        "anomalies FROM audit_checkpoint ORDER BY seq DESC, checkpoint_id DESC"
        if newest_first
        else "SELECT checkpoint_id, seq, head_hash, created_at, key_id, public_key, signature, format_version, "
        "since_seq, anomalies FROM audit_checkpoint ORDER BY seq, checkpoint_id"
    )
    return [_from_row(row) for row in fetch_all(conn, query)]


# --- witness file ----------------------------------------------------------------------------------------


def witness_path_for(checkpoints_dir: Path) -> Path:
    return checkpoints_dir / WITNESS_FILENAME


def witness_line(checkpoint: Checkpoint) -> bytes:
    record: dict[str, Any] = {
        "v": checkpoint.version,
        "seq": checkpoint.seq,
        "head_hash": checkpoint.head_hash.hex(),
        "created_at": isoformat_utc(checkpoint.created_at),
        "key_id": checkpoint.key_id,
        "public_key": checkpoint.public_key.hex(),
        "signature": checkpoint.signature.hex(),
    }
    if checkpoint.version == 2:
        record["since"] = checkpoint.since
        record["anomalies"] = [list(run) for run in checkpoint.anomalies or ()]
    return canonical_json(record) + b"\n"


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


def parse_witness_line(raw: bytes) -> Checkpoint:
    """One witness line (v1 or v2) as a :class:`Checkpoint` (``source="witness"``); ``ValueError`` if malformed.
    Authenticity is :func:`checkpoint_signature_problem`'s business."""
    try:
        obj = json.loads(raw)
        if not isinstance(obj, dict) or obj.get("v") not in WITNESS_VERSIONS or isinstance(obj.get("v"), bool):
            raise ValueError("unsupported witness record")
        version = int(obj["v"])
        since: int | None = None
        anomalies: tuple[AnomalyRun, ...] | None = ()
        if version == 2:
            since = obj["since"]
            if not _is_int(since):
                raise ValueError("malformed since")
            anomalies = anomaly_runs(obj["anomalies"])
            if anomalies is None:
                raise ValueError("malformed anomaly list")
        return Checkpoint(
            seq=int(obj["seq"]),
            head_hash=bytes.fromhex(obj["head_hash"]),
            created_at=datetime.fromisoformat(obj["created_at"]),
            key_id=str(obj["key_id"]),
            public_key=bytes.fromhex(obj["public_key"]),
            signature=bytes.fromhex(obj["signature"]),
            source="witness",
            version=version,
            since=since,
            anomalies=anomalies,
        )
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed witness record") from exc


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
                entries.append(parse_witness_line(raw))
            except ValueError:
                malformed.append(number)
    return WitnessReadResult(entries, malformed)


def _lines_backwards(handle: IO[bytes], *, limit: int) -> Iterator[bytes]:
    """The file's lines, last first, reading at most ``limit`` bytes from the end (a partial first line is skipped)."""
    position = handle.seek(0, os.SEEK_END)
    carry = b""
    consumed = 0
    while position > 0 and consumed < limit:
        step = min(_TAIL_CHUNK, position)
        position -= step
        handle.seek(position)
        chunk = handle.read(step)
        consumed += len(chunk)
        parts = (chunk + carry).split(b"\n")
        carry = parts[0]
        yield from reversed(parts[1:])
    if position == 0 and carry:
        yield carry


@dataclass(frozen=True)
class WitnessRotation:
    archive: Path
    sha256: str  # of the whole archived file
    last_line_sha256: str  # of its last line (without the newline): what an off-host copy must end with
    lines: int


def witness_conflict(conn: psycopg.Connection[Any], keyring: Keyring, path: Path) -> tuple[Checkpoint, int, str] | None:
    """``(newest authentic witness entry, chain head seq, why)`` when that entry contradicts the database - it lies
    beyond the head, or the event at its seq carries another hash (a restored or reset database) - else ``None``
    (no file, no authentic line, or the witness agrees with the chain). Unreadable files raise ``OSError``."""
    entry = newest_witness_entry(path, keyring)
    if entry is None:
        return None
    head = fetch_one(conn, "SELECT last_seq FROM audit_chain_head WHERE singleton")
    head_seq = int(head["last_seq"]) if head is not None else 0
    if entry.seq > head_seq:
        return entry, head_seq, f"the witnessed checkpoint at seq {entry.seq} lies beyond the chain head (seq {head_seq})"
    row = fetch_one(conn, "SELECT hash FROM audit_event WHERE seq = %s", (entry.seq,))
    if row is None or bytes(row["hash"]) != entry.head_hash:
        return entry, head_seq, f"event {entry.seq} does not carry the hash the witness recorded for it"
    return None


def rotate_witness(path: Path, *, now: datetime) -> WitnessRotation:
    """Move the witness file aside as ``witness-<UTC time>-<digest prefix>.jsonl`` in the same directory - a hard link
    first, so an existing archive is never overwritten, then the old name is removed - and fsync the directory. The
    next checkpoint starts a new file. Nothing is deleted: the archive is evidence (OPERATIONS 6.3)."""
    stamp = now.astimezone(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    probe = hashlib.sha256(path.read_bytes()).hexdigest()
    archive = path.with_name(f"{path.stem}-{stamp}-{probe[:16]}{path.suffix}")
    try:
        os.link(path, archive)  # fails if the archive name is taken: never overwrite
    except OSError:  # taken, or no hard links on this file system: rename, but never over an existing file
        if archive.exists():
            raise FileExistsError(archive) from None
        os.rename(path, archive)
    else:
        os.unlink(path)
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    data = archive.read_bytes()  # hashed after the move: whatever was appended up to it is covered
    lines = [line for line in data.split(b"\n") if line.strip()]
    last = lines[-1] if lines else b""
    return WitnessRotation(archive=archive, sha256=hashlib.sha256(data).hexdigest(),
                           last_line_sha256=hashlib.sha256(last).hexdigest(), lines=len(lines))


def newest_witness_entry(path: Path, keyring: Keyring, *, limit: int = WITNESS_TAIL_LIMIT) -> Checkpoint | None:
    """The last line of the witness file whose signature verifies under ``keyring`` (read backwards, so normally one
    line is parsed and one signature checked). ``None`` for a missing file or when the last ``limit`` bytes hold no
    authentic line; other ``OSError`` s (an unreadable file) propagate."""
    try:
        handle = path.open("rb")
    except FileNotFoundError:
        return None
    with handle:
        for raw in _lines_backwards(handle, limit=limit):
            if not raw.strip():
                continue
            try:
                entry = parse_witness_line(raw)
            except ValueError:
                continue
            if checkpoint_signature_problem(keyring, entry) is None:
                return entry
    return None
