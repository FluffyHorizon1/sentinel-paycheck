"""Append-only, hash-linked, MAC-authenticated audit chain (database invariant DB-6) - the :class:`AuditLog`
implementation.

Contract with the ``audit_append_guard`` trigger (db/migrations/0001_core.sql)
------------------------------------------------------------------------------
For event ``seq`` with predecessor hash ``prev_hash`` (32 zero bytes for ``seq = 1``)::

    body    = {"seq", "occurred_at", "actor_user_id", "action", "object_type", "object_id", "details"}
                                                             # occurred_at: ISO-8601 UTC with microseconds
    mac     = hex(HMAC-SHA-256(keyring.subkey("audit-event-mac"), canonical_json(body)))
    payload = canonical_json(body + {"mac": mac})
    hash    = SHA-256(b"PCAUDIT1" || prev_hash || payload)

The trigger (``SECURITY DEFINER``, so ``paycheck_app`` cannot touch the head itself) recomputes the hash,
requires ``seq = head.last_seq + 1`` and ``prev_hash = head.last_hash``, checks that the indexed columns agree
with the hashed payload, and advances ``audit_chain_head``. Other triggers forbid UPDATE/DELETE/TRUNCATE.

Event authentication (security review F6)
-----------------------------------------
The trigger accepts any well-formed row, so the database credentials alone used to be enough to append a
convincing forged event. The MAC key is derived from the key ring and never stored in the database: a row
written by anyone without the key ring - the application role used directly, or a superuser rewriting history
and recomputing every hash - fails verification as ``mac_invalid``. MACs are checked under every key id of the
ring (active first), so a key rotation keeps older events verifiable while their root key stays in the ring.

Serialisation
-------------
``paycheck_app`` may only SELECT ``audit_chain_head`` (no ``FOR UPDATE``), so appenders serialise on a
transaction-scoped advisory lock::

    SELECT pg_advisory_xact_lock(AUDIT_CHAIN_LOCK_KEY)      -- 0x5043415544495431 = b"PCAUDIT1" as int64

taken in its own statement *before* the head is read (in READ COMMITTED each statement takes a fresh
snapshot, so the head read after the lock is current). The lock is held until the surrounding transaction ends:
append audit events as late as possible in a business transaction. Under REPEATABLE READ/SERIALIZABLE a stale
snapshot makes the trigger raise ``serialization_failure`` - the chain fails closed, it is never forked.

Problem classes (review round 2, finding N2)
--------------------------------------------
Every problem the chain can show is in one of two classes, and only the first stops a checkpoint:

* **chain-structural** - the hash chain is not internally consistent, or is not the chain earlier authentic
  checkpoints certified: a missing ``seq``; a ``prev_hash`` that does not link; a stored ``hash`` that is not
  ``SHA-256("PCAUDIT1" || prev_hash || payload)``; the event at an authentic checkpoint no longer carrying the
  checkpointed hash (the certified prefix was rewritten); an authentic checkpoint beyond the committed head (events
  removed); a head row the recomputed chain does not reach. ``audit_append_guard`` enforces seq continuity, the link
  and the hash for *every* writer, and UPDATE/DELETE/TRUNCATE are forbidden, so none of these can be produced
  without disabling triggers - i.e. by a database superuser or owner rewriting history. A checkpoint would certify
  that damage: signing is refused (explicit checkpoints raise :class:`IntegrityFailure`; automatic ones log ERROR
  and back off for ``audit_checkpoint_every`` events). Recovery needs a restore (docs/OPERATIONS.md 6.3).
* **event-authenticity** - what one *correctly chained* event says cannot be trusted: its MAC does not verify, its
  payload is not the canonical audit structure, or its indexed columns disagree with the hashed payload. The trigger
  accepts any well-formed row, so the application role's credentials alone produce every one of these (PostgreSQL
  and Python even parse ``occurred_at`` / ``actor_user_id`` differently, so a column disagreement can be inserted
  too), and a superuser who rewrites an *uncheckpointed* event and recomputes its hash, the later links and the head
  leaves exactly the same state. A checkpoint certifies the hash chain - payload bytes and their order - not that
  each event is genuine, so these never block it: it is signed and *records* them.

Refusing on the second class let one forged row stop checkpointing for good (N2): nothing was signed again, every
business transaction re-verified the growing segment under the chain lock, and the tail a superuser could delete
undetected grew without bound.

Forged events: record, alert, carry on
--------------------------------------
Before a head is signed, the segment since the anchor (below) is re-verified. A chain-structural problem stops the
walk; event-authenticity problems are collected as runs of consecutive seqs and the walk goes on. The checkpoint
(format v2, :mod:`paycheck.audit.checkpoints`) signs ``since`` (the anchor) and the sorted runs, and the same
transaction appends one ``security.audit_event_forged`` event per run - ``object_type="audit_checkpoint"``,
``object_id`` = the checkpoint's head hash, details ``seq``, ``last_seq``, ``problem``, ``checkpoint_seq``,
``since_seq``: PII-free, nothing from the forged payload - and logs it at ERROR. Nothing is laundered: the forged
events stay in the chain and every verification reports them, as *recorded by the checkpoint at seq M*. The alert
cannot loop (later segments start after the checkpoint that recorded the run, and the alert is a genuine event), and
it cannot be suppressed: forged alert events and checkpoint rows do not count (MAC, signature); if the recording
transaction is rolled back (the attacker may terminate backends of its own role) either nothing durable was
written and the next checkpoint finds the run again, or the witness line survived, that witnessed checkpoint becomes
the anchor, and the first process anchoring there re-raises its alerts unless an authentic one is committed.
If the segment is also structurally broken, nothing can record the run: it is logged at ERROR and reported by the
verifier, and the alert follows once a checkpoint can be signed.

Committed-head tracking
-----------------------
Checkpoints (and therefore witness lines) must only ever describe **committed** events; otherwise a rolled-back
business transaction would leave a witness line for a ``seq`` that is later reused with a different hash, and
the verifier would raise false tampering alarms. The first append of each transaction records its ``seq`` in
the transaction-local setting ``paycheck.audit_tx_first_seq`` (``set_config(..., is_local => true)``: it reverts
on rollback, including savepoint rollback). Under the chain lock, "head before this transaction's first
append" is therefore always committed. Auto-checkpoints are created, at a transaction's first append, for that
committed head once it is ``Settings.audit_checkpoint_every`` events past the anchor.

Anchor and cost (review round 2, finding N6)
--------------------------------------------
The anchor is the newest *authentic* checkpoint this process can establish: the highest of (1) the floor it already
established, (2) the last authentic line of the witness file - outside the database, so the application role cannot
forge it; read backwards from the end and cached on ``(device, inode, size, mtime)`` - and (3) the first authentic
row among the newest :data:`CHECKPOINT_SCAN_LIMIT` rows *above* that floor. The application role can INSERT
``audit_checkpoint`` rows, so the table may hold rows whose signature does not verify; they are ignored, logged once
each at ERROR (``audit checkpoint row ... is not authentic``) and not re-verified while remembered, so a lookup
costs one indexed query and at most ``CHECKPOINT_SCAN_LIMIT`` signature checks however many forged rows exist, and
they can never push the anchor below the witnessed checkpoint (before, a fresh process behind 64 forged rows anchored
at genesis and re-verified the whole chain inside the lock). A witnessed checkpoint without an authentic row is
used all the same and logged at ERROR (the row was deleted, or the transaction that created it rolled back - the line
is true either way); a missing witness file (fresh installation) means database rows only; an unreadable one fails
explicit checkpoints (``ConfigurationError``) and is logged by automatic ones, like a witness write failure.

The expensive part - re-verifying the segment - runs *before* the chain lock is taken, inside the caller's
transaction and over committed events only; under the lock the head is read again, the stored hash at the end of the
verified prefix is re-checked, and only the events committed in between are verified (:attr:`AuditWorkStats.
events_verified_locked`). The verified prefix is kept per process, so a refused segment is re-checked from where it
broke, never re-walked from the anchor, and nothing is verified twice.

Window of vulnerability
-----------------------
Events after the newest checkpoint are protected by database privileges, triggers and their MACs; a database
superuser can still *delete* that tail and rewind ``audit_chain_head`` without detection, because no signed
statement yet covers it (editing or forging events there is detected as ``mac_invalid`` unless the attacker also
holds the key ring). The tail is at most ``audit_checkpoint_every`` committed events plus those of the transactions
in flight - and whatever an attacker inserts between two business transactions - as long as business transactions
keep auditing (the scheduled ``paycheck audit checkpoint`` covers quiet periods) and the chain is not structurally
broken (then signing stops by design). Everything at or before a checkpoint is protected cryptographically:
rewriting it breaks the checkpoint (``checkpoint_mismatch``) and truncating below it is caught by the witness file
(``truncated``). Mitigations: lower ``audit_checkpoint_every``; schedule ``paycheck audit checkpoint``; ship witness
lines to WORM storage outside the database administrators' control. See docs/handoff/security-core.md.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
from collections import OrderedDict
from collections.abc import Hashable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

import psycopg
from psycopg.pq import TransactionStatus
from psycopg.rows import dict_row

from paycheck.audit.checkpoints import (
    MAX_ANOMALY_RUNS,
    AnomalyRun,
    Checkpoint,
    append_witness,
    checkpoint_signature_problem,
    checkpoint_with_signature,
    checkpoints_at,
    insert_checkpoint,
    isoformat_utc,
    newest_checkpoints,
    newest_witness_entry,
    sign_checkpoint,
    witness_path_for,
)
from paycheck.audit.pii import validate_details, validate_object_id
from paycheck.auth.clock import Clock, SystemClock, utc
from paycheck.canonical import CanonicalEncodingError, canonical_json
from paycheck.config import Settings
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import execute, fetch_all, fetch_one
from paycheck.errors import ConfigurationError, IntegrityFailure, StateConflict
from paycheck.interfaces import AuditRecord, AuditValue

logger = logging.getLogger("paycheck.audit")

AUDIT_HASH_PREFIX = b"PCAUDIT1"
GENESIS_HASH = bytes(32)
AUDIT_CHAIN_LOCK_KEY = int.from_bytes(b"PCAUDIT1", "big")  # 5783538180947530801
MAX_PAYLOAD_BYTES = 16_384
TX_FIRST_SEQ_SETTING = "paycheck.audit_tx_first_seq"
MAC_PURPOSE = "audit-event-mac"
BODY_KEYS = frozenset({"seq", "occurred_at", "actor_user_id", "action", "object_type", "object_id", "details"})
# Checkpoint rows above the anchor floor examined per lookup: bounds the work a flood of forged rows can cause.
CHECKPOINT_SCAN_LIMIT = 64
# The security event raised for each recorded run of forged or altered events.
FORGED_EVENT_ACTION = "security.audit_event_forged"
ALERT_OBJECT_TYPE = "audit_checkpoint"
ALERT_LOOKUP_LIMIT = 64
_REPORTED_LIMIT = 4096

_ACTION = re.compile(r"[a-z][a-z0-9_.]{2,63}")
_OBJECT_TYPE = re.compile(r"[a-z_]{2,32}")
_MAC_SHAPE = re.compile(r"[0-9a-f]{64}")


def event_hash(prev_hash: bytes, payload: bytes) -> bytes:
    return hashlib.sha256(AUDIT_HASH_PREFIX + prev_hash + payload).digest()


def event_mac(keyring: Keyring, body: Mapping[str, Any], *, key_id: str | None = None) -> str:
    """``hex(HMAC-SHA-256(keyring.subkey("audit-event-mac", key_id), canonical_json(body)))`` - ``body`` is the
    payload without its ``mac`` member."""
    return hmac.new(keyring.subkey(MAC_PURPOSE, key_id), canonical_json(dict(body)), hashlib.sha256).hexdigest()


def build_payload(
    *,
    seq: int,
    occurred_at: datetime,
    actor_user_id: int | None,
    action: str,
    object_type: str | None,
    object_id: str | None,
    details: Mapping[str, Any],
    keyring: Keyring,
) -> bytes:
    """The canonical payload of one event, sealed with its MAC (see the module docstring)."""
    body = {
        "seq": seq,
        "occurred_at": isoformat_utc(occurred_at),
        "actor_user_id": actor_user_id,
        "action": action,
        "object_type": object_type,
        "object_id": object_id,
        "details": dict(details),
    }
    return canonical_json({**body, "mac": event_mac(keyring, body)})


def parse_payload(payload: bytes) -> dict[str, Any] | str:
    """The payload as a dict, or why it is not a canonical-JSON audit payload."""
    try:
        body = json.loads(payload)
        if canonical_json(body) != payload:
            return "payload is not in canonical JSON form"
    except (ValueError, CanonicalEncodingError):
        return "payload is not valid canonical JSON"
    if not isinstance(body, dict) or set(body) - {"mac"} != BODY_KEYS or not isinstance(body["details"], dict):
        return "payload does not have the audit payload structure"
    return body


def payload_problem(row: Mapping[str, Any], body: Mapping[str, Any]) -> str | None:
    """Why the parsed payload disagrees with its row's indexed columns, else ``None``."""
    try:
        occurred = datetime.fromisoformat(body["occurred_at"])
    except (TypeError, ValueError):
        return "payload occurred_at is not an ISO-8601 timestamp"
    if (
        body["seq"] != row["seq"]
        or body["action"] != row["action"]
        or body["object_type"] != row["object_type"]
        or body["object_id"] != row["object_id"]
        or body["actor_user_id"] != row["actor_user_id"]
        or occurred != row["occurred_at"]
    ):
        return "indexed columns disagree with the hashed payload"
    return None


def mac_problem(keyring: Keyring, body: Mapping[str, Any]) -> str | None:
    """``None`` if the payload's MAC verifies under some key id of the ring (active first), else the reason."""
    mac = body.get("mac")
    if not isinstance(mac, str) or _MAC_SHAPE.fullmatch(mac) is None:
        return "payload carries no MAC"
    rest = {key: value for key, value in body.items() if key != "mac"}
    key_ids = [keyring.active_key_id, *sorted(k for k in keyring.root_keys if k != keyring.active_key_id)]
    for key_id in key_ids:
        if hmac.compare_digest(event_mac(keyring, rest, key_id=key_id), mac):
            return None
    return "MAC does not verify under the key ring (event not written by the application)"


def event_authenticity_problem(keyring: Keyring, row: Mapping[str, Any], payload: bytes) -> tuple[str, str] | None:
    """``(kind, reason)`` if a correctly chained event is not authentic, else ``None``. ``kind`` is the verifier's
    problem kind: ``hash_mismatch`` for a payload that is not the canonical audit structure or disagrees with its
    indexed columns, ``mac_invalid`` for a MAC that does not verify. Event-authenticity problems never stop a
    checkpoint (module docstring, "Problem classes")."""
    body = parse_payload(payload)
    if isinstance(body, str):
        return "hash_mismatch", body
    issue = payload_problem(row, body)
    if issue is not None:
        return "hash_mismatch", issue
    issue = mac_problem(keyring, body)
    if issue is not None:
        return "mac_invalid", issue
    return None


@dataclass(frozen=True)
class SegmentResult:
    """Re-verification of the events ``anchor_seq+1 .. upto`` from an authenticated starting point."""

    anchor_seq: int
    anchor_hash: bytes
    upto: int  # last event whose link and stored hash verified (== to_seq unless ``structural`` is set)
    chained: bytes  # chained hash at ``upto``
    anomalies: tuple[AnomalyRun, ...]  # event-authenticity runs (first, last, kind), at most MAX_ANOMALY_RUNS
    anomalous_events: int
    structural: str | None  # the chain-structural problem that stopped the walk (before ``upto + 1``)
    examined: int  # events read by the call that produced this result


def _add_run(runs: list[list[Any]], seq: int, kind: str) -> None:
    last = runs[-1] if runs else None
    if last is not None and last[1] == seq - 1 and last[2] == kind:
        last[1] = seq
    elif last is not None and len(runs) >= MAX_ANOMALY_RUNS:
        last[1] = seq  # the last run absorbs the rest: an over-approximation, never an omission
        last[2] = last[2] if last[2] == kind else "mixed"
    else:
        runs.append([seq, seq, kind])


def verify_segment(
    conn: psycopg.Connection[Any],
    keyring: Keyring,
    *,
    anchor_seq: int,
    anchor_hash: bytes,
    to_seq: int,
    resume: SegmentResult | None = None,
) -> SegmentResult:
    """Re-verify events ``anchor_seq+1 .. to_seq`` from an authenticated starting point.

    ``anchor_hash`` is the chained hash at ``anchor_seq`` (a checkpoint's ``head_hash``, or the genesis value at
    seq 0). The stored event at the anchor must still carry it; then every event must be present, link to its
    predecessor and carry the stored hash of its payload - the first violation is a **chain-structural** problem
    and stops the walk. Payload structure, indexed columns and MAC are **event-authenticity** checks: failures are
    collected as runs and the walk continues (module docstring). ``resume`` - an earlier result for the same anchor
    that ends at or before ``to_seq`` - is continued from its ``upto`` after re-checking that the stored hash there is
    unchanged, so nothing is verified twice. Streams with a server-side cursor inside the caller's transaction.
    """

    def done(upto: int, chained: bytes, runs: list[list[Any]], count: int, structural: str | None,
             examined: int) -> SegmentResult:
        return SegmentResult(anchor_seq, anchor_hash, upto, chained,
                             tuple((int(a), int(b), str(k)) for a, b, k in runs), count, structural, examined)

    if anchor_seq > 0:
        row = fetch_one(conn, "SELECT hash FROM audit_event WHERE seq = %s", (anchor_seq,))
        if row is None or not hmac.compare_digest(bytes(row["hash"]), anchor_hash):
            return done(anchor_seq, anchor_hash, [], 0, f"event {anchor_seq} no longer matches its authentic checkpoint", 0)
    upto, chained, runs, count = anchor_seq, anchor_hash, [], 0
    if (resume is not None and resume.anchor_seq == anchor_seq and resume.anchor_hash == anchor_hash
            and anchor_seq <= resume.upto <= to_seq):
        upto, chained, count = resume.upto, resume.chained, resume.anomalous_events
        runs = [list(run) for run in resume.anomalies]
        if upto > anchor_seq:
            row = fetch_one(conn, "SELECT hash FROM audit_event WHERE seq = %s", (upto,))
            if row is None or not hmac.compare_digest(bytes(row["hash"]), chained):
                return done(upto, chained, runs, count, f"event {upto} changed after it was verified", 0)
    examined = 0
    expected = upto + 1
    with conn.cursor(name=f"audit_segment_{secrets.token_hex(6)}", row_factory=dict_row) as cur:
        cur.itersize = 1000
        cur.execute(
            "SELECT seq, occurred_at, actor_user_id, action, object_type, object_id, payload, prev_hash, hash "
            "FROM audit_event WHERE seq > %s AND seq <= %s ORDER BY seq",
            (upto, to_seq),
        )
        for row in cur:
            examined += 1
            seq = int(row["seq"])
            payload = bytes(row["payload"])
            if seq != expected:
                return done(upto, chained, runs, count, f"event {expected} is missing", examined)
            if bytes(row["prev_hash"]) != chained:
                return done(upto, chained, runs, count, f"event {seq} does not link to its predecessor", examined)
            digest = event_hash(chained, payload)
            if bytes(row["hash"]) != digest:
                return done(upto, chained, runs, count, f"stored hash of event {seq} does not match its payload",
                            examined)
            problem = event_authenticity_problem(keyring, row, payload)
            if problem is not None:
                count += 1
                _add_run(runs, seq, problem[0])
            chained, upto, expected = digest, seq, seq + 1
    if expected != to_seq + 1:
        return done(upto, chained, runs, count, f"event {expected} is missing", examined)
    return done(upto, chained, runs, count, None, examined)


@dataclass
class AuditWorkStats:
    """Monotonic work counters of one :class:`ChainedAuditLog` - the evidence that verification stays bounded
    (review round 2, N2/N6). Approximate under concurrent threads."""

    events_verified: int = 0  # events re-verified before checkpoints
    events_verified_locked: int = 0  # ... of which while holding the chain lock
    checkpoint_rows_examined: int = 0  # audit_checkpoint rows read by anchor lookups
    signatures_checked: int = 0  # checkpoint signatures verified (rows; witness lines per read)
    witness_reads: int = 0  # witness-tail reads (only when the file changed)
    alerts_raised: int = 0  # security.audit_event_forged events appended


@dataclass(frozen=True)
class _ChainState:
    last_seq: int
    last_hash: bytes
    anchor_seq: int  # newest authentic checkpoint (0 = none: genesis); see _with_anchor
    anchor_hash: bytes
    committed_seq: int
    committed_hash: bytes
    first_append_in_transaction: bool

    @property
    def last_checkpoint_seq(self) -> int:
        return self.anchor_seq


@dataclass(frozen=True)
class _Head:
    """Where the next event of this transaction goes; ``first``: the transaction has not appended yet."""

    seq: int
    hash: bytes
    first: bool


@dataclass(frozen=True)
class _Plan:
    anchor: Checkpoint | None


class _BoundedSet:
    """Insertion-ordered set that forgets its oldest members (bounded memory for "logged once" bookkeeping)."""

    def __init__(self, limit: int = _REPORTED_LIMIT) -> None:
        self._items: OrderedDict[Hashable, None] = OrderedDict()
        self._limit = limit
        self._lock = threading.Lock()

    def __contains__(self, item: Hashable) -> bool:
        return item in self._items

    def add(self, item: Hashable) -> bool:
        """Add ``item``; ``True`` if it was not present."""
        with self._lock:
            if item in self._items:
                return False
            self._items[item] = None
            while len(self._items) > self._limit:
                self._items.popitem(last=False)
            return True


def _validate_envelope(action: str, actor_user_id: int | None, object_type: str | None) -> None:
    if not isinstance(action, str) or not _ACTION.fullmatch(action):
        raise ValueError("audit action must match ^[a-z][a-z0-9_.]{2,63}$")
    if actor_user_id is not None and (isinstance(actor_user_id, bool) or not isinstance(actor_user_id, int)):
        raise ValueError("audit actor_user_id must be an int or None")
    if object_type is not None and (not isinstance(object_type, str) or not _OBJECT_TYPE.fullmatch(object_type)):
        raise ValueError("audit object_type must match ^[a-z_]{2,32}$")


def _span(first: int, last: int) -> str:
    return f"{first}" if first == last else f"{first}..{last}"


class ChainedAuditLog:
    """``paycheck.interfaces.AuditLog`` over ``audit_event`` / ``audit_checkpoint``."""

    def __init__(self, settings: Settings, keyring: Keyring, *, clock: Clock | None = None,
                 witness_path: Path | None = None) -> None:
        if settings.audit_checkpoint_every < 1:
            raise ConfigurationError(detail="audit_checkpoint_every must be positive")
        self._every = settings.audit_checkpoint_every
        self._keyring = keyring
        self._clock = clock or SystemClock()
        self.witness_path = witness_path or witness_path_for(settings.checkpoints_dir)
        self.stats = AuditWorkStats()
        # Newest authentic checkpoint this process has established (database row or witness line): a floor that
        # forged rows can never push back.
        self._known_authentic: Checkpoint | None = None
        self._reported: OrderedDict[int, None] = OrderedDict()  # forged checkpoint rows: logged once, then skipped
        self._reported_lock = threading.Lock()
        self._witness_key: tuple[int, int, int, int] | None = None
        self._witness_entry: Checkpoint | None = None
        self._witness_errno: int | None = None
        self._prefix: SegmentResult | None = None  # newest segment verification: continued, never repeated
        self._refused: tuple[int, bytes, int] | None = None  # (anchor seq, anchor hash, committed seq) refused
        self._logged = _BoundedSet()  # "log once" keys
        self._rows_missing = _BoundedSet()  # witness entries without an authentic row
        self._alerts_confirmed = _BoundedSet()  # witnessed checkpoints whose alerts are known to be committed

    # ------------------------------------------------------------------------------------------ append
    def append(
        self,
        conn: psycopg.Connection[Any],
        *,
        action: str,
        actor_user_id: int | None,
        object_type: str | None = None,
        object_id: str | None = None,
        details: Mapping[str, AuditValue] | None = None,
        occurred_at: datetime | None = None,
    ) -> AuditRecord:
        """Append one event inside the caller's transaction (or a transaction of its own on an idle
        autocommit connection). Raises :class:`ValueError` for envelope/PII-guard violations before any lock
        is taken."""
        _validate_envelope(action, actor_user_id, object_type)
        clean_details = validate_details(details)
        clean_object_id = validate_object_id(object_id)
        moment = utc(occurred_at) if occurred_at is not None else self._clock.now()
        with self._in_transaction(conn):
            plan = self._prepare_unlocked(conn, strict=False)
            state = self._lock_and_read(conn)
            head = _Head(state.last_seq, state.last_hash, state.first_append_in_transaction)
            if state.first_append_in_transaction:  # the only append of a transaction that may checkpoint
                head = self._maybe_auto_checkpoint(conn, state, head, plan)
            record, _ = self._insert(conn, head, action=action, actor_user_id=actor_user_id, object_type=object_type,
                                     object_id=clean_object_id, details=clean_details, moment=moment)
            return record

    def _insert(self, conn: psycopg.Connection[Any], head: _Head, *, action: str, actor_user_id: int | None,
                object_type: str | None, object_id: str | None, details: Mapping[str, Any],
                moment: datetime) -> tuple[AuditRecord, _Head]:
        seq = head.seq + 1
        payload = build_payload(seq=seq, occurred_at=moment, actor_user_id=actor_user_id, action=action,
                                object_type=object_type, object_id=object_id, details=details, keyring=self._keyring)
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"audit payload exceeds {MAX_PAYLOAD_BYTES} bytes")
        digest = event_hash(head.hash, payload)
        execute(
            conn,
            "INSERT INTO audit_event (seq, occurred_at, actor_user_id, action, object_type, object_id, payload, "
            "prev_hash, hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (seq, moment, actor_user_id, action, object_type, object_id, payload, head.hash, digest),
        )
        if head.first:
            execute(conn, "SELECT set_config(%s, %s, true)", (TX_FIRST_SEQ_SETTING, str(seq)))
        return AuditRecord(seq=seq, hash_hex=digest.hex()), _Head(seq, digest, False)

    # ------------------------------------------------------------------------------------ checkpoints
    def create_checkpoint(self, conn: psycopg.Connection[Any], *, strict_witness: bool = True) -> tuple[Checkpoint, bool]:
        """Sign the committed head. Returns ``(checkpoint, created)``; ``created`` is ``False`` when the head already
        has an *authentic* checkpoint (idempotent; forged rows at that seq are ignored and logged). Raises
        :class:`StateConflict` for an empty chain and :class:`IntegrityFailure` when the segment since the anchor is
        chain-structurally broken. Event-authenticity anomalies in the segment do not stop it: they are recorded in
        the signed checkpoint and alerted on (``security.audit_event_forged``, module docstring).

        With ``strict_witness`` (explicit checkpoints from the API/CLI) a witness read or write failure raises; the
        automatic checkpoints taken inside business transactions only log it (see ``_maybe_auto_checkpoint``).
        """
        with self._in_transaction(conn):
            self._prepare_unlocked(conn, strict=strict_witness, explicit=True)
            state = self._lock_and_read(conn)
            if state.committed_seq == 0:
                raise StateConflict("The audit chain is empty; there is nothing to checkpoint.")
            head = _Head(state.last_seq, state.last_hash, state.first_append_in_transaction)
            anchor = self._anchor(conn, strict=strict_witness)
            head = self._complete_recorded_alerts(conn, anchor, head)
            existing = self._existing(conn, anchor, state.committed_seq)
            if existing is not None:
                return existing, False
            result = self._verify_to(conn, anchor, state.committed_seq, locked=True)
            problem = result.structural or self._head_problem(result, state)
            if problem is not None:
                logger.error("audit checkpoint refused: the chain since seq %d does not verify: %s",
                             result.anchor_seq, problem)
                self._log_runs(result.anomalies, None)
                raise IntegrityFailure(detail=f"audit chain does not verify since seq {result.anchor_seq}: {problem}")
            checkpoint = self._checkpoint(conn, result, state.committed_seq, strict_witness=strict_witness)
            self._raise_alerts(conn, checkpoint, head)
            return checkpoint, True

    def _maybe_auto_checkpoint(self, conn: psycopg.Connection[Any], state: _ChainState, head: _Head,
                               plan: _Plan | None) -> _Head:
        committed = state.committed_seq
        if committed == 0:
            return head
        if plan is not None and not self._needs_attention(plan.anchor, committed):
            return head  # the common case: one unlocked anchor lookup, nothing under the lock
        anchor = self._anchor(conn, strict=False)  # authoritative under the lock (another process may have signed)
        head = self._complete_recorded_alerts(conn, anchor, head)
        if not self._due(anchor, committed) or self._backing_off(anchor, committed):
            return head
        result = self._verify_to(conn, anchor, committed, locked=True)
        problem = result.structural or self._head_problem(result, state)
        if problem is not None:
            logger.error("audit auto-checkpoint skipped: the chain since seq %d does not verify: %s",
                         result.anchor_seq, problem)
            self._refused = (result.anchor_seq, result.anchor_hash, committed)
            self._log_runs(result.anomalies, None)
            return head
        checkpoint = self._checkpoint(conn, result, committed, strict_witness=False)
        return self._raise_alerts(conn, checkpoint, head)

    def _prepare_unlocked(self, conn: psycopg.Connection[Any], *, strict: bool, explicit: bool = False) -> _Plan | None:
        """Before the chain lock, if this transaction has not appended yet: establish the anchor and, when a checkpoint
        is due (always, for an ``explicit`` one), verify the segment up to the committed head *without* holding the
        lock (it fills ``_prefix``; the locked phase only re-checks it and verifies the events committed in between).
        ``None`` when the transaction already holds the lock."""
        row = fetch_one(
            conn,
            "SELECT h.last_seq, current_setting(%s, true) AS tx_first_seq FROM audit_chain_head h WHERE h.singleton",
            (TX_FIRST_SEQ_SETTING,),
        )
        if row is None or row["tx_first_seq"]:
            return None
        committed = int(row["last_seq"])  # no append of ours yet: the latest committed head
        anchor = self._anchor(conn, strict=strict)
        if (explicit and committed > 0) or (self._due(anchor, committed) and not self._backing_off(anchor, committed)):
            self._verify_to(conn, anchor, committed, locked=False)
        return _Plan(anchor)

    def _due(self, anchor: Checkpoint | None, committed: int) -> bool:
        anchor_seq = anchor.seq if anchor is not None else 0
        return committed > 0 and (anchor_seq > committed or committed - anchor_seq >= self._every)

    def _needs_attention(self, anchor: Checkpoint | None, committed: int) -> bool:
        return self._due(anchor, committed) or self._alerts_pending(anchor)

    def _backing_off(self, anchor: Checkpoint | None, committed: int) -> bool:
        """After a structural refusal of an automatic checkpoint, retry only ``audit_checkpoint_every`` events later
        (explicit checkpoints always retry): bounded work and log volume while the chain is broken."""
        refused = self._refused
        if refused is None:
            return False
        anchor_seq, anchor_hash = (anchor.seq, anchor.head_hash) if anchor is not None else (0, GENESIS_HASH)
        return refused[0] == anchor_seq and refused[1] == anchor_hash and committed < refused[2] + self._every

    def _verify_to(self, conn: psycopg.Connection[Any], anchor: Checkpoint | None, to_seq: int, *,
                   locked: bool) -> SegmentResult:
        anchor_seq, anchor_hash = (anchor.seq, anchor.head_hash) if anchor is not None else (0, GENESIS_HASH)
        if anchor_seq > to_seq:
            # Authentic checkpoints only ever cover committed events, so the chain lost events since (truncation,
            # or a restore from an older backup).
            return SegmentResult(anchor_seq, anchor_hash, anchor_seq, anchor_hash, (), 0,
                                 f"an authentic checkpoint at seq {anchor_seq} lies beyond the committed head "
                                 f"(seq {to_seq}): events were removed", 0)
        result = verify_segment(conn, self._keyring, anchor_seq=anchor_seq, anchor_hash=anchor_hash, to_seq=to_seq,
                                resume=self._prefix)
        self.stats.events_verified += result.examined
        if locked:
            self.stats.events_verified_locked += result.examined
        self._prefix = result
        return result

    @staticmethod
    def _head_problem(result: SegmentResult, state: _ChainState) -> str | None:
        if hmac.compare_digest(result.chained, state.committed_hash):
            return None
        return f"the recomputed chain does not reach the committed head hash at seq {state.committed_seq}"

    def _existing(self, conn: psycopg.Connection[Any], anchor: Checkpoint | None, committed: int) -> Checkpoint | None:
        """An authentic checkpoint *row* at the committed head, if any (a witness-only one gets a fresh row)."""
        if anchor is not None and anchor.seq == committed and anchor.source == "database":
            existing: Checkpoint | None = anchor
        else:
            existing = self._authentic_at(conn, committed)
        if existing is not None:
            row = fetch_one(conn, "SELECT hash FROM audit_event WHERE seq = %s", (committed,))
            if row is None or not hmac.compare_digest(bytes(row["hash"]), existing.head_hash):
                logger.error("audit checkpoint refused: event %d no longer matches its authentic checkpoint", committed)
                raise IntegrityFailure(detail=f"audit event {committed} no longer matches its authentic checkpoint")
        return existing

    def _checkpoint(self, conn: psycopg.Connection[Any], result: SegmentResult, seq: int, *,
                    strict_witness: bool) -> Checkpoint:
        checkpoint = sign_checkpoint(self._keyring, seq=seq, head_hash=result.chained, created_at=self._clock.now(),
                                     since=result.anchor_seq, anomalies=result.anomalies)
        insert_checkpoint(conn, checkpoint)
        try:
            append_witness(self.witness_path, checkpoint)
        except OSError as exc:
            # NIST SP 800-53 AU-5: the primary record (signed DB checkpoint) exists; the external copy failed.
            if strict_witness:
                raise ConfigurationError(detail=f"audit witness write failed: {exc.strerror}") from exc
            logger.error("audit witness write failed for checkpoint seq=%d: %s", checkpoint.seq, exc.strerror)
        logger.info("audit checkpoint created seq=%d since=%d anomaly_runs=%d key_id=%s", checkpoint.seq,
                    result.anchor_seq, len(result.anomalies), checkpoint.key_id)
        self._refused = None
        return checkpoint

    # ----------------------------------------------------------------------------- forged-event alerts
    def _raise_alerts(self, conn: psycopg.Connection[Any], checkpoint: Checkpoint, head: _Head) -> _Head:
        """Append one ``security.audit_event_forged`` per anomaly run the checkpoint records (same transaction)."""
        runs = checkpoint.anomalies or ()
        self._log_runs(runs, checkpoint.seq)
        for first, last, kind in runs:
            details = validate_details({"seq": first, "last_seq": last, "problem": kind,
                                        "checkpoint_seq": checkpoint.seq, "since_seq": checkpoint.since or 0})
            _, head = self._insert(conn, head, action=FORGED_EVENT_ACTION, actor_user_id=None,
                                   object_type=ALERT_OBJECT_TYPE, object_id=checkpoint.head_hash.hex(),
                                   details=details, moment=self._clock.now())
            self.stats.alerts_raised += 1
        return head

    def _log_runs(self, runs: tuple[AnomalyRun, ...] | None, recorded_by: int | None) -> None:
        for first, last, kind in runs or ():
            if not self._logged.add(("run", first, last, kind, recorded_by)):
                continue
            if recorded_by is not None:
                logger.error("audit event(s) %s fail authentication (%s): not written by the application with this "
                             "key ring (database credentials used directly); recorded by checkpoint seq=%d, %s raised",
                             _span(first, last), kind, recorded_by, FORGED_EVENT_ACTION)
            else:
                logger.error("audit event(s) %s fail authentication (%s): not written by the application with this "
                             "key ring; not recorded - the segment is structurally broken", _span(first, last), kind)

    def _alerts_pending(self, anchor: Checkpoint | None) -> bool:
        """The anchor is a witnessed v2 checkpoint without a row (rolled back or deleted) whose alerts may never have
        been committed."""
        return (anchor is not None and anchor.source == "witness" and anchor.version == 2 and bool(anchor.anomalies)
                and (anchor.seq, anchor.signature) not in self._alerts_confirmed)

    def _complete_recorded_alerts(self, conn: psycopg.Connection[Any], anchor: Checkpoint | None,
                                  head: _Head) -> _Head:
        if anchor is None or not self._alerts_pending(anchor):
            return head
        if self._alerts_committed(conn, anchor):
            self._alerts_confirmed.add((anchor.seq, anchor.signature))
            return head
        if self._logged.add(("realert", anchor.seq, anchor.signature)):
            logger.error("audit checkpoint seq=%d recorded forged events, but neither its row nor its %s was "
                         "committed (rolled back, or deleted); raising the alert again", anchor.seq,
                         FORGED_EVENT_ACTION)
        return self._raise_alerts(conn, anchor, head)

    def _alerts_committed(self, conn: psycopg.Connection[Any], checkpoint: Checkpoint) -> bool:
        """An *authentic* (MAC-verified) alert for this checkpoint position exists - forged ones do not count."""
        rows = fetch_all(
            conn,
            "SELECT seq, occurred_at, actor_user_id, action, object_type, object_id, payload FROM audit_event "
            "WHERE object_type = %s AND object_id = %s AND action = %s ORDER BY seq LIMIT %s",
            (ALERT_OBJECT_TYPE, checkpoint.head_hash.hex(), FORGED_EVENT_ACTION, ALERT_LOOKUP_LIMIT),
        )
        return any(event_authenticity_problem(self._keyring, row, bytes(row["payload"])) is None for row in rows)

    # --------------------------------------------------------------------------------------- anchor
    def _anchor(self, conn: psycopg.Connection[Any], *, strict: bool) -> Checkpoint | None:
        """The newest authentic checkpoint (``None``: genesis) - module docstring, "Anchor and cost"."""
        floor = self._known_authentic
        witnessed = self._witness_floor(strict=strict)
        if witnessed is not None and (floor is None or witnessed.seq > floor.seq):
            floor = witnessed
        rows = newest_checkpoints(conn, limit=CHECKPOINT_SCAN_LIMIT, above_seq=floor.seq if floor is not None else None)
        self.stats.checkpoint_rows_examined += len(rows)
        found = next((cp for cp in rows if self._authentic(cp)), None)
        anchor = found if found is not None else floor
        if found is None and len(rows) >= CHECKPOINT_SCAN_LIMIT:
            floor_seq = floor.seq if floor is not None else 0
            if self._logged.add(("flood", floor_seq)):
                logger.error("no authentic checkpoint among the newest %d audit_checkpoint rows above seq %d; "
                             "anchoring at seq %d", CHECKPOINT_SCAN_LIMIT, floor_seq, floor_seq)
        if anchor is not None and anchor.source == "witness":
            anchor = self._row_for(conn, anchor)
        known = self._known_authentic
        if anchor is not None and (known is None or anchor.seq > known.seq
                                   or (anchor.seq == known.seq and known.source == "witness")):
            self._known_authentic = anchor
        return anchor

    def _row_for(self, conn: psycopg.Connection[Any], entry: Checkpoint) -> Checkpoint:
        """The authentic row of a witnessed checkpoint, or the witness entry itself (logged) when there is none."""
        key = (entry.seq, entry.signature)
        if key in self._rows_missing:
            return entry
        row = checkpoint_with_signature(conn, entry.seq, entry.signature)
        if row is not None:
            self.stats.checkpoint_rows_examined += 1
            if self._authentic(row):
                return row
        self._rows_missing.add(key)
        logger.error("audit checkpoint seq=%d is in the witness file but audit_checkpoint holds no authentic row for it "
                     "(deleted - tampering - or the transaction that created it rolled back); anchoring at the "
                     "witnessed checkpoint", entry.seq)
        return entry

    def _witness_floor(self, *, strict: bool) -> Checkpoint | None:
        """The last authentic line of the witness file, re-read only when the file changed."""
        try:
            st = os.stat(self.witness_path)
            key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
            if key == self._witness_key:
                return self._witness_entry
            entry = newest_witness_entry(self.witness_path, self._keyring)
        except FileNotFoundError:
            self._witness_key, self._witness_entry = None, None  # fresh installation: database rows only
            return None
        except OSError as exc:
            if strict:
                raise ConfigurationError(detail=f"audit witness read failed: {exc.strerror}") from exc
            if self._witness_errno != exc.errno:
                logger.error("audit witness read failed (%s); anchoring on database checkpoints only", exc.strerror)
                self._witness_errno = exc.errno
            return None
        self._witness_errno = None
        self.stats.witness_reads += 1
        self.stats.signatures_checked += 1
        if entry is None and st.st_size > 0 and self._logged.add(("witness-empty", key)):
            logger.error("the audit witness file holds no authentic checkpoint in its last lines; anchoring on database "
                         "checkpoints only")
        self._witness_key, self._witness_entry = key, entry
        return entry

    def _authentic(self, checkpoint: Checkpoint) -> bool:
        row_id = checkpoint.checkpoint_id
        if row_id is not None and row_id in self._reported:
            return False  # known forged: neither re-verified nor re-logged
        self.stats.signatures_checked += 1
        problem = checkpoint_signature_problem(self._keyring, checkpoint)
        if problem is None:
            return True
        with self._reported_lock:
            if row_id is not None and row_id not in self._reported:
                # The alert: a row in audit_checkpoint that the application did not sign (security review F6).
                logger.error("audit checkpoint row %d at seq %d is not authentic (%s); it is ignored",
                             row_id, checkpoint.seq, problem)
                self._reported[row_id] = None
                while len(self._reported) > _REPORTED_LIMIT:
                    self._reported.popitem(last=False)
        return False

    def _authentic_at(self, conn: psycopg.Connection[Any], seq: int) -> Checkpoint | None:
        candidates = checkpoints_at(conn, seq, limit=CHECKPOINT_SCAN_LIMIT)
        return next((cp for cp in candidates if self._authentic(cp)), None)

    def _with_anchor(self, conn: psycopg.Connection[Any], state: _ChainState) -> _ChainState:
        """``state`` with the newest authentic checkpoint as its anchor (genesis when there is none)."""
        anchor = self._anchor(conn, strict=False)
        if anchor is None:
            return state
        return replace(state, anchor_seq=anchor.seq, anchor_hash=anchor.head_hash)

    # -------------------------------------------------------------------------------------- internals
    @staticmethod
    def _in_transaction(conn: psycopg.Connection[Any]) -> AbstractContextManager[Any]:
        status = conn.info.transaction_status
        if status == TransactionStatus.INERROR:
            raise RuntimeError("audit append on a connection whose transaction has already failed")
        if status == TransactionStatus.IDLE:
            # Autocommit connection outside a transaction: make the append (lock, insert) atomic on its own.
            return conn.transaction()
        return nullcontext()

    @staticmethod
    def _lock_and_read(conn: psycopg.Connection[Any]) -> _ChainState:
        """Take the chain lock and read the head (the checkpoint anchor is added by :meth:`_with_anchor`)."""
        execute(conn, "SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_KEY,))
        row = fetch_one(
            conn,
            "SELECT h.last_seq, h.last_hash, current_setting(%s, true) AS tx_first_seq "
            "FROM audit_chain_head h WHERE h.singleton",
            (TX_FIRST_SEQ_SETTING,),
        )
        if row is None:
            raise IntegrityFailure(detail="audit_chain_head row is missing")
        last_seq, last_hash = int(row["last_seq"]), bytes(row["last_hash"])
        first_seq = int(row["tx_first_seq"]) if row["tx_first_seq"] else None
        if first_seq is None:
            committed_seq, committed_hash = last_seq, last_hash
        else:
            committed_seq = first_seq - 1
            committed_hash = GENESIS_HASH
            if committed_seq > 0:
                prior = fetch_one(conn, "SELECT hash FROM audit_event WHERE seq = %s", (committed_seq,))
                if prior is None:
                    raise IntegrityFailure(detail="audit event before this transaction's first append is missing")
                committed_hash = bytes(prior["hash"])
        return _ChainState(
            last_seq=last_seq,
            last_hash=last_hash,
            anchor_seq=0,
            anchor_hash=GENESIS_HASH,
            committed_seq=committed_seq,
            committed_hash=committed_hash,
            first_append_in_transaction=first_seq is None,
        )
