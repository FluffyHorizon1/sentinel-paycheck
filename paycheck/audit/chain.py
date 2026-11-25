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

Committed-head tracking and checkpoints
---------------------------------------
Checkpoints (and therefore witness lines) must only ever describe **committed** events; otherwise a rolled-back
business transaction would leave a witness line for a ``seq`` that is later reused with a different hash, and
the verifier would raise false tampering alarms. The first append of each transaction records its ``seq`` in
the transaction-local setting ``paycheck.audit_tx_first_seq`` (``set_config(..., is_local => true)``: it reverts
on rollback, including savepoint rollback). Under the chain lock, "head before this transaction's first
append" is therefore always committed. Auto-checkpoints are created, at a transaction's first append, for that
committed head once it is ``Settings.audit_checkpoint_every`` events past the newest *authentic* checkpoint.

The application role can INSERT into ``audit_checkpoint`` (it signs checkpoints), so the table may hold rows
whose signature does not verify. They are **ignored** - never counted as "already checkpointed", never used as
the newest checkpoint - and logged at ERROR level (``audit checkpoint row ... is not authentic``) so monitoring
can alert; ``verify_chain`` reports them as ``checkpoint_invalid``. Migration 0012 dropped the uniqueness of
``audit_checkpoint.seq``, so a forged row cannot occupy the slot of the real checkpoint either.

Before signing a head, the segment since the newest authentic checkpoint (or genesis) is re-verified - links,
stored hashes, payload structure, indexed columns and MACs: a checkpoint never certifies a tampered tail, and an
authentic checkpoint *beyond* the committed head (events removed below it) blocks signing as well. If the segment
does not verify, explicit checkpoints (API/CLI) raise :class:`IntegrityFailure`; automatic ones log an error and
skip, so business transactions are not blocked (the chain then stays uncheckpointed - and alerting - until the
tampering is investigated).

Window of vulnerability
-----------------------
Events after the newest checkpoint (at most ``audit_checkpoint_every`` committed events plus those of the
transactions in flight) are protected by database privileges, triggers and their MACs. An attacker with database
superuser rights can still *delete* that tail and rewind ``audit_chain_head`` without detection, because no
signed statement yet covers it; editing or forging events there is detected (``mac_invalid``) unless the attacker
also holds the key ring. Everything at or before a checkpoint is protected cryptographically: rewriting it breaks
the checkpoint (``checkpoint_mismatch``) and truncating below it is caught by the witness file (``truncated``).
Mitigations: lower ``audit_checkpoint_every``; run ``paycheck audit checkpoint`` on a schedule (cron / systemd
timer) so quiet periods are covered; ship witness lines to WORM storage outside the database administrators'
control. See docs/handoff/security-core.md.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
from collections import OrderedDict
from collections.abc import Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

import psycopg
from psycopg.pq import TransactionStatus
from psycopg.rows import dict_row

from paycheck.audit.checkpoints import (
    Checkpoint,
    append_witness,
    checkpoint_signature_problem,
    checkpoints_at,
    insert_checkpoint,
    isoformat_utc,
    newest_checkpoints,
    sign_checkpoint,
    witness_path_for,
)
from paycheck.audit.pii import validate_details, validate_object_id
from paycheck.auth.clock import Clock, SystemClock, utc
from paycheck.canonical import CanonicalEncodingError, canonical_json
from paycheck.config import Settings
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import execute, fetch_one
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
# Newest checkpoint rows examined per lookup: bounds the work a flood of forged rows can cause.
CHECKPOINT_SCAN_LIMIT = 64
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


def verify_segment(
    conn: psycopg.Connection[Any], keyring: Keyring, *, anchor_seq: int, anchor_hash: bytes, to_seq: int
) -> tuple[bytes, str | None]:
    """Re-verify events ``anchor_seq+1 .. to_seq`` from an authenticated starting point.

    ``anchor_hash`` is the chained hash at ``anchor_seq`` (a checkpoint's ``head_hash``, or the genesis value at
    seq 0). Returns ``(chained hash at to_seq, None)`` or ``(_, first problem)``: the stored event at the anchor
    must still carry the anchor hash, and every later event must link, hash, parse and MAC-verify. Streams with a
    server-side cursor inside the caller's transaction.
    """
    if anchor_seq > 0:
        row = fetch_one(conn, "SELECT hash FROM audit_event WHERE seq = %s", (anchor_seq,))
        if row is None or not hmac.compare_digest(bytes(row["hash"]), anchor_hash):
            return anchor_hash, f"event {anchor_seq} no longer matches its authentic checkpoint"
    chained = anchor_hash
    expected = anchor_seq + 1
    with conn.cursor(name=f"audit_segment_{secrets.token_hex(6)}", row_factory=dict_row) as cur:
        cur.itersize = 1000
        cur.execute(
            "SELECT seq, occurred_at, actor_user_id, action, object_type, object_id, payload, prev_hash, hash "
            "FROM audit_event WHERE seq > %s AND seq <= %s ORDER BY seq",
            (anchor_seq, to_seq),
        )
        for row in cur:
            seq = int(row["seq"])
            payload = bytes(row["payload"])
            if seq != expected:
                return chained, f"event {expected} is missing"
            if bytes(row["prev_hash"]) != chained:
                return chained, f"event {seq} does not link to its predecessor"
            digest = event_hash(chained, payload)
            if bytes(row["hash"]) != digest:
                return chained, f"stored hash of event {seq} does not match its payload"
            body = parse_payload(payload)
            if isinstance(body, str):
                return chained, f"event {seq}: {body}"
            issue = payload_problem(row, body) or mac_problem(keyring, body)
            if issue is not None:
                return chained, f"event {seq}: {issue}"
            chained = digest
            expected = seq + 1
    if expected != to_seq + 1:
        return chained, f"event {expected} is missing"
    return chained, None


@dataclass(frozen=True)
class _ChainState:
    last_seq: int
    last_hash: bytes
    anchor_seq: int  # newest authentic checkpoint (0 = none: genesis)
    anchor_hash: bytes
    committed_seq: int
    committed_hash: bytes
    first_append_in_transaction: bool

    @property
    def last_checkpoint_seq(self) -> int:
        return self.anchor_seq


def _validate_envelope(action: str, actor_user_id: int | None, object_type: str | None) -> None:
    if not isinstance(action, str) or not _ACTION.fullmatch(action):
        raise ValueError("audit action must match ^[a-z][a-z0-9_.]{2,63}$")
    if actor_user_id is not None and (isinstance(actor_user_id, bool) or not isinstance(actor_user_id, int)):
        raise ValueError("audit actor_user_id must be an int or None")
    if object_type is not None and (not isinstance(object_type, str) or not _OBJECT_TYPE.fullmatch(object_type)):
        raise ValueError("audit object_type must match ^[a-z_]{2,32}$")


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
        # Newest checkpoint this process has read from the database and verified (a floor when a flood of forged
        # rows hides it from the bounded scan), and the forged rows already reported.
        self._known_authentic: Checkpoint | None = None
        self._reported: OrderedDict[int, None] = OrderedDict()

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
            state = self._lock_and_read(conn)
            if state.first_append_in_transaction:  # the only append of a transaction that may checkpoint
                self._maybe_auto_checkpoint(conn, self._with_anchor(conn, state))
            seq = state.last_seq + 1
            payload = build_payload(
                seq=seq,
                occurred_at=moment,
                actor_user_id=actor_user_id,
                action=action,
                object_type=object_type,
                object_id=clean_object_id,
                details=clean_details,
                keyring=self._keyring,
            )
            if len(payload) > MAX_PAYLOAD_BYTES:
                raise ValueError(f"audit payload exceeds {MAX_PAYLOAD_BYTES} bytes")
            digest = event_hash(state.last_hash, payload)
            execute(
                conn,
                "INSERT INTO audit_event (seq, occurred_at, actor_user_id, action, object_type, object_id, payload, "
                "prev_hash, hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (seq, moment, actor_user_id, action, object_type, clean_object_id, payload, state.last_hash, digest),
            )
            if state.first_append_in_transaction:
                execute(conn, "SELECT set_config(%s, %s, true)", (TX_FIRST_SEQ_SETTING, str(seq)))
            return AuditRecord(seq=seq, hash_hex=digest.hex())

    # ------------------------------------------------------------------------------------ checkpoints
    def create_checkpoint(self, conn: psycopg.Connection[Any], *, strict_witness: bool = True) -> tuple[Checkpoint, bool]:
        """Sign the committed head. Returns ``(checkpoint, created)``; ``created`` is ``False`` when the head already
        has an *authentic* checkpoint (idempotent; forged rows at that seq are ignored and logged). Raises
        :class:`StateConflict` for an empty chain and :class:`IntegrityFailure` when the segment since the newest
        authentic checkpoint does not verify (no checkpoint certifies a tampered tail).

        With ``strict_witness`` (explicit checkpoints from the API/CLI) a witness write failure raises; the
        automatic checkpoints taken inside business transactions only log it (see ``_maybe_auto_checkpoint``).
        """
        with self._in_transaction(conn):
            state = self._with_anchor(conn, self._lock_and_read(conn))
            if state.committed_seq == 0:
                raise StateConflict("The audit chain is empty; there is nothing to checkpoint.")
            existing = self._authentic_at(conn, state.committed_seq)
            if existing is not None:
                return existing, False
            problem = self._segment_problem(conn, state)
            if problem is not None:
                logger.error("audit checkpoint refused: the chain since seq %d does not verify: %s",
                             state.anchor_seq, problem)
                raise IntegrityFailure(detail=f"audit chain does not verify since seq {state.anchor_seq}: {problem}")
            return self._checkpoint(conn, state, strict_witness=strict_witness), True

    def _maybe_auto_checkpoint(self, conn: psycopg.Connection[Any], state: _ChainState) -> None:
        if state.committed_seq == 0:
            return
        if state.anchor_seq <= state.committed_seq and state.committed_seq - state.anchor_seq < self._every:
            return
        problem = self._segment_problem(conn, state)
        if problem is not None:
            logger.error("audit auto-checkpoint skipped: the chain since seq %d does not verify: %s",
                         state.anchor_seq, problem)
            return
        self._checkpoint(conn, state, strict_witness=False)

    def _segment_problem(self, conn: psycopg.Connection[Any], state: _ChainState) -> str | None:
        if state.anchor_seq > state.committed_seq:
            # Authentic checkpoints only ever cover committed events, so the chain lost events since (truncation,
            # or a restore from an older backup).
            return (f"an authentic checkpoint at seq {state.anchor_seq} lies beyond the committed head "
                    f"(seq {state.committed_seq}): events were removed")
        chained, problem = verify_segment(conn, self._keyring, anchor_seq=state.anchor_seq,
                                          anchor_hash=state.anchor_hash, to_seq=state.committed_seq)
        if problem is None and not hmac.compare_digest(chained, state.committed_hash):
            problem = f"the recomputed chain does not reach the committed head hash at seq {state.committed_seq}"
        return problem

    def _checkpoint(self, conn: psycopg.Connection[Any], state: _ChainState, *, strict_witness: bool) -> Checkpoint:
        checkpoint = sign_checkpoint(
            self._keyring, seq=state.committed_seq, head_hash=state.committed_hash, created_at=self._clock.now()
        )
        insert_checkpoint(conn, checkpoint)
        try:
            append_witness(self.witness_path, checkpoint)
        except OSError as exc:
            # NIST SP 800-53 AU-5: the primary record (signed DB checkpoint) exists; the external copy failed.
            if strict_witness:
                raise ConfigurationError(detail=f"audit witness write failed: {exc.strerror}") from exc
            logger.error("audit witness write failed for checkpoint seq=%d: %s", checkpoint.seq, exc.strerror)
        logger.info("audit checkpoint created seq=%d key_id=%s", checkpoint.seq, checkpoint.key_id)
        return checkpoint

    def _authentic(self, checkpoint: Checkpoint) -> bool:
        problem = checkpoint_signature_problem(self._keyring, checkpoint)
        if problem is None:
            return True
        row_id = checkpoint.checkpoint_id if checkpoint.checkpoint_id is not None else -1
        if row_id not in self._reported:
            # The alert: a row in audit_checkpoint that the application did not sign (security review F6).
            logger.error("audit checkpoint row %d at seq %d is not authentic (%s); it is ignored",
                         row_id, checkpoint.seq, problem)
            self._reported[row_id] = None
            if len(self._reported) > _REPORTED_LIMIT:
                self._reported.popitem(last=False)
        return False

    def _authentic_at(self, conn: psycopg.Connection[Any], seq: int) -> Checkpoint | None:
        candidates = checkpoints_at(conn, seq, limit=CHECKPOINT_SCAN_LIMIT)
        return next((cp for cp in candidates if self._authentic(cp)), None)

    def _newest_authentic(self, conn: psycopg.Connection[Any]) -> Checkpoint | None:
        found = next((cp for cp in newest_checkpoints(conn, limit=CHECKPOINT_SCAN_LIMIT) if self._authentic(cp)), None)
        known = self._known_authentic
        if found is not None and (known is None or found.seq >= known.seq):
            self._known_authentic = found
            return found
        if found is None and known is not None:
            logger.error("no authentic checkpoint among the newest %d audit_checkpoint rows; using seq %d",
                         CHECKPOINT_SCAN_LIMIT, known.seq)
        return known if known is not None else found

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

    def _with_anchor(self, conn: psycopg.Connection[Any], state: _ChainState) -> _ChainState:
        """``state`` with the newest authentic checkpoint as its anchor (genesis when there is none). An anchor beyond
        the committed head is kept: :meth:`_segment_problem` reports it as evidence of removed events."""
        anchor = self._newest_authentic(conn)
        if anchor is None:
            return state
        return replace(state, anchor_seq=anchor.seq, anchor_hash=anchor.head_hash)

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
