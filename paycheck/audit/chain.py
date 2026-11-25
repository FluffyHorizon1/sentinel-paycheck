"""Append-only, hash-linked audit chain (database invariant DB-6) - the :class:`AuditLog` implementation.

Contract with the ``audit_append_guard`` trigger (db/migrations/0001_core.sql)
------------------------------------------------------------------------------
For event ``seq`` with predecessor hash ``prev_hash`` (32 zero bytes for ``seq = 1``)::

    payload = canonical_json({"seq", "occurred_at", "actor_user_id", "action", "object_type", "object_id",
                              "details"})                    # occurred_at: ISO-8601 UTC with microseconds
    hash    = SHA-256(b"PCAUDIT1" || prev_hash || payload)

The trigger (``SECURITY DEFINER``, so ``paycheck_app`` cannot touch the head itself) recomputes the hash,
requires ``seq = head.last_seq + 1`` and ``prev_hash = head.last_hash``, checks that the indexed columns agree
with the hashed payload, and advances ``audit_chain_head``. Other triggers forbid UPDATE/DELETE/TRUNCATE.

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
committed head once it is ``Settings.audit_checkpoint_every`` events past the newest checkpoint.

Window of vulnerability
-----------------------
Events after the newest checkpoint (at most ``audit_checkpoint_every`` committed events plus those of the
transactions in flight) are protected by database privileges and triggers only. An attacker with database
superuser rights can delete that tail and rewind ``audit_chain_head`` without detection, because no signed
statement yet covers it. Everything at or before a checkpoint is protected cryptographically: rewriting it
breaks the checkpoint (``checkpoint_mismatch``) and truncating below it is caught by the witness file
(``truncated``). Mitigations: lower ``audit_checkpoint_every``; run ``paycheck audit checkpoint`` on a schedule
(cron / systemd timer) so quiet periods are covered; ship witness lines to WORM storage outside the database
administrators' control. See docs/handoff/security-core.md.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import psycopg
from psycopg.pq import TransactionStatus

from paycheck.audit.checkpoints import (
    Checkpoint,
    append_witness,
    get_checkpoint,
    insert_checkpoint,
    isoformat_utc,
    sign_checkpoint,
    witness_path_for,
)
from paycheck.audit.pii import validate_details, validate_object_id
from paycheck.auth.clock import Clock, SystemClock, utc
from paycheck.canonical import canonical_json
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

_ACTION = re.compile(r"[a-z][a-z0-9_.]{2,63}")
_OBJECT_TYPE = re.compile(r"[a-z_]{2,32}")


def event_hash(prev_hash: bytes, payload: bytes) -> bytes:
    return hashlib.sha256(AUDIT_HASH_PREFIX + prev_hash + payload).digest()


def build_payload(
    *,
    seq: int,
    occurred_at: datetime,
    actor_user_id: int | None,
    action: str,
    object_type: str | None,
    object_id: str | None,
    details: Mapping[str, Any],
) -> bytes:
    return canonical_json(
        {
            "seq": seq,
            "occurred_at": isoformat_utc(occurred_at),
            "actor_user_id": actor_user_id,
            "action": action,
            "object_type": object_type,
            "object_id": object_id,
            "details": dict(details),
        }
    )


@dataclass(frozen=True)
class _ChainState:
    last_seq: int
    last_hash: bytes
    last_checkpoint_seq: int
    committed_seq: int
    committed_hash: bytes
    first_append_in_transaction: bool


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
            if state.first_append_in_transaction:
                self._maybe_auto_checkpoint(conn, state)
            seq = state.last_seq + 1
            payload = build_payload(
                seq=seq,
                occurred_at=moment,
                actor_user_id=actor_user_id,
                action=action,
                object_type=object_type,
                object_id=clean_object_id,
                details=clean_details,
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
        """Sign the committed head. Returns ``(checkpoint, created)``; ``created`` is ``False`` when the head is
        already checkpointed (idempotent). Raises :class:`StateConflict` for an empty chain.

        With ``strict_witness`` (explicit checkpoints from the API/CLI) a witness write failure raises; the
        automatic checkpoints taken inside business transactions only log it (see ``_maybe_auto_checkpoint``).
        """
        with self._in_transaction(conn):
            state = self._lock_and_read(conn)
            if state.committed_seq == 0:
                raise StateConflict("The audit chain is empty; there is nothing to checkpoint.")
            existing = get_checkpoint(conn, state.committed_seq)
            if existing is not None:
                return existing, False
            return self._checkpoint(conn, state, strict_witness=strict_witness), True

    def _maybe_auto_checkpoint(self, conn: psycopg.Connection[Any], state: _ChainState) -> None:
        if state.committed_seq > 0 and state.committed_seq - state.last_checkpoint_seq >= self._every:
            self._checkpoint(conn, state, strict_witness=False)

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
        execute(conn, "SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_KEY,))
        row = fetch_one(
            conn,
            "SELECT h.last_seq, h.last_hash, COALESCE((SELECT max(seq) FROM audit_checkpoint), 0) AS last_checkpoint_seq, "
            "current_setting(%s, true) AS tx_first_seq FROM audit_chain_head h WHERE h.singleton",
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
            last_checkpoint_seq=int(row["last_checkpoint_seq"]),
            committed_seq=committed_seq,
            committed_hash=committed_hash,
            first_append_in_transaction=first_seq is None,
        )
