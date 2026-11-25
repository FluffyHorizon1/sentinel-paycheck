"""Independent verification of the audit chain, its checkpoints and the witness file.

``verify_chain`` trusts nothing that is stored: it streams every event (server-side cursor, fixed-size batches,
O(1) memory in the number of events) and recomputes, for each event,

* the **stored-link hash** ``SHA-256("PCAUDIT1" || prev_hash || payload)`` against the stored ``hash``
  (``hash_mismatch`` - e.g. a payload edited by a superuser with triggers disabled);
* the **link** ``prev_hash == hash of the preceding event`` (``link_broken``) and the **sequence**
  ``seq == previous seq + 1`` (``gap`` - e.g. a deleted event);
* that the payload is canonical JSON with exactly the contract keys and that the indexed columns
  (``seq, occurred_at, actor_user_id, action, object_type, object_id``) agree with it (``hash_mismatch``), so
  editing a column to hide an event from filtered queries is detected even though columns are not hashed;
* the payload's **MAC** under the key ring's ``audit-event-mac`` key (``mac_invalid``): an event appended or
  rewritten by anyone without the key ring - the application role's credentials used directly, or a superuser
  recomputing every hash - is reported even where no checkpoint covers it yet;
* the **chained hash** ``c_n = SHA-256("PCAUDIT1" || c_{n-1} || payload_n)`` computed from the payloads alone,
  starting at the 32-zero-byte genesis value.

Each checkpoint - from the database and from the witness file, format v1 or v2 - must carry a valid Ed25519
signature under the key ring's checkpoint key for its ``key_id`` (``checkpoint_invalid``), and its ``head_hash`` must
equal the chained hash ``c_seq`` (``checkpoint_mismatch``). Using the chained rather than the stored hash means that
an attacker who rewrites the tail *and recomputes every stored hash and link* is still caught by the first
checkpoint at or after the rewrite. A checkpoint (or the recorded chain head) beyond the last event reveals
**truncation**; the witness file, kept outside the database, makes this hold even when a superuser deletes the
checkpoint rows as well.

Classification (review round 2, N2)
-----------------------------------
Every :class:`Problem` carries its ``category`` (see :mod:`paycheck.audit.chain`, "Problem classes"):

* ``structural`` - ``gap``, ``link_broken``, ``truncated``, ``checkpoint_mismatch``, and ``hash_mismatch`` of a
  *stored hash*: the hash chain itself is damaged, which needs triggers disabled (superuser/owner). Checkpointing
  refuses; recovery needs a restore.
* ``authenticity`` - ``mac_invalid``; ``hash_mismatch`` of the payload *form* or of the *indexed columns*; and
  ``checkpoint_invalid`` (a forged checkpoint row or witness line). Producible with the application role's
  credentials alone; never stops checkpointing; reported for ever (the rows are append-only evidence).

An event anomaly listed by an authentic v2 checkpoint carries ``recorded_by`` (that checkpoint's seq) and says so in
its message - it was found and alerted on (``security.audit_event_forged``) when that checkpoint was signed; one that
no checkpoint lists is new. Output is bounded per category (:data:`MAX_REPORTED_PROBLEMS` each, structural problems
first), so a flood of forged events or rows can never push a structural problem out of the report.

Consistency: when the connection is idle the verification runs in one ``REPEATABLE READ, READ ONLY``
transaction (a single snapshot). Inside a caller's transaction the reads are ordered witness -> checkpoints ->
head -> events (bounded by the head), which is safe under READ COMMITTED because every checkpoint and witness
line covers only already-committed events.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import psycopg
from psycopg.pq import TransactionStatus
from psycopg.rows import dict_row

from paycheck.api.schemas import ChainProblem, ChainVerificationView
from paycheck.audit.chain import GENESIS_HASH, event_hash, mac_problem, parse_payload, payload_problem
from paycheck.audit.checkpoints import Checkpoint, checkpoint_signature_problem, list_checkpoints, read_witness
from paycheck.auth.clock import Clock, SystemClock
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import fetch_one

ProblemKind = Literal[
    "hash_mismatch", "link_broken", "gap", "checkpoint_invalid", "checkpoint_mismatch", "truncated", "mac_invalid"
]
ProblemCategory = Literal["structural", "authenticity"]
VerificationStatus = Literal["intact", "known_anomalies", "integrity_problem"]
MAX_REPORTED_PROBLEMS = 100  # per category


@dataclass(frozen=True)
class Problem:
    seq: int | None
    kind: ProblemKind
    message: str
    category: ProblemCategory = "structural"
    recorded_by: int | None = None  # seq of the authentic checkpoint that recorded this event anomaly


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    events_checked: int
    head_seq: int
    head_hash: bytes
    checkpoints_checked: int
    last_checkpoint_seq: int | None
    problems: list[Problem]
    problems_total: int
    verified_at: datetime
    structural_total: int = 0
    authenticity_total: int = 0
    unrecorded_total: int = 0  # problems that are not event anomalies already recorded by an authentic checkpoint

    @property
    def structural_ok(self) -> bool:
        """No chain-structural damage (checkpointing can proceed; a restore is not indicated)."""
        return self.structural_total == 0

    @property
    def status(self) -> VerificationStatus:
        """``intact`` - no problem; ``known_anomalies`` - only event anomalies that authentic checkpoints recorded
        (found and alerted on when they were signed; they stay reported, as append-only evidence);
        ``integrity_problem`` - any chain-structural problem, or any problem no checkpoint recorded (new).
        ``paycheck audit verify`` exits 0 / 4 / 3 accordingly."""
        if self.problems_total == 0:
            return "intact"
        return "known_anomalies" if self.unrecorded_total == 0 else "integrity_problem"

    def to_view(self) -> ChainVerificationView:
        return ChainVerificationView(
            ok=self.ok,
            events_checked=self.events_checked,
            head_seq=self.head_seq,
            head_hash=self.head_hash.hex(),
            checkpoints_checked=self.checkpoints_checked,
            last_checkpoint_seq=self.last_checkpoint_seq,
            problems=[ChainProblem(seq=p.seq, kind=p.kind, message=p.message, category=p.category,
                                   recorded_by=p.recorded_by) for p in self.problems],
            verified_at=self.verified_at,
            status=self.status,
            problems_total=self.problems_total,
            structural_total=self.structural_total,
            unrecorded_total=self.unrecorded_total,
        )


@dataclass
class _Collector:
    by_category: dict[str, list[Problem]] = field(default_factory=lambda: {"structural": [], "authenticity": []})
    totals: dict[str, int] = field(default_factory=lambda: {"structural": 0, "authenticity": 0})
    unrecorded: int = 0

    def add(self, seq: int | None, kind: ProblemKind, message: str, *, category: ProblemCategory,
            recorded_by: int | None = None) -> None:
        self.totals[category] += 1
        if recorded_by is None:
            self.unrecorded += 1
        listed = self.by_category[category]
        if len(listed) < MAX_REPORTED_PROBLEMS:
            listed.append(Problem(seq, kind, message, category, recorded_by))
        elif len(listed) == MAX_REPORTED_PROBLEMS:
            listed.append(Problem(None, kind, f"further {category} problems omitted (see problems_total)", category))

    @property
    def total(self) -> int:
        return sum(self.totals.values())

    @property
    def problems(self) -> list[Problem]:
        return [*self.by_category["structural"], *self.by_category["authenticity"]]


class _Intervals:
    """Disjoint seq intervals tagged with a checkpoint seq, queried with non-decreasing seqs (one pointer walk)."""

    def __init__(self, items: list[tuple[int, int, int]]) -> None:
        merged: list[list[int]] = []
        for first, last, tag in sorted(items):
            if merged and first <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], last)
                merged[-1][2] = min(merged[-1][2], tag)
            else:
                merged.append([first, last, tag])
        self._items = merged
        self._index = 0

    def tag(self, seq: int) -> int | None:
        while self._index < len(self._items) and self._items[self._index][1] < seq:
            self._index += 1
        if self._index < len(self._items) and self._items[self._index][0] <= seq:
            return self._items[self._index][2]
        return None


def verify_chain(
    conn: psycopg.Connection[Any],
    keyring: Keyring,
    *,
    witness_path: Path | None = None,
    batch_size: int = 2000,
    clock: Clock | None = None,
) -> ChainReport:
    """Verify the whole chain (see module docstring). Never raises for tampering - it reports it."""
    witness = read_witness(witness_path) if witness_path is not None else None
    if conn.info.transaction_status == TransactionStatus.IDLE:
        with conn.transaction():
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            return _verify(conn, keyring, witness, batch_size, clock or SystemClock(), own_snapshot=True)
    return _verify(conn, keyring, witness, batch_size, clock or SystemClock(), own_snapshot=False)


def _verify(
    conn: psycopg.Connection[Any],
    keyring: Keyring,
    witness: Any,
    batch_size: int,
    clock: Clock,
    *,
    own_snapshot: bool,
) -> ChainReport:
    found = _Collector()
    candidates: list[Checkpoint] = []
    if witness is not None:
        for line in witness.malformed_lines:
            found.add(None, "checkpoint_invalid", f"witness line {line} is malformed", category="authenticity")
        candidates.extend(witness.entries)
    candidates.extend(list_checkpoints(conn, newest_first=False))
    head = fetch_one(conn, "SELECT last_seq, last_hash FROM audit_chain_head WHERE singleton")
    head_seq = int(head["last_seq"]) if head else 0
    head_hash = bytes(head["last_hash"]) if head else GENESIS_HASH
    if head is None:
        found.add(None, "truncated", "the audit chain head row is missing", category="structural")

    # Signature-check every distinct checkpoint once; only authentic ones are compared against the chain.
    authentic: dict[int, list[Checkpoint]] = {}
    seen: set[tuple[int, bytes, bytes]] = set()
    recorded_runs: list[tuple[int, int, int]] = []
    verified_ranges: list[tuple[int, int, int]] = []
    for checkpoint in candidates:
        identity = (checkpoint.seq, checkpoint.head_hash, checkpoint.signature)
        if identity in seen:
            continue
        seen.add(identity)
        problem = checkpoint_signature_problem(keyring, checkpoint)
        if problem is not None:
            found.add(checkpoint.seq, "checkpoint_invalid",
                      f"{checkpoint.source} checkpoint at seq {checkpoint.seq}: {problem}", category="authenticity")
            continue
        authentic.setdefault(checkpoint.seq, []).append(checkpoint)
        if checkpoint.version == 2 and checkpoint.since is not None:
            recorded_runs.extend((first, last, checkpoint.seq) for first, last, _ in checkpoint.anomalies or ())
            if checkpoint.since < checkpoint.seq:
                verified_ranges.append((checkpoint.since + 1, checkpoint.seq, checkpoint.seq))
    recorded = _Intervals(recorded_runs)
    vouched = _Intervals(verified_ranges)

    def event_anomaly(seq: int, kind: ProblemKind, message: str) -> None:
        by = recorded.tag(seq)
        if by is not None:
            note = f" - recorded by the signed checkpoint at seq {by}"
        else:
            verified_by = vouched.tag(seq)
            note = (" - not recorded by any checkpoint yet" if verified_by is None else
                    f" - not recorded by the checkpoint at seq {verified_by}, which verified this event when it was "
                    "signed: altered since, or the key ring changed")
        found.add(seq, kind, message + note, category="authenticity", recorded_by=by)

    expected_seq = 1
    prev_stored = GENESIS_HASH
    chained = GENESIS_HASH
    events_checked = 0
    last_seq = 0
    last_hash = GENESIS_HASH
    seqs_present_with_checkpoint: set[int] = set()
    matched_checkpoint_seqs: list[int] = []
    cursor_name = f"audit_verify_{secrets.token_hex(6)}"
    with conn.cursor(name=cursor_name, row_factory=dict_row) as cur:
        cur.itersize = batch_size
        cur.execute(
            "SELECT seq, occurred_at, actor_user_id, action, object_type, object_id, payload, prev_hash, hash "
            "FROM audit_event WHERE seq <= %s ORDER BY seq",
            (head_seq,),
        )
        for row in cur:
            seq = int(row["seq"])
            payload = bytes(row["payload"])
            stored_prev = bytes(row["prev_hash"])
            stored_hash = bytes(row["hash"])
            gap = seq != expected_seq
            if gap:
                missing = f"{expected_seq}" if seq - expected_seq == 1 else f"{expected_seq}..{seq - 1}"
                found.add(expected_seq, "gap", f"event(s) {missing} missing before seq {seq}", category="structural")
            if not gap and stored_prev != prev_stored:
                found.add(seq, "link_broken", f"prev_hash of seq {seq} does not match the hash of seq {seq - 1}",
                          category="structural")
            if event_hash(stored_prev, payload) != stored_hash:
                found.add(seq, "hash_mismatch", f"stored hash of seq {seq} does not match its payload",
                          category="structural")
            body = parse_payload(payload)
            payload_issue = body if isinstance(body, str) else payload_problem(row, body)
            if payload_issue is not None:
                event_anomaly(seq, "hash_mismatch", f"seq {seq}: {payload_issue}")
            if not isinstance(body, str):
                mac_issue = mac_problem(keyring, body)
                if mac_issue is not None:
                    event_anomaly(seq, "mac_invalid", f"seq {seq}: {mac_issue}")
            chained = event_hash(chained, payload)
            for checkpoint in authentic.get(seq, ()):
                seqs_present_with_checkpoint.add(seq)
                if checkpoint.head_hash != chained:
                    found.add(seq, "checkpoint_mismatch",
                              f"{checkpoint.source} checkpoint at seq {seq} does not match the recomputed chain",
                              category="structural")
                else:
                    matched_checkpoint_seqs.append(seq)
            prev_stored, expected_seq, last_seq, last_hash = stored_hash, seq + 1, seq, stored_hash
            events_checked += 1

    if last_seq < head_seq:
        found.add(last_seq + 1, "truncated", f"chain head records seq {head_seq} but the last event is seq {last_seq}",
                  category="structural")
    elif head is not None and last_hash != head_hash:
        found.add(last_seq, "link_broken", "the chain head hash does not match the last event", category="structural")
    if own_snapshot:
        beyond = fetch_one(conn, "SELECT count(*) AS n FROM audit_event WHERE seq > %s", (head_seq,))
        if beyond and int(beyond["n"]) > 0:
            found.add(head_seq + 1, "link_broken", f"{beyond['n']} event(s) exist beyond the recorded chain head",
                      category="structural")
    for seq in sorted(authentic):
        if seq > last_seq:
            sources = "/".join(sorted({c.source for c in authentic[seq]}))
            found.add(seq, "truncated", f"{sources} checkpoint at seq {seq} is beyond the last event (seq {last_seq})",
                      category="structural")
        elif seq not in seqs_present_with_checkpoint:
            found.add(seq, "checkpoint_mismatch", f"the event covered by the checkpoint at seq {seq} is missing",
                      category="structural")

    return ChainReport(
        ok=found.total == 0,
        events_checked=events_checked,
        head_seq=last_seq,
        head_hash=last_hash,
        checkpoints_checked=len(seen),
        last_checkpoint_seq=max(matched_checkpoint_seqs) if matched_checkpoint_seqs else None,
        problems=found.problems,
        problems_total=found.total,
        verified_at=clock.now(),
        structural_total=found.totals["structural"],
        authenticity_total=found.totals["authenticity"],
        unrecorded_total=found.unrecorded,
    )
