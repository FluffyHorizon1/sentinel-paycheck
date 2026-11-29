# ADR-006: Tamper-evident audit — a database-verified hash chain, signed checkpoints and a witness

* **Status:** Accepted (amended 2026-11-25 after the first and the second security review; see the amendments at the end)
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-002, ADR-005; threats T12, T17, T18, T19, T24, T32; controls C22, C23, C24, C30, C35, C43;
  [`SECURITY.md`](../SECURITY.md) §6

## Context

Payment disputes and fraud investigations (Fraud Act 2006) need a record of who uploaded, revealed, called, approved
and paid what, that the organisation can show has not been edited — including by its own database administrator
(ADV5). The same record must not become a store of personal data that can never be erased (UK GDPR Art. 5(1)(e),
Art. 17). Appends happen inside business transactions, so the mechanism must be cheap, transactional and correct under
concurrency.

## Decision

1. **Hash chain in the database.** Each event's canonical-JSON payload (seq, time, actor, action, object, details) is
   chained as `hash_n = SHA-256("PCAUDIT1" ‖ hash_{n−1} ‖ payload_n)` from a 32-zero-byte genesis. Appends are
   serialised by a transaction-scoped advisory lock, and the trigger `audit_append_guard` (`SECURITY DEFINER`)
   re-checks sequence, link and hash against the `audit_chain_head` row and advances it — the application cannot write
   an inconsistent link.
2. **Append-only by construction.** `forbid_mutation` triggers reject UPDATE, DELETE and TRUNCATE on events and
   checkpoints (and DELETE/TRUNCATE on the head); the application role has SELECT and INSERT only.
3. **Signed checkpoints.** An Ed25519 signature (key derived from the root ring, domain `PAYCHECK-AUDIT-CHECKPOINT-V1`)
   over `(seq, head_hash, created_at, key_id)` of the committed head, created automatically every 100 events and on
   demand; each checkpoint is also appended to a witness file outside the database.
4. **Independent verification.** `paycheck/audit/verify.py` recomputes every hash from the payloads in one
   `REPEATABLE READ` snapshot, checks every link, sequence, projected column and checkpoint (database and witness), and
   reports `hash_mismatch`, `link_broken`, `gap`, `checkpoint_invalid`, `checkpoint_mismatch` or `truncated`. The chained
   (not stored) hash is compared with checkpoints, so an attacker who rewrites the tail and recomputes every stored hash
   is still caught by the next checkpoint.
5. **No personal data in the chain.** `paycheck/audit/pii.py` refuses names, bank details, contact data, free text and
   full IP addresses in event details (networks only); free text is stored encrypted in business tables and only an id
   or salted digest is audited.

## Consequences

* Positive: an edit, deletion or truncation by anyone who lacks the ring is detected at verification; a superuser who
  deletes the checkpoint rows too is still caught by the witness file.
* Positive: the trail is queryable with SQL and indexes, verification is O(n) streaming, and appends cost one locked
  row update per transaction.
* Negative — **window of vulnerability**: events after the newest checkpoint are protected only by triggers and
  privileges. A superuser can rewrite them undetected until a checkpoint covers them, and because a checkpoint signs the
  head it finds **without re-verifying the chain**, a tail rewritten before the next checkpoint is certified. The bound
  is (N − 1) + k events (N = `audit_checkpoint_every`, k = events of one transaction); the runbook schedules a
  checkpoint every few minutes, *not* gated on `verify` (superseded advice; see the amendments and
  [`OPERATIONS.md`](../OPERATIONS.md) §5.2).
* Negative: the witness file sits on the application's own volume — a local stand-in that defeats a database-only
  attacker but not one who also controls the host. Off-host, append-only copies are an operational requirement.
* Negative: the checkpoint key is derived from the ring, so an attacker who holds the ring *and* the database can
  re-sign a rewritten history; only an external witness defeats that combination.
* Negative: appends are serialised by one lock (T32); acceptable at a finance team's volume, bounded by statement
  and idle-in-transaction time-outs.
* Removing a key id from the ring makes its checkpoints unverifiable (`checkpoint_invalid`), so ring entries are never
  retired ([`OPERATIONS.md`](../OPERATIONS.md) §3.3).

## Alternatives considered

| Option | Why not |
|---|---|
| A public or permissioned blockchain | adds an external dependency, cost and latency; writing even hashed business events to an immutable shared ledger raises data-protection questions; the trust gained over signed checkpoints published to an independent witness is small for a single organisation |
| WORM storage only (e.g. S3 Object Lock) | protects stored objects against deletion but says nothing about completeness or order unless events are hash-linked; adopted as the recommended *destination* for witness copies |
| A Merkle-tree transparency log (RFC 9162 / Trillian) | gives logarithmic inclusion and consistency proofs to outside auditors; the right next step if third parties must audit, but heavier than a linear chain needs to be here |
| `pgaudit` or database statement logging | records SQL, not business events; the logs live on the database host and are editable by its administrator |
| Application log files shipped to a SIEM | useful for monitoring (kept), but not tamper-evident and full of operational noise |

## Amendment 2026-11-25: security review F1–F9 (commit `fb6a7a9`)

* **Event MACs (F6, C60).** Every payload carries `mac = HMAC-SHA-256(k, canonical body)` with the ring's
  `audit-event-mac` key (`paycheck/audit/chain.py`). `audit_append_guard` accepts any well-formed row, so the
  application role's credentials alone could append convincing events; such rows now fail verification as
  `mac_invalid` (`tests/audit/test_audit_authenticity.py::test_events_carry_a_mac_that_only_the_key_ring_produces`).
* **Checkpoint hardening (F6, C61).** Checkpoint rows whose signature does not verify are ignored and reported as
  `checkpoint_invalid`; migration 0012 dropped `UNIQUE (seq)` so a forged row cannot occupy the slot of the authentic
  checkpoint; and a checkpoint is signed only after the events since the newest authentic checkpoint verify. The
  Consequences bullet saying that a checkpoint signs "without re-verifying the chain" therefore no longer holds; a
  superuser can still *delete* the uncheckpointed tail.
* Checkpoint availability under forged events, the scheduling advice and the anchoring of a fresh process were
  revised by the second review (next amendment).
* Removing a key id from the ring now also makes the events MAC'd under it fail (`mac_invalid`).

## Amendment 2026-11-25: security review round 2 (N2, N6)

* **Availability (N2, C72).** One forged event used to make every later checkpoint refuse, so the uncheckpointed tail
  a superuser could delete grew without bound. Problems now fall into two classes (`paycheck/audit/chain.py:verify_segment`):
  *chain-structural* damage (sequence, link, stored hash, anchor, head) still refuses signing; *event-authenticity*
  anomalies (MAC, payload structure, indexed columns) never block — the next checkpoint (format 2, migration 0015)
  signs `since` and the anomaly runs, one `security.audit_event_forged` per run is appended (and re-raised if that
  transaction is rolled back), and `paycheck audit verify` exits 4 when the only problems are recorded anomalies, 3
  otherwise. Checkpointing is therefore scheduled on its own, every few minutes, never gated on `verify`.
* **Anchoring (N6, C73).** A flood of forged checkpoint rows made a fresh process anchor at genesis and re-verify the
  whole chain under the lock. The anchor is now the highest of the process's floor, the last authentic witness line
  and the first authentic row among at most 64 rows above it; forged rows are remembered and skipped; the segment is
  verified before the chain lock is taken. `paycheck audit witness-rotate` archives (never deletes) a witness that
  contradicts the database after a restore or reset.
* **Unchanged residuals.** A superuser can still delete the uncheckpointed tail (bounded by the schedule), and forged
  events and checkpoint rows stay in the append-only tables for ever; the witness file is still a local stand-in for
  an external, append-only witness. Regression tests: `tests/audit/test_audit_review_round2.py`,
  `tests/audit/test_audit_cli.py`.
