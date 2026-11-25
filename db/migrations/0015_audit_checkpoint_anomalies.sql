-- 0015 (security core): checkpoint format v2 - a checkpoint records the event-authenticity anomalies of the segment
-- it certifies (independent review, round 2, finding N2).
--
-- Until now a checkpoint was refused whenever the segment since the newest authentic checkpoint contained any
-- problem, so ONE event appended through audit_append_guard with the application role's credentials (correct seq,
-- link and hash, bogus MAC) stopped checkpointing for good and left an unbounded tail that a superuser could delete
-- undetected. Checkpoints now refuse only chain-structural damage (gaps, broken links, stored hashes, a rewritten or
-- truncated checkpointed prefix), which audit_append_guard makes impossible without disabling triggers, and they
-- record every event-authenticity anomaly (MAC, payload form, indexed columns) of their segment inside the signed
-- message (see paycheck/audit/checkpoints.py):
--
--   v2: Ed25519("PAYCHECK-AUDIT-CHECKPOINT-V1",
--               canonical_json({"v": 2, "seq", "head_hash", "created_at", "key_id", "since", "anomalies"}))
--
-- since_seq is the authentic checkpoint (0 = genesis) from which events since_seq+1 .. seq were re-verified;
-- anomalies is the sorted list of runs [first_seq, last_seq, kind]. v1 rows (no since_seq, no anomalies) keep
-- verifying under the v1 message. The application role may INSERT rows (it signs checkpoints), so the columns are
-- only bounded here; authenticity is the signature, checked in Python.
SET search_path = paycheck, pg_temp;

ALTER TABLE audit_checkpoint
  ADD COLUMN format_version smallint NOT NULL DEFAULT 1,
  ADD COLUMN since_seq bigint,
  ADD COLUMN anomalies jsonb;

ALTER TABLE audit_checkpoint ADD CONSTRAINT audit_checkpoint_format CHECK (
  (format_version = 1 AND since_seq IS NULL AND anomalies IS NULL)
  OR (format_version = 2
      AND since_seq IS NOT NULL AND since_seq >= 0 AND since_seq <= seq
      AND anomalies IS NOT NULL AND jsonb_typeof(anomalies) = 'array'
      AND octet_length(anomalies::text) <= 65536)
);

COMMENT ON COLUMN audit_checkpoint.since_seq IS
  'v2: authentic checkpoint (0 = genesis) from which events since_seq+1..seq were re-verified before signing';
COMMENT ON COLUMN audit_checkpoint.anomalies IS
  'v2: signed list of event-authenticity anomaly runs [first_seq, last_seq, kind] found in that segment';
