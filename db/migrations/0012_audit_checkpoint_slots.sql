-- 0012 (security core): a forged checkpoint row must not occupy the slot of the real checkpoint (security review F6).
--
-- paycheck_app may INSERT into audit_checkpoint (the application signs checkpoints), and checkpoint_guard only
-- checks that head_hash is the stored hash at seq - it cannot check an Ed25519 signature. With UNIQUE (seq), a row
-- with a garbage signature at the committed head made create_checkpoint() report "already checkpointed" and kept
-- the authentic checkpoint (and its witness line) from ever being written. ChainedAuditLog now ignores (and logs)
-- every row whose signature does not verify under the key ring, and an authentic checkpoint can be inserted at the
-- same seq as forged rows; verify_chain reports the forged rows as checkpoint_invalid.
SET search_path = paycheck, pg_temp;

ALTER TABLE audit_checkpoint DROP CONSTRAINT audit_checkpoint_seq_key;
CREATE INDEX audit_checkpoint_seq ON audit_checkpoint (seq, checkpoint_id);
