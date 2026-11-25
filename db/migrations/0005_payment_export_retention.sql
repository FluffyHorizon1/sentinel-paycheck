-- 0005: retention of exported payment files (UK GDPR Art. 5(1)(c) and (e); threat T20).
--
-- A payment batch CSV carries every payee's name, sort code and account number in plaintext - it has to, because the
-- bank's bulk-payment portal imports it. It is needed only until the upload has been reconciled with the bank. After
-- that the evidence of what was paid is the payment_batch row, its items, the signed canonical manifest (which binds
-- each invoice, mandate, amount and payee MAC, and the file's SHA-256) and the audit chain - all of which remain.
-- The retention job (paycheck retention run) deletes the file and records the purge here; a download of a purged
-- batch is refused (404) and audited.
SET search_path = paycheck, pg_temp;

-- (1) The rule: 90 days after the batch was created (enough for the bank's settlement, returns and reconciliation).
INSERT INTO retention_rule (data_class, retain_days, action, legal_basis) VALUES
  ('payment_export', 90, 'PURGE_FILE',
   'Plaintext payee bank details are needed only until the bank upload is reconciled; the signed manifest and database records remain')
ON CONFLICT (data_class) DO NOTHING;

-- (2) When the file was deleted. Everything else about a batch stays immutable for the application: its only UPDATE
--     grant is this column, and the guard below also stops the owner from rewriting a batch or "un-purging" it.
ALTER TABLE payment_batch
  ADD COLUMN file_purged_at timestamptz CHECK (file_purged_at IS NULL OR file_purged_at >= created_at);

CREATE FUNCTION payment_batch_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.batch_id, NEW.public_id, NEW.created_by, NEW.created_at, NEW.payment_date, NEW.item_count, NEW.total_pence,
      NEW.file_sha256, NEW.manifest, NEW.signature, NEW.signing_key_id, NEW.storage_name)
     IS DISTINCT FROM
     (OLD.batch_id, OLD.public_id, OLD.created_by, OLD.created_at, OLD.payment_date, OLD.item_count, OLD.total_pence,
      OLD.file_sha256, OLD.manifest, OLD.signature, OLD.signing_key_id, OLD.storage_name) THEN
    RAISE EXCEPTION 'payment batches are immutable' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.file_purged_at IS NOT NULL AND NEW.file_purged_at IS DISTINCT FROM OLD.file_purged_at THEN
    RAISE EXCEPTION 'a purged payment file cannot be restored or re-dated' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER payment_batch_guard BEFORE UPDATE ON payment_batch FOR EACH ROW EXECUTE FUNCTION payment_batch_guard();

-- (3) Least privilege: the retention job (application role) may set only the purge time.
GRANT UPDATE (file_purged_at) ON payment_batch TO paycheck_app;
