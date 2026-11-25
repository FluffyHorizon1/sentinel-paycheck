-- 0004: operator free text encrypted at rest (threat T20; control C21; UK GDPR Art. 32).
--
-- field_correction.reason and approval.comment (0001) were plaintext; people type names, phone numbers and other
-- personal data into such boxes. They are replaced by AES-256-GCM ciphertexts written by the application, with the
-- AAD bound to the row's public id, so a ciphertext copied to another row or column fails authentication (T11):
--   field_correction.reason_ct  FieldContext('field_correction', 'reason_ct', <field_correction.public_id>)
--   approval.comment_ct         FieldContext('approval', 'comment_ct', <approval.public_id>)
-- Neither text enters the audit chain (the PII guard forbids it; events carry only lengths). The API is unchanged.
SET search_path = paycheck, pg_temp;

-- (1) Existing plaintext cannot be encrypted inside SQL - by design the keys never reach the database. Rather than
--     discarding it silently the migration stops, unless the operator explicitly opts in for this run:
--       PGOPTIONS="-c paycheck.discard_legacy_free_text=on" paycheck db migrate
--     (the texts are then gone; every other column of those rows - who, when, which field, the encrypted values -
--     is kept).
DO $$
DECLARE
  legacy bigint;
BEGIN
  SELECT (SELECT count(*) FROM field_correction) + (SELECT count(*) FROM approval WHERE comment IS NOT NULL)
    INTO legacy;
  IF legacy > 0 AND coalesce(current_setting('paycheck.discard_legacy_free_text', true), '') <> 'on' THEN
    RAISE EXCEPTION 'migration 0004: % plaintext free-text value(s) in field_correction.reason / approval.comment', legacy
      USING ERRCODE = 'object_not_in_prerequisite_state',
            HINT = 'They cannot be encrypted inside SQL. To discard them, re-run with '
                   'PGOPTIONS="-c paycheck.discard_legacy_free_text=on".';
  END IF;
END
$$;

-- (2) field_correction: a public id to bind the AAD to (the existing old/new value ciphertexts keep their
--     invoice/field/time-bound contexts), and the encrypted reason. Every row written from now on must carry the
--     ciphertext; NOT VALID exempts only rows whose plaintext was discarded under (1).
ALTER TABLE field_correction ADD COLUMN public_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE field_correction ADD CONSTRAINT field_correction_public_id_key UNIQUE (public_id);
ALTER TABLE field_correction ADD COLUMN reason_ct bytea CHECK (reason_ct IS NULL OR octet_length(reason_ct) <= 4096);
ALTER TABLE field_correction ADD CONSTRAINT field_correction_reason_encrypted CHECK (reason_ct IS NOT NULL) NOT VALID;
ALTER TABLE field_correction DROP COLUMN reason;

-- (3) approval: the optional comment, encrypted (it is not part of the signed statement, so signatures are
--     unaffected). Immutable for the application, whose only UPDATE grant on approval is
--     (invalidated_at, invalidation_reason).
ALTER TABLE approval ADD COLUMN comment_ct bytea CHECK (comment_ct IS NULL OR octet_length(comment_ct) <= 10240);
ALTER TABLE approval DROP COLUMN comment;

-- (4) Grants: the table-level SELECT/INSERT grants of 0001 cover the new columns (paycheck_app; paycheck_auditor
--     reads only ciphertext). Nothing else changes.
