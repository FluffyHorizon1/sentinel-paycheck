-- 0013: call-back outcomes are signed attestations by their performer, and "paid before" (policy P-2) counts only
-- what the application role cannot fabricate (security review round 2: N1 and variant A; threats T03, T07, T41).
--
-- N1. Before: a call-back was a plain row. paycheck_app may INSERT into callback_verification and callback_check
-- (0001), and every guard (callback_guard, callback_sod_guard, invoice_callback_guard, DB-3) can only check the user
-- ids the inserter asserts - so the application's database credentials alone could "confirm" a mule account twice,
-- in the names of two real finance users, and honest colleagues then signed and paid.
-- Now every outcome (CONFIRMED, DENIED, NO_ANSWER) is signed: after step-up the performer signs the canonical call-back
-- statement (paycheck/policy/callback_statement.py, domain "PAYCHECK-CALLBACK-V1") with their own certified key, and
-- the workflow counts a call-back only if that signature re-verifies (certified key of the performer, valid at
-- performed_at) and the statement rebuilt from the current rows is byte-identical. The Python checks are the
-- authoritative ones - the database cannot verify Ed25519. What the database adds here, independently:
--   * a new call-back must carry statement, hash, signature, the performer's live key and the invoice's currency,
--     and its statement must describe exactly this row (ids, outcome, mandate and account MAC, number and phone MAC,
--     amount, currency, performer, time) - a signature lifted from another call-back can never be attached;
--   * the record, its signature and its six checks are immutable: only invalidated_at may be set (once), and the
--     retention job may purge the free text (spoke_to_ct, notes_ct -> NULL together with pii_purged_at, once);
--   * each callback_check row must equal the value the signed statement records for it;
--   * rows written before this migration (no statement) stay readable but never count, here or in Python.
-- Variant A. "Paid before" counted any other BATCHED invoice and any payment_batch_item, both of which the
-- application role can fabricate (an AUTHORISED -> BATCHED invoice with garbage approval signatures, a payment_batch
-- with a garbage manifest signature and its items). Python now accepts only a BATCHED historical import (written by
-- the owner role alone, DB-9) or an item listed in a batch manifest whose export-key signature verifies
-- (paycheck.ledger.repository.mandate_paid_before). payee_changing below can verify neither signature; it drops the
-- BATCHED uploads it used to count (an upload is BATCHED only with a batch item anyway) and remains the backstop.
-- Every function declares SET search_path = paycheck, pg_temp (F7).
SET search_path = paycheck, pg_temp;

-- (1) The attestation columns. currency completes the binding of amount_pence (the statement commits to both).
ALTER TABLE callback_verification
  ADD COLUMN currency         char(3) CHECK (currency IS NULL OR currency ~ '^[A-Z]{3}$'),
  ADD COLUMN statement        bytea CHECK (statement IS NULL OR octet_length(statement) BETWEEN 16 AND 8192),
  ADD COLUMN statement_sha256 bytea CHECK (statement_sha256 IS NULL OR octet_length(statement_sha256) = 32),
  ADD COLUMN signature        bytea CHECK (signature IS NULL OR octet_length(signature) = 64),
  ADD COLUMN signing_key_id   bigint REFERENCES user_signing_key;
-- Approval statements (version 2) commit to call-backs by statement digest: one digest, one record.
CREATE UNIQUE INDEX callback_statement_digest ON callback_verification (statement_sha256)
  WHERE statement_sha256 IS NOT NULL;

-- (2) Insert, update and delete guard of callback_verification. The name sorts after callback_guard and
--     callback_sod_guard, so their precise refusals (number on file, uploader, repeat confirmer) still come first.
CREATE FUNCTION callback_statement_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
DECLARE
  body jsonb;
  stated_at timestamptz;
  check_count integer := -1;
  inv invoice%ROWTYPE;
  m bank_mandate%ROWTYPE;
  sc supplier_contact%ROWTYPE;
  performer uuid;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'call-back records cannot be deleted' USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF (NEW.callback_id, NEW.public_id, NEW.invoice_id, NEW.mandate_id, NEW.contact_id, NEW.amount_pence, NEW.currency,
        NEW.performed_by, NEW.performed_at, NEW.outcome, NEW.statement, NEW.statement_sha256, NEW.signature,
        NEW.signing_key_id)
       IS DISTINCT FROM
       (OLD.callback_id, OLD.public_id, OLD.invoice_id, OLD.mandate_id, OLD.contact_id, OLD.amount_pence, OLD.currency,
        OLD.performed_by, OLD.performed_at, OLD.outcome, OLD.statement, OLD.statement_sha256, OLD.signature,
        OLD.signing_key_id) THEN
      RAISE EXCEPTION 'call-back records and their signatures are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.invalidated_at IS NOT NULL AND NEW.invalidated_at IS DISTINCT FROM OLD.invalidated_at THEN
      RAISE EXCEPTION 'an invalidated call-back cannot be revived or re-dated' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.pii_purged_at IS NOT NULL AND NEW.pii_purged_at IS DISTINCT FROM OLD.pii_purged_at THEN
      RAISE EXCEPTION 'a call-back purge is final' USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.spoke_to_ct IS DISTINCT FROM OLD.spoke_to_ct OR NEW.notes_ct IS DISTINCT FROM OLD.notes_ct)
       AND NOT (NEW.pii_purged_at IS NOT NULL AND NEW.spoke_to_ct IS NULL AND NEW.notes_ct IS NULL) THEN
      RAISE EXCEPTION 'call-back free text can only be purged by retention, never rewritten'
        USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.statement IS NULL OR NEW.statement_sha256 IS NULL OR NEW.signature IS NULL OR NEW.signing_key_id IS NULL
     OR NEW.currency IS NULL THEN
    RAISE EXCEPTION 'a call-back must carry its performer''s signed statement' USING ERRCODE = 'check_violation';
  END IF;
  IF sha256(NEW.statement) <> NEW.statement_sha256 THEN
    RAISE EXCEPTION 'call-back statement hash mismatch' USING ERRCODE = 'check_violation';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM user_signing_key k WHERE k.signing_key_id = NEW.signing_key_id
                   AND k.user_id = NEW.performed_by AND k.revoked_at IS NULL AND k.created_at <= NEW.performed_at) THEN
    RAISE EXCEPTION 'signing key does not belong to the call-back performer or is revoked'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO inv FROM invoice WHERE invoice_id = NEW.invoice_id;
  SELECT * INTO m FROM bank_mandate WHERE mandate_id = NEW.mandate_id;
  SELECT * INTO sc FROM supplier_contact WHERE contact_id = NEW.contact_id;
  SELECT u.public_id INTO performer FROM app_user u WHERE u.user_id = NEW.performed_by;
  IF NEW.currency IS DISTINCT FROM inv.currency OR m.supplier_id IS DISTINCT FROM sc.supplier_id THEN
    RAISE EXCEPTION 'call-back currency or supplier does not match the invoice' USING ERRCODE = 'check_violation';
  END IF;
  BEGIN
    body := convert_from(NEW.statement, 'UTF8')::jsonb;
    stated_at := (body ->> 'performed_at')::timestamptz;
    IF jsonb_typeof(body -> 'checks') = 'object' THEN
      SELECT count(*) INTO check_count FROM jsonb_object_keys(body -> 'checks');
    END IF;
  EXCEPTION WHEN data_exception THEN
    RAISE EXCEPTION 'call-back statement is not well-formed' USING ERRCODE = 'check_violation';
  END;
  IF jsonb_typeof(body) IS DISTINCT FROM 'object'
     OR body -> 'v' IS DISTINCT FROM '1'::jsonb
     OR body ->> 'type' IS DISTINCT FROM 'paycheck.callback'
     OR body ->> 'callback' IS DISTINCT FROM NEW.public_id::text
     OR body ->> 'invoice' IS DISTINCT FROM inv.public_id::text
     OR body ->> 'outcome' IS DISTINCT FROM NEW.outcome
     OR body ->> 'payee_mandate' IS DISTINCT FROM m.public_id::text
     OR body ->> 'payee_account_mac' IS DISTINCT FROM encode(m.account_bidx, 'hex')
     OR body ->> 'contact' IS DISTINCT FROM sc.public_id::text
     OR body ->> 'contact_phone_mac' IS DISTINCT FROM encode(sc.phone_bidx, 'hex')
     OR body -> 'amount_pence' IS DISTINCT FROM to_jsonb(NEW.amount_pence)
     OR body ->> 'currency' IS DISTINCT FROM NEW.currency::text
     OR body ->> 'performer' IS DISTINCT FROM performer::text
     OR stated_at IS DISTINCT FROM NEW.performed_at
     OR check_count <> 6 THEN
    RAISE EXCEPTION 'call-back statement does not describe this record' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER callback_statement_guard BEFORE INSERT OR UPDATE OR DELETE ON callback_verification
  FOR EACH ROW EXECUTE FUNCTION callback_statement_guard();

-- (3) The six checks: written once, each equal to what the performer signed, never changed or removed.
CREATE FUNCTION callback_check_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
DECLARE
  stated jsonb;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'call-back checks are immutable' USING ERRCODE = 'check_violation';
  END IF;
  SELECT convert_from(cv.statement, 'UTF8')::jsonb -> 'checks' -> NEW.check_code INTO stated
    FROM callback_verification cv WHERE cv.callback_id = NEW.callback_id;
  IF stated IS NULL OR stated IS DISTINCT FROM to_jsonb(NEW.passed) THEN
    RAISE EXCEPTION 'call-back check does not match the signed statement' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER callback_check_guard BEFORE INSERT OR UPDATE OR DELETE ON callback_check
  FOR EACH ROW EXECUTE FUNCTION callback_check_guard();

-- (4) The database's own call-back counts (DB-3 in invoice_guard and mandate_guard; invoice_callback_guard) ignore
--     unsigned rows and require the confirmed currency. They still cannot tell a forged signature from a real one:
--     the workflow re-verifies every signature before it counts a call-back, signs off or pays.
CREATE OR REPLACE FUNCTION confirmed_callback_by(p_invoice bigint, p_mandate bigint) RETURNS bigint
LANGUAGE sql STABLE SET search_path = paycheck, pg_temp AS $$
  SELECT cv.performed_by
  FROM callback_verification cv
  JOIN invoice i ON i.invoice_id = cv.invoice_id
  JOIN supplier_contact sc ON sc.contact_id = cv.contact_id
  WHERE cv.invoice_id = p_invoice
    AND cv.mandate_id = p_mandate
    AND cv.outcome = 'CONFIRMED'
    AND cv.invalidated_at IS NULL
    AND cv.statement IS NOT NULL
    AND cv.amount_pence = i.amount_pence
    AND cv.currency = i.currency
    AND sc.supplier_id = i.supplier_id
    AND sc.is_callback_number
    AND sc.retired_at IS NULL
    AND (SELECT count(*) FROM callback_check cc WHERE cc.callback_id = cv.callback_id AND cc.passed) = 6
  ORDER BY cv.performed_at DESC
  LIMIT 1
$$;

CREATE OR REPLACE FUNCTION confirmed_callback_users(p_invoice bigint, p_mandate bigint, p_amount bigint, p_supplier bigint)
RETURNS bigint[] LANGUAGE sql STABLE SET search_path = paycheck, pg_temp AS $$
  SELECT coalesce(array_agg(DISTINCT cv.performed_by), '{}'::bigint[])
  FROM callback_verification cv
  JOIN invoice i ON i.invoice_id = cv.invoice_id
  JOIN supplier_contact sc ON sc.contact_id = cv.contact_id
  WHERE cv.invoice_id = p_invoice
    AND cv.mandate_id = p_mandate
    AND cv.outcome = 'CONFIRMED'
    AND cv.invalidated_at IS NULL
    AND cv.statement IS NOT NULL
    AND cv.amount_pence = p_amount
    AND cv.currency = i.currency
    AND sc.supplier_id = p_supplier
    AND sc.is_callback_number
    AND sc.retired_at IS NULL
    AND (SELECT count(*) FROM callback_check cc WHERE cc.callback_id = cv.callback_id AND cc.passed) = 6
$$;

-- (5) Variant A: a mandate is "paid" for the database only through a BATCHED historical import (owner-only, DB-9) or a
--     payment batch item. Items can still be fabricated by the application role - the workflow, which verifies the
--     batch manifest's export-key signature, is authoritative at analysis, call-back, stage 1, stage 2 and export.
CREATE OR REPLACE FUNCTION payee_changing(p_invoice bigint, p_mandate bigint, p_assessment bigint)
RETURNS boolean LANGUAGE sql STABLE SET search_path = paycheck, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM bank_mandate m WHERE m.mandate_id = p_mandate AND m.status = 'PROPOSED')
      OR (NOT EXISTS (SELECT 1 FROM invoice i WHERE i.payee_mandate_id = p_mandate AND i.state = 'BATCHED'
                        AND i.source = 'HISTORICAL_IMPORT')
          AND NOT EXISTS (SELECT 1 FROM payment_batch_item b WHERE b.mandate_id = p_mandate AND b.invoice_id <> p_invoice))
      OR EXISTS (SELECT 1 FROM assessment_reason r WHERE r.assessment_id = p_assessment
                   AND r.reason_code = 'UNPROVEN_MANDATE')
$$;
