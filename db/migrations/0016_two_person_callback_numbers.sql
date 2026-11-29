-- 0016: two-person verification of call-back numbers (security review round 3, R3-1; threats T03, T07, T41).
--
-- R3-1. Under 0014 one FINANCE_APPROVER alone could make a number dialable: an honest clerk proposes the fraudster's
-- "new direct line" (taken, as asked, from a compromised supplier mailbox), the dishonest approver "verifies" it and
-- retires the genuine number; honest colleagues dial the only verified number, the fraudster confirms, the approver
-- gives stage 2 - one insider and an outside fraudster were enough. The call-back number is the trust anchor of the
-- out-of-band check, so changing it now needs two decisive insiders: a number becomes VERIFIED only after
-- ``verifications_required`` distinct FINANCE_APPROVERs, none of them its proposer, have each signed a verification
-- statement from their own independent source (Settings.callback_number_verifiers_required, default 2, production
-- refuses fewer; the value is fixed on the row when the number is proposed). Numbers of the owner-run ledger import
-- stay attested by the import key alone. Every verifier - like the proposer - can never confirm a call-back through
-- the number. As before, the database cannot verify Ed25519; the workflow re-verifies every statement on every use.
-- Every function declares SET search_path = paycheck, pg_temp (F7, DB-12).
SET search_path = paycheck, pg_temp;

-- (1) Several verification records per number: one per verifier, at most one import record.
ALTER TABLE contact_verification DROP CONSTRAINT contact_verification_pkey;
ALTER TABLE contact_verification ADD COLUMN verification_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY;
CREATE INDEX contact_verification_contact ON contact_verification (contact_id);
CREATE UNIQUE INDEX contact_verification_one_per_verifier ON contact_verification (contact_id, verifier_id)
  WHERE verifier_id IS NOT NULL;
CREATE UNIQUE INDEX contact_verification_one_import ON contact_verification (contact_id)
  WHERE import_key_id IS NOT NULL;

-- (2) How many independent verifiers the proposal needs, fixed when it is proposed (immutable).
ALTER TABLE supplier_contact
  ADD COLUMN verifications_required smallint NOT NULL DEFAULT 2 CHECK (verifications_required BETWEEN 1 AND 5);

-- (3) Unretired numbers verified by a single approver under 0014 become pending again; their record stays as the first
--     verification of the two now needed.
ALTER TABLE supplier_contact DISABLE TRIGGER supplier_contact_guard;
UPDATE supplier_contact c SET verified_at = NULL, verified_by = NULL
 WHERE c.source <> 'HISTORICAL_IMPORT' AND c.verified_at IS NOT NULL AND c.retired_at IS NULL
   AND (SELECT count(DISTINCT v.verifier_id) FROM contact_verification v
         WHERE v.contact_id = c.contact_id AND v.verifier_id IS NOT NULL) < c.verifications_required;
ALTER TABLE supplier_contact ENABLE TRIGGER supplier_contact_guard;

-- (4) Helpers: is the number completely verified (import record, or enough distinct verifiers other than the proposer,
--     and verified_at = the time of a record)? Did this user verify it?
CREATE FUNCTION contact_fully_verified(p_contact bigint) RETURNS boolean
LANGUAGE sql STABLE SET search_path = paycheck, pg_temp AS $$
  SELECT coalesce((
    SELECT sc.verified_at IS NOT NULL
       AND EXISTS (SELECT 1 FROM contact_verification v WHERE v.contact_id = sc.contact_id
                     AND v.verified_at = sc.verified_at)
       AND (EXISTS (SELECT 1 FROM contact_verification v WHERE v.contact_id = sc.contact_id
                      AND v.import_key_id IS NOT NULL)
            OR (SELECT count(DISTINCT v.verifier_id) FROM contact_verification v
                 WHERE v.contact_id = sc.contact_id AND v.verifier_id IS DISTINCT FROM sc.proposed_by)
               >= sc.verifications_required)
    FROM supplier_contact sc WHERE sc.contact_id = p_contact), false)
$$;

CREATE FUNCTION contact_verified_by_user(p_contact bigint, p_user bigint) RETURNS boolean
LANGUAGE sql STABLE SET search_path = paycheck, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM contact_verification v WHERE v.contact_id = p_contact AND v.verifier_id = p_user)
$$;

-- (5) supplier_contact: as 0014, and a number becomes VERIFIED only with its last required verification.
CREATE OR REPLACE FUNCTION supplier_contact_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
DECLARE
  verifiers integer;
  imported boolean;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'call-back numbers cannot be deleted; retire them' USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.verified_at IS NOT NULL OR NEW.verified_by IS NOT NULL OR NEW.retired_at IS NOT NULL
       OR NEW.retired_by IS NOT NULL OR NEW.retire_reason_ct IS NOT NULL THEN
      RAISE EXCEPTION 'a call-back number is created pending verification' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.source = 'HISTORICAL_IMPORT' THEN
      IF current_user <> 'paycheck_owner' THEN
        RAISE EXCEPTION 'historical imports may only be written by the owner role' USING ERRCODE = 'insufficient_privilege';
      END IF;
      IF NEW.proposed_by IS NOT NULL OR NEW.source_note_ct IS NOT NULL THEN
        RAISE EXCEPTION 'an imported call-back number has no proposer' USING ERRCODE = 'check_violation';
      END IF;
    ELSE
      IF NEW.proposed_by IS NULL OR NEW.source_note_ct IS NULL THEN
        RAISE EXCEPTION 'a proposed call-back number records its proposer and where it was found'
          USING ERRCODE = 'check_violation';
      END IF;
      IF NOT (user_has_role(NEW.proposed_by, 'FINANCE_CLERK') OR user_has_role(NEW.proposed_by, 'FINANCE_APPROVER')) THEN
        RAISE EXCEPTION 'call-back number proposer lacks a finance role' USING ERRCODE = 'check_violation';
      END IF;
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.contact_id, NEW.public_id, NEW.supplier_id, NEW.label, NEW.contact_name_ct, NEW.phone_ct, NEW.phone_bidx,
      NEW.is_callback_number, NEW.source, NEW.source_note_ct, NEW.proposed_by, NEW.proposed_at,
      NEW.verifications_required)
     IS DISTINCT FROM
     (OLD.contact_id, OLD.public_id, OLD.supplier_id, OLD.label, OLD.contact_name_ct, OLD.phone_ct, OLD.phone_bidx,
      OLD.is_callback_number, OLD.source, OLD.source_note_ct, OLD.proposed_by, OLD.proposed_at,
      OLD.verifications_required) THEN
    RAISE EXCEPTION 'call-back numbers are immutable; propose a new number instead' USING ERRCODE = 'check_violation';
  END IF;
  IF (NEW.verified_at, NEW.verified_by) IS DISTINCT FROM (OLD.verified_at, OLD.verified_by) THEN
    IF OLD.verified_at IS NOT NULL OR OLD.verified_by IS NOT NULL THEN
      RAISE EXCEPTION 'a call-back number verification is final' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.retired_at IS NOT NULL THEN
      RAISE EXCEPTION 'a retired call-back number cannot be verified' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM contact_verification v WHERE v.contact_id = NEW.contact_id
                     AND v.verified_at = NEW.verified_at AND v.verifier_id IS NOT DISTINCT FROM NEW.verified_by)
       OR EXISTS (SELECT 1 FROM contact_verification v WHERE v.contact_id = NEW.contact_id
                    AND v.verified_at > NEW.verified_at) THEN
      RAISE EXCEPTION 'a call-back number is verified only with its last signed verification record'
        USING ERRCODE = 'check_violation';
    END IF;
    SELECT count(DISTINCT v.verifier_id) FILTER (WHERE v.verifier_id IS DISTINCT FROM OLD.proposed_by),
           coalesce(bool_or(v.import_key_id IS NOT NULL), false)
      INTO verifiers, imported FROM contact_verification v WHERE v.contact_id = NEW.contact_id;
    IF NOT imported AND verifiers < OLD.verifications_required THEN
      RAISE EXCEPTION 'a call-back number is verified only by % different users', OLD.verifications_required
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  IF (NEW.retired_at, NEW.retired_by, NEW.retire_reason_ct) IS DISTINCT FROM
     (OLD.retired_at, OLD.retired_by, OLD.retire_reason_ct) THEN
    IF OLD.retired_at IS NOT NULL THEN
      RAISE EXCEPTION 'a retired call-back number stays retired' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.retired_at IS NULL OR NEW.retired_by IS NULL OR NEW.retire_reason_ct IS NULL THEN
      RAISE EXCEPTION 'retiring a call-back number records when, by whom and why' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

-- (6) contact_verification: as 0014, plus one verification per user and number.
CREATE OR REPLACE FUNCTION contact_verification_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
DECLARE
  sc supplier_contact%ROWTYPE;
  body jsonb;
  supplier_uuid uuid;
  proposer uuid;
  verifier uuid;
  stated_at timestamptz;
  stated_proposed_at timestamptz;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'call-back number verifications are immutable' USING ERRCODE = 'check_violation';
  END IF;
  IF sha256(NEW.statement) <> NEW.statement_sha256 THEN
    RAISE EXCEPTION 'verification statement hash mismatch' USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO sc FROM supplier_contact WHERE contact_id = NEW.contact_id;
  IF sc.retired_at IS NOT NULL OR sc.verified_at IS NOT NULL THEN
    RAISE EXCEPTION 'only a pending call-back number can be verified' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.import_key_id IS NOT NULL THEN
    IF sc.source <> 'HISTORICAL_IMPORT' OR current_user <> 'paycheck_owner' THEN
      RAISE EXCEPTION 'import verifications may only be written by the owner role for imported numbers'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  ELSE
    IF sc.source = 'HISTORICAL_IMPORT' THEN
      RAISE EXCEPTION 'an imported call-back number is verified by its import' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM user_signing_key k WHERE k.signing_key_id = NEW.signing_key_id
                     AND k.user_id = NEW.verifier_id AND k.revoked_at IS NULL AND k.created_at <= NEW.verified_at) THEN
      RAISE EXCEPTION 'signing key does not belong to the verifier or is revoked' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT user_has_role(NEW.verifier_id, 'FINANCE_APPROVER') THEN
      RAISE EXCEPTION 'call-back number verification requires a FINANCE_APPROVER' USING ERRCODE = 'check_violation';
    END IF;
    IF sc.proposed_by IS NOT DISTINCT FROM NEW.verifier_id THEN
      RAISE EXCEPTION 'separation of duties: a call-back number must be proposed and verified by different users'
        USING ERRCODE = 'check_violation';
    END IF;
    IF contact_verified_by_user(NEW.contact_id, NEW.verifier_id) THEN
      RAISE EXCEPTION 'separation of duties: each verification of a call-back number must come from another user'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  SELECT s.public_id INTO supplier_uuid FROM supplier s WHERE s.supplier_id = sc.supplier_id;
  SELECT u.public_id INTO proposer FROM app_user u WHERE u.user_id = sc.proposed_by;
  SELECT u.public_id INTO verifier FROM app_user u WHERE u.user_id = NEW.verifier_id;
  BEGIN
    body := convert_from(NEW.statement, 'UTF8')::jsonb;
    stated_at := (body ->> 'verified_at')::timestamptz;
    stated_proposed_at := (body ->> 'proposed_at')::timestamptz;
  EXCEPTION WHEN data_exception THEN
    RAISE EXCEPTION 'verification statement is not well-formed' USING ERRCODE = 'check_violation';
  END;
  IF jsonb_typeof(body) IS DISTINCT FROM 'object'
     OR body -> 'v' IS DISTINCT FROM '1'::jsonb
     OR body ->> 'type' IS DISTINCT FROM 'paycheck.contact-verification'
     OR body ->> 'supplier' IS DISTINCT FROM supplier_uuid::text
     OR body ->> 'contact' IS DISTINCT FROM sc.public_id::text
     OR body ->> 'contact_phone_mac' IS DISTINCT FROM encode(sc.phone_bidx, 'hex')
     OR body ->> 'label' IS DISTINCT FROM sc.label
     OR body ->> 'proposed_source' IS DISTINCT FROM sc.source
     OR body ->> 'verified_source' IS DISTINCT FROM NEW.source
     OR (body -> 'proposer' IS DISTINCT FROM 'null'::jsonb AND proposer IS NULL)
     OR (proposer IS NOT NULL AND body ->> 'proposer' IS DISTINCT FROM proposer::text)
     OR body ->> 'verifier' IS DISTINCT FROM coalesce(verifier::text, 'ledger-import')
     OR stated_proposed_at IS DISTINCT FROM sc.proposed_at
     OR stated_at IS DISTINCT FROM NEW.verified_at THEN
    RAISE EXCEPTION 'verification statement does not describe this number' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;

-- (7) Call-backs: CONFIRMED is refused for every verifier of the number (0014 refused its completing verifier only);
--     a call-back may dial only a completely verified, unretired number.
CREATE OR REPLACE FUNCTION callback_sod_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
BEGIN
  IF NEW.outcome = 'CONFIRMED' THEN
    IF EXISTS (SELECT 1 FROM invoice i WHERE i.invoice_id = NEW.invoice_id AND i.uploaded_by = NEW.performed_by) THEN
      RAISE EXCEPTION 'separation of duties: the uploader cannot confirm the call-back' USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM callback_verification cv WHERE cv.invoice_id = NEW.invoice_id
                 AND cv.mandate_id = NEW.mandate_id AND cv.performed_by = NEW.performed_by
                 AND cv.outcome = 'CONFIRMED' AND cv.invalidated_at IS NULL) THEN
      RAISE EXCEPTION 'separation of duties: a second confirmation must come from another user'
        USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM supplier_contact sc JOIN supplier s ON s.supplier_id = sc.supplier_id
                 WHERE sc.contact_id = NEW.contact_id AND s.created_by = NEW.performed_by) THEN
      RAISE EXCEPTION 'separation of duties: the supplier''s creator cannot confirm its call-back'
        USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM supplier_contact sc WHERE sc.contact_id = NEW.contact_id
                 AND (sc.proposed_by = NEW.performed_by OR sc.verified_by = NEW.performed_by))
       OR contact_verified_by_user(NEW.contact_id, NEW.performed_by) THEN
      RAISE EXCEPTION 'separation of duties: the proposer or verifier of the number cannot confirm through it'
        USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM bank_mandate m WHERE m.mandate_id = NEW.mandate_id AND m.proposed_by = NEW.performed_by) THEN
      RAISE EXCEPTION 'separation of duties: the proposer of the payee mandate cannot confirm it'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION callback_verified_number_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM supplier_contact sc WHERE sc.contact_id = NEW.contact_id AND sc.retired_at IS NULL
                   AND sc.verified_at <= NEW.performed_at)
     OR NOT contact_fully_verified(NEW.contact_id) THEN
    RAISE EXCEPTION 'a call-back may only dial an independently verified number' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;

-- (8) The database's call-back counts: every verifier of the number dialled is excluded, and the number must have
--     been completely verified before the call (still mirroring paycheck.policy.records.counts_towards).
CREATE OR REPLACE FUNCTION confirmed_callback_by(p_invoice bigint, p_mandate bigint) RETURNS bigint
LANGUAGE sql STABLE SET search_path = paycheck, pg_temp AS $$
  SELECT cv.performed_by
  FROM callback_verification cv
  JOIN invoice i ON i.invoice_id = cv.invoice_id
  JOIN supplier_contact sc ON sc.contact_id = cv.contact_id
  JOIN supplier s ON s.supplier_id = sc.supplier_id
  JOIN bank_mandate m ON m.mandate_id = cv.mandate_id
  JOIN user_signing_key k ON k.signing_key_id = cv.signing_key_id
  WHERE cv.invoice_id = p_invoice
    AND cv.mandate_id = p_mandate
    AND cv.outcome = 'CONFIRMED'
    AND cv.invalidated_at IS NULL
    AND cv.statement IS NOT NULL
    AND cv.amount_pence = i.amount_pence
    AND cv.currency = i.currency
    AND sc.supplier_id = i.supplier_id
    AND sc.is_callback_number
    AND sc.verified_at IS NOT NULL AND sc.verified_at <= cv.performed_at
    AND (sc.retired_at IS NULL OR sc.retired_at > cv.performed_at)
    AND contact_fully_verified(sc.contact_id)
    AND cv.performed_by IS DISTINCT FROM i.uploaded_by
    AND cv.performed_by IS DISTINCT FROM sc.proposed_by
    AND NOT contact_verified_by_user(sc.contact_id, cv.performed_by)
    AND cv.performed_by IS DISTINCT FROM s.created_by
    AND cv.performed_by IS DISTINCT FROM m.proposed_by
    AND k.revoked_at IS NULL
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
  JOIN supplier s ON s.supplier_id = sc.supplier_id
  JOIN bank_mandate m ON m.mandate_id = cv.mandate_id
  JOIN user_signing_key k ON k.signing_key_id = cv.signing_key_id
  WHERE cv.invoice_id = p_invoice
    AND cv.mandate_id = p_mandate
    AND cv.outcome = 'CONFIRMED'
    AND cv.invalidated_at IS NULL
    AND cv.statement IS NOT NULL
    AND cv.amount_pence = p_amount
    AND cv.currency = i.currency
    AND sc.supplier_id = p_supplier
    AND sc.is_callback_number
    AND sc.verified_at IS NOT NULL AND sc.verified_at <= cv.performed_at
    AND (sc.retired_at IS NULL OR sc.retired_at > cv.performed_at)
    AND contact_fully_verified(sc.contact_id)
    AND cv.performed_by IS DISTINCT FROM i.uploaded_by
    AND cv.performed_by IS DISTINCT FROM sc.proposed_by
    AND NOT contact_verified_by_user(sc.contact_id, cv.performed_by)
    AND cv.performed_by IS DISTINCT FROM s.created_by
    AND cv.performed_by IS DISTINCT FROM m.proposed_by
    AND k.revoked_at IS NULL
    AND (SELECT count(*) FROM callback_check cc WHERE cc.callback_id = cv.callback_id AND cc.passed) = 6
$$;
