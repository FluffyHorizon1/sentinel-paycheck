-- 0014: call-back numbers are independently verified, signed attestations, and a call-back confirmer must be
-- independent of the number and of the payee (security review round 2: N3; N5; threats T02, T03, T07, T41).
--
-- N3 (ghost supplier). Before: a supplier's first call-back number was whatever its creator typed, recorded as
-- "verified" by that same person. One clerk could onboard a supplier (or add a number) that rings a phone they
-- control; every call-back - however independent and honest the caller - then reached the fraudster. Now:
--   * a number is proposed (supplier creation, POST /suppliers/{id}/contacts) PENDING_VERIFICATION with its proposer,
--     time, stated source (ContactSource) and an encrypted note of where it was found;
--   * it becomes VERIFIED only when another user - a FINANCE_APPROVER, after step-up - signs the canonical
--     contact-verification statement (paycheck/policy/contact_statement.py, domain
--     "PAYCHECK-CONTACT-VERIFICATION-V1": supplier, contact, phone MAC, label, both sources and note digests,
--     proposer, verifier, times, nonce) with their own certified key, having looked the number up in an
--     independent source of their own. Numbers of the owner-run ledger import are attested with the key ring's
--     "ledger-import-signing" key instead (owner role only, like DB-9);
--   * a call-back may only dial a VERIFIED, unretired number. The workflow re-verifies the attestation (rebuilt
--     statement + signature) before every call-back; the database, which cannot verify Ed25519, checks here that
--     the record exists, is consistent and immutable. A retired number is never dialled again; confirmations made
--     through it before it was retired stay valid evidence;
--   * CONFIRMED is refused for the supplier's creator, the proposer and the verifier of the number dialled and the
--     proposer of the payee mandate (besides the uploader and a repeat confirmer, 0007), and such rows never count;
--     neither does a call-back whose performer's signing key has been revoked since (the invoice is not paid yet
--     whenever the guards below count).
-- Numbers written before this migration keep their row but become PENDING_VERIFICATION (their former
-- verified_at/verified_by become proposed_at/proposed_by, source OTHER): no call-back can use them until verified.
-- N5. An ACTIVE mandate may become REJECTED only while it has never been paid (no BATCHED invoice, no payment batch
-- item) and only together with a signed DENIED call-back on it: a DENIED call-back on its first payment (P-2).
-- Every function declares SET search_path = paycheck, pg_temp (F7).
SET search_path = paycheck, pg_temp;

-- (1) Life cycle columns of supplier_contact. Status: RETIRED (retired_at), VERIFIED (verified_at, together with its
--     contact_verification record), otherwise PENDING_VERIFICATION.
ALTER TABLE supplier_contact
  ADD COLUMN source           text NOT NULL DEFAULT 'OTHER',
  ADD COLUMN source_note_ct   bytea CHECK (source_note_ct IS NULL OR octet_length(source_note_ct) <= 8192),
  ADD COLUMN proposed_by      bigint REFERENCES app_user (user_id),
  ADD COLUMN proposed_at      timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN retired_by       bigint REFERENCES app_user (user_id),
  ADD COLUMN retire_reason_ct bytea CHECK (retire_reason_ct IS NULL OR octet_length(retire_reason_ct) <= 8192);
ALTER TABLE supplier_contact ALTER COLUMN verified_at DROP NOT NULL, ALTER COLUMN verified_at DROP DEFAULT;
UPDATE supplier_contact SET proposed_at = verified_at, proposed_by = verified_by, verified_at = NULL, verified_by = NULL;
ALTER TABLE supplier_contact
  ADD CONSTRAINT supplier_contact_source_check CHECK (source IN (
    'SIGNED_CONTRACT', 'OFFICIAL_WEBSITE', 'PUBLIC_DIRECTORY', 'PRIOR_VERIFIED_CORRESPONDENCE', 'OTHER',
    'HISTORICAL_IMPORT')),
  ADD CONSTRAINT supplier_contact_verified_pair CHECK (verified_by IS NULL OR verified_at IS NOT NULL),
  DROP CONSTRAINT supplier_contact_label_check,
  ADD CONSTRAINT supplier_contact_label_check CHECK (char_length(label) BETWEEN 1 AND 200);  -- API ShortText

-- (2) The verification attestation: one per number, written once.
CREATE TABLE contact_verification (
  contact_id       bigint PRIMARY KEY REFERENCES supplier_contact,
  verifier_id      bigint REFERENCES app_user (user_id),                -- NULL for a ledger import
  signing_key_id   bigint REFERENCES user_signing_key,                  -- the verifier's key
  import_key_id    text CHECK (import_key_id ~ '^[A-Za-z0-9]{1,16}$'),  -- key ring key id (ledger imports)
  source           text NOT NULL CHECK (source IN (
                     'SIGNED_CONTRACT', 'OFFICIAL_WEBSITE', 'PUBLIC_DIRECTORY', 'PRIOR_VERIFIED_CORRESPONDENCE', 'OTHER',
                     'HISTORICAL_IMPORT')),                              -- the verifier's own source
  source_note_ct   bytea CHECK (source_note_ct IS NULL OR octet_length(source_note_ct) <= 8192),
  statement        bytea NOT NULL CHECK (octet_length(statement) BETWEEN 16 AND 8192),
  statement_sha256 bytea NOT NULL CHECK (octet_length(statement_sha256) = 32),
  signature        bytea NOT NULL CHECK (octet_length(signature) = 64),
  verified_at      timestamptz NOT NULL,
  CHECK ((verifier_id IS NOT NULL AND signing_key_id IS NOT NULL AND import_key_id IS NULL
          AND source <> 'HISTORICAL_IMPORT' AND source_note_ct IS NOT NULL)
      OR (verifier_id IS NULL AND signing_key_id IS NULL AND import_key_id IS NOT NULL
          AND source = 'HISTORICAL_IMPORT' AND source_note_ct IS NULL))
);

-- (3) supplier_contact: created pending (imports only by the owner role), immutable but for its verification (once,
--     only with its record) and its retirement (once, final); never deleted.
CREATE FUNCTION supplier_contact_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
DECLARE
  rec contact_verification%ROWTYPE;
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
      NEW.is_callback_number, NEW.source, NEW.source_note_ct, NEW.proposed_by, NEW.proposed_at)
     IS DISTINCT FROM
     (OLD.contact_id, OLD.public_id, OLD.supplier_id, OLD.label, OLD.contact_name_ct, OLD.phone_ct, OLD.phone_bidx,
      OLD.is_callback_number, OLD.source, OLD.source_note_ct, OLD.proposed_by, OLD.proposed_at) THEN
    RAISE EXCEPTION 'call-back numbers are immutable; propose a new number instead' USING ERRCODE = 'check_violation';
  END IF;
  IF (NEW.verified_at, NEW.verified_by) IS DISTINCT FROM (OLD.verified_at, OLD.verified_by) THEN
    IF OLD.verified_at IS NOT NULL OR OLD.verified_by IS NOT NULL THEN
      RAISE EXCEPTION 'a call-back number verification is final' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.retired_at IS NOT NULL THEN
      RAISE EXCEPTION 'a retired call-back number cannot be verified' USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO rec FROM contact_verification v WHERE v.contact_id = NEW.contact_id;
    IF NOT FOUND OR NEW.verified_at IS DISTINCT FROM rec.verified_at OR NEW.verified_by IS DISTINCT FROM rec.verifier_id THEN
      RAISE EXCEPTION 'a call-back number is verified only with its signed verification record'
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
CREATE TRIGGER supplier_contact_guard BEFORE INSERT OR UPDATE OR DELETE ON supplier_contact
  FOR EACH ROW EXECUTE FUNCTION supplier_contact_guard();

-- (4) contact_verification: written once for a pending number; an import only by the owner role for an imported
--     number; a user verification only by a FINANCE_APPROVER other than the proposer, with their own live key; the
--     statement must describe exactly this number, its proposal and this verification.
CREATE FUNCTION contact_verification_guard() RETURNS trigger LANGUAGE plpgsql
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
CREATE TRIGGER contact_verification_guard BEFORE INSERT OR UPDATE OR DELETE ON contact_verification
  FOR EACH ROW EXECUTE FUNCTION contact_verification_guard();

-- (5) Call-backs. callback_sod_guard (0007) gains the N3 exclusions for CONFIRMED; a new insert guard, which sorts
--     after callback_statement_guard (0013) so that the earlier, more precise refusals come first, requires the
--     number dialled to be verified and not retired.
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
                 AND (sc.proposed_by = NEW.performed_by OR sc.verified_by = NEW.performed_by)) THEN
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

CREATE FUNCTION callback_verified_number_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM supplier_contact sc JOIN contact_verification v ON v.contact_id = sc.contact_id
                   WHERE sc.contact_id = NEW.contact_id AND sc.verified_at IS NOT NULL AND sc.retired_at IS NULL
                     AND v.verified_at = sc.verified_at AND sc.verified_at <= NEW.performed_at) THEN
    RAISE EXCEPTION 'a call-back may only dial an independently verified number' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER callback_verified_number_guard BEFORE INSERT ON callback_verification
  FOR EACH ROW EXECUTE FUNCTION callback_verified_number_guard();

-- (6) The database's own call-back counts (DB-3 in invoice_guard and mandate_guard; invoice_callback_guard) mirror
--     paycheck.policy.records.counts_towards as far as SQL can: a signed, live, fully checked CONFIRMED row for the
--     invoice's payee, amount and currency, through a number of its supplier verified before the call and not retired
--     when it was made, by a performer who is none of the uploader (0001's confirmed_callback_by used to count the
--     uploader; only 0007's guard removed it), the supplier's creator, the proposer or verifier of that number and
--     the proposer of the payee mandate, and whose signing key is still live. Only the signatures stay unverifiable.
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
    AND EXISTS (SELECT 1 FROM contact_verification v WHERE v.contact_id = sc.contact_id)
    AND cv.performed_by IS DISTINCT FROM i.uploaded_by
    AND cv.performed_by IS DISTINCT FROM sc.proposed_by
    AND cv.performed_by IS DISTINCT FROM sc.verified_by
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
    AND EXISTS (SELECT 1 FROM contact_verification v WHERE v.contact_id = sc.contact_id)
    AND cv.performed_by IS DISTINCT FROM i.uploaded_by
    AND cv.performed_by IS DISTINCT FROM sc.proposed_by
    AND cv.performed_by IS DISTINCT FROM sc.verified_by
    AND cv.performed_by IS DISTINCT FROM s.created_by
    AND cv.performed_by IS DISTINCT FROM m.proposed_by
    AND k.revoked_at IS NULL
    AND (SELECT count(*) FROM callback_check cc WHERE cc.callback_id = cv.callback_id AND cc.passed) = 6
$$;

-- (7) N5: an ACTIVE mandate is rejected only while it has never been paid, and only by a signed DENIED call-back on it
--     (the money has not moved yet; a mandate that has been paid is superseded, never rejected). The workflow checks
--     "paid" more strictly (a BATCHED historical import or a batch whose manifest signature verifies).
CREATE FUNCTION mandate_rejection_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
BEGIN
  IF OLD.status = 'ACTIVE' AND NEW.status = 'REJECTED' THEN
    IF EXISTS (SELECT 1 FROM invoice i WHERE i.payee_mandate_id = OLD.mandate_id AND i.state = 'BATCHED')
       OR EXISTS (SELECT 1 FROM payment_batch_item b WHERE b.mandate_id = OLD.mandate_id) THEN
      RAISE EXCEPTION 'a mandate that has been paid cannot be rejected' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM callback_verification cv WHERE cv.mandate_id = OLD.mandate_id
                     AND cv.outcome = 'DENIED' AND cv.statement IS NOT NULL) THEN
      RAISE EXCEPTION 'an active mandate is rejected only with a signed DENIED call-back' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER mandate_rejection_guard BEFORE UPDATE OF status ON bank_mandate
  FOR EACH ROW EXECUTE FUNCTION mandate_rejection_guard();

-- (8) Grants: proposals are inserts (0001); verification and retirement are these column updates only.
GRANT SELECT, INSERT ON contact_verification TO paycheck_app;
GRANT SELECT ON contact_verification TO paycheck_auditor;
GRANT UPDATE (verified_at, verified_by, retired_by, retire_reason_ct) ON supplier_contact TO paycheck_app;
