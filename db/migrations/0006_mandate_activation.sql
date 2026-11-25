-- 0006: mandate activation is a signed act (security review finding F1; threats T03, T09, T35; invariant DB-8).
--
-- Before: one UPDATE by the application role could set a mule mandate ACTIVE (mandate_guard only checks that
-- activated_by names *some* FINANCE_APPROVER other than the proposer - an identity the role simply asserts), and
-- export only checked status = 'ACTIVE'. Now every activation carries an Ed25519 signature over a canonical
-- statement (domain "PAYCHECK-MANDATE-ACTIVATION-V1", paycheck/policy/activation.py) binding the mandate, supplier,
-- account MAC, version, source, proposer, activator, evidence, time and a nonce:
--   * activated by a user (stage 2 of the invoice that proposed it, or the supplier page) - signed with the
--     activator's own password-wrapped key, after step-up;
--   * historical import (paycheck seed, owner role) - signed with the key ring's "ledger-import-signing" key.
-- Export re-verifies the signature (and its rules) for every payee mandate and refuses the batch otherwise;
-- ingestion treats an ACTIVE mandate whose activation does not verify as no verified mandate (hold) and raises
-- security.signature_invalid. The database cannot check an Ed25519 signature itself, so here it enforces that
-- the record exists, is consistent and is immutable; possession of the application's database credentials
-- alone can no longer produce a payable mandate.
SET search_path = paycheck, pg_temp;

CREATE TABLE mandate_activation (
  mandate_id       bigint PRIMARY KEY REFERENCES bank_mandate,
  activator_id     bigint REFERENCES app_user (user_id),         -- NULL for a ledger import
  signing_key_id   bigint REFERENCES user_signing_key,           -- the activator's key (user activations)
  import_key_id    text CHECK (import_key_id ~ '^[A-Za-z0-9]{1,16}$'),  -- key ring key id (ledger imports)
  statement        bytea NOT NULL CHECK (octet_length(statement) BETWEEN 16 AND 8192),
  statement_sha256 bytea NOT NULL CHECK (octet_length(statement_sha256) = 32),
  signature        bytea NOT NULL CHECK (octet_length(signature) = 64),
  activated_at     timestamptz NOT NULL,
  CHECK ((activator_id IS NOT NULL AND signing_key_id IS NOT NULL AND import_key_id IS NULL)
      OR (activator_id IS NULL AND signing_key_id IS NULL AND import_key_id IS NOT NULL))
);

-- Insert guard: the record must describe the mandate it is attached to; imports only by the owner role (DB-9);
-- a user activation only with the activator's own live key; never changed or removed afterwards.
CREATE FUNCTION mandate_activation_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
DECLARE
  m bank_mandate%ROWTYPE;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'mandate activations are immutable' USING ERRCODE = 'check_violation';
  END IF;
  IF sha256(NEW.statement) <> NEW.statement_sha256 THEN
    RAISE EXCEPTION 'activation statement hash mismatch' USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO m FROM bank_mandate WHERE mandate_id = NEW.mandate_id;
  IF m.status NOT IN ('PROPOSED', 'ACTIVE', 'SUPERSEDED') THEN
    RAISE EXCEPTION 'only a proposed or active mandate can be activated' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.import_key_id IS NOT NULL THEN
    IF m.source <> 'HISTORICAL_IMPORT' OR current_user <> 'paycheck_owner' THEN
      RAISE EXCEPTION 'import activations may only be written by the owner role for imported mandates'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  ELSE
    IF m.source = 'HISTORICAL_IMPORT' THEN
      RAISE EXCEPTION 'an imported mandate is activated by its import' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM user_signing_key k WHERE k.signing_key_id = NEW.signing_key_id
                     AND k.user_id = NEW.activator_id AND k.revoked_at IS NULL) THEN
      RAISE EXCEPTION 'signing key does not belong to the activator or is revoked' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT user_has_role(NEW.activator_id, 'FINANCE_APPROVER') THEN
      RAISE EXCEPTION 'mandate activation requires a FINANCE_APPROVER' USING ERRCODE = 'check_violation';
    END IF;
    IF m.proposed_by IS NULL OR m.proposed_by = NEW.activator_id THEN
      RAISE EXCEPTION 'separation of duties: a mandate must be proposed and activated by different users'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER mandate_activation_guard BEFORE INSERT OR UPDATE OR DELETE ON mandate_activation
  FOR EACH ROW EXECUTE FUNCTION mandate_activation_guard();

-- A mandate can only *become* ACTIVE together with its activation record (checked at commit, so the record may be
-- written before or after the status change in the same transaction): same time, same activator (or the import).
CREATE FUNCTION mandate_activation_required() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
BEGIN
  IF NEW.status = 'ACTIVE' AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'ACTIVE') THEN
    IF NOT EXISTS (SELECT 1 FROM mandate_activation a WHERE a.mandate_id = NEW.mandate_id
                     AND a.activated_at = NEW.activated_at
                     AND ((a.import_key_id IS NOT NULL AND NEW.source = 'HISTORICAL_IMPORT')
                          OR (a.activator_id IS NOT NULL AND a.activator_id = NEW.activated_by))) THEN
      RAISE EXCEPTION 'a mandate becomes ACTIVE only with its signed activation record' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER mandate_activation_required AFTER INSERT OR UPDATE ON bank_mandate
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION mandate_activation_required();

GRANT SELECT, INSERT ON mandate_activation TO paycheck_app;
GRANT SELECT ON mandate_activation TO paycheck_auditor;
