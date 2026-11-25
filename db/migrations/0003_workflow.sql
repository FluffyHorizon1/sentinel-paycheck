-- 0003: workflow back end (ledger, ingestion, approvals, payment export, retention).
--
-- Every change is additive (0001/0002 are untouched) and is justified below. New invariant:
--   DB-10  A stage-2 APPROVE acknowledges every reason code its risk assessment requires (deferred check).
SET search_path = paycheck, pg_temp;

-- (1) Exact ML decision inputs (contract RiskAssessment.ml_score / hold_threshold_applied). ml_probability is
--     float4, so round-half-even(100 * p) recomputed from it can differ from the engine's float64 value at an
--     exact half (0.845 -> 84 or 85); the integers the engine actually used are stored instead.
ALTER TABLE risk_assessment
  ADD COLUMN ml_score smallint CHECK (ml_score IS NULL OR ml_score BETWEEN 0 AND 100),
  ADD COLUMN hold_threshold_applied smallint
    CHECK (hold_threshold_applied IS NULL OR hold_threshold_applied BETWEEN 0 AND 100);

-- (2) Acknowledgements the risk engine required for an assessment (RiskAssessment.acknowledgements_required).
--     They cannot be derived from assessment_rule_hit alone (ML_HIGH_RISK depends on the model score), and the
--     stage-2 approver must tick exactly these (InvoiceDetail.required_acknowledgements).
CREATE TABLE assessment_acknowledgement (
  assessment_id bigint NOT NULL REFERENCES risk_assessment ON DELETE CASCADE,
  reason_code   text NOT NULL REFERENCES reason_code,
  PRIMARY KEY (assessment_id, reason_code)
);

-- (3) DB-10. Deferred so that the acknowledgement rows inserted after the approval row (they reference it) are
--     visible when the check runs at commit. The workflow checks the same rule first with a precise error.
CREATE FUNCTION approval_acknowledgement_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.stage = 2 AND NEW.decision = 'APPROVE' AND EXISTS (
       SELECT 1 FROM assessment_acknowledgement r
       WHERE r.assessment_id = NEW.assessment_id
         AND NOT EXISTS (SELECT 1 FROM approval_acknowledgement a
                         WHERE a.approval_id = NEW.approval_id AND a.reason_code = r.reason_code)) THEN
    RAISE EXCEPTION 'stage-2 approval does not acknowledge every required reason' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER approval_acknowledgement_guard AFTER INSERT ON approval
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION approval_acknowledgement_guard();

-- (4) Operator rejections (POST /invoices/{id}/reject). The free-text reason may contain personal data, so it
--     must not enter the immutable audit chain (PII guard); it is stored AES-256-GCM encrypted here and the audit
--     event carries the rejection id and a salted SHA-256 commitment to the text.
CREATE TABLE invoice_rejection (
  rejection_id  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id     uuid NOT NULL UNIQUE,
  invoice_id    bigint NOT NULL UNIQUE REFERENCES invoice,
  rejected_by   bigint NOT NULL REFERENCES app_user (user_id),
  rejected_at   timestamptz NOT NULL,
  reason_ct     bytea NOT NULL,
  reason_sha256 bytea NOT NULL CHECK (octet_length(reason_sha256) = 32)
);

-- (5) The proposer's evidence of how new bank details were verified (MandateProposalRequest.evidence) is what
--     the activating approver relies on; free text, therefore encrypted. No UPDATE grant: immutable for the
--     application; the owner-run retention command removes it together with rejected-mandate plaintext.
ALTER TABLE bank_mandate ADD COLUMN evidence_ct bytea;

-- (6) Sender display name for the e-mail view. Kept here (purgeable after 90 days with from_address and subject,
--     retention rule email_raw) so that the immutable email_authentication.evidence snapshot can omit the
--     sender's identity (data minimisation).
ALTER TABLE email_message
  ADD COLUMN from_display_name text CHECK (from_display_name IS NULL OR char_length(from_display_name) <= 256);
GRANT UPDATE (from_display_name) ON email_message TO paycheck_app;

-- (7) Retention rule callback_notes (NULLIFY_PII): the name of the person spoken to and the notes are removed
--     after the retention period, while the verification record itself stays. spoke_to_ct may only be NULL once
--     the purge is recorded, so a live callback can never be written without it.
ALTER TABLE callback_verification ADD COLUMN pii_purged_at timestamptz;
ALTER TABLE callback_verification ALTER COLUMN spoke_to_ct DROP NOT NULL;
ALTER TABLE callback_verification
  ADD CONSTRAINT callback_spoke_to_present CHECK (spoke_to_ct IS NOT NULL OR pii_purged_at IS NOT NULL);
GRANT UPDATE (pii_purged_at) ON callback_verification TO paycheck_app;

-- (8) Outcome of the document sandbox's text-layer versus rendered-page cross-check per extracted field
--     (contract ExtractedField.visual_check), shown next to each value in the extraction review.
ALTER TABLE extracted_field
  ADD COLUMN visual_check text NOT NULL DEFAULT 'not-applicable'
    CHECK (visual_check IN ('verified', 'override', 'hidden-candidate', 'unconfirmed', 'skipped', 'not-applicable'));

-- (9) Verified full sender addresses (SupplierDirectory.addresses): lets a sole trader who invoices from a webmail
--     account be recognised by exact address, because matching by a shared webmail *domain* is impossible by
--     design. Like supplier_domain, one address belongs to exactly one supplier.
CREATE TABLE supplier_sender_address (
  address     text PRIMARY KEY CHECK (address = lower(address) AND char_length(address) BETWEEN 3 AND 320
                                      AND address ~ '^[^@[:space:]]+@[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'),
  supplier_id bigint NOT NULL REFERENCES supplier,
  verified_at timestamptz NOT NULL DEFAULT now(),
  verified_by bigint REFERENCES app_user (user_id)
);
CREATE INDEX supplier_sender_address_supplier ON supplier_sender_address (supplier_id);

-- (10) Least-privilege grants for the new tables (column-level UPDATE grants are listed with each change).
GRANT SELECT, INSERT ON assessment_acknowledgement, invoice_rejection TO paycheck_app;
GRANT SELECT, INSERT, DELETE ON supplier_sender_address TO paycheck_app;
GRANT SELECT ON assessment_acknowledgement, invoice_rejection, supplier_sender_address TO paycheck_auditor;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA paycheck TO paycheck_app;
