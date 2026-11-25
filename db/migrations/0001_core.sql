-- PayCheck core schema (third normal form) with database-enforced security invariants.
--
-- Executed by paycheck.db.migrate as role paycheck_owner inside a single transaction.
-- Reference data (roles, states, transitions, reason codes, field names, toxic role pairs) is synchronised
-- from paycheck.contracts by the migration tool, so Python and SQL can never disagree silently.
--
-- Invariants enforced here independently of the application (defence in depth):
--   DB-1  Invoice state changes follow invoice_state_transition and increment state_version by exactly 1.
--   DB-2  AUTHORISED requires two live APPROVE signatures by two different users; the checker (stage 2) is not
--         the uploader, holds FINANCE_APPROVER, and (for held invoices) did not perform the callback.
--   DB-3  STAGE1_APPROVED / VERIFIED on a held invoice require a live CONFIRMED callback, with every checklist
--         item passed, made to a verified callback number of the same supplier for the exact payee mandate.
--   DB-4  Payment terms (supplier, amount, payee mandate) cannot change while live approvals exist, and are
--         frozen once AUTHORISED.
--   DB-5  An invoice can appear in at most one payment batch; batch items must match the authorised terms.
--   DB-6  audit_event is append-only, gapless and hash-linked; the database verifies each link itself.
--   DB-7  Toxic role combinations (admin+finance, auditor+finance) cannot be granted.
--   DB-8  A mandate becomes ACTIVE only through dual control (or an owner-run historical import).
--   DB-9  Historical imports can only be written by the owner role, never by the web application.

CREATE SCHEMA IF NOT EXISTS paycheck AUTHORIZATION paycheck_owner;
SET search_path = paycheck, pg_temp;

-- =====================================================================================================
-- Reference data
-- =====================================================================================================
CREATE TABLE role (
  role_code   text PRIMARY KEY CHECK (role_code ~ '^[A-Z_]{3,32}$'),
  description text NOT NULL
);

CREATE TABLE toxic_role_pair (
  role_a text NOT NULL REFERENCES role,
  role_b text NOT NULL REFERENCES role,
  PRIMARY KEY (role_a, role_b),
  CHECK (role_a < role_b)
);

CREATE TABLE invoice_state (
  state       text PRIMARY KEY CHECK (state ~ '^[A-Z0-9_]{3,32}$'),
  is_terminal boolean NOT NULL
);

CREATE TABLE invoice_state_transition (
  from_state text NOT NULL REFERENCES invoice_state,
  to_state   text NOT NULL REFERENCES invoice_state,
  PRIMARY KEY (from_state, to_state)
);

CREATE TABLE reason_code (
  reason_code text PRIMARY KEY CHECK (reason_code ~ '^[A-Z0-9_]{3,40}$'),
  title       text NOT NULL,
  severity    text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
  description text NOT NULL
);

CREATE TABLE field_name (
  field_name text PRIMARY KEY CHECK (field_name ~ '^[a-z_]{2,32}$'),
  encrypted  boolean NOT NULL
);

CREATE TABLE schema_migration (
  version    text PRIMARY KEY,
  sha256     text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  applied_at timestamptz NOT NULL DEFAULT now()
);

-- =====================================================================================================
-- Identity and access
-- =====================================================================================================
CREATE TABLE app_user (
  user_id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id           uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  username            text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
  display_name        text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
  password_hash       text NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
  password_changed_at timestamptz NOT NULL DEFAULT now(),
  is_active           boolean NOT NULL DEFAULT true,
  failed_login_count  integer NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
  locked_until        timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  created_by          bigint REFERENCES app_user (user_id)
);

CREATE TABLE user_role (
  user_id    bigint NOT NULL REFERENCES app_user ON DELETE CASCADE,
  role_code  text NOT NULL REFERENCES role,
  granted_by bigint REFERENCES app_user (user_id),
  granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, role_code)
);

CREATE TABLE mfa_totp (
  user_id        bigint PRIMARY KEY REFERENCES app_user ON DELETE CASCADE,
  secret_ct      bytea NOT NULL,
  confirmed_at   timestamptz,
  last_used_step bigint NOT NULL DEFAULT 0 CHECK (last_used_step >= 0),
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_signing_key (
  signing_key_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id             bigint NOT NULL REFERENCES app_user,
  public_key          bytea NOT NULL UNIQUE CHECK (octet_length(public_key) = 32),
  wrapped_private_key bytea NOT NULL CHECK (octet_length(wrapped_private_key) BETWEEN 60 AND 512),
  kdf_salt            bytea NOT NULL CHECK (octet_length(kdf_salt) = 16),
  kdf_params          text NOT NULL CHECK (kdf_params LIKE 'argon2id$v=19$%'),
  wrap_key_id         text NOT NULL CHECK (wrap_key_id ~ '^[A-Za-z0-9]{1,16}$'),
  created_at          timestamptz NOT NULL DEFAULT now(),
  revoked_at          timestamptz
);
CREATE UNIQUE INDEX user_signing_key_one_active ON user_signing_key (user_id) WHERE revoked_at IS NULL;

CREATE TABLE user_session (
  session_id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  token_hash          bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  user_id             bigint NOT NULL REFERENCES app_user ON DELETE CASCADE,
  stage               text NOT NULL CHECK (stage IN ('password_verified', 'mfa_enrolment', 'mfa_verified')),
  csrf_token_hash     bytea NOT NULL CHECK (octet_length(csrf_token_hash) = 32),
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_seen_at        timestamptz NOT NULL DEFAULT now(),
  idle_expires_at     timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  client_hash         bytea CHECK (client_hash IS NULL OR octet_length(client_hash) = 32),
  revoked_at          timestamptz,
  revoke_reason       text CHECK (revoke_reason IS NULL OR char_length(revoke_reason) <= 64),
  CHECK (idle_expires_at <= absolute_expires_at)
);
CREATE INDEX user_session_user ON user_session (user_id) WHERE revoked_at IS NULL;

-- =====================================================================================================
-- Supplier ledger
-- =====================================================================================================
CREATE TABLE supplier (
  supplier_id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id              uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  legal_name             text NOT NULL CHECK (char_length(legal_name) BETWEEN 1 AND 200),
  trading_name           text CHECK (trading_name IS NULL OR char_length(trading_name) BETWEEN 1 AND 200),
  companies_house_number text CHECK (companies_house_number IS NULL OR companies_house_number ~ '^[A-Z0-9]{8}$'),
  vat_number             text CHECK (vat_number IS NULL OR vat_number ~ '^GB([0-9]{9}|GD[0-9]{3}|HA[0-9]{3})$'),
  is_sole_trader         boolean NOT NULL DEFAULT false,
  status                 text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
  created_at             timestamptz NOT NULL DEFAULT now(),
  created_by             bigint REFERENCES app_user (user_id)
);

-- A domain belongs to exactly one supplier (lookalike detection needs an unambiguous reference set).
CREATE TABLE supplier_domain (
  domain      text PRIMARY KEY CHECK (domain = lower(domain) AND domain ~ '^[a-z0-9]([a-z0-9.-]{1,251}[a-z0-9])?$'),
  supplier_id bigint NOT NULL REFERENCES supplier,
  verified_at timestamptz NOT NULL DEFAULT now(),
  verified_by bigint REFERENCES app_user (user_id)
);
CREATE INDEX supplier_domain_supplier ON supplier_domain (supplier_id);

CREATE TABLE supplier_contact (
  contact_id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id          uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  supplier_id        bigint NOT NULL REFERENCES supplier,
  label              text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
  contact_name_ct    bytea,
  phone_ct           bytea NOT NULL,
  phone_bidx         bytea NOT NULL CHECK (octet_length(phone_bidx) = 32),
  is_callback_number boolean NOT NULL DEFAULT true,
  verified_at        timestamptz NOT NULL DEFAULT now(),
  verified_by        bigint REFERENCES app_user (user_id),
  retired_at         timestamptz
);
CREATE INDEX supplier_contact_supplier ON supplier_contact (supplier_id);
CREATE INDEX supplier_contact_phone ON supplier_contact (phone_bidx);

CREATE TABLE bank_mandate (
  mandate_id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id         uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  supplier_id       bigint NOT NULL REFERENCES supplier,
  version           integer NOT NULL CHECK (version >= 1),
  sort_code_ct      bytea,
  account_number_ct bytea,
  iban_ct           bytea,
  account_name_ct   bytea,
  account_bidx      bytea NOT NULL CHECK (octet_length(account_bidx) = 32),
  status            text NOT NULL CHECK (status IN ('PROPOSED', 'ACTIVE', 'SUPERSEDED', 'REJECTED')),
  source            text NOT NULL CHECK (source IN ('ONBOARDING', 'INVOICE', 'HISTORICAL_IMPORT', 'MANUAL')),
  proposed_at       timestamptz NOT NULL DEFAULT now(),
  proposed_by       bigint REFERENCES app_user (user_id),
  activated_at      timestamptz,
  activated_by      bigint REFERENCES app_user (user_id),
  superseded_at     timestamptz,
  UNIQUE (supplier_id, version),
  -- Plaintext may be removed from REJECTED (fraudulent) proposals by the retention job; the blind index stays.
  CHECK (status = 'REJECTED' OR (sort_code_ct IS NOT NULL AND account_number_ct IS NOT NULL) OR iban_ct IS NOT NULL),
  CHECK (status NOT IN ('ACTIVE', 'SUPERSEDED') OR activated_at IS NOT NULL)
);
CREATE UNIQUE INDEX bank_mandate_one_active ON bank_mandate (supplier_id) WHERE status = 'ACTIVE';
CREATE INDEX bank_mandate_account ON bank_mandate (account_bidx);

-- =====================================================================================================
-- Inbound artefacts (files are stored outside the database, in the quarantine volume)
-- =====================================================================================================
CREATE TABLE stored_file (
  file_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id    uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  sha256       bytea NOT NULL UNIQUE CHECK (octet_length(sha256) = 32),
  media_type   text NOT NULL CHECK (media_type IN ('application/pdf', 'image/png', 'image/jpeg', 'message/rfc822')),
  size_bytes   integer NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 26214400),
  storage_name text UNIQUE CHECK (storage_name IS NULL OR storage_name ~ '^[a-f0-9]{64}$'),
  uploaded_by  bigint NOT NULL REFERENCES app_user (user_id),
  uploaded_at  timestamptz NOT NULL DEFAULT now(),
  purged_at    timestamptz,
  CHECK ((storage_name IS NULL) = (purged_at IS NOT NULL))
);

CREATE TABLE document_analysis (
  file_id                 bigint PRIMARY KEY REFERENCES stored_file,
  page_count              smallint NOT NULL CHECK (page_count >= 0),
  ocr_used                boolean NOT NULL,
  ocr_mean_confidence     real CHECK (ocr_mean_confidence IS NULL OR ocr_mean_confidence BETWEEN 0 AND 1),
  text_chars              integer NOT NULL CHECK (text_chars >= 0),
  pdf_producer            text CHECK (pdf_producer IS NULL OR char_length(pdf_producer) <= 256),
  pdf_incremental_updates smallint CHECK (pdf_incremental_updates IS NULL OR pdf_incremental_updates >= 0),
  pdf_active_content      boolean,
  evidence                jsonb NOT NULL,          -- ExtractionResult without field values (no PII)
  parser_version          text NOT NULL,
  duration_ms             integer NOT NULL CHECK (duration_ms >= 0),
  analysed_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE email_message (
  message_id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id          uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  file_id            bigint NOT NULL UNIQUE REFERENCES stored_file,
  rfc_message_id     text CHECK (rfc_message_id IS NULL OR char_length(rfc_message_id) <= 998),
  from_address       text CHECK (from_address IS NULL OR char_length(from_address) <= 320),
  from_domain        text CHECK (from_domain IS NULL OR char_length(from_domain) <= 253),
  reply_to_domain    text CHECK (reply_to_domain IS NULL OR char_length(reply_to_domain) <= 253),
  return_path_domain text CHECK (return_path_domain IS NULL OR char_length(return_path_domain) <= 253),
  subject            text CHECK (subject IS NULL OR char_length(subject) <= 998),
  sent_at            timestamptz,
  received_at        timestamptz NOT NULL
);

CREATE TABLE email_authentication (
  message_id         bigint PRIMARY KEY REFERENCES email_message ON DELETE CASCADE,
  spf_result         text NOT NULL CHECK (spf_result IN ('pass','fail','softfail','neutral','none','temperror','permerror','policy')),
  spf_domain         text,
  dkim_result        text NOT NULL CHECK (dkim_result IN ('pass','fail','softfail','neutral','none','temperror','permerror','policy')),
  dkim_domain        text,
  dmarc_result       text NOT NULL CHECK (dmarc_result IN ('pass','fail','none','temperror','permerror')),
  dmarc_policy       text CHECK (dmarc_policy IS NULL OR dmarc_policy IN ('none', 'quarantine', 'reject')),
  dmarc_spf_aligned  boolean NOT NULL,
  dmarc_dkim_aligned boolean NOT NULL,
  lookalike_reference_domain text,
  lookalike_score    real CHECK (lookalike_score IS NULL OR lookalike_score BETWEEN 0 AND 1),
  domain_age_days    integer,
  evidence           jsonb NOT NULL,               -- full ProvenanceReport (immutable evidence snapshot)
  analyser_version   text NOT NULL,
  analysed_at        timestamptz NOT NULL
);

-- =====================================================================================================
-- Invoices
-- =====================================================================================================
CREATE TABLE invoice (
  invoice_id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id             uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  source                text NOT NULL CHECK (source IN ('UPLOAD', 'HISTORICAL_IMPORT')),
  supplier_id           bigint REFERENCES supplier,
  file_id               bigint REFERENCES stored_file,
  message_id            bigint REFERENCES email_message,
  invoice_number        text CHECK (invoice_number IS NULL OR char_length(invoice_number) <= 64),
  invoice_date          date,
  due_date              date,
  currency              char(3) NOT NULL DEFAULT 'GBP' CHECK (currency ~ '^[A-Z]{3}$'),
  amount_pence          bigint CHECK (amount_pence IS NULL OR (amount_pence > 0 AND amount_pence < 100000000000)),
  payee_mandate_id      bigint REFERENCES bank_mandate,
  bank_details_changed  boolean NOT NULL DEFAULT false,
  document_producer     text CHECK (document_producer IS NULL OR char_length(document_producer) <= 256),
  state                 text NOT NULL DEFAULT 'RECEIVED' REFERENCES invoice_state,
  state_version         integer NOT NULL DEFAULT 0 CHECK (state_version >= 0),
  hold_required         boolean NOT NULL DEFAULT false,
  risk_score            smallint CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
  risk_band             text CHECK (risk_band IS NULL OR risk_band IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  current_assessment_id bigint,
  uploaded_by           bigint REFERENCES app_user (user_id),
  submitted_at          timestamptz NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  CHECK (source = 'HISTORICAL_IMPORT' OR (file_id IS NOT NULL AND uploaded_by IS NOT NULL))
);
CREATE INDEX invoice_supplier_time ON invoice (supplier_id, submitted_at DESC);
CREATE INDEX invoice_supplier_number ON invoice (supplier_id, invoice_number);
CREATE INDEX invoice_state_idx ON invoice (state) WHERE state NOT IN ('BATCHED', 'REJECTED');
CREATE INDEX invoice_file ON invoice (file_id);

CREATE TABLE extracted_field (
  invoice_id bigint NOT NULL REFERENCES invoice ON DELETE CASCADE,
  field_name text NOT NULL REFERENCES field_name,
  value_ct   bytea,
  value_text text CHECK (value_text IS NULL OR char_length(value_text) <= 512),
  confidence real NOT NULL CHECK (confidence BETWEEN 0 AND 1),
  source     text NOT NULL CHECK (source IN ('text-layer', 'ocr', 'operator')),
  validation text NOT NULL CHECK (validation IN ('valid', 'invalid', 'unchecked')),
  page       smallint CHECK (page IS NULL OR page >= 0),
  bbox       real[] CHECK (bbox IS NULL OR array_length(bbox, 1) = 4),
  PRIMARY KEY (invoice_id, field_name),
  CHECK ((value_ct IS NULL) <> (value_text IS NULL))
);

CREATE TABLE field_correction (
  correction_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  invoice_id    bigint NOT NULL REFERENCES invoice ON DELETE CASCADE,
  field_name    text NOT NULL REFERENCES field_name,
  old_value_ct  bytea,
  new_value_ct  bytea NOT NULL,
  reason        text NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 500),
  corrected_by  bigint NOT NULL REFERENCES app_user (user_id),
  corrected_at  timestamptz NOT NULL DEFAULT now()
);

-- =====================================================================================================
-- Risk assessments (each re-analysis creates a new assessment; the invoice points at the current one)
-- =====================================================================================================
CREATE TABLE risk_assessment (
  assessment_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  invoice_id          bigint NOT NULL REFERENCES invoice ON DELETE CASCADE,
  score               smallint NOT NULL CHECK (score BETWEEN 0 AND 100),
  band                text NOT NULL CHECK (band IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  ml_probability      real CHECK (ml_probability IS NULL OR ml_probability BETWEEN 0 AND 1),
  anomaly_score       real,
  anomaly_flag        boolean NOT NULL DEFAULT false,
  rule_floor          smallint NOT NULL CHECK (rule_floor BETWEEN 0 AND 100),
  hold_required       boolean NOT NULL,
  model_id            text,
  model_sha256        text CHECK (model_sha256 IS NULL OR model_sha256 ~ '^[0-9a-f]{64}$'),
  scorer              text NOT NULL CHECK (scorer IN ('native', 'python', 'rules-only')),
  feature_schema_hash text NOT NULL CHECK (feature_schema_hash ~ '^[0-9a-f]{64}$'),
  assessed_at         timestamptz NOT NULL DEFAULT now(),
  superseded_at       timestamptz
);
CREATE INDEX risk_assessment_invoice ON risk_assessment (invoice_id);
ALTER TABLE invoice ADD CONSTRAINT invoice_current_assessment_fk
  FOREIGN KEY (current_assessment_id) REFERENCES risk_assessment DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE assessment_feature (
  assessment_id bigint NOT NULL REFERENCES risk_assessment ON DELETE CASCADE,
  feature_name  text NOT NULL CHECK (feature_name ~ '^[a-z0-9_]{2,48}$'),
  value         double precision NOT NULL,
  contribution  double precision,
  PRIMARY KEY (assessment_id, feature_name)
);

CREATE TABLE assessment_reason (
  assessment_id bigint NOT NULL REFERENCES risk_assessment ON DELETE CASCADE,
  reason_code   text NOT NULL REFERENCES reason_code,
  source        text NOT NULL CHECK (source IN ('rule', 'model', 'anomaly')),
  contribution  double precision NOT NULL,
  rank          smallint NOT NULL CHECK (rank >= 1),
  detail        text CHECK (detail IS NULL OR char_length(detail) <= 500),
  PRIMARY KEY (assessment_id, reason_code, source)
);

CREATE TABLE assessment_rule_hit (
  assessment_id            bigint NOT NULL REFERENCES risk_assessment ON DELETE CASCADE,
  rule_id                  text NOT NULL CHECK (rule_id ~ '^R[0-9]{1,2}_[A-Z0-9_]{2,40}$'),
  reason_code              text NOT NULL REFERENCES reason_code,
  floor                    smallint NOT NULL CHECK (floor BETWEEN 0 AND 100),
  hold                     boolean NOT NULL,
  acknowledgement_required boolean NOT NULL,
  PRIMARY KEY (assessment_id, rule_id)
);

-- =====================================================================================================
-- Workflow: out-of-band callbacks, signed approvals, payment batches
-- =====================================================================================================
CREATE TABLE callback_verification (
  callback_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id      uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  invoice_id     bigint NOT NULL REFERENCES invoice,
  mandate_id     bigint NOT NULL REFERENCES bank_mandate,
  contact_id     bigint NOT NULL REFERENCES supplier_contact,
  amount_pence   bigint NOT NULL CHECK (amount_pence > 0),   -- amount confirmed on the call (binding)
  performed_by   bigint NOT NULL REFERENCES app_user (user_id),
  performed_at   timestamptz NOT NULL DEFAULT now(),
  outcome        text NOT NULL CHECK (outcome IN ('CONFIRMED', 'DENIED', 'NO_ANSWER')),
  spoke_to_ct    bytea NOT NULL,
  notes_ct       bytea,
  invalidated_at timestamptz
);
CREATE INDEX callback_invoice ON callback_verification (invoice_id);

CREATE TABLE callback_check (
  callback_id bigint NOT NULL REFERENCES callback_verification ON DELETE CASCADE,
  check_code  text NOT NULL CHECK (check_code IN (
                'USED_NUMBER_ON_FILE', 'IGNORED_INVOICE_CONTACT_DETAILS', 'CONFIRMED_SORT_CODE',
                'CONFIRMED_ACCOUNT_NUMBER', 'CONFIRMED_ACCOUNT_NAME', 'CONFIRMED_AMOUNT')),
  passed      boolean NOT NULL,
  PRIMARY KEY (callback_id, check_code)
);

CREATE TABLE approval (
  approval_id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id           uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  invoice_id          bigint NOT NULL REFERENCES invoice,
  stage               smallint NOT NULL CHECK (stage IN (1, 2)),
  decision            text NOT NULL CHECK (decision IN ('APPROVE', 'REJECT')),
  approver_id         bigint NOT NULL REFERENCES app_user (user_id),
  signing_key_id      bigint NOT NULL REFERENCES user_signing_key,
  assessment_id       bigint NOT NULL REFERENCES risk_assessment,
  statement           bytea NOT NULL CHECK (octet_length(statement) BETWEEN 16 AND 8192),
  statement_sha256    bytea NOT NULL CHECK (octet_length(statement_sha256) = 32),
  signature           bytea NOT NULL CHECK (octet_length(signature) = 64),
  comment             text CHECK (comment IS NULL OR char_length(comment) <= 2000),
  signed_at           timestamptz NOT NULL DEFAULT now(),
  invalidated_at      timestamptz,
  invalidation_reason text CHECK (invalidation_reason IS NULL OR char_length(invalidation_reason) <= 200)
);
CREATE UNIQUE INDEX approval_one_live_per_stage ON approval (invoice_id, stage) WHERE invalidated_at IS NULL;

CREATE TABLE approval_acknowledgement (
  approval_id bigint NOT NULL REFERENCES approval ON DELETE CASCADE,
  reason_code text NOT NULL REFERENCES reason_code,
  PRIMARY KEY (approval_id, reason_code)
);

CREATE TABLE payment_batch (
  batch_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id      uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  created_by     bigint NOT NULL REFERENCES app_user (user_id),
  created_at     timestamptz NOT NULL DEFAULT now(),
  payment_date   date NOT NULL,
  item_count     integer NOT NULL CHECK (item_count > 0),
  total_pence    bigint NOT NULL CHECK (total_pence > 0),
  file_sha256    bytea NOT NULL CHECK (octet_length(file_sha256) = 32),
  manifest       bytea NOT NULL,
  signature      bytea NOT NULL CHECK (octet_length(signature) = 64),
  signing_key_id text NOT NULL CHECK (signing_key_id ~ '^[A-Za-z0-9]{1,16}$'),
  storage_name   text NOT NULL UNIQUE CHECK (storage_name ~ '^[a-f0-9]{64}$')
);

CREATE TABLE payment_batch_item (
  batch_id     bigint NOT NULL REFERENCES payment_batch,
  invoice_id   bigint NOT NULL UNIQUE REFERENCES invoice,
  mandate_id   bigint NOT NULL REFERENCES bank_mandate,
  amount_pence bigint NOT NULL CHECK (amount_pence > 0),
  PRIMARY KEY (batch_id, invoice_id)
);

-- =====================================================================================================
-- Tamper-evident audit log
-- =====================================================================================================
CREATE TABLE audit_chain_head (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  last_seq  bigint NOT NULL CHECK (last_seq >= 0),
  last_hash bytea NOT NULL CHECK (octet_length(last_hash) = 32)
);
INSERT INTO audit_chain_head (singleton, last_seq, last_hash) VALUES (true, 0, decode(repeat('00', 32), 'hex'));

-- payload = canonical JSON of {seq, occurred_at, actor, action, object_type, object_id, details}
-- hash    = SHA-256( 'PCAUDIT1' || prev_hash || payload )
CREATE TABLE audit_event (
  seq           bigint PRIMARY KEY CHECK (seq >= 1),
  occurred_at   timestamptz NOT NULL,
  actor_user_id bigint REFERENCES app_user (user_id),
  action        text NOT NULL CHECK (action ~ '^[a-z][a-z0-9_.]{2,63}$'),
  object_type   text CHECK (object_type IS NULL OR object_type ~ '^[a-z_]{2,32}$'),
  object_id     text CHECK (object_id IS NULL OR char_length(object_id) <= 64),
  payload       bytea NOT NULL CHECK (octet_length(payload) <= 16384),
  prev_hash     bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  hash          bytea NOT NULL UNIQUE CHECK (octet_length(hash) = 32)
);
CREATE INDEX audit_event_object ON audit_event (object_type, object_id);
CREATE INDEX audit_event_action_time ON audit_event (action, occurred_at);

CREATE TABLE audit_checkpoint (
  checkpoint_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  seq           bigint NOT NULL UNIQUE REFERENCES audit_event (seq),
  head_hash     bytea NOT NULL CHECK (octet_length(head_hash) = 32),
  created_at    timestamptz NOT NULL DEFAULT now(),
  key_id        text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9]{1,16}$'),
  public_key    bytea NOT NULL CHECK (octet_length(public_key) = 32),
  signature     bytea NOT NULL CHECK (octet_length(signature) = 64)
);

-- =====================================================================================================
-- Retention schedule (UK GDPR Art. 5(1)(e) storage limitation)
-- =====================================================================================================
CREATE TABLE retention_rule (
  data_class  text PRIMARY KEY CHECK (data_class ~ '^[a-z_]{3,40}$'),
  retain_days integer NOT NULL CHECK (retain_days > 0),
  action      text NOT NULL CHECK (action IN ('PURGE_FILE', 'NULLIFY_PII', 'DELETE_ROW')),
  legal_basis text NOT NULL
);
INSERT INTO retention_rule (data_class, retain_days, action, legal_basis) VALUES
  ('email_raw',          90,   'PURGE_FILE',  'Raw email only needed for provenance analysis and short-term investigation'),
  ('invoice_document',   2190, 'PURGE_FILE',  'HMRC: VAT records kept 6 years (VAT Notice 700/21)'),
  ('callback_notes',     2190, 'NULLIFY_PII', 'Evidence of payment verification for the same period as the invoice'),
  ('session',            30,   'DELETE_ROW',  'Security monitoring of authentication sessions'),
  ('rejected_mandate',   730,  'NULLIFY_PII', 'Fraud-pattern evidence; account blind index retained, plaintext removed');

-- =====================================================================================================
-- Trigger functions
-- =====================================================================================================

-- DB-7: separation of duties at role-grant time.
CREATE FUNCTION user_role_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM user_role ur JOIN toxic_role_pair t
      ON (t.role_a = ur.role_code AND t.role_b = NEW.role_code) OR (t.role_b = ur.role_code AND t.role_a = NEW.role_code)
    WHERE ur.user_id = NEW.user_id
  ) THEN
    RAISE EXCEPTION 'separation of duties: role % conflicts with an existing role', NEW.role_code
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER user_role_guard BEFORE INSERT OR UPDATE ON user_role FOR EACH ROW EXECUTE FUNCTION user_role_guard();

-- DB-9: historical imports only by the owner role (the web application never connects as owner).
CREATE FUNCTION historical_import_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.source = 'HISTORICAL_IMPORT' AND current_user <> 'paycheck_owner' THEN
    RAISE EXCEPTION 'historical imports may only be written by the owner role' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER invoice_historical_guard BEFORE INSERT OR UPDATE OF source ON invoice
  FOR EACH ROW EXECUTE FUNCTION historical_import_guard();
CREATE TRIGGER mandate_historical_guard BEFORE INSERT OR UPDATE OF source ON bank_mandate
  FOR EACH ROW EXECUTE FUNCTION historical_import_guard();

-- Helper: does a live, fully-checked CONFIRMED callback exist for (invoice, mandate)?
CREATE FUNCTION confirmed_callback_by(p_invoice bigint, p_mandate bigint) RETURNS bigint
LANGUAGE sql STABLE AS $$
  SELECT cv.performed_by
  FROM callback_verification cv
  JOIN invoice i ON i.invoice_id = cv.invoice_id
  JOIN supplier_contact sc ON sc.contact_id = cv.contact_id
  WHERE cv.invoice_id = p_invoice
    AND cv.mandate_id = p_mandate
    AND cv.outcome = 'CONFIRMED'
    AND cv.invalidated_at IS NULL
    AND cv.amount_pence = i.amount_pence
    AND sc.supplier_id = i.supplier_id
    AND sc.is_callback_number
    AND sc.retired_at IS NULL
    AND (SELECT count(*) FROM callback_check cc WHERE cc.callback_id = cv.callback_id AND cc.passed) = 6
  ORDER BY cv.performed_at DESC
  LIMIT 1
$$;

CREATE FUNCTION user_has_role(p_user bigint, p_role text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM user_role ur JOIN app_user u ON u.user_id = ur.user_id
    WHERE ur.user_id = p_user AND ur.role_code = p_role AND u.is_active
  )
$$;

-- DB-1..DB-4: invoice state machine and payment-term freezing.
CREATE FUNCTION invoice_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  s1 approval%ROWTYPE;
  s2 approval%ROWTYPE;
  verifier bigint;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.source = 'UPLOAD' AND (NEW.state <> 'RECEIVED' OR NEW.state_version <> 0) THEN
      RAISE EXCEPTION 'uploaded invoices must start in RECEIVED' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.source = 'HISTORICAL_IMPORT' AND NEW.state <> 'BATCHED' THEN
      RAISE EXCEPTION 'historical invoices are recorded as already paid' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.invoice_id <> OLD.invoice_id OR NEW.public_id <> OLD.public_id OR NEW.source <> OLD.source
     OR NEW.file_id IS DISTINCT FROM OLD.file_id OR NEW.uploaded_by IS DISTINCT FROM OLD.uploaded_by
     OR NEW.submitted_at <> OLD.submitted_at OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'immutable invoice columns cannot change' USING ERRCODE = 'check_violation';
  END IF;

  IF OLD.state IN ('BATCHED', 'REJECTED') THEN
    RAISE EXCEPTION 'invoice % is in terminal state %', OLD.public_id, OLD.state USING ERRCODE = 'check_violation';
  END IF;

  -- DB-4: payment terms
  IF NEW.supplier_id IS DISTINCT FROM OLD.supplier_id OR NEW.amount_pence IS DISTINCT FROM OLD.amount_pence
     OR NEW.payee_mandate_id IS DISTINCT FROM OLD.payee_mandate_id OR NEW.currency <> OLD.currency THEN
    IF OLD.state = 'AUTHORISED' THEN
      RAISE EXCEPTION 'payment terms are frozen once authorised' USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM approval a WHERE a.invoice_id = NEW.invoice_id AND a.invalidated_at IS NULL) THEN
      RAISE EXCEPTION 'live approvals must be invalidated before payment terms change' USING ERRCODE = 'check_violation';
    END IF;
  END IF;

  -- DB-1: transitions
  IF NEW.state_version <> OLD.state_version OR NEW.state <> OLD.state THEN
    IF NEW.state_version <> OLD.state_version + 1 THEN
      RAISE EXCEPTION 'state_version must increase by exactly one' USING ERRCODE = 'serialization_failure';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM invoice_state_transition t WHERE t.from_state = OLD.state AND t.to_state = NEW.state) THEN
      RAISE EXCEPTION 'illegal invoice transition % -> %', OLD.state, NEW.state USING ERRCODE = 'check_violation';
    END IF;
  ELSIF NEW.hold_required IS DISTINCT FROM OLD.hold_required THEN
    RAISE EXCEPTION 'hold status can only change together with a state transition' USING ERRCODE = 'check_violation';
  END IF;

  -- DB-3: callback before verification / maker sign-off on held invoices
  IF NEW.state = 'VERIFIED' AND OLD.state <> 'VERIFIED' THEN
    IF NEW.payee_mandate_id IS NULL OR confirmed_callback_by(NEW.invoice_id, NEW.payee_mandate_id) IS NULL THEN
      RAISE EXCEPTION 'VERIFIED requires a confirmed out-of-band callback' USING ERRCODE = 'check_violation';
    END IF;
  END IF;

  IF NEW.state = 'STAGE1_APPROVED' AND OLD.state <> 'STAGE1_APPROVED' THEN
    SELECT * INTO s1 FROM approval a
      WHERE a.invoice_id = NEW.invoice_id AND a.stage = 1 AND a.invalidated_at IS NULL AND a.decision = 'APPROVE';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'STAGE1_APPROVED requires a live stage-1 approval' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.hold_required AND (NEW.payee_mandate_id IS NULL
                              OR confirmed_callback_by(NEW.invoice_id, NEW.payee_mandate_id) IS NULL) THEN
      RAISE EXCEPTION 'held invoice requires a confirmed callback before sign-off' USING ERRCODE = 'check_violation';
    END IF;
  END IF;

  -- DB-2: dual control
  IF NEW.state = 'AUTHORISED' AND OLD.state <> 'AUTHORISED' THEN
    IF NEW.payee_mandate_id IS NULL OR NEW.amount_pence IS NULL OR NEW.supplier_id IS NULL THEN
      RAISE EXCEPTION 'cannot authorise an invoice without supplier, amount and payee' USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO s1 FROM approval a
      WHERE a.invoice_id = NEW.invoice_id AND a.stage = 1 AND a.invalidated_at IS NULL AND a.decision = 'APPROVE';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'AUTHORISED requires a live stage-1 approval' USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO s2 FROM approval a
      WHERE a.invoice_id = NEW.invoice_id AND a.stage = 2 AND a.invalidated_at IS NULL AND a.decision = 'APPROVE';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'AUTHORISED requires a live stage-2 approval' USING ERRCODE = 'check_violation';
    END IF;
    IF s1.approver_id = s2.approver_id THEN
      RAISE EXCEPTION 'separation of duties: maker and checker must differ' USING ERRCODE = 'check_violation';
    END IF;
    IF s2.approver_id = NEW.uploaded_by THEN
      RAISE EXCEPTION 'separation of duties: the checker cannot be the uploader' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT user_has_role(s2.approver_id, 'FINANCE_APPROVER') THEN
      RAISE EXCEPTION 'checker lacks FINANCE_APPROVER' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.hold_required THEN
      verifier := confirmed_callback_by(NEW.invoice_id, NEW.payee_mandate_id);
      IF verifier IS NULL THEN
        RAISE EXCEPTION 'held invoice requires a confirmed callback' USING ERRCODE = 'check_violation';
      END IF;
      IF verifier = s2.approver_id THEN
        RAISE EXCEPTION 'separation of duties: the checker cannot also be the callback verifier' USING ERRCODE = 'check_violation';
      END IF;
    END IF;
  END IF;

  IF NEW.state = 'BATCHED' AND OLD.state <> 'BATCHED' THEN
    IF NOT EXISTS (SELECT 1 FROM payment_batch_item b WHERE b.invoice_id = NEW.invoice_id
                     AND b.mandate_id = NEW.payee_mandate_id AND b.amount_pence = NEW.amount_pence) THEN
      RAISE EXCEPTION 'BATCHED requires a matching payment batch item' USING ERRCODE = 'check_violation';
    END IF;
  END IF;

  RETURN NEW;
END
$$;
CREATE TRIGGER invoice_guard BEFORE INSERT OR UPDATE ON invoice FOR EACH ROW EXECUTE FUNCTION invoice_guard();

-- Approval insertion guard (stage ordering, roles, key ownership, immutability).
CREATE FUNCTION approval_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  inv invoice%ROWTYPE;
  s1 approval%ROWTYPE;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.statement <> OLD.statement OR NEW.signature <> OLD.signature OR NEW.approver_id <> OLD.approver_id
       OR NEW.invoice_id <> OLD.invoice_id OR NEW.stage <> OLD.stage OR NEW.decision <> OLD.decision
       OR NEW.signing_key_id <> OLD.signing_key_id OR NEW.signed_at <> OLD.signed_at
       OR NEW.statement_sha256 <> OLD.statement_sha256 OR NEW.assessment_id <> OLD.assessment_id THEN
      RAISE EXCEPTION 'approvals are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.invalidated_at IS NOT NULL AND NEW.invalidated_at IS DISTINCT FROM OLD.invalidated_at THEN
      RAISE EXCEPTION 'an invalidated approval cannot be revived' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;

  SELECT * INTO inv FROM invoice WHERE invoice_id = NEW.invoice_id FOR UPDATE;
  IF NOT EXISTS (SELECT 1 FROM user_signing_key k WHERE k.signing_key_id = NEW.signing_key_id
                   AND k.user_id = NEW.approver_id AND k.revoked_at IS NULL) THEN
    RAISE EXCEPTION 'signing key does not belong to the approver or is revoked' USING ERRCODE = 'check_violation';
  END IF;
  IF sha256(NEW.statement) <> NEW.statement_sha256 THEN
    RAISE EXCEPTION 'statement hash mismatch' USING ERRCODE = 'check_violation';
  END IF;
  IF inv.current_assessment_id IS DISTINCT FROM NEW.assessment_id THEN
    RAISE EXCEPTION 'approval must reference the current risk assessment' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.stage = 1 THEN
    IF inv.state NOT IN ('READY', 'VERIFIED', 'HELD') THEN
      RAISE EXCEPTION 'stage-1 decision not allowed in state %', inv.state USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.decision = 'APPROVE' AND inv.state = 'HELD' THEN
      RAISE EXCEPTION 'a held invoice must be verified before stage-1 approval' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT (user_has_role(NEW.approver_id, 'FINANCE_CLERK') OR user_has_role(NEW.approver_id, 'FINANCE_APPROVER')) THEN
      RAISE EXCEPTION 'stage-1 approver lacks a finance role' USING ERRCODE = 'check_violation';
    END IF;
  ELSE
    IF inv.state <> 'STAGE1_APPROVED' THEN
      RAISE EXCEPTION 'stage-2 decision not allowed in state %', inv.state USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO s1 FROM approval a
      WHERE a.invoice_id = NEW.invoice_id AND a.stage = 1 AND a.invalidated_at IS NULL AND a.decision = 'APPROVE';
    IF NOT FOUND OR s1.approver_id = NEW.approver_id THEN
      RAISE EXCEPTION 'separation of duties: stage 2 needs a different approver from stage 1' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.approver_id = inv.uploaded_by THEN
      RAISE EXCEPTION 'separation of duties: the uploader cannot give stage-2 approval' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT user_has_role(NEW.approver_id, 'FINANCE_APPROVER') THEN
      RAISE EXCEPTION 'stage-2 approver lacks FINANCE_APPROVER' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER approval_guard BEFORE INSERT OR UPDATE ON approval FOR EACH ROW EXECUTE FUNCTION approval_guard();

-- Callback insertion guard: the number dialled must be a verified callback number of the same supplier, and the
-- mandate verified must be the invoice's payee mandate.
CREATE FUNCTION callback_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  inv invoice%ROWTYPE;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.invoice_id <> OLD.invoice_id OR NEW.mandate_id <> OLD.mandate_id OR NEW.contact_id <> OLD.contact_id
       OR NEW.performed_by <> OLD.performed_by OR NEW.outcome <> OLD.outcome OR NEW.performed_at <> OLD.performed_at
       OR NEW.amount_pence <> OLD.amount_pence THEN
      RAISE EXCEPTION 'callback records are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.invalidated_at IS NOT NULL AND NEW.invalidated_at IS DISTINCT FROM OLD.invalidated_at THEN
      RAISE EXCEPTION 'an invalidated callback cannot be revived' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  SELECT * INTO inv FROM invoice WHERE invoice_id = NEW.invoice_id;
  IF inv.state <> 'HELD' THEN
    RAISE EXCEPTION 'callbacks are recorded only for held invoices' USING ERRCODE = 'check_violation';
  END IF;
  IF inv.payee_mandate_id IS DISTINCT FROM NEW.mandate_id THEN
    RAISE EXCEPTION 'callback must verify the invoice payee mandate' USING ERRCODE = 'check_violation';
  END IF;
  IF inv.amount_pence IS DISTINCT FROM NEW.amount_pence THEN
    RAISE EXCEPTION 'callback must confirm the invoice amount' USING ERRCODE = 'check_violation';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM supplier_contact sc WHERE sc.contact_id = NEW.contact_id
                   AND sc.supplier_id = inv.supplier_id AND sc.is_callback_number AND sc.retired_at IS NULL) THEN
    RAISE EXCEPTION 'callback must use a verified callback number on file for this supplier' USING ERRCODE = 'check_violation';
  END IF;
  IF NOT (user_has_role(NEW.performed_by, 'FINANCE_CLERK') OR user_has_role(NEW.performed_by, 'FINANCE_APPROVER')) THEN
    RAISE EXCEPTION 'callback performer lacks a finance role' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER callback_guard BEFORE INSERT OR UPDATE ON callback_verification FOR EACH ROW EXECUTE FUNCTION callback_guard();

-- DB-8: mandate activation only through dual control (or owner-run historical import).
CREATE FUNCTION mandate_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.sort_code_ct IS DISTINCT FROM OLD.sort_code_ct OR NEW.account_number_ct IS DISTINCT FROM OLD.account_number_ct
       OR NEW.iban_ct IS DISTINCT FROM OLD.iban_ct OR NEW.account_bidx <> OLD.account_bidx
       OR NEW.supplier_id <> OLD.supplier_id OR NEW.version <> OLD.version THEN
      IF NOT (current_user = 'paycheck_owner' AND OLD.status IN ('SUPERSEDED', 'REJECTED')) THEN
        RAISE EXCEPTION 'mandate bank details are immutable' USING ERRCODE = 'check_violation';
      END IF;
    END IF;
    IF OLD.status IN ('SUPERSEDED', 'REJECTED') AND NEW.status <> OLD.status THEN
      RAISE EXCEPTION 'a superseded or rejected mandate cannot be reactivated' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  IF NEW.status = 'ACTIVE' AND (TG_OP = 'INSERT' OR OLD.status <> 'ACTIVE') THEN
    IF NEW.source = 'HISTORICAL_IMPORT' THEN
      RETURN NEW;  -- historical_import_guard already restricted this to the owner role
    END IF;
    IF NEW.activated_by IS NULL OR NOT user_has_role(NEW.activated_by, 'FINANCE_APPROVER') THEN
      RAISE EXCEPTION 'mandate activation requires a FINANCE_APPROVER' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.source = 'INVOICE' THEN
      IF NOT EXISTS (
        SELECT 1 FROM invoice i
        JOIN approval a2 ON a2.invoice_id = i.invoice_id AND a2.stage = 2 AND a2.decision = 'APPROVE' AND a2.invalidated_at IS NULL
        WHERE i.payee_mandate_id = NEW.mandate_id AND i.state = 'AUTHORISED' AND a2.approver_id = NEW.activated_by
          AND confirmed_callback_by(i.invoice_id, NEW.mandate_id) IS NOT NULL
      ) THEN
        RAISE EXCEPTION 'an invoice-sourced mandate activates only with its authorised, callback-verified invoice'
          USING ERRCODE = 'check_violation';
      END IF;
    ELSIF NEW.proposed_by IS NULL OR NEW.proposed_by = NEW.activated_by THEN
      RAISE EXCEPTION 'separation of duties: a mandate must be proposed and activated by different users'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER mandate_guard BEFORE INSERT OR UPDATE ON bank_mandate FOR EACH ROW EXECUTE FUNCTION mandate_guard();

-- DB-5: payment batch items must match authorised terms.
CREATE FUNCTION batch_item_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  inv invoice%ROWTYPE;
BEGIN
  SELECT * INTO inv FROM invoice WHERE invoice_id = NEW.invoice_id FOR UPDATE;
  IF inv.state <> 'AUTHORISED' THEN
    RAISE EXCEPTION 'only AUTHORISED invoices can be batched' USING ERRCODE = 'check_violation';
  END IF;
  IF inv.payee_mandate_id <> NEW.mandate_id OR inv.amount_pence <> NEW.amount_pence THEN
    RAISE EXCEPTION 'batch item does not match the authorised payment terms' USING ERRCODE = 'check_violation';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM bank_mandate m WHERE m.mandate_id = NEW.mandate_id AND m.status = 'ACTIVE'
                   AND m.supplier_id = inv.supplier_id) THEN
    RAISE EXCEPTION 'payee mandate is not the active mandate of the supplier' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER batch_item_guard BEFORE INSERT ON payment_batch_item FOR EACH ROW EXECUTE FUNCTION batch_item_guard();

-- DB-6: audit chain. SECURITY DEFINER so the application can append without being able to edit the head.
CREATE FUNCTION audit_append_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = paycheck, pg_temp AS $$
DECLARE
  head audit_chain_head%ROWTYPE;
  body jsonb;
BEGIN
  SELECT * INTO head FROM audit_chain_head WHERE singleton FOR UPDATE;
  IF NEW.seq <> head.last_seq + 1 THEN
    RAISE EXCEPTION 'audit chain: expected seq %, got %', head.last_seq + 1, NEW.seq USING ERRCODE = 'serialization_failure';
  END IF;
  IF NEW.prev_hash <> head.last_hash THEN
    RAISE EXCEPTION 'audit chain: prev_hash does not match chain head' USING ERRCODE = 'serialization_failure';
  END IF;
  IF NEW.hash <> sha256(convert_to('PCAUDIT1', 'UTF8') || NEW.prev_hash || NEW.payload) THEN
    RAISE EXCEPTION 'audit chain: hash does not match payload' USING ERRCODE = 'check_violation';
  END IF;
  body := convert_from(NEW.payload, 'UTF8')::jsonb;
  IF (body ->> 'seq')::bigint IS DISTINCT FROM NEW.seq
     OR body ->> 'action' IS DISTINCT FROM NEW.action
     OR body ->> 'object_type' IS DISTINCT FROM NEW.object_type
     OR body ->> 'object_id' IS DISTINCT FROM NEW.object_id
     OR (body ->> 'actor_user_id')::bigint IS DISTINCT FROM NEW.actor_user_id
     OR (body ->> 'occurred_at')::timestamptz IS DISTINCT FROM NEW.occurred_at THEN
    RAISE EXCEPTION 'audit chain: indexed columns disagree with the hashed payload' USING ERRCODE = 'check_violation';
  END IF;
  UPDATE audit_chain_head SET last_seq = NEW.seq, last_hash = NEW.hash WHERE singleton;
  RETURN NEW;
END
$$;
CREATE TRIGGER audit_append_guard BEFORE INSERT ON audit_event FOR EACH ROW EXECUTE FUNCTION audit_append_guard();

CREATE FUNCTION forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only (% rejected)', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER audit_event_no_update BEFORE UPDATE OR DELETE ON audit_event FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER audit_event_no_truncate BEFORE TRUNCATE ON audit_event FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER audit_checkpoint_no_update BEFORE UPDATE OR DELETE ON audit_checkpoint FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER audit_checkpoint_no_truncate BEFORE TRUNCATE ON audit_checkpoint FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER audit_head_no_delete BEFORE DELETE OR TRUNCATE ON audit_chain_head FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();

CREATE FUNCTION checkpoint_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM audit_event e WHERE e.seq = NEW.seq AND e.hash = NEW.head_hash) THEN
    RAISE EXCEPTION 'checkpoint does not match the audit event at seq %', NEW.seq USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER checkpoint_guard BEFORE INSERT ON audit_checkpoint FOR EACH ROW EXECUTE FUNCTION checkpoint_guard();

-- =====================================================================================================
-- Feature-store views (CITY2161): per-supplier behavioural baselines over paid / live invoices
-- =====================================================================================================
CREATE VIEW supplier_amount_baseline AS
SELECT i.supplier_id,
       count(*)                                                     AS invoice_count,
       percentile_cont(0.5) WITHIN GROUP (ORDER BY i.amount_pence)  AS median_amount_pence,
       avg(i.amount_pence)::double precision                        AS mean_amount_pence,
       stddev_samp(i.amount_pence)::double precision                AS stddev_amount_pence,
       min(i.submitted_at)                                          AS first_seen,
       max(i.submitted_at)                                          AS last_seen
FROM invoice i
WHERE i.supplier_id IS NOT NULL AND i.amount_pence IS NOT NULL AND i.state <> 'REJECTED'
GROUP BY i.supplier_id;

CREATE VIEW supplier_mandate_history AS
SELECT m.supplier_id,
       count(*) FILTER (WHERE m.status IN ('ACTIVE', 'SUPERSEDED'))                  AS mandates_used,
       max(m.activated_at)                                                           AS last_activation,
       count(*) FILTER (WHERE m.activated_at > now() - interval '180 days')          AS activations_180d,
       count(*) FILTER (WHERE m.status = 'REJECTED')                                 AS rejected_proposals
FROM bank_mandate m
GROUP BY m.supplier_id;

CREATE VIEW assessment_feature_wide AS
SELECT ra.assessment_id, ra.invoice_id, ra.assessed_at, ra.score, ra.model_id,
       jsonb_object_agg(af.feature_name, af.value) AS features
FROM risk_assessment ra
JOIN assessment_feature af ON af.assessment_id = ra.assessment_id
GROUP BY ra.assessment_id;

-- =====================================================================================================
-- Privileges (least privilege; the application role has no DDL and no evidence-tampering rights)
-- =====================================================================================================
REVOKE ALL ON SCHEMA paycheck FROM PUBLIC;
GRANT USAGE ON SCHEMA paycheck TO paycheck_app, paycheck_auditor;

GRANT SELECT ON ALL TABLES IN SCHEMA paycheck TO paycheck_auditor;
REVOKE SELECT ON user_session, mfa_totp, user_signing_key FROM paycheck_auditor;

GRANT SELECT ON role, toxic_role_pair, invoice_state, invoice_state_transition, reason_code, field_name,
               retention_rule, schema_migration TO paycheck_app;
GRANT SELECT, INSERT ON app_user TO paycheck_app;
GRANT UPDATE (display_name, password_hash, password_changed_at, is_active, failed_login_count, locked_until)
  ON app_user TO paycheck_app;
GRANT SELECT, INSERT, DELETE ON user_role TO paycheck_app;
GRANT SELECT, INSERT, DELETE ON mfa_totp TO paycheck_app;
GRANT UPDATE (secret_ct, confirmed_at, last_used_step) ON mfa_totp TO paycheck_app;
GRANT SELECT, INSERT ON user_signing_key TO paycheck_app;
GRANT UPDATE (revoked_at, wrapped_private_key, kdf_salt, kdf_params, wrap_key_id) ON user_signing_key TO paycheck_app;
GRANT SELECT, INSERT, DELETE ON user_session TO paycheck_app;
GRANT UPDATE (stage, csrf_token_hash, last_seen_at, idle_expires_at, revoked_at, revoke_reason, token_hash)
  ON user_session TO paycheck_app;

GRANT SELECT, INSERT ON supplier, supplier_domain, supplier_contact, bank_mandate TO paycheck_app;
GRANT UPDATE (legal_name, trading_name, companies_house_number, vat_number, is_sole_trader, status) ON supplier TO paycheck_app;
GRANT UPDATE (retired_at) ON supplier_contact TO paycheck_app;
GRANT UPDATE (status, activated_at, activated_by, superseded_at) ON bank_mandate TO paycheck_app;
GRANT DELETE ON supplier_domain TO paycheck_app;

GRANT SELECT, INSERT ON stored_file, document_analysis, email_message, email_authentication TO paycheck_app;
GRANT UPDATE (storage_name, purged_at) ON stored_file TO paycheck_app;
GRANT UPDATE (subject, from_address) ON email_message TO paycheck_app;

GRANT SELECT, INSERT ON invoice TO paycheck_app;
GRANT UPDATE (supplier_id, message_id, invoice_number, invoice_date, due_date, currency, amount_pence,
              payee_mandate_id, bank_details_changed, document_producer, state, state_version, hold_required,
              risk_score, risk_band, current_assessment_id) ON invoice TO paycheck_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON extracted_field TO paycheck_app;
GRANT SELECT, INSERT ON field_correction TO paycheck_app;

GRANT SELECT, INSERT ON risk_assessment, assessment_feature, assessment_reason, assessment_rule_hit TO paycheck_app;
GRANT UPDATE (superseded_at) ON risk_assessment TO paycheck_app;

GRANT SELECT, INSERT ON callback_verification, callback_check TO paycheck_app;
GRANT UPDATE (invalidated_at, spoke_to_ct, notes_ct) ON callback_verification TO paycheck_app;
GRANT SELECT, INSERT ON approval, approval_acknowledgement TO paycheck_app;
GRANT UPDATE (invalidated_at, invalidation_reason) ON approval TO paycheck_app;
GRANT SELECT, INSERT ON payment_batch, payment_batch_item TO paycheck_app;

GRANT SELECT ON audit_chain_head TO paycheck_app;
GRANT SELECT, INSERT ON audit_event, audit_checkpoint TO paycheck_app;

GRANT SELECT ON supplier_amount_baseline, supplier_mandate_history, assessment_feature_wide TO paycheck_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA paycheck TO paycheck_app;
