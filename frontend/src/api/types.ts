/**
 * Wire types - an exact mirror of `paycheck/api/schemas.py`.
 *
 * Conventions (from the schema module): identifiers are UUID `public_id` strings, money is integer pence,
 * timestamps are ISO 8601 with offset, and bank details are masked unless returned by `/reveal`.
 * Field lists are verified against the Python source by `tests/contract/schemas-drift.test.ts` using the
 * exhaustive key manifest in `schemaManifest.ts`.
 */
import type {
  ApprovalDecision,
  AuthResult,
  CallbackOutcome,
  DmarcPolicy,
  FieldName,
  InvoiceState,
  ReasonCode,
  RiskBand,
  Role,
  Severity,
} from './contracts';

export type UUID = string;
/** ISO 8601 date-time with timezone, e.g. `2026-11-25T09:31:00+00:00`. */
export type ISODateTime = string;
/** ISO 8601 calendar date, e.g. `2026-11-25`. */
export type ISODate = string;

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface ErrorBody {
  code: string;
  message: string;
  request_id: string;
}

export interface ErrorResponse {
  error: ErrorBody;
}

// ------------------------------------------------------------------------------------------------
// Authentication / session
// ------------------------------------------------------------------------------------------------

export interface UserRef {
  id: UUID;
  display_name: string;
}

export interface UserInfo {
  id: UUID;
  username: string;
  display_name: string;
  roles: Role[];
}

/**
 * `password_change_required`: an administrator-set (initial or reset) password must be changed before MFA.
 * In that stage only `GET /auth/session`, `POST /auth/logout` and `POST /auth/password` are allowed.
 */
export type SessionStage = 'anonymous' | 'password_change_required' | 'password_verified' | 'mfa_enrolment' | 'mfa_verified';

export interface SessionInfo {
  stage: SessionStage;
  user: UserInfo | null;
  /** Send back as `X-CSRF-Token` on every unsafe request. Held in memory only, never persisted. */
  csrf_token: string | null;
  idle_expires_at: ISODateTime | null;
  absolute_expires_at: ISODateTime | null;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface MfaEnrolment {
  otpauth_uri: string;
  /** For manual entry; shown once. */
  secret_base32: string;
  /** Self-contained SVG markup generated server-side. Rendered only as an <img> data: URL, never as DOM. */
  qr_svg: string;
}

export interface MfaCodeRequest {
  code: string;
}

export interface PasswordChangeRequest {
  current_password: string;
  new_password: string;
}

// ------------------------------------------------------------------------------------------------
// Invoices
// ------------------------------------------------------------------------------------------------

export interface BankDetailsView {
  /** `**-**-56` masked, `12-34-56` revealed. */
  sort_code: string | null;
  /** `****5678` masked. */
  account_number: string | null;
  /** `GB** **** **** **** **56 78` masked, grouped when revealed. */
  iban: string | null;
  account_name: string | null;
  masked: boolean;
}

export type DiffOp = 'equal' | 'replace' | 'insert' | 'delete';

export interface DiffSegment {
  op: DiffOp;
  ledger: string;
  incoming: string;
}

export type MandateField = 'sort_code' | 'account_number' | 'iban' | 'account_name';

export interface MandateFieldDiff {
  field: MandateField;
  ledger: string | null;
  incoming: string | null;
  equal: boolean;
  /** Character-level diff of the displayed (masked or revealed) values. */
  segments: DiffSegment[];
}

export interface MandateDiffView {
  changed: boolean;
  ledger: BankDetailsView | null;
  incoming: BankDetailsView | null;
  fields: MandateFieldDiff[];
  ledger_mandate_since: ISODateTime | null;
}

export interface LookalikeView {
  domain: string;
  resembles: string;
  score: number;
  techniques: string[];
}

/**
 * How far the boundary MTA's Received/Authentication-Results headers can be trusted (threat T43):
 * `sealed` - covered by a valid ARC set from a trusted sealer; `uploaded` - the .eml was uploaded by a
 * user, so an insider could have edited them; `absent` - no boundary header (SPF cannot be evaluated).
 */
export type BoundaryTrust = 'sealed' | 'uploaded' | 'absent';

export interface EmailAuthView {
  present: boolean;
  from_address: string | null;
  from_display_name: string | null;
  from_domain: string | null;
  reply_to_domain: string | null;
  return_path_domain: string | null;
  spf: AuthResult | null;
  dkim: AuthResult | null;
  dkim_domain: string | null;
  dmarc: AuthResult | null;
  dmarc_policy: DmarcPolicy | null;
  lookalike: LookalikeView | null;
  domain_age_days: number | null;
  findings: ReasonCode[];
  boundary_trust: BoundaryTrust | null;
}

export interface DocumentView {
  sha256: string;
  media_type: string;
  size_bytes: number;
  page_count: number;
  ocr_used: boolean;
  producer: string | null;
  incremental_updates: number;
  active_content: boolean;
  risk_flags: string[];
}

export type FieldSource = 'text-layer' | 'ocr' | 'operator';
/**
 * Text layer vs rendered page cross-check for money-moving fields (paycheck.document.visual):
 * `override` - the page showed a different valid value, which replaced the text layer;
 * `hidden-candidate` - a competing text-layer value was not visible (overlay tampering);
 * `unconfirmed` - nothing parseable was visible there (eyes-on check needed).
 */
export type VisualCheck = 'verified' | 'override' | 'hidden-candidate' | 'unconfirmed' | 'skipped' | 'not-applicable';
export type FieldValidation = 'valid' | 'invalid' | 'unchecked';

export interface ExtractedFieldView {
  name: FieldName;
  /** Masked for bank/personal fields unless revealed. */
  value: string | null;
  confidence: number;
  source: FieldSource;
  validation: FieldValidation;
  low_confidence: boolean;
  /** Zero-based page index (the same index used by `/api/invoices/{id}/pages/{n}`). */
  page: number | null;
  /** Normalised `[x0, y0, x1, y1]` in 0..1, TOP-LEFT origin (the pixel frame of the page preview). */
  bbox: number[] | null;
  visual_check: VisualCheck;
}

export type ReasonSource = 'rule' | 'model' | 'anomaly';

export interface ReasonView {
  code: ReasonCode;
  title: string;
  severity: Severity;
  source: ReasonSource;
  contribution: number;
  detail: string;
}

export interface FeatureContributionView {
  feature: string;
  value: number;
  contribution: number;
}

export type Scorer = 'native' | 'python' | 'rules-only';

export interface RiskView {
  score: number;
  band: RiskBand;
  ml_probability: number | null;
  anomaly_score: number | null;
  anomaly_flag: boolean;
  rule_floor: number;
  /** round-half-even(100 × ml_probability); null in rules-only mode. */
  ml_score: number | null;
  /** The model threshold that decided the ML hold. */
  hold_threshold_applied: number | null;
  hold_required: boolean;
  reasons: ReasonView[];
  /** Top contributors, sorted by |contribution|. */
  contributions: FeatureContributionView[];
  model_id: string | null;
  scorer: Scorer;
  assessed_at: ISODateTime;
}

/**
 * Where a call-back number was found (API.md "Call-back and call-back number models"). It must be independent
 * of the invoice or e-mail being verified - never a number printed there.
 */
export const CONTACT_SOURCES = ['SIGNED_CONTRACT', 'OFFICIAL_WEBSITE', 'PUBLIC_DIRECTORY', 'PRIOR_VERIFIED_CORRESPONDENCE', 'OTHER'] as const;
export type ContactSource = (typeof CONTACT_SOURCES)[number];
/** A number from the historical ledger import shows this source (and `proposed_by: null`). */
export type ContactViewSource = ContactSource | 'HISTORICAL_IMPORT';

export const CONTACT_STATUSES = ['PENDING_VERIFICATION', 'VERIFIED', 'RETIRED'] as const;
export type ContactStatus = (typeof CONTACT_STATUSES)[number];

/**
 * A supplier's call-back number. Only a `VERIFIED` number whose verification attestations verify
 * (`signature_valid`) may be dialled; a retired number never again. Since review round 3 (R3-1) a number
 * becomes `VERIFIED` only when `verifications_required` distinct finance approvers - none of them its
 * proposer - have each signed a verification; until then it stays `PENDING_VERIFICATION`.
 */
export interface CallbackContactView {
  id: UUID;
  label: string;
  phone_masked: string;
  status: ContactStatus;
  source: ContactViewSource;
  /** `null` for a historical import. */
  proposed_by: UserRef | null;
  proposed_at: ISODateTime;
  /** The verifier whose signature completed the verification; `null` until then and for an import. */
  verified_by: UserRef | null;
  /** When it became `VERIFIED`; `null` until then. */
  verified_at: ISODateTime | null;
  /** The verification attestations - all of them - re-verified server-side (`false` while pending). */
  signature_valid: boolean;
  /**
   * Every approver who has signed a verification of this number, oldest first (empty for an import). None of
   * them may verify it again or confirm a call-back made through it.
   */
  verifiers: UserRef[];
  /** How many distinct approver verifications the number needs (2 by default; 0 for a historical import). */
  verifications_required: number;
}

export interface CallbackView {
  id: UUID;
  outcome: CallbackOutcome;
  performed_by: UserRef;
  performed_at: ISODateTime;
  contact: CallbackContactView;
  checks: Record<string, boolean>;
  invalidated: boolean;
  /**
   * The performer's signed call-back statement, re-verified server-side on every read. A call-back with
   * `signature_valid: false` is never counted.
   */
  signature_valid: boolean;
  key_fingerprint: string;
}

export type ApprovalStage = 1 | 2;

export interface ApprovalView {
  id: UUID;
  stage: ApprovalStage;
  decision: ApprovalDecision;
  approver: UserRef;
  signed_at: ISODateTime;
  /** Re-verified server-side on every read. */
  signature_valid: boolean;
  key_fingerprint: string;
  acknowledged: ReasonCode[];
  invalidated: boolean;
}

export interface SupplierRef {
  id: UUID;
  legal_name: string;
}

export const ALLOWED_ACTIONS = [
  'reveal',
  'correct_fields',
  'record_callback',
  'approve_stage1',
  'approve_stage2',
  'reject',
  'reanalyse',
] as const;
export type AllowedAction = (typeof ALLOWED_ACTIONS)[number];

export interface InvoiceSummary {
  id: UUID;
  supplier: SupplierRef | null;
  invoice_number: string | null;
  invoice_date: ISODate | null;
  amount_pence: number | null;
  currency: string;
  state: InvoiceState;
  risk_score: number | null;
  risk_band: RiskBand | null;
  hold_required: boolean;
  bank_details_changed: boolean;
  uploaded_by: UserRef | null;
  submitted_at: ISODateTime;
  top_reasons: ReasonCode[];
}

export interface InvoiceDetail extends InvoiceSummary {
  document: DocumentView | null;
  fields: ExtractedFieldView[];
  email: EmailAuthView;
  risk: RiskView | null;
  mandate_diff: MandateDiffView;
  /**
   * The supplier's call-back numbers ON FILE. Only those that are VERIFIED with a valid verification
   * signature may be called (the console filters, whatever the server includes).
   */
  callback_contacts: CallbackContactView[];
  callbacks: CallbackView[];
  approvals: ApprovalView[];
  /** Computed server-side for the caller; the server still enforces every action. */
  allowed_actions: AllowedAction[];
  /**
   * Independent CONFIRMED call-backs needed before sign-off: 2 for any payee change or the first payment to a
   * mandate, by two different people, neither of them the uploader; the stage-2 checker may not be either
   * confirmer. 0 when no call-back is required.
   */
  callbacks_required: number;
  /** How many of those independent call-backs are recorded - only call-backs whose signature verifies count. */
  callbacks_confirmed: number;
  /** The stage-2 approver must tick each of these. */
  required_acknowledgements: ReasonCode[];
  /** Optimistic-concurrency token: send back on state-changing requests. */
  state_version: number;
}

export const REVEAL_PURPOSES = ['payment_verification', 'callback', 'audit_investigation', 'data_subject_request'] as const;
export type RevealPurpose = (typeof REVEAL_PURPOSES)[number];

export interface RevealRequest {
  purpose: RevealPurpose;
}

/** An on-file callback number, unmasked: only in a RevealResponse for purpose "callback" (audited). */
export interface RevealedContactView {
  id: string;
  label: string;
  /** E.164 number from the verified supplier record. */
  phone: string;
}

export interface RevealResponse {
  incoming: BankDetailsView | null;
  ledger: BankDetailsView | null;
  mandate_diff: MandateDiffView;
  fields: ExtractedFieldView[];
  /** The UI re-masks after this many seconds. */
  expires_in_seconds: number;
  /** Verified numbers to dial; empty unless the purpose was "callback". */
  callback_contacts: RevealedContactView[];
}

export interface FieldCorrectionRequest {
  value: string;
  reason: string;
  state_version: number;
}

export interface CallbackChecklist {
  used_number_on_file: boolean;
  ignored_invoice_contact_details: boolean;
  confirmed_sort_code: boolean;
  confirmed_account_number: boolean;
  confirmed_account_name: boolean;
  confirmed_amount: boolean;
}

/** Every outcome is signed by the performer (`PAYCHECK-CALLBACK-V1`), so every outcome needs step-up. */
export interface CallbackRequest {
  /** Must be a VERIFIED number on file for the invoice's supplier. */
  contact_id: UUID;
  outcome: CallbackOutcome;
  spoke_to: string;
  checklist: CallbackChecklist;
  notes?: string | null;
  state_version: number;
  /** Step-up: unwraps the performer's signing key. */
  password: string;
  /** Step-up: fresh, replay-protected TOTP. */
  totp_code: string;
}

export interface ApprovalRequest {
  stage: ApprovalStage;
  decision: ApprovalDecision;
  /** Step-up: unwraps the approver's signing key. */
  password: string;
  /** Step-up: fresh, replay-protected TOTP. */
  totp_code: string;
  acknowledged_reasons: ReasonCode[];
  comment?: string | null;
  state_version: number;
}

export interface RejectRequest {
  reason: string;
  state_version: number;
}

/** Body of `POST /api/invoices/{id}/reanalyse` (an inline `{"state_version": int}` in API.md). */
export interface ReanalyseRequest {
  state_version: number;
}

export interface UploadResponse {
  invoice: InvoiceDetail;
  duplicate_of: UUID[];
}

// ------------------------------------------------------------------------------------------------
// Suppliers
// ------------------------------------------------------------------------------------------------

export type SupplierStatus = 'ACTIVE' | 'SUSPENDED' | 'ARCHIVED';

export interface SupplierSummary {
  id: UUID;
  legal_name: string;
  trading_name: string | null;
  domains: string[];
  vat_number: string | null;
  status: SupplierStatus;
  /** Always masked here. */
  active_mandate: BankDetailsView | null;
  active_mandate_since: ISODateTime | null;
  invoice_count: number;
}

/**
 * `dict[str, str | int | None]` on the server: version, status, source, activated_at (no bank details).
 * The console additionally reads `id`, `proposed_at` and `proposed_by` when present (see handoff notes).
 */
export type MandateHistoryEntry = Record<string, string | number | null>;

export interface SupplierDetail extends SupplierSummary {
  contacts: CallbackContactView[];
  mandate_history: MandateHistoryEntry[];
}

/** The first call-back number is created PENDING_VERIFICATION; other users (approvers) must verify it before use. */
export interface SupplierCreateRequest {
  legal_name: string;
  trading_name?: string | null;
  companies_house_number?: string | null;
  vat_number?: string | null;
  is_sole_trader?: boolean;
  domains?: string[];
  callback_label: string;
  callback_phone: string;
  callback_source: ContactSource;
  /** 1..500 characters; encrypted at rest, never audited. */
  callback_source_note: string;
}

/** `POST /api/suppliers/{id}/contacts`: an additional or replacement number (PENDING_VERIFICATION). */
export interface ContactProposalRequest {
  label: string;
  phone: string;
  source: ContactSource;
  /** 1..500 characters; encrypted at rest. */
  source_note: string;
}

/**
 * `POST /api/suppliers/{id}/contacts/{contact_id}/verify` (finance approver, not the proposer): the verifier's
 * own independent source, and step-up to sign `PAYCHECK-CONTACT-VERIFICATION-V1`.
 */
export interface ContactVerificationRequest {
  source: ContactSource;
  /** 1..500 characters; encrypted at rest. */
  source_note: string;
  password: string;
  totp_code: string;
}

/** `POST /api/suppliers/{id}/contacts/{contact_id}/retire`. */
export interface ContactRetireRequest {
  /** 3..500 characters; encrypted at rest, never audited. */
  reason: string;
}

export interface MandateProposalRequest {
  sort_code?: string | null;
  account_number?: string | null;
  iban?: string | null;
  account_name: string;
  /** How the details were verified. */
  evidence: string;
}

export interface MandateActivationRequest {
  password: string;
  totp_code: string;
}

// ------------------------------------------------------------------------------------------------
// Payment batches
// ------------------------------------------------------------------------------------------------

export interface ExportCreateRequest {
  /** Empty = all AUTHORISED (the console always sends an explicit selection). */
  invoice_ids: UUID[];
  payment_date: ISODate;
  password: string;
  totp_code: string;
}

export interface ExportView {
  id: UUID;
  created_by: UserRef;
  created_at: ISODateTime;
  payment_date: ISODate;
  item_count: number;
  total_pence: number;
  file_sha256: string;
  signature_b64: string;
  key_fingerprint: string;
  signature_valid: boolean;
}

/** `GET /api/exports/{id}/signature` (API.md: `{manifest, signature_b64, public_key_b64}`). */
export interface ExportSignature {
  manifest: unknown;
  signature_b64: string;
  public_key_b64: string;
}

// ------------------------------------------------------------------------------------------------
// Audit and analytics
// ------------------------------------------------------------------------------------------------

export interface AuditEventView {
  seq: number;
  occurred_at: ISODateTime;
  actor: UserRef | null;
  action: string;
  object_type: string | null;
  object_id: string | null;
  /** PII-free by contract: ids, enums, counts, hashes only. Still rendered strictly as text. */
  details: Record<string, unknown>;
  hash: string;
  prev_hash: string;
}

export type ChainProblemKind =
  | 'hash_mismatch'
  | 'link_broken'
  | 'gap'
  | 'checkpoint_invalid'
  | 'checkpoint_mismatch'
  | 'truncated'
  /** The event's MAC does not verify: it was not written by the application (tampering). */
  | 'mac_invalid';

/**
 * `structural`: the hash chain itself was altered (needs triggers disabled); checkpointing refuses and a restore
 * is needed. `authenticity`: an event or checkpoint row written without the key ring (the application role's
 * credentials suffice); checkpointing continues and a version-2 checkpoint records forged events.
 */
export type ChainProblemCategory = 'structural' | 'authenticity';

export interface ChainProblem {
  seq: number | null;
  kind: ChainProblemKind;
  message: string;
  category: ChainProblemCategory;
  /** Seq of the authentic checkpoint that recorded this event anomaly when it was signed; null if none did (new). */
  recorded_by: number | null;
}

/**
 * `intact`: no problem. `known_anomalies`: only event anomalies that authentic checkpoints already recorded (and
 * alerted on) - forged events exist in the chain. `integrity_problem`: any structural or any unrecorded problem.
 */
export type ChainVerificationStatus = 'intact' | 'known_anomalies' | 'integrity_problem';

export interface ChainVerificationView {
  ok: boolean;
  events_checked: number;
  head_seq: number;
  head_hash: string;
  checkpoints_checked: number;
  last_checkpoint_seq: number | null;
  /** Capped per category, structural problems first; the totals count everything found. */
  problems: ChainProblem[];
  verified_at: ISODateTime;
  status: ChainVerificationStatus;
  problems_total: number;
  structural_total: number;
  /** Problems no authentic checkpoint recorded (every structural problem counts here). */
  unrecorded_total: number;
}

export type CheckpointAnomalyKind = 'mac_invalid' | 'hash_mismatch' | 'mixed';

/** A run of forged or altered events, signed into a version-2 checkpoint. */
export interface CheckpointAnomaly {
  first_seq: number;
  last_seq: number;
  kind: CheckpointAnomalyKind;
}

export interface CheckpointView {
  seq: number;
  head_hash: string;
  created_at: ISODateTime;
  key_fingerprint: string;
  signature_valid: boolean;
  /** Checkpoint format: 1 (legacy) or 2 (records the anomalies of its segment). */
  version: number;
  /** v2: events since+1..seq were re-verified before signing; null for v1 and for rows whose signature fails. */
  since: number | null;
  /** v2: the signed record of forged or altered events in that segment; empty unless `signature_valid`. */
  anomalies: CheckpointAnomaly[];
}

export interface AnalyticsSummary {
  counts_by_state: Record<string, number>;
  counts_by_band: Record<string, number>;
  held_value_pence: number;
  invoices_last_30d: number;
  model_id: string | null;
  hold_threshold: number;
}

export interface ClusterPoint {
  invoice_id: UUID;
  x: number;
  y: number;
  cluster: number;
  anomaly: boolean;
  band: RiskBand | null;
}

export interface ClusterExplorerView {
  /** e.g. "PCA(2) of standardised features; k-means k=5; Isolation Forest". */
  method: string;
  points: ClusterPoint[];
  explained_variance: number[];
}

export interface FeatureImportanceView {
  feature: string;
  group: string;
  importance: number;
}

export interface ModelCardView {
  model_id: string | null;
  created_at: ISODateTime | null;
  kind: string | null;
  scorer: Scorer;
  hold_threshold: number;
  metrics: Record<string, string>;
  feature_importances: FeatureImportanceView[];
  training: Record<string, string>;
}

// ------------------------------------------------------------------------------------------------
// Administration
// ------------------------------------------------------------------------------------------------

export interface UserCreateRequest {
  username: string;
  display_name: string;
  initial_password: string;
  roles: Role[];
}

export interface RoleChangeRequest {
  roles: Role[];
}

export interface AdminUserView {
  id: UUID;
  username: string;
  display_name: string;
  roles: Role[];
  is_active: boolean;
  mfa_enrolled: boolean;
  /**
   * The later of the in-session block (MFA, step-up and password-change failures) and any sign-in block of
   * the account, including blocks caused by anonymous failed sign-ins; `POST .../unlock` clears both.
   */
  locked_until: ISODateTime | null;
  created_at: ISODateTime;
}

// ------------------------------------------------------------------------------------------------
// Authentication round 2 (paycheck/api/schemas_auth.py)
// ------------------------------------------------------------------------------------------------

/**
 * `POST /api/admin/users/{id}/reset-mfa` (200): every {@link AdminUserView} field plus the one-time recovery
 * code that replaced the user's password. Shown once for out-of-band hand-over and never kept: the console
 * strips the two recovery fields before the user view is stored anywhere (see AdminUsersPage).
 */
export interface AdminRecoveryView extends AdminUserView {
  /** "XXXXX-XXXXX-XXXXX-XXXXX" (Crockford base32; case and separators are ignored when it is typed in). */
  recovery_code: string;
  recovery_code_expires_at: ISODateTime;
}

/** One security-relevant event about the caller's own account (an audit action, e.g. `admin.mfa.reset`). */
export interface SecurityNoticeView {
  action: string;
  occurred_at: ISODateTime;
  /** The /24 (IPv4) or /48 (IPv6) network the event came from, when it recorded one. */
  client_net: string | null;
}

/** `GET /api/auth/notices`: the caller's account, last 30 days, newest first (at most 20). */
export interface SecurityNoticesView {
  notices: SecurityNoticeView[];
  /** The completed sign-in before this session; notices after it are new. */
  previous_sign_in_at: ISODateTime | null;
}

export interface HealthResponse {
  status: string;
}
