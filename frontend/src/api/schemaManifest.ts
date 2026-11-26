/**
 * Runtime list of the field names of every wire type, used only by the contract-drift test.
 *
 * `keysOf<T>()([...])` is checked by the compiler in both directions: every entry must be a key of `T`
 * and every key of `T` must be listed. The drift test then compares each list with the fields parsed
 * from `paycheck/api/schemas.py` and `paycheck/api/schemas_auth.py`, so the chain Python -> manifest ->
 * TypeScript interface is closed.
 * (Imported by tests only, so it never reaches the production bundle.)
 */
import type * as T from './types';

type MissingKeys<O, K extends readonly PropertyKey[]> = Exclude<keyof O, K[number]>;

function keysOf<O>() {
  return <const K extends readonly (keyof O)[]>(
    keys: K & ([MissingKeys<O, K>] extends [never] ? unknown : { missing: MissingKeys<O, K> }),
  ): readonly string[] => keys as readonly (keyof O & string)[];
}

/** Python class name -> field names. Request/response classes from the two schema modules, nothing else. */
export const SCHEMA_FIELDS: Readonly<Record<string, readonly string[]>> = {
  Page: keysOf<T.Page<unknown>>()(['items', 'total', 'page', 'page_size']),
  ErrorBody: keysOf<T.ErrorBody>()(['code', 'message', 'request_id']),
  ErrorResponse: keysOf<T.ErrorResponse>()(['error']),
  UserRef: keysOf<T.UserRef>()(['id', 'display_name']),
  UserInfo: keysOf<T.UserInfo>()(['id', 'username', 'display_name', 'roles']),
  SessionInfo: keysOf<T.SessionInfo>()(['stage', 'user', 'csrf_token', 'idle_expires_at', 'absolute_expires_at']),
  LoginRequest: keysOf<T.LoginRequest>()(['username', 'password']),
  MfaEnrolment: keysOf<T.MfaEnrolment>()(['otpauth_uri', 'secret_base32', 'qr_svg']),
  MfaCodeRequest: keysOf<T.MfaCodeRequest>()(['code']),
  PasswordChangeRequest: keysOf<T.PasswordChangeRequest>()(['current_password', 'new_password']),
  BankDetailsView: keysOf<T.BankDetailsView>()(['sort_code', 'account_number', 'iban', 'account_name', 'masked']),
  DiffSegment: keysOf<T.DiffSegment>()(['op', 'ledger', 'incoming']),
  MandateFieldDiff: keysOf<T.MandateFieldDiff>()(['field', 'ledger', 'incoming', 'equal', 'segments']),
  MandateDiffView: keysOf<T.MandateDiffView>()(['changed', 'ledger', 'incoming', 'fields', 'ledger_mandate_since']),
  LookalikeView: keysOf<T.LookalikeView>()(['domain', 'resembles', 'score', 'techniques']),
  EmailAuthView: keysOf<T.EmailAuthView>()([
    'present', 'from_address', 'from_display_name', 'from_domain', 'reply_to_domain', 'return_path_domain', 'spf',
    'dkim', 'dkim_domain', 'dmarc', 'dmarc_policy', 'lookalike', 'domain_age_days', 'findings', 'boundary_trust',
  ]),
  DocumentView: keysOf<T.DocumentView>()([
    'sha256', 'media_type', 'size_bytes', 'page_count', 'ocr_used', 'producer', 'incremental_updates',
    'active_content', 'risk_flags',
  ]),
  ExtractedFieldView: keysOf<T.ExtractedFieldView>()([
    'name', 'value', 'confidence', 'source', 'validation', 'low_confidence', 'page', 'bbox', 'visual_check',
  ]),
  ReasonView: keysOf<T.ReasonView>()(['code', 'title', 'severity', 'source', 'contribution', 'detail']),
  FeatureContributionView: keysOf<T.FeatureContributionView>()(['feature', 'value', 'contribution']),
  RiskView: keysOf<T.RiskView>()([
    'score', 'band', 'ml_probability', 'anomaly_score', 'anomaly_flag', 'rule_floor', 'ml_score',
    'hold_threshold_applied', 'hold_required', 'reasons', 'contributions', 'model_id', 'scorer', 'assessed_at',
  ]),
  CallbackContactView: keysOf<T.CallbackContactView>()([
    'id', 'label', 'phone_masked', 'status', 'source', 'proposed_by', 'proposed_at', 'verified_by', 'verified_at',
    'signature_valid', 'verifiers', 'verifications_required',
  ]),
  CallbackView: keysOf<T.CallbackView>()([
    'id', 'outcome', 'performed_by', 'performed_at', 'contact', 'checks', 'invalidated', 'signature_valid',
    'key_fingerprint',
  ]),
  ApprovalView: keysOf<T.ApprovalView>()([
    'id', 'stage', 'decision', 'approver', 'signed_at', 'signature_valid', 'key_fingerprint', 'acknowledged',
    'invalidated',
  ]),
  SupplierRef: keysOf<T.SupplierRef>()(['id', 'legal_name']),
  InvoiceSummary: keysOf<T.InvoiceSummary>()([
    'id', 'supplier', 'invoice_number', 'invoice_date', 'amount_pence', 'currency', 'state', 'risk_score',
    'risk_band', 'hold_required', 'bank_details_changed', 'uploaded_by', 'submitted_at', 'top_reasons',
  ]),
  InvoiceDetail: keysOf<T.InvoiceDetail>()([
    'id', 'supplier', 'invoice_number', 'invoice_date', 'amount_pence', 'currency', 'state', 'risk_score',
    'risk_band', 'hold_required', 'bank_details_changed', 'uploaded_by', 'submitted_at', 'top_reasons',
    'document', 'fields', 'email', 'risk', 'mandate_diff', 'callback_contacts', 'callbacks', 'approvals',
    'allowed_actions', 'callbacks_required', 'callbacks_confirmed', 'required_acknowledgements', 'state_version',
  ]),
  RevealRequest: keysOf<T.RevealRequest>()(['purpose']),
  RevealedContactView: keysOf<T.RevealedContactView>()(['id', 'label', 'phone']),
  RevealResponse: keysOf<T.RevealResponse>()(['incoming', 'ledger', 'mandate_diff', 'fields', 'expires_in_seconds', 'callback_contacts']),
  FieldCorrectionRequest: keysOf<T.FieldCorrectionRequest>()(['value', 'reason', 'state_version']),
  CallbackChecklist: keysOf<T.CallbackChecklist>()([
    'used_number_on_file', 'ignored_invoice_contact_details', 'confirmed_sort_code', 'confirmed_account_number',
    'confirmed_account_name', 'confirmed_amount',
  ]),
  CallbackRequest: keysOf<T.CallbackRequest>()([
    'contact_id', 'outcome', 'spoke_to', 'checklist', 'notes', 'state_version', 'password', 'totp_code',
  ]),
  ApprovalRequest: keysOf<T.ApprovalRequest>()([
    'stage', 'decision', 'password', 'totp_code', 'acknowledged_reasons', 'comment', 'state_version',
  ]),
  RejectRequest: keysOf<T.RejectRequest>()(['reason', 'state_version']),
  UploadResponse: keysOf<T.UploadResponse>()(['invoice', 'duplicate_of']),
  SupplierSummary: keysOf<T.SupplierSummary>()([
    'id', 'legal_name', 'trading_name', 'domains', 'vat_number', 'status', 'active_mandate', 'active_mandate_since',
    'invoice_count',
  ]),
  SupplierDetail: keysOf<T.SupplierDetail>()([
    'id', 'legal_name', 'trading_name', 'domains', 'vat_number', 'status', 'active_mandate', 'active_mandate_since',
    'invoice_count', 'contacts', 'mandate_history',
  ]),
  SupplierCreateRequest: keysOf<T.SupplierCreateRequest>()([
    'legal_name', 'trading_name', 'companies_house_number', 'vat_number', 'is_sole_trader', 'domains',
    'callback_label', 'callback_phone', 'callback_source', 'callback_source_note',
  ]),
  ContactProposalRequest: keysOf<T.ContactProposalRequest>()(['label', 'phone', 'source', 'source_note']),
  ContactVerificationRequest: keysOf<T.ContactVerificationRequest>()(['source', 'source_note', 'password', 'totp_code']),
  ContactRetireRequest: keysOf<T.ContactRetireRequest>()(['reason']),
  MandateProposalRequest: keysOf<T.MandateProposalRequest>()([
    'sort_code', 'account_number', 'iban', 'account_name', 'evidence',
  ]),
  MandateActivationRequest: keysOf<T.MandateActivationRequest>()(['password', 'totp_code']),
  ExportCreateRequest: keysOf<T.ExportCreateRequest>()(['invoice_ids', 'payment_date', 'password', 'totp_code']),
  ExportView: keysOf<T.ExportView>()([
    'id', 'created_by', 'created_at', 'payment_date', 'item_count', 'total_pence', 'file_sha256', 'signature_b64',
    'key_fingerprint', 'signature_valid',
  ]),
  AuditEventView: keysOf<T.AuditEventView>()([
    'seq', 'occurred_at', 'actor', 'action', 'object_type', 'object_id', 'details', 'hash', 'prev_hash',
  ]),
  ChainProblem: keysOf<T.ChainProblem>()(['seq', 'kind', 'message', 'category', 'recorded_by']),
  ChainVerificationView: keysOf<T.ChainVerificationView>()([
    'ok', 'events_checked', 'head_seq', 'head_hash', 'checkpoints_checked', 'last_checkpoint_seq', 'problems',
    'verified_at', 'status', 'problems_total', 'structural_total', 'unrecorded_total',
  ]),
  CheckpointAnomaly: keysOf<T.CheckpointAnomaly>()(['first_seq', 'last_seq', 'kind']),
  CheckpointView: keysOf<T.CheckpointView>()([
    'seq', 'head_hash', 'created_at', 'key_fingerprint', 'signature_valid', 'version', 'since', 'anomalies',
  ]),
  AnalyticsSummary: keysOf<T.AnalyticsSummary>()([
    'counts_by_state', 'counts_by_band', 'held_value_pence', 'invoices_last_30d', 'model_id', 'hold_threshold',
  ]),
  ClusterPoint: keysOf<T.ClusterPoint>()(['invoice_id', 'x', 'y', 'cluster', 'anomaly', 'band']),
  ClusterExplorerView: keysOf<T.ClusterExplorerView>()(['method', 'points', 'explained_variance']),
  FeatureImportanceView: keysOf<T.FeatureImportanceView>()(['feature', 'group', 'importance']),
  ModelCardView: keysOf<T.ModelCardView>()([
    'model_id', 'created_at', 'kind', 'scorer', 'hold_threshold', 'metrics', 'feature_importances', 'training',
  ]),
  UserCreateRequest: keysOf<T.UserCreateRequest>()(['username', 'display_name', 'initial_password', 'roles']),
  RoleChangeRequest: keysOf<T.RoleChangeRequest>()(['roles']),
  AdminUserView: keysOf<T.AdminUserView>()([
    'id', 'username', 'display_name', 'roles', 'is_active', 'mfa_enrolled', 'locked_until', 'created_at',
  ]),
  // paycheck/api/schemas_auth.py (authentication round 2)
  AdminRecoveryView: keysOf<T.AdminRecoveryView>()([
    'id', 'username', 'display_name', 'roles', 'is_active', 'mfa_enrolled', 'locked_until', 'created_at',
    'recovery_code', 'recovery_code_expires_at',
  ]),
  SecurityNoticeView: keysOf<T.SecurityNoticeView>()(['action', 'occurred_at', 'client_net']),
  SecurityNoticesView: keysOf<T.SecurityNoticesView>()(['notices', 'previous_sign_in_at']),
};

function literalsOf<U extends string>() {
  return <const L extends readonly U[]>(
    values: L & ([Exclude<U, L[number]>] extends [never] ? unknown : { missing: Exclude<U, L[number]> }),
  ): readonly string[] => values;
}

/**
 * Literal unions declared inline in schemas.py (`Literal[...]`), keyed by `<Class>.<field>` so the drift
 * test can find the exact annotation. Each list is compiler-checked to equal the TypeScript union.
 */
export const SCHEMA_LITERALS: Readonly<Record<string, readonly string[]>> = {
  'SessionStage': literalsOf<T.SessionStage>()([
    'anonymous', 'password_change_required', 'password_verified', 'mfa_enrolment', 'mfa_verified',
  ]),
  'AllowedAction': literalsOf<T.AllowedAction>()([
    'reveal', 'correct_fields', 'record_callback', 'approve_stage1', 'approve_stage2', 'reject', 'reanalyse',
  ]),
  'RevealRequest.purpose': literalsOf<T.RevealPurpose>()([
    'payment_verification', 'callback', 'audit_investigation', 'data_subject_request',
  ]),
  'ChainProblem.kind': literalsOf<T.ChainProblemKind>()([
    'hash_mismatch', 'link_broken', 'gap', 'checkpoint_invalid', 'checkpoint_mismatch', 'truncated', 'mac_invalid',
  ]),
  'ChainProblem.category': literalsOf<T.ChainProblemCategory>()(['structural', 'authenticity']),
  'ChainVerificationView.status': literalsOf<T.ChainVerificationStatus>()(['intact', 'known_anomalies', 'integrity_problem']),
  'CheckpointAnomaly.kind': literalsOf<T.CheckpointAnomalyKind>()(['mac_invalid', 'hash_mismatch', 'mixed']),
  'SupplierSummary.status': literalsOf<T.SupplierStatus>()(['ACTIVE', 'SUSPENDED', 'ARCHIVED']),
  'ContactSource': literalsOf<T.ContactSource>()([
    'SIGNED_CONTRACT', 'OFFICIAL_WEBSITE', 'PUBLIC_DIRECTORY', 'PRIOR_VERIFIED_CORRESPONDENCE', 'OTHER',
  ]),
  'CallbackContactView.status': literalsOf<T.ContactStatus>()(['PENDING_VERIFICATION', 'VERIFIED', 'RETIRED']),
  'DiffSegment.op': literalsOf<T.DiffOp>()(['equal', 'replace', 'insert', 'delete']),
  'MandateFieldDiff.field': literalsOf<T.MandateField>()(['sort_code', 'account_number', 'iban', 'account_name']),
  'ExtractedFieldView.source': literalsOf<T.FieldSource>()(['text-layer', 'ocr', 'operator']),
  'ExtractedFieldView.validation': literalsOf<T.FieldValidation>()(['valid', 'invalid', 'unchecked']),
  'ExtractedFieldView.visual_check': literalsOf<T.VisualCheck>()([
    'verified', 'override', 'hidden-candidate', 'unconfirmed', 'skipped', 'not-applicable',
  ]),
  'EmailAuthView.boundary_trust': literalsOf<T.BoundaryTrust>()(['sealed', 'uploaded', 'absent']),
  'ReasonView.source': literalsOf<T.ReasonSource>()(['rule', 'model', 'anomaly']),
  'RiskView.scorer': literalsOf<T.Scorer>()(['native', 'python', 'rules-only']),
};
