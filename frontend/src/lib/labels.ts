/** Plain-English labels for every enumerated value the console displays. */
import type {
  ApprovalDecision,
  AuthResult,
  CallbackOutcome,
  DmarcPolicy,
  FieldName,
  InvoiceState,
  RiskBand,
  Role,
  Severity,
} from '../api/contracts';
import type {
  AllowedAction,
  CallbackChecklist,
  ChainProblemKind,
  FieldSource,
  MandateField,
  RevealPurpose,
  Scorer,
  SupplierStatus,
} from '../api/types';

export const ROLE_LABELS: Readonly<Record<Role, string>> = {
  FINANCE_CLERK: 'Finance clerk',
  FINANCE_APPROVER: 'Finance approver',
  SECURITY_AUDITOR: 'Security auditor',
  SYSTEM_ADMIN: 'System administrator',
};

export const ROLE_DESCRIPTIONS: Readonly<Record<Role, string>> = {
  FINANCE_CLERK: 'Uploads invoices, triages, records callbacks and gives stage-1 (maker) sign-off.',
  FINANCE_APPROVER: 'Gives stage-2 (checker) sign-off, activates mandates and creates payment batches.',
  SECURITY_AUDITOR: 'Read-only: audit chain, model metrics and access logs.',
  SYSTEM_ADMIN: 'User and role administration. Can never move money.',
};

export const STATE_LABELS: Readonly<Record<InvoiceState, string>> = {
  RECEIVED: 'Received',
  ANALYSIS_FAILED: 'Analysis failed',
  READY: 'Ready for stage 1',
  HELD: 'Held for callback',
  VERIFIED: 'Verified by callback',
  STAGE1_APPROVED: 'Awaiting stage 2',
  AUTHORISED: 'Authorised',
  BATCHED: 'In payment batch',
  REJECTED: 'Rejected',
};

export const STATE_DESCRIPTIONS: Readonly<Record<InvoiceState, string>> = {
  RECEIVED: 'Stored in quarantine; analysis is pending.',
  ANALYSIS_FAILED: 'The document sandbox could not analyse this file safely.',
  READY: 'Analysed with no hold. Awaiting stage-1 (maker) sign-off.',
  HELD: 'Payment is on hold until the supplier is phoned on a number on file.',
  VERIFIED: 'The supplier confirmed the details on a number on file. Awaiting stage-1 sign-off.',
  STAGE1_APPROVED: 'Signed by the maker. Awaiting stage-2 (checker) sign-off.',
  AUTHORISED: 'Signed by maker and checker. Eligible for a payment batch.',
  BATCHED: 'Included in a signed payment batch.',
  REJECTED: 'Rejected. No payment will be made.',
};

export const BAND_LABELS: Readonly<Record<RiskBand, string>> = {
  LOW: 'Low',
  MEDIUM: 'Medium',
  HIGH: 'High',
  CRITICAL: 'Critical',
};

export const SEVERITY_LABELS: Readonly<Record<Severity, string>> = {
  info: 'Information',
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
};

export const FIELD_LABELS: Readonly<Record<FieldName, string>> = {
  supplier_name: 'Supplier name',
  invoice_number: 'Invoice number',
  invoice_date: 'Invoice date',
  due_date: 'Due date',
  total_amount: 'Total amount',
  currency: 'Currency',
  vat_number: 'VAT number',
  sort_code: 'Sort code',
  account_number: 'Account number',
  iban: 'IBAN',
  account_name: 'Account name',
  phone: 'Phone number printed on invoice',
  email: 'Email address printed on invoice',
  company_number: 'Company number',
};

export const MANDATE_FIELD_LABELS: Readonly<Record<MandateField, string>> = {
  sort_code: 'Sort code',
  account_number: 'Account number',
  iban: 'IBAN',
  account_name: 'Account name',
};

export const FIELD_SOURCE_LABELS: Readonly<Record<FieldSource, string>> = {
  'text-layer': 'PDF text layer',
  ocr: 'Optical character recognition',
  operator: 'Corrected by an operator',
};

export const AUTH_RESULT_LABELS: Readonly<Record<AuthResult, string>> = {
  pass: 'Pass',
  fail: 'Fail',
  softfail: 'Soft fail',
  neutral: 'Neutral',
  none: 'None',
  temperror: 'Temporary error',
  permerror: 'Permanent error',
  policy: 'Policy',
};

export const DMARC_POLICY_LABELS: Readonly<Record<DmarcPolicy, string>> = {
  none: 'p=none (monitor only)',
  quarantine: 'p=quarantine',
  reject: 'p=reject',
};

export const CALLBACK_OUTCOME_LABELS: Readonly<Record<CallbackOutcome, string>> = {
  CONFIRMED: 'Confirmed',
  DENIED: 'Denied',
  NO_ANSWER: 'No answer / not verified',
};

export const CALLBACK_OUTCOME_DESCRIPTIONS: Readonly<Record<CallbackOutcome, string>> = {
  CONFIRMED: 'The supplier confirmed every detail below on the number on file.',
  DENIED: 'The supplier says they did not send these details. The invoice is rejected and a security incident is raised.',
  NO_ANSWER: 'No verification was achieved. The invoice stays on hold.',
};

export const CHECKLIST_LABELS: Readonly<Record<keyof CallbackChecklist, string>> = {
  used_number_on_file: 'I called a number listed above, from the supplier record on file',
  ignored_invoice_contact_details: 'I did not use any phone number, email address or contact printed on the invoice or email',
  confirmed_sort_code: 'The supplier confirmed the sort code',
  confirmed_account_number: 'The supplier confirmed the account number',
  confirmed_account_name: 'The supplier confirmed the account name',
  confirmed_amount: 'The supplier confirmed the invoice amount',
};

export const CHECKLIST_KEYS: readonly (keyof CallbackChecklist)[] = [
  'used_number_on_file',
  'ignored_invoice_contact_details',
  'confirmed_sort_code',
  'confirmed_account_number',
  'confirmed_account_name',
  'confirmed_amount',
];

export const DECISION_LABELS: Readonly<Record<ApprovalDecision, string>> = {
  APPROVE: 'Approve',
  REJECT: 'Reject',
};

export const REVEAL_PURPOSE_LABELS: Readonly<Record<RevealPurpose, string>> = {
  payment_verification: 'Verifying the payment details against the document',
  callback: 'Reading details to the supplier during a callback',
  audit_investigation: 'Audit or fraud investigation',
  data_subject_request: 'Responding to a data subject request',
};

export const ACTION_LABELS: Readonly<Record<AllowedAction, string>> = {
  reveal: 'Reveal bank details',
  correct_fields: 'Review extraction',
  record_callback: 'Record callback',
  approve_stage1: 'Sign stage 1',
  approve_stage2: 'Sign stage 2',
  reject: 'Reject invoice',
  reanalyse: 'Re-run analysis',
};

export const SCORER_LABELS: Readonly<Record<Scorer, string>> = {
  native: 'Native C++17 scorer',
  python: 'Python scorer',
  'rules-only': 'Rules only (no model loaded)',
};

export const SUPPLIER_STATUS_LABELS: Readonly<Record<SupplierStatus, string>> = {
  ACTIVE: 'Active',
  SUSPENDED: 'Suspended',
  ARCHIVED: 'Archived',
};

export const CHAIN_PROBLEM_LABELS: Readonly<Record<ChainProblemKind, string>> = {
  hash_mismatch: 'Event hash does not match its contents',
  link_broken: 'Event does not link to the previous event',
  gap: 'Sequence numbers are missing',
  checkpoint_invalid: 'Checkpoint signature is invalid',
  checkpoint_mismatch: 'Checkpoint does not match the chain',
  truncated: 'The chain ends before the last checkpoint',
};

export const MANDATE_STATUS_LABELS: Readonly<Record<string, string>> = {
  PROPOSED: 'Proposed - awaiting activation',
  ACTIVE: 'Active',
  SUPERSEDED: 'Superseded',
  REJECTED: 'Rejected',
};

export const MANDATE_SOURCE_LABELS: Readonly<Record<string, string>> = {
  ONBOARDING: 'Supplier onboarding',
  INVOICE: 'From a verified invoice',
  HISTORICAL_IMPORT: 'Historical import',
  MANUAL: 'Manual entry',
};

/** Audit actions from API.md, in plain English. Unknown actions are shown verbatim. */
export const AUDIT_ACTION_LABELS: Readonly<Record<string, string>> = {
  'auth.login.succeeded': 'Signed in (password)',
  'auth.login.failed': 'Sign-in failed',
  'auth.lockout': 'Account locked after failed sign-ins',
  'auth.mfa.enrolled': 'Enrolled an authenticator',
  'auth.mfa.verified': 'Completed two-step verification',
  'auth.mfa.failed': 'Two-step verification failed',
  'auth.logout': 'Signed out',
  'auth.password.changed': 'Changed password',
  'admin.user.created': 'User created',
  'admin.role.granted': 'Role granted',
  'admin.role.revoked': 'Role revoked',
  'admin.user.deactivated': 'User deactivated',
  'admin.mfa.reset': 'Authenticator reset',
  'invoice.uploaded': 'Invoice uploaded',
  'invoice.analysed': 'Invoice analysed',
  'invoice.analysis_failed': 'Invoice analysis failed',
  'invoice.field.corrected': 'Extracted field corrected',
  'invoice.state.changed': 'Invoice state changed',
  'bank_details.revealed': 'Bank details revealed',
  'callback.recorded': 'Callback recorded',
  'approval.signed': 'Approval signed',
  'approval.invalidated': 'Approval invalidated',
  'invoice.rejected': 'Invoice rejected',
  'mandate.proposed': 'Mandate proposed',
  'mandate.activated': 'Mandate activated',
  'mandate.superseded': 'Mandate superseded',
  'mandate.rejected': 'Mandate rejected',
  'export.created': 'Payment batch created',
  'export.downloaded': 'Payment batch downloaded',
  'audit.checkpoint.created': 'Audit checkpoint signed',
  'audit.verified': 'Audit chain verified',
  'retention.purged': 'Retention purge',
  'security.callback_denied': 'Security: supplier denied the change',
  'security.signature_invalid': 'Security: signature failed verification',
};

export function auditActionLabel(action: string): string {
  return AUDIT_ACTION_LABELS[action] ?? action;
}
