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
  BoundaryTrust,
  CallbackChecklist,
  ChainProblemCategory,
  ChainProblemKind,
  CheckpointAnomalyKind,
  ContactSource,
  ContactStatus,
  ContactViewSource,
  FieldSource,
  MandateField,
  RevealPurpose,
  Scorer,
  SupplierStatus,
  VisualCheck,
} from '../api/types';

/**
 * Safe lookup for values that arrive from the server. The server's vocabularies (reason codes, flags,
 * enum members) can grow before the console is updated, so a value the console does not know must fall
 * back (usually to the raw value, rendered as text) instead of rendering `undefined` or throwing.
 */
export function lookup<V>(map: Readonly<Record<string, V>>, key: string): V | undefined {
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
}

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

/**
 * Outcome of the server's text-layer vs rendered-page cross-check (paycheck/document/visual.py), which
 * runs for the money-moving fields of a PDF: sort code, account number, IBAN and total.
 */
export const VISUAL_CHECK_LABELS: Readonly<Record<VisualCheck, string>> = {
  verified: 'Matches the page',
  override: 'Page shows a different value',
  'hidden-candidate': 'Hidden value in the PDF',
  unconfirmed: 'Not visible on the page',
  skipped: 'Page check unavailable',
  'not-applicable': 'Not cross-checked',
};

export const VISUAL_CHECK_DESCRIPTIONS: Readonly<Record<VisualCheck, string>> = {
  verified: 'Read again from the rendered page and it matched the text in the PDF.',
  override:
    'The PDF\'s hidden text layer contained a different value from the one the page displays. The value you can see on the page is used. ' +
    'This is a sign the document was altered.',
  'hidden-candidate':
    'The PDF contained an invisible value for this field as well as the visible one. The visible value is used. ' +
    'This is a sign the document was altered.',
  unconfirmed:
    'The value is in the PDF\'s text but could not be read from the rendered page. Compare it with the page image yourself before relying on it.',
  skipped: 'The page could not be cross-checked automatically, so the confidence was lowered.',
  'not-applicable': 'This field is not cross-checked against the rendered page.',
};

/** Trust in the boundary mail server's headers that SPF was evaluated from (threat T43). */
export const BOUNDARY_TRUST_LABELS: Readonly<Record<BoundaryTrust, string>> = {
  sealed: 'SPF verified from sealed headers',
  uploaded: 'SPF evaluated from uploaded headers (unverifiable)',
  absent: 'SPF could not be evaluated (no boundary headers)',
};

export const BOUNDARY_TRUST_DESCRIPTIONS: Readonly<Record<BoundaryTrust, string>> = {
  sealed:
    'The headers recording how the email reached us are covered by a valid ARC seal from our own mail gateway, so they could not have been edited after delivery.',
  uploaded:
    'The .eml file was uploaded by a user, so the headers recording how it reached us could have been edited by whoever saved or uploaded it. ' +
    'Treat a pass as supporting evidence only and rely on the callback.',
  absent: 'The email has no headers from our mail gateway, so whether the sending server was authorised could not be checked.',
};

/** Structural flags raised by the document sandbox (DOCUMENT_RISK_FLAGS in paycheck/contracts.py). */
export const DOCUMENT_FLAG_LABELS: Readonly<Record<string, string>> = {
  javascript: 'Contains JavaScript',
  'open-action': 'Runs an action when opened',
  'additional-actions': 'Runs actions on page or form events',
  'launch-action': 'Can launch a program or file',
  'embedded-file': 'Contains an embedded file',
  'xfa-form': 'Scriptable XFA form',
  acroform: 'Interactive form fields',
  'rich-media': 'Embedded rich media',
  'submit-form': 'Form that sends data to a server',
  'remote-goto': 'Link that opens a remote document',
  'import-data': 'Imports form data from another file',
  jbig2: 'JBIG2 images (a format with a history of exploits)',
  'uri-actions': 'Web links',
  'incremental-update': 'Edited after it was created',
  encrypted: 'Encrypted',
  'name-obfuscation': 'Obfuscated internal names',
  'trailing-data-after-eof': 'Data after the end of the file',
  'zip-signature': 'Also looks like a ZIP archive',
  'html-markup': 'Contains HTML markup',
  'markup-annotations': 'Annotations drawn over the page',
  'object-walk-incomplete': 'Structure could not be fully inspected',
  'deep-nesting': 'Unusually deep nesting',
  'object-limit-reached': 'Too many objects to inspect fully',
  'unparseable-date': 'Unreadable creation or modification date',
  'moddate-before-creationdate': 'Modified before it was created',
  'xmp-producer-mismatch': 'Producer software recorded inconsistently',
  'page-count-differential': 'Page count differs between readers',
  'hidden-text': 'Hidden (invisible) text',
  'overprinted-text': 'Text drawn over other text',
  'text-layer-visual-mismatch': 'Text differs from what the page shows',
};

/** Flags meaning "what the text layer says is not what a person sees" (VISUAL_MISMATCH_FLAGS). */
export const VISUAL_MISMATCH_FLAGS: ReadonlySet<string> = new Set(['hidden-text', 'overprinted-text', 'text-layer-visual-mismatch']);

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
  callback: 'Calling the supplier back on a number on file',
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
  mac_invalid: 'Event was not written by PayCheck (its authentication code is invalid) - likely tampering',
};

export const CHAIN_PROBLEM_CATEGORY_LABELS: Readonly<Record<ChainProblemCategory, string>> = {
  structural: 'Structural',
  authenticity: 'Authenticity',
};

export const CHAIN_PROBLEM_CATEGORY_DESCRIPTIONS: Readonly<Record<ChainProblemCategory, string>> = {
  structural:
    "The hash chain itself was altered, which needs the database's protections switched off. PayCheck refuses to sign new " +
    'checkpoints until the chain is restored from a backup.',
  authenticity:
    'An event or checkpoint record that PayCheck did not write (possible with the application database account alone). ' +
    'Checkpointing continues: the next signed checkpoint records forged events and raises a security alert.',
};

/** Kinds of a run of forged or altered events recorded in a version-2 checkpoint. */
export const CHECKPOINT_ANOMALY_LABELS: Readonly<Record<CheckpointAnomalyKind, string>> = {
  mac_invalid: 'not written by PayCheck (authentication code invalid)',
  hash_mismatch: 'altered (contents or index columns do not match)',
  mixed: 'forged and altered events',
};

/** Where a call-back number was found. The invoice or e-mail being verified is never a valid source. */
export const CONTACT_SOURCE_LABELS: Readonly<Record<ContactViewSource, string>> = {
  SIGNED_CONTRACT: 'Signed contract',
  OFFICIAL_WEBSITE: "Supplier's official website, looked up separately",
  PUBLIC_DIRECTORY: 'Public business directory',
  PRIOR_VERIFIED_CORRESPONDENCE: 'Earlier correspondence that was already verified',
  OTHER: 'Other independent source (described in the note)',
  HISTORICAL_IMPORT: 'Imported from the previous supplier ledger',
};

/** The sources a person may choose (HISTORICAL_IMPORT is set only by the ledger import). */
export const CONTACT_SOURCE_OPTIONS: readonly ContactSource[] = [
  'SIGNED_CONTRACT',
  'OFFICIAL_WEBSITE',
  'PUBLIC_DIRECTORY',
  'PRIOR_VERIFIED_CORRESPONDENCE',
  'OTHER',
];

export const CONTACT_STATUS_LABELS: Readonly<Record<ContactStatus, string>> = {
  PENDING_VERIFICATION: 'Awaiting verification',
  VERIFIED: 'Verified',
  RETIRED: 'Retired',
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

/** Audit actions (API.md and the security core), in plain English. Unknown actions are shown verbatim. */
export const AUDIT_ACTION_LABELS: Readonly<Record<string, string>> = {
  'auth.login.succeeded': 'Signed in (password)',
  'auth.login.failed': 'Sign-in failed',
  'auth.recovery_code.redeemed': 'Signed in with an administrator-issued recovery code (now used up)',
  'auth.lockout': 'Account locked after failed sign-ins',
  'auth.mfa.enrolled': 'Enrolled an authenticator',
  'auth.mfa.verified': 'Completed two-step verification',
  'auth.mfa.failed': 'Two-step verification failed',
  'auth.logout': 'Signed out',
  'auth.password.changed': 'Changed password',
  'auth.password.change_failed': 'Password change failed',
  'auth.mfa.enrolment_started': 'Started authenticator set-up',
  'auth.stepup.succeeded': 'Re-authenticated to sign or reveal',
  'auth.stepup.failed': 'Re-authentication failed',
  'auth.signing_key.created': 'Signing key created',
  'auth.signing_key.rewrapped': 'Signing key re-protected (password changed)',
  'auth.signing_key.revoked': 'Signing key revoked',
  'access.denied': 'Access denied',
  'admin.user.created': 'User created',
  'admin.role.granted': 'Role granted',
  'admin.role.revoked': 'Role revoked',
  'admin.user.deactivated': 'User deactivated',
  'admin.mfa.reset': 'Authenticator reset',
  'admin.user.unlocked': 'User unlocked',
  'admin.password.reset': 'Password reset by an administrator',
  'admin.sod.denied': 'Blocked: separation of duties',
  'invoice.uploaded': 'Invoice uploaded',
  'invoice.analysed': 'Invoice analysed',
  'invoice.analysis_failed': 'Invoice analysis failed',
  'invoice.field.corrected': 'Extracted field corrected',
  'invoice.reanalysis_requested': 'Re-analysis requested',
  'invoice.state.changed': 'Invoice state changed',
  'bank_details.revealed': 'Bank details revealed',
  'bank_details.reveal_refused': 'Bank details reveal refused',
  'bank_details.page_revealed': 'Unredacted page preview viewed',
  'bank_details.page_reveal_refused': 'Unredacted page preview refused',
  'callback.recorded': 'Callback signed and recorded',
  // A call-back refused for separation of duties - not the supplier's "denied" outcome (security.callback_denied).
  'callback.denied': 'Call-back blocked: separation of duties',
  'callback.invalidated': 'Call-back invalidated by a later change',
  'approval.signed': 'Approval signed',
  'approval.invalidated': 'Approval invalidated',
  'approval.denied': 'Approval blocked: separation of duties',
  'invoice.rejected': 'Invoice rejected',
  'mandate.proposed': 'Mandate proposed',
  'mandate.activated': 'Mandate activated',
  'mandate.superseded': 'Mandate superseded',
  'mandate.rejected': 'Mandate rejected',
  'mandate.activation_denied': 'Mandate activation blocked: separation of duties',
  'supplier.created': 'Supplier created',
  'supplier.contact.proposed': 'Call-back number proposed',
  // One event per approver's signed verification; `details.complete` says whether it was the last one needed.
  'supplier.contact.verified': 'Call-back number verification signed',
  'supplier.contact.verification_denied': 'Call-back number verification blocked: separation of duties',
  'supplier.contact.retired': 'Call-back number retired',
  'export.created': 'Payment batch created',
  'export.downloaded': 'Payment batch downloaded',
  'export.download_refused': 'Payment batch download refused',
  'audit.checkpoint.created': 'Audit checkpoint signed',
  'audit.verified': 'Audit chain verified',
  'audit.witness.rotated': 'Checkpoint witness file rotated',
  'retention.purged': 'Retention purge',
  'ledger.seeded': 'Supplier ledger seeded',
  'ledger.historical_import': 'Historical invoices imported',
  'security.callback_denied': 'Security: supplier denied the change',
  'security.callback_number_retired': "Security: a supplier's last verified call-back number was retired",
  'security.signature_invalid': 'Security: signature failed verification',
  'security.audit_event_forged': 'Security: forged or altered audit events recorded by a checkpoint',
  'security.model_rejected': 'Security: model failed verification (rules only)',
};

/**
 * What each security notice (`GET /api/auth/notices`, `NOTICE_ACTIONS` in paycheck/auth/notifications.py)
 * tells the account holder, addressed to them and worded so it is true whoever caused the event. Complete
 * for the server's list (tests/contract/labels-drift.test.ts); anything else falls back to the audit label.
 */
export const SECURITY_NOTICE_TEXT: Readonly<Record<string, string>> = {
  'admin.mfa.reset': 'An administrator reset your authenticator and replaced your password with a one-time recovery code.',
  'admin.password.reset': 'An administrator reset your password.',
  'admin.user.unlocked': 'An administrator lifted the block on signing in to your account.',
  'admin.role.granted': 'An administrator gave your account a role.',
  'admin.role.revoked': 'An administrator removed a role from your account.',
  'auth.recovery_code.redeemed': 'A one-time recovery code was used to sign in to your account.',
  'auth.password.changed': 'The password of your account was changed.',
  'auth.mfa.enrolled': 'An authenticator app was set up for your account.',
  'auth.lockout': 'Your account was temporarily blocked after repeated failed attempts to sign in or to confirm your identity.',
  'auth.signing_key.revoked': 'Your approval signing key was revoked. You get a new one the next time you sign in with your password.',
};

export function securityNoticeText(action: string): string {
  return lookup(SECURITY_NOTICE_TEXT, action) ?? `${auditActionLabel(action)}.`;
}

export function auditActionLabel(action: string): string {
  return lookup(AUDIT_ACTION_LABELS, action) ?? action;
}
