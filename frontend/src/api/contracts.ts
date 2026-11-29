/**
 * TypeScript mirror of the enumerations in `paycheck/contracts.py`.
 *
 * Every list here is checked against the Python source by `tests/contract/contracts-drift.test.ts`, so a
 * back-end change to an enum or to REASON_CATALOG fails the front-end test suite instead of silently
 * rendering an unknown value.
 */

export const AUTH_RESULTS = ['pass', 'fail', 'softfail', 'neutral', 'none', 'temperror', 'permerror', 'policy'] as const;
export type AuthResult = (typeof AUTH_RESULTS)[number];

export const DMARC_POLICIES = ['none', 'quarantine', 'reject'] as const;
export type DmarcPolicy = (typeof DMARC_POLICIES)[number];

export const ROLES = ['FINANCE_CLERK', 'FINANCE_APPROVER', 'SECURITY_AUDITOR', 'SYSTEM_ADMIN'] as const;
export type Role = (typeof ROLES)[number];

/** Role combinations a single user may never hold (separation of duties). Enforced by the API and DB too. */
export const TOXIC_ROLE_PAIRS: readonly (readonly [Role, Role])[] = [
  ['SYSTEM_ADMIN', 'FINANCE_CLERK'],
  ['SYSTEM_ADMIN', 'FINANCE_APPROVER'],
  ['SECURITY_AUDITOR', 'FINANCE_CLERK'],
  ['SECURITY_AUDITOR', 'FINANCE_APPROVER'],
];

export const INVOICE_STATES = [
  'RECEIVED',
  'ANALYSIS_FAILED',
  'READY',
  'HELD',
  'VERIFIED',
  'STAGE1_APPROVED',
  'AUTHORISED',
  'BATCHED',
  'REJECTED',
] as const;
export type InvoiceState = (typeof INVOICE_STATES)[number];

export const CORRECTABLE_STATES: ReadonlySet<InvoiceState> = new Set(['READY', 'HELD', 'VERIFIED', 'STAGE1_APPROVED']);
export const TERMINAL_STATES: ReadonlySet<InvoiceState> = new Set(['BATCHED', 'REJECTED']);

export const RISK_BANDS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type RiskBand = (typeof RISK_BANDS)[number];

/** Band boundaries (inclusive lower bounds) - mirrors `band_for_score`. */
export const BAND_RANGES: Readonly<Record<RiskBand, readonly [number, number]>> = {
  LOW: [0, 29],
  MEDIUM: [30, 59],
  HIGH: [60, 84],
  CRITICAL: [85, 100],
};

export function bandForScore(score: number): RiskBand {
  if (!Number.isInteger(score) || score < 0 || score > 100) {
    throw new RangeError('risk score must be an integer within 0..100');
  }
  if (score >= 85) return 'CRITICAL';
  if (score >= 60) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

export const CALLBACK_OUTCOMES = ['CONFIRMED', 'DENIED', 'NO_ANSWER'] as const;
export type CallbackOutcome = (typeof CALLBACK_OUTCOMES)[number];

export const APPROVAL_DECISIONS = ['APPROVE', 'REJECT'] as const;
export type ApprovalDecision = (typeof APPROVAL_DECISIONS)[number];

export const FIELD_NAMES = [
  'supplier_name',
  'invoice_number',
  'invoice_date',
  'due_date',
  'total_amount',
  'currency',
  'vat_number',
  'sort_code',
  'account_number',
  'iban',
  'account_name',
  'phone',
  'email',
  'company_number',
] as const;
export type FieldName = (typeof FIELD_NAMES)[number];

export const BANK_FIELDS: ReadonlySet<FieldName> = new Set(['sort_code', 'account_number', 'iban', 'account_name']);
/** Encrypted at rest and masked on the wire unless revealed (UK GDPR Art. 32). */
export const ENCRYPTED_FIELDS: ReadonlySet<FieldName> = new Set([...BANK_FIELDS, 'phone', 'email']);

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const REASON_CODES = [
  'SPF_FAIL',
  'DKIM_MISSING',
  'DKIM_FAIL',
  'DMARC_FAIL',
  'DMARC_WEAK_POLICY',
  'DMARC_TEMPERROR',
  'SENDER_DOMAIN_UNKNOWN',
  'LOOKALIKE_DOMAIN',
  'NEW_DOMAIN',
  'REPLY_TO_MISMATCH',
  'RETURN_PATH_MISMATCH',
  'DISPLAY_NAME_SPOOF',
  'FREE_WEBMAIL',
  'HEADER_ANOMALY',
  'URGENCY_LANGUAGE',
  'BANK_CHANGE_LANGUAGE',
  'EMAIL_MISSING',
  'PDF_ACTIVE_CONTENT',
  'PDF_INCREMENTAL_UPDATE',
  'PDF_PRODUCER_CHANGED',
  'PDF_METADATA_ANOMALY',
  'PDF_VISUAL_MISMATCH',
  'OCR_LOW_CONFIDENCE',
  'IBAN_INCONSISTENT',
  'VAT_INVALID',
  'VAT_MISMATCH',
  'PHONE_MISMATCH',
  'BANK_DETAILS_INVALID',
  'BANK_DETAILS_CHANGED',
  'UNPROVEN_MANDATE',
  'CALLBACK_NUMBER_RECENTLY_CHANGED',
  'DOCUMENT_NOT_IN_EMAIL',
  'NO_ACTIVE_MANDATE',
  'RECENT_MANDATE_CHANGE',
  'FREQUENT_MANDATE_CHANGES',
  'MULE_ACCOUNT_REUSE',
  'AMOUNT_ANOMALY',
  'THRESHOLD_AVOIDANCE',
  'ROUND_AMOUNT',
  'UNUSUAL_INTERVAL',
  'INVOICE_NUMBER_ANOMALY',
  'DUPLICATE_INVOICE',
  'NEW_SUPPLIER',
  'SUPPLIER_UNMATCHED',
  'OFF_HOURS',
  'WEEKEND_SUBMISSION',
  'ML_HIGH_RISK',
  'ANOMALY_OUTLIER',
] as const;
export type ReasonCode = (typeof REASON_CODES)[number];

export interface ReasonInfo {
  readonly title: string;
  readonly severity: Severity;
  readonly description: string;
}

/** Plain-English titles and severities, verbatim from `REASON_CATALOG` (checked by the drift test). */
export const REASON_CATALOG: Readonly<Record<ReasonCode, ReasonInfo>> = {
  SPF_FAIL: { title: 'SPF failed', severity: 'high', description: "The sending server is not authorised by the sender domain's SPF record." },
  DKIM_MISSING: { title: 'No DKIM signature', severity: 'medium', description: 'The email carries no DKIM signature, so its content and origin are unauthenticated.' },
  DKIM_FAIL: { title: 'DKIM signature invalid', severity: 'high', description: 'A DKIM signature is present but does not verify; the message may have been altered or forged.' },
  DMARC_FAIL: { title: 'DMARC failed', severity: 'critical', description: 'Neither SPF nor DKIM authenticated the visible From domain (RFC 7489 alignment failed).' },
  DMARC_WEAK_POLICY: { title: 'Weak DMARC policy', severity: 'low', description: 'The sender domain publishes no DMARC policy or p=none, so spoofed mail is not rejected upstream.' },
  DMARC_TEMPERROR: { title: 'DMARC could not be checked', severity: 'medium', description: 'DMARC could not be evaluated because of a temporary DNS failure, so the message is not authenticated; re-analyse it later or rely on the call-back.' },
  SENDER_DOMAIN_UNKNOWN: { title: 'Sender domain not on file', severity: 'medium', description: 'The email was not sent from a domain recorded for this supplier.' },
  LOOKALIKE_DOMAIN: { title: 'Lookalike domain', severity: 'critical', description: 'The sender domain closely imitates a known supplier domain (typo, homoglyph, TLD swap or embedding).' },
  NEW_DOMAIN: { title: 'Recently registered domain', severity: 'high', description: 'The sender domain was registered recently; fraud domains are typically days or weeks old.' },
  REPLY_TO_MISMATCH: { title: 'Reply-To differs from sender', severity: 'high', description: 'Replies would go to a different organisation than the visible sender.' },
  RETURN_PATH_MISMATCH: { title: 'Envelope sender mismatch', severity: 'medium', description: 'The SMTP envelope sender (Return-Path) belongs to a different organisation than the From address.' },
  DISPLAY_NAME_SPOOF: { title: 'Display-name impersonation', severity: 'high', description: 'The display name claims a known supplier or contains an address that differs from the real sender.' },
  FREE_WEBMAIL: { title: 'Free webmail sender', severity: 'medium', description: "The sender uses a free webmail provider rather than the supplier's corporate domain." },
  HEADER_ANOMALY: { title: 'Header anomalies', severity: 'medium', description: 'Structural header anomalies (duplicate From, Message-ID mismatch, implausible Date) were found.' },
  URGENCY_LANGUAGE: { title: 'Pressure language', severity: 'low', description: 'The message uses urgency or secrecy language typical of social-engineering attempts.' },
  BANK_CHANGE_LANGUAGE: { title: 'Bank-change request in email', severity: 'medium', description: 'The email text announces new or changed bank details.' },
  EMAIL_MISSING: { title: 'No email provenance', severity: 'low', description: 'No original email was supplied, so sender authenticity could not be checked.' },
  PDF_ACTIVE_CONTENT: { title: 'Active content in PDF', severity: 'high', description: 'The PDF contains JavaScript, launch actions, embedded files or similar active content.' },
  PDF_INCREMENTAL_UPDATE: { title: 'PDF edited after creation', severity: 'high', description: 'The PDF contains incremental updates, consistent with post-issue editing.' },
  PDF_PRODUCER_CHANGED: { title: 'Unusual PDF producer', severity: 'medium', description: "The software that produced this PDF differs from the supplier's previous invoices." },
  PDF_METADATA_ANOMALY: { title: 'PDF metadata anomaly', severity: 'low', description: 'PDF creation and modification metadata are inconsistent.' },
  PDF_VISUAL_MISMATCH: { title: 'Invoice text differs from what is displayed', severity: 'critical', description: "The PDF's text layer contradicts the rendered page (hidden, overprinted or substituted text) - a sign of document manipulation." },
  OCR_LOW_CONFIDENCE: { title: 'Low extraction confidence', severity: 'medium', description: 'Bank details were extracted with low confidence and must be checked by eye.' },
  IBAN_INCONSISTENT: { title: 'IBAN contradicts sort code/account', severity: 'critical', description: 'The IBAN embeds a different sort code or account number from those printed on the invoice.' },
  VAT_INVALID: { title: 'Invalid VAT number', severity: 'high', description: 'The VAT registration number fails HMRC check-digit validation.' },
  VAT_MISMATCH: { title: 'VAT number differs from ledger', severity: 'high', description: "The VAT number on the invoice differs from the supplier's recorded VAT number." },
  PHONE_MISMATCH: { title: 'Unrecognised phone number', severity: 'medium', description: 'The invoice shows a phone number that is not on file. Never call it to verify bank details.' },
  BANK_DETAILS_INVALID: { title: 'Unusable bank details', severity: 'high', description: 'Bank details are printed on the invoice but fail validation, so the payee cannot be checked against the ledger.' },
  BANK_DETAILS_CHANGED: { title: 'Bank details changed', severity: 'critical', description: 'The payee bank details differ from the verified mandate on the supplier ledger.' },
  UNPROVEN_MANDATE: { title: 'First payment to these bank details', severity: 'high', description: 'No payment has ever been made to this mandate; the first payment is held for independent call-backs, however the mandate was activated.' },
  CALLBACK_NUMBER_RECENTLY_CHANGED: {
    title: 'Call-back number recently changed',
    severity: 'critical',
    description:
      'The supplier\'s call-back numbers changed shortly before this change of bank details - the classic e-mail compromise sequence ("call our new number", then new bank details). Confirm only through a number that was on file before the change, and treat any request to use a new number as suspect.',
  },
  DOCUMENT_NOT_IN_EMAIL: { title: 'Document not attached to the email', severity: 'medium', description: "The uploaded document is not one of the email's attachments, so the email's authentication does not vouch for it and was ignored." },
  NO_ACTIVE_MANDATE: { title: 'No verified mandate', severity: 'high', description: 'The supplier has no verified bank mandate on file.' },
  RECENT_MANDATE_CHANGE: { title: 'Recent mandate change', severity: 'medium', description: "The supplier's bank details changed recently." },
  FREQUENT_MANDATE_CHANGES: { title: 'Frequent mandate changes', severity: 'high', description: "The supplier's bank details have changed several times recently." },
  MULE_ACCOUNT_REUSE: { title: 'Account used by another supplier', severity: 'critical', description: 'The destination account is already associated with a different supplier (possible mule account).' },
  AMOUNT_ANOMALY: { title: 'Unusual amount', severity: 'medium', description: "The amount is far outside this supplier's normal range." },
  THRESHOLD_AVOIDANCE: { title: 'Just below approval threshold', severity: 'medium', description: 'The amount sits just below the high-value approval threshold.' },
  ROUND_AMOUNT: { title: 'Round-number amount', severity: 'info', description: 'The amount is an exact round number.' },
  UNUSUAL_INTERVAL: { title: 'Unusual billing interval', severity: 'low', description: "The time since the supplier's previous invoice is unusual." },
  INVOICE_NUMBER_ANOMALY: { title: 'Invoice number out of sequence', severity: 'medium', description: "The invoice number does not follow the supplier's numbering pattern or sequence." },
  DUPLICATE_INVOICE: { title: 'Possible duplicate invoice', severity: 'high', description: 'An invoice with the same number, or the same amount within a short window, already exists.' },
  NEW_SUPPLIER: { title: 'New supplier', severity: 'low', description: 'There is little payment history for this supplier.' },
  SUPPLIER_UNMATCHED: { title: 'Supplier not recognised', severity: 'high', description: 'The invoice could not be matched to a supplier on the ledger.' },
  OFF_HOURS: { title: 'Outside business hours', severity: 'low', description: 'The invoice arrived outside normal business hours.' },
  WEEKEND_SUBMISSION: { title: 'Weekend submission', severity: 'info', description: 'The invoice arrived at the weekend.' },
  ML_HIGH_RISK: { title: 'Model risk score high', severity: 'high', description: 'The fraud model scored this invoice above the hold threshold.' },
  ANOMALY_OUTLIER: { title: 'Statistical outlier', severity: 'medium', description: 'The invoice is an outlier relative to normal invoices (Isolation Forest).' },
};

const REASON_SET: ReadonlySet<string> = new Set(REASON_CODES);

export function isReasonCode(value: string): value is ReasonCode {
  return REASON_SET.has(value);
}

/** Title for a reason code, tolerating codes newer than this build (shown verbatim, never as HTML). */
export function reasonTitle(code: string): string {
  return isReasonCode(code) ? REASON_CATALOG[code].title : code;
}

/** Unknown (newer) codes get a generic explanation rather than breaking the approval form. */
export function reasonDescription(code: string): string {
  return isReasonCode(code)
    ? REASON_CATALOG[code].description
    : 'A risk indicator this version of the console does not describe yet. Check the reasons on the Overview tab before you sign.';
}

export function reasonSeverity(code: string): Severity {
  return isReasonCode(code) ? REASON_CATALOG[code].severity : 'medium';
}

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
