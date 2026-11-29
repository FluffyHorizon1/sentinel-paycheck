/**
 * Seed data for the development-only mock API. Every organisation, person, phone number and bank
 * account is fictional. Phone numbers use Ofcom's drama ranges (01632 960xxx, 0117 496 0xxx,
 * 07700 900xxx); the client organisation is Harbourside Accountancy Ltd, as in docs/specs/FIXTURES.md.
 */
import { REASON_CATALOG } from '../api/contracts';
import type { FieldName, InvoiceState, ReasonCode, Role } from '../api/contracts';
import type {
  ApprovalView,
  AuditEventView,
  CallbackContactView,
  CallbackView,
  CheckpointView,
  ContactSource,
  ContactStatus,
  ContactViewSource,
  DocumentView,
  EmailAuthView,
  ExportView,
  FeatureContributionView,
  FieldSource,
  FieldValidation,
  ReasonSource,
  ReasonView,
  RiskView,
  UserRef,
  VisualCheck,
} from '../api/types';
import { bboxFor } from './pageImage';
import type { FullBank } from './util';
import { dateDaysAgo, gbIban, hexFrom, isoDaysAgo, isoMinutesAgo, maskPhone, prng, uuidFrom } from './util';

export const MOCK_PASSWORD = 'paycheck-demo';
export const MODEL_ID = 'gb-20261125-1a2b3c';
export const HOLD_THRESHOLD = 55;

export interface MockUser {
  id: string;
  username: string;
  display_name: string;
  roles: Role[];
  password: string;
  mfa_enrolled: boolean;
  /** Administrator-set password that must be replaced at the next sign-in (stage password_change_required). */
  must_change_password: boolean;
  is_active: boolean;
  locked_until: string | null;
  created_at: string;
  key_fingerprint: string;
  failed_logins: number;
  /**
   * After an authenticator reset: the one-time recovery code that replaced the password (canonical form),
   * its expiry and, once redeemed by a sign-in, that session's creation instant (the only session that may
   * then complete the password change). Never part of any view.
   */
  recovery?: { code: string; expiresAt: number; redeemedBy: number | null } | null;
}

/**
 * A call-back number. The source notes and retirement reason are write-only (encrypted at rest on the
 * server) and never appear in a view.
 */
export interface MockContact {
  id: string;
  label: string;
  phone: string;
  status: ContactStatus;
  source: ContactViewSource;
  source_note: string;
  proposed_by_id: string | null;
  proposed_at: string;
  /** The verifier whose signature completed the verification (null until then, and for an import). */
  verified_by_id: string | null;
  verified_at: string | null;
  /** Every approver who has signed a verification, oldest first (empty for an import). */
  verifier_ids: string[];
  /** Distinct approver verifications the number needs: 2 by default, 0 for a historical import. */
  verifications_required: number;
  verification_source: ContactSource | null;
  verification_note: string | null;
  /** Whether the verification attestations re-verify (false while pending, or after tampering). */
  signature_valid: boolean;
  retired_at: string | null;
  retire_reason: string | null;
}

export type MandateStatus = 'PROPOSED' | 'ACTIVE' | 'SUPERSEDED' | 'REJECTED';

export interface MockMandate {
  id: string;
  version: number;
  status: MandateStatus;
  source: 'ONBOARDING' | 'INVOICE' | 'HISTORICAL_IMPORT' | 'MANUAL';
  proposed_at: string;
  proposed_by_id: string | null;
  proposed_by: string | null;
  activated_at: string | null;
  /** Display name of the approver who activated it (as paycheck/policy/views.py supplier_detail). */
  activated_by?: string | null;
  superseded_at?: string | null;
  bank: FullBank;
}

export interface MockSupplier {
  id: string;
  legal_name: string;
  trading_name: string | null;
  domains: string[];
  vat_number: string | null;
  companies_house_number: string | null;
  is_sole_trader: boolean;
  status: 'ACTIVE' | 'SUSPENDED' | 'ARCHIVED';
  /** The supplier's creator may not confirm its call-backs (null for the historical ledger import). */
  created_by_id: string | null;
  contacts: MockContact[];
  mandates: MockMandate[];
}

export interface MockField {
  name: FieldName;
  value: string | null;
  confidence: number;
  source: FieldSource;
  validation: FieldValidation;
  low_confidence: boolean;
  page: number | null;
  bbox: number[] | null;
  visual_check: VisualCheck;
}

export interface MockInvoice {
  id: string;
  supplierId: string | null;
  invoice_number: string | null;
  invoice_date: string | null;
  amount_pence: number | null;
  currency: string;
  state: InvoiceState;
  state_version: number;
  risk: RiskView | null;
  hold_required: boolean;
  uploaded_by: UserRef | null;
  submitted_at: string;
  document: DocumentView | null;
  email: EmailAuthView;
  fields: MockField[];
  incoming: FullBank | null;
  callbacks: CallbackView[];
  approvals: ApprovalView[];
  required_acknowledgements: ReasonCode[];
  lines: { description: string; amount: string }[];
  scanned: boolean;
  file_name: string | null;
  /** Independent CONFIRMED call-backs required: 2 for a payee change or a first payment to a mandate. */
  callbacks_required: number;
  /** Who proposed the payee mandate, where known (a corrector of the bank details becomes its proposer). */
  payee_proposed_by_id?: string | null;
}

export interface MockExport extends ExportView {
  invoice_ids: string[];
}

export interface MockDatabase {
  now: number;
  users: MockUser[];
  suppliers: MockSupplier[];
  invoices: MockInvoice[];
  exports: MockExport[];
  audit: AuditEventView[];
  checkpoints: CheckpointView[];
  usedCodes: Map<string, Set<string>>;
  random: () => number;
}

/** Fixed ids so tests and deep links are stable. */
export const IDS = {
  users: {
    amy: '0f1e2d3c-4b5a-4968-8776-655443322110',
    dan: '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
    ben: '2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e',
    cara: '3c4d5e6f-7a8b-4c9d-8e1f-2a3b4c5d6e7f',
    sam: '4d5e6f7a-8b9c-4d0e-9f2a-3b4c5d6e7f80',
    eve: '5e6f7a8b-9c0d-4e1f-8a3b-4c5d6e7f8091',
    nia: '6f7a8b9c-0d1e-4f2a-9b4c-5d6e7f8091a2',
    lee: '7a8b9c0d-1e2f-4a3b-8c5d-6e7f8091a2b3',
    fay: '8b9c0d1e-2f3a-4b4c-9d6e-7f8091a2b3c4',
    rita: '9c0d1e2f-3a4b-4c5d-8e7f-8091a2b3c4d5',
  },
  suppliers: {
    acme: 'a1000000-0000-4000-8000-000000000001',
    northwind: 'a1000000-0000-4000-8000-000000000002',
    brightwater: 'a1000000-0000-4000-8000-000000000003',
    kestrel: 'a1000000-0000-4000-8000-000000000004',
    harbour: 'a1000000-0000-4000-8000-000000000005',
    moorland: 'a1000000-0000-4000-8000-000000000006',
  },
  invoices: {
    lookalike: 'b2000000-0000-4000-8000-000000000001',
    spoof: 'b2000000-0000-4000-8000-000000000002',
    tampered: 'b2000000-0000-4000-8000-000000000003',
    threshold: 'b2000000-0000-4000-8000-000000000004',
    routine: 'b2000000-0000-4000-8000-000000000005',
    /** Genuine bank change with one of its two independent call-backs confirmed. */
    oneOfTwo: 'b2000000-0000-4000-8000-000000000006',
    stage1: 'b2000000-0000-4000-8000-000000000007',
    stage1Acks: 'b2000000-0000-4000-8000-000000000008',
    authorisedA: 'b2000000-0000-4000-8000-000000000009',
    authorisedB: 'b2000000-0000-4000-8000-000000000010',
    batched: 'b2000000-0000-4000-8000-000000000011',
    denied: 'b2000000-0000-4000-8000-000000000012',
    failed: 'b2000000-0000-4000-8000-000000000013',
    ocr: 'b2000000-0000-4000-8000-000000000014',
  },
  kestrelProposal: 'c3000000-0000-4000-8000-000000000042',
} as const;

function user(id: string, username: string, display: string, roles: Role[], now: number, extra: Partial<MockUser> = {}): MockUser {
  const random = prng(username.length * 7919 + username.charCodeAt(0));
  return {
    id,
    username,
    display_name: display,
    roles,
    password: MOCK_PASSWORD,
    mfa_enrolled: true,
    must_change_password: false,
    is_active: true,
    locked_until: null,
    created_at: isoDaysAgo(now, 400 - username.length * 9),
    key_fingerprint: `SHA256:${hexFrom(random, 64)}`,
    failed_logins: 0,
    ...extra,
  };
}

export function ref(u: MockUser): UserRef {
  return { id: u.id, display_name: u.display_name };
}

function bank(sort: string | null, account: string | null, bankCode: string | null, name: string, explicitIban?: string | null): FullBank {
  const iban = explicitIban !== undefined ? explicitIban : sort && account && bankCode ? gbIban(bankCode, sort, account) : null;
  return { sort_code: sort, account_number: account, iban, account_name: name };
}

function reason(code: ReasonCode, source: ReasonSource, contribution: number, detail = ''): ReasonView {
  const info = REASON_CATALOG[code];
  return { code, title: info.title, severity: info.severity, source, contribution, detail };
}

function contributions(rows: readonly [string, number, number][]): FeatureContributionView[] {
  return rows.map(([feature, value, contribution]) => ({ feature, value, contribution }));
}

function bandOf(score: number): RiskView['band'] {
  return score >= 85 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 30 ? 'MEDIUM' : 'LOW';
}

export function riskView(now: number, score: number, reasons: ReasonView[], extra: Partial<RiskView> = {}): RiskView {
  const merged = {
    score,
    band: bandOf(score),
    ml_probability: Math.min(0.999, Math.max(0.001, score / 100 - 0.02)),
    anomaly_score: Math.round((0.2 + score / 160) * 1000) / 1000,
    anomaly_flag: score >= 85,
    rule_floor: reasons.some((r) => r.source === 'rule' && (r.severity === 'critical' || r.severity === 'high')) ? 60 : 0,
    hold_required: score >= HOLD_THRESHOLD,
    reasons,
    contributions: [],
    model_id: MODEL_ID,
    scorer: 'native' as RiskView['scorer'],
    assessed_at: isoMinutesAgo(now, 5),
    ...extra,
  };
  // As in paycheck/risk/engine.py: ml_score = round(100 * p) and the model's validated hold threshold,
  // both null when no model scored the invoice (rules only).
  const modelled = merged.ml_probability !== null && merged.scorer !== 'rules-only';
  return {
    ...merged,
    ml_score: extra.ml_score !== undefined ? extra.ml_score : modelled ? Math.round(100 * (merged.ml_probability ?? 0)) : null,
    hold_threshold_applied: extra.hold_threshold_applied !== undefined ? extra.hold_threshold_applied : modelled ? HOLD_THRESHOLD : null,
  };
}

const NO_EMAIL: EmailAuthView = {
  boundary_trust: null,
  present: false,
  from_address: null,
  from_display_name: null,
  from_domain: null,
  reply_to_domain: null,
  return_path_domain: null,
  spf: null,
  dkim: null,
  dkim_domain: null,
  dmarc: null,
  dmarc_policy: null,
  lookalike: null,
  domain_age_days: null,
  findings: ['EMAIL_MISSING'],
};

/** Uploaded .eml files are the norm; `sealed` is for mail that arrived through the ARC-sealing gateway. */
function genuineEmail(
  address: string,
  display: string,
  policy: EmailAuthView['dmarc_policy'] = 'reject',
  ageDays = 4200,
  trust: EmailAuthView['boundary_trust'] = 'uploaded',
): EmailAuthView {
  const domain = address.split('@')[1] ?? null;
  return {
    boundary_trust: trust,
    present: true,
    from_address: address,
    from_display_name: display,
    from_domain: domain,
    reply_to_domain: null,
    return_path_domain: domain,
    spf: 'pass',
    dkim: 'pass',
    dkim_domain: domain,
    dmarc: 'pass',
    dmarc_policy: policy,
    lookalike: null,
    domain_age_days: ageDays,
    findings: policy === 'none' ? ['DMARC_WEAK_POLICY'] : [],
  };
}

function pdf(random: () => number, producer: string | null, extra: Partial<DocumentView> = {}): DocumentView {
  return {
    sha256: hexFrom(random, 64),
    media_type: 'application/pdf',
    size_bytes: 38_000 + Math.floor(random() * 40_000),
    page_count: 1,
    ocr_used: false,
    producer,
    incremental_updates: 0,
    active_content: false,
    risk_flags: [],
    ...extra,
  };
}

function money(pence: number): string {
  return `£${(pence / 100).toLocaleString('en-GB', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function formatSort(sort: string): string {
  return `${sort.slice(0, 2)}-${sort.slice(2, 4)}-${sort.slice(4, 6)}`;
}

function formatDate(iso: string): string {
  const [y, m, d] = iso.split('-');
  return `${d ?? ''}/${m ?? ''}/${y ?? ''}`;
}

interface FieldSpec {
  supplierName: string | null;
  number: string | null;
  date: string | null;
  due: string | null;
  amount: number | null;
  currency?: string;
  vat?: string | null;
  bank: FullBank | null;
  phone?: string | null;
  email?: string | null;
  company?: string | null;
  source?: FieldSource;
  low?: Partial<Record<FieldName, number>>;
  invalid?: FieldName[];
  /** Outcome of the page cross-check where it is not the default ("verified" for PDF money fields). */
  visual?: Partial<Record<FieldName, VisualCheck>>;
}

/** Fields the server re-reads from the rendered page (VERIFIED_FIELDS in paycheck/document/visual.py). */
const PAGE_CHECKED: ReadonlySet<FieldName> = new Set<FieldName>(['sort_code', 'account_number', 'iban', 'total_amount']);

export function buildFields(spec: FieldSpec): MockField[] {
  const source = spec.source ?? 'text-layer';
  const values: [FieldName, string | null][] = [
    ['supplier_name', spec.supplierName],
    ['invoice_number', spec.number],
    ['invoice_date', spec.date],
    ['due_date', spec.due],
    ['total_amount', spec.amount === null ? null : String(spec.amount)],
    ['currency', spec.currency ?? 'GBP'],
    ['vat_number', spec.vat ?? null],
    ['sort_code', spec.bank?.sort_code ?? null],
    ['account_number', spec.bank?.account_number ?? null],
    ['iban', spec.bank?.iban ?? null],
    ['account_name', spec.bank?.account_name ?? null],
    ['phone', spec.phone ?? null],
    ['email', spec.email ?? null],
    ['company_number', spec.company ?? null],
  ];
  return values
    .filter(([, value]) => value !== null)
    .map(([name, value]) => {
      const visual = spec.visual?.[name] ?? (source === 'text-layer' && PAGE_CHECKED.has(name) ? 'verified' : 'not-applicable');
      // "unconfirmed" caps confidence at 0.3 so OCR_LOW_CONFIDENCE forces an eyes-on check; "override"
      // means the visible value replaced the text-layer one, so it now comes from OCR of the page.
      const low = visual === 'unconfirmed' ? Math.min(0.3, spec.low?.[name] ?? 0.3) : spec.low?.[name];
      const confidence = low ?? (source === 'ocr' ? 0.9 : visual === 'override' ? 0.78 : 0.97);
      return {
        name,
        value,
        confidence,
        source: visual === 'override' ? 'ocr' : source,
        validation: spec.invalid?.includes(name) ? 'invalid' : ['sort_code', 'account_number', 'iban', 'vat_number', 'invoice_date'].includes(name) ? 'valid' : 'unchecked',
        low_confidence: low !== undefined,
        page: 0,
        bbox: bboxFor(name),
        visual_check: visual,
      };
    });
}

/** What the page image prints for each field (human formats, not the normalised values). */
export function printedValues(fields: readonly MockField[]): Partial<Record<FieldName, string>> {
  const out: Partial<Record<FieldName, string>> = {};
  for (const field of fields) {
    if (field.value === null) continue;
    if (field.name === 'total_amount') out.total_amount = money(Number(field.value));
    else if (field.name === 'invoice_date' || field.name === 'due_date') out[field.name] = formatDate(field.value);
    else if (field.name === 'sort_code') out.sort_code = formatSort(field.value);
    else if (field.name === 'iban') out.iban = field.value.replace(/(.{4})/g, '$1 ').trim();
    else if (field.name === 'phone') out.phone = field.value.replace(/^\+44/, '0').replace(/^(\d{5})(\d{6})$/, '$1 $2');
    else out[field.name] = field.value;
  }
  return out;
}

function approval(random: () => number, stage: 1 | 2, by: MockUser, at: string, acknowledged: ReasonCode[] = []): ApprovalView {
  return {
    id: uuidFrom(random),
    stage,
    decision: 'APPROVE',
    approver: ref(by),
    signed_at: at,
    signature_valid: true,
    key_fingerprint: by.key_fingerprint,
    acknowledged,
    invalidated: false,
  };
}

/** As paycheck/policy/views.py contact_view: masked number, proposer and verifier as user references. */
export function contactViewOf(contact: MockContact, users: readonly MockUser[]): CallbackContactView {
  const person = (id: string | null) => {
    const found = id ? users.find((u) => u.id === id) : undefined;
    return found ? ref(found) : null;
  };
  return {
    id: contact.id,
    label: contact.label,
    phone_masked: maskPhone(contact.phone),
    status: contact.status,
    source: contact.source,
    proposed_by: person(contact.proposed_by_id),
    proposed_at: contact.proposed_at,
    verified_by: person(contact.verified_by_id),
    verified_at: contact.verified_at,
    signature_valid: contact.signature_valid,
    verifiers: contact.verifier_ids.map(person).filter((found) => found !== null),
    verifications_required: contact.verifications_required,
  };
}

/**
 * A recorded call-back. `signatureValid: false` stands for a record whose signed statement no longer
 * verifies (for example an outcome edited in the database after it was signed): it is never counted.
 */
function callback(
  random: () => number,
  outcome: CallbackView['outcome'],
  by: MockUser,
  at: string,
  contact: MockContact,
  allChecked: boolean,
  users: readonly MockUser[],
  signatureValid = true,
): CallbackView {
  return {
    id: uuidFrom(random),
    outcome,
    performed_by: ref(by),
    performed_at: at,
    contact: contactViewOf(contact, users),
    checks: {
      used_number_on_file: true,
      ignored_invoice_contact_details: true,
      confirmed_sort_code: allChecked,
      confirmed_account_number: allChecked,
      confirmed_account_name: allChecked,
      confirmed_amount: allChecked,
    },
    invalidated: false,
    signature_valid: signatureValid,
    key_fingerprint: by.key_fingerprint,
  };
}

function hash(input: string): string {
  let out = '';
  for (let seed = 0; out.length < 64; seed += 1) {
    let h = 0x811c9dc5 ^ seed;
    for (let i = 0; i < input.length; i += 1) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    out += h.toString(16).padStart(8, '0');
  }
  return out.slice(0, 64);
}

export function appendAudit(db: MockDatabase, event: Omit<AuditEventView, 'seq' | 'hash' | 'prev_hash'>): AuditEventView {
  const last = db.audit[db.audit.length - 1];
  const seq = (last?.seq ?? 0) + 1;
  const prev = last?.hash ?? '0'.repeat(64);
  const full: AuditEventView = { ...event, seq, prev_hash: prev, hash: hash(`${prev}|${seq}|${event.action}|${event.occurred_at}|${JSON.stringify(event.details)}`) };
  db.audit.push(full);
  return full;
}

export function createDatabase(now = Date.now()): MockDatabase {
  const random = prng(20261125);
  const U = IDS.users;
  const users: MockUser[] = [
    user(U.amy, 'clerk.amy', 'Amy Clerk', ['FINANCE_CLERK'], now),
    user(U.dan, 'clerk.dan', 'Dan Okafor', ['FINANCE_CLERK'], now),
    user(U.ben, 'approver.ben', 'Ben Approver', ['FINANCE_APPROVER'], now),
    user(U.cara, 'approver.cara', 'Cara Singh', ['FINANCE_APPROVER'], now),
    user(U.sam, 'auditor.sam', 'Sam Auditor', ['SECURITY_AUDITOR'], now),
    user(U.eve, 'admin.eve', 'Eve Admin', ['SYSTEM_ADMIN'], now),
    user(U.nia, 'new.starter', 'Nia Starter', ['FINANCE_CLERK'], now, { mfa_enrolled: false, must_change_password: true, created_at: isoDaysAgo(now, 1) }),
    user(U.lee, 'locked.lee', 'Lee Locked', ['FINANCE_CLERK'], now, { locked_until: isoMinutesAgo(now, -20), failed_logins: 5 }),
    user(U.fay, 'former.fay', 'Fay Former', ['FINANCE_CLERK'], now, { is_active: false }),
    // An administrator reset her password but kept her authenticator: MFA first, then the forced change.
    user(U.rita, 'reset.rita', 'Rita Reset', ['FINANCE_APPROVER'], now, { must_change_password: true }),
  ];
  const byId = (id: string): MockUser => {
    const found = users.find((u) => u.id === id);
    if (!found) throw new Error('unknown mock user');
    return found;
  };
  const amy = byId(U.amy);
  const dan = byId(U.dan);
  const ben = byId(U.ben);
  const cara = byId(U.cara);

  const S = IDS.suppliers;
  const acmeBank = bank('601613', '31926819', 'NWBK', 'ACME OFFICE SUPPLIES LTD', 'GB29NWBK60161331926819');
  const northwindBank = bank('309634', '55779911', 'LOYD', 'NORTHWIND LOGISTICS LTD');
  const brightOld = bank('209988', '11223344', 'BARC', 'J RIVERS');
  const brightNew = bank('401276', '61804417', 'HBUK', 'J RIVERS T/A BRIGHTWATER');
  const kestrelBank = bank('070116', '39581127', 'NAIA', 'KESTREL IT CONSULTING LTD');
  const kestrelProposed = bank('608371', '20456781', 'SRLG', 'KESTREL IT CONSULTING LTD');
  const harbourOld = bank('404784', '70012345', 'HBUK', 'HARBOUR CATERING CO');
  const harbourNew = bank('560036', '41998877', 'NWBK', 'HARBOUR CATERING CO');

  const mandate = (id: string, version: number, status: MandateStatus, source: MockMandate['source'], b: FullBank, activatedDaysAgo: number | null, proposer: MockUser | null = null, proposedDaysAgo = activatedDaysAgo ?? 1): MockMandate => ({
    id,
    version,
    status,
    source,
    proposed_at: isoDaysAgo(now, proposedDaysAgo + 1),
    proposed_by_id: proposer?.id ?? null,
    proposed_by: proposer?.display_name ?? null,
    activated_at: activatedDaysAgo === null ? null : isoDaysAgo(now, activatedDaysAgo),
    bank: b,
  });
  /**
   * Call-back numbers. A number is PENDING until two approvers other than its proposer have each verified it
   * (review round 3, R3-1), RETIRED once retired; `tampered` stands for verification attestations that no
   * longer verify. Who proposed and who verified each number is chosen so that the seeded call-backs respect
   * separation of duties: the approver named as `verifier` completed the verification, and Rita - who takes
   * no part in any seeded call-back - gave the other one.
   */
  interface NumberSpec {
    source: ContactViewSource;
    proposer: MockUser | null;
    proposedDaysAgo: number;
    /** The approver who completed the verification, or 'import' for a historical-import number (no verifiers). */
    verifier?: MockUser | 'import';
    verifiedDaysAgo?: number;
    /** A number still pending: the approvers who have verified it so far (fewer than it needs). */
    verifiedSoFar?: readonly MockUser[];
    tampered?: boolean;
    retiredDaysAgo?: number;
  }
  const rita = byId(U.rita);
  const callbackNumber = (id: string, label: string, phone: string, spec: NumberSpec): MockContact => {
    const verified = spec.verifier !== undefined;
    const retired = spec.retiredDaysAgo !== undefined;
    const imported = spec.source === 'HISTORICAL_IMPORT';
    const verifierIds =
      spec.verifier === undefined ? (spec.verifiedSoFar ?? []).map((u) => u.id) : spec.verifier === 'import' ? [] : [rita.id, spec.verifier.id];
    return {
      id, label, phone,
      status: retired ? 'RETIRED' : verified ? 'VERIFIED' : 'PENDING_VERIFICATION',
      source: spec.source, source_note: 'Seed data',
      proposed_by_id: spec.proposer?.id ?? null, proposed_at: isoDaysAgo(now, spec.proposedDaysAgo),
      verified_by_id: spec.verifier === undefined || spec.verifier === 'import' ? null : spec.verifier.id,
      verifier_ids: verifierIds, verifications_required: imported ? 0 : 2,
      verified_at: verified ? isoDaysAgo(now, spec.verifiedDaysAgo ?? spec.proposedDaysAgo) : null,
      verification_source: verified ? 'SIGNED_CONTRACT' : null, verification_note: verified ? 'Seed data' : null,
      signature_valid: verified && spec.tampered !== true,
      retired_at: retired ? isoDaysAgo(now, spec.retiredDaysAgo ?? 0) : null, retire_reason: retired ? 'Line closed' : null,
    };
  };
  // The original numbers draw their ids from `random` as before; numbers added later use their own generator,
  // so every other generated value (ids, hashes) stays the same.
  const extra = prng(31337);
  const contact = (label: string, phone: string, spec: NumberSpec) => callbackNumber(uuidFrom(random), label, phone, spec);
  const added = (label: string, phone: string, spec: NumberSpec) => callbackNumber(uuidFrom(extra), label, phone, spec);

  const suppliers: MockSupplier[] = [
    {
      id: S.acme, legal_name: 'Acme Office Supplies Ltd', trading_name: 'Acme Supplies', domains: ['acme-supplies.co.uk'], vat_number: 'GB980780684',
      companies_house_number: '08123456', is_sole_trader: false, status: 'ACTIVE', created_by_id: null,
      contacts: [
        contact('Accounts office', '+441174960101', { source: 'HISTORICAL_IMPORT', proposer: null, proposedDaysAgo: 610, verifier: 'import', verifiedDaysAgo: 610 }),
        contact('Finance director (direct line)', '+441174960177', { source: 'OFFICIAL_WEBSITE', proposer: amy, proposedDaysAgo: 221, verifier: cara, verifiedDaysAgo: 220 }),
        added('Accounts (new direct line)', '+441174960188', { source: 'PRIOR_VERIFIED_CORRESPONDENCE', proposer: dan, proposedDaysAgo: 1 }),
        added('Switchboard (closed)', '+441174960100', { source: 'HISTORICAL_IMPORT', proposer: null, proposedDaysAgo: 1400, verifier: 'import', verifiedDaysAgo: 1400, retiredDaysAgo: 300 }),
      ],
      mandates: [mandate(uuidFrom(random), 1, 'ACTIVE', 'HISTORICAL_IMPORT', acmeBank, 1395)],
    },
    {
      // Created by Ben, whose own first number was later retired: he may not confirm Northwind call-backs.
      id: S.northwind, legal_name: 'Northwind Logistics Ltd', trading_name: null, domains: ['northwind-logistics.co.uk'], vat_number: 'GB314159260',
      companies_house_number: '09876543', is_sole_trader: false, status: 'ACTIVE', created_by_id: ben.id,
      contacts: [
        contact('Credit control', '+441184960402', { source: 'SIGNED_CONTRACT', proposer: amy, proposedDaysAgo: 401, verifier: cara, verifiedDaysAgo: 400 }),
        added('Accounts payable', '+441184960455', { source: 'OFFICIAL_WEBSITE', proposer: dan, proposedDaysAgo: 60, verifier: ben, verifiedDaysAgo: 59 }),
        added('Credit control (old number)', '+441184960401', { source: 'SIGNED_CONTRACT', proposer: ben, proposedDaysAgo: 801, verifier: cara, verifiedDaysAgo: 800, retiredDaysAgo: 401 }),
      ],
      mandates: [mandate(uuidFrom(random), 1, 'ACTIVE', 'ONBOARDING', northwindBank, 800, cara)],
    },
    {
      id: S.brightwater, legal_name: 'Jamie Rivers', trading_name: 'Brightwater Cleaning Services', domains: ['brightwater-clean.co.uk'], vat_number: null,
      companies_house_number: null, is_sole_trader: true, status: 'ACTIVE', created_by_id: amy.id,
      contacts: [contact('Jamie Rivers (owner, mobile)', '+447700900123', { source: 'SIGNED_CONTRACT', proposer: amy, proposedDaysAgo: 701, verifier: ben, verifiedDaysAgo: 700 })],
      mandates: [
        mandate(uuidFrom(random), 1, 'SUPERSEDED', 'ONBOARDING', brightOld, 700, amy),
        mandate(uuidFrom(random), 2, 'ACTIVE', 'INVOICE', brightNew, 40, dan),
      ],
    },
    {
      // Every state of a call-back number: verified, pending (one proposed by Amy with 1 of 2 verifications, one
      // by Ben with none), retired, and a verified number whose verification signatures no longer verify.
      id: S.kestrel, legal_name: 'Kestrel IT Consulting Ltd', trading_name: 'Kestrel IT', domains: ['kestrel-it.co.uk'], vat_number: 'GB271828182',
      companies_house_number: 'SC612345', is_sole_trader: false, status: 'ACTIVE', created_by_id: ben.id,
      contacts: [
        contact('Service desk', '+441632960555', { source: 'SIGNED_CONTRACT', proposer: ben, proposedDaysAgo: 521, verifier: cara, verifiedDaysAgo: 520 }),
        // One of its two verifications is recorded (Cara's): Ben can complete it, Cara cannot verify it again.
        added('Accounts receivable', '+441632960577', { source: 'OFFICIAL_WEBSITE', proposer: amy, proposedDaysAgo: 2, verifiedSoFar: [cara] }),
        added('Billing manager (mobile)', '+447700900588', { source: 'PRIOR_VERIFIED_CORRESPONDENCE', proposer: ben, proposedDaysAgo: 1 }),
        added('Old service desk', '+441632960500', { source: 'SIGNED_CONTRACT', proposer: ben, proposedDaysAgo: 900, verifier: cara, verifiedDaysAgo: 899, retiredDaysAgo: 521 }),
        added('Out-of-hours line', '+441632960599', { source: 'OTHER', proposer: dan, proposedDaysAgo: 30, verifier: cara, verifiedDaysAgo: 29, tampered: true }),
      ],
      mandates: [
        mandate(uuidFrom(random), 1, 'ACTIVE', 'ONBOARDING', kestrelBank, 520, ben),
        mandate(IDS.kestrelProposal, 2, 'PROPOSED', 'MANUAL', kestrelProposed, null, amy, 1),
      ],
    },
    {
      id: S.harbour, legal_name: 'Harbour Catering Co Ltd', trading_name: 'Harbour Catering', domains: ['harbour-catering.co.uk'], vat_number: 'GB161803398',
      companies_house_number: '07654321', is_sole_trader: false, status: 'ACTIVE', created_by_id: dan.id,
      contacts: [contact('Office manager', '+442079460303', { source: 'SIGNED_CONTRACT', proposer: dan, proposedDaysAgo: 901, verifier: cara, verifiedDaysAgo: 900 })],
      mandates: [mandate(uuidFrom(random), 1, 'ACTIVE', 'ONBOARDING', harbourOld, 900, cara)],
    },
    {
      id: S.moorland, legal_name: 'Moorland Print & Design Ltd', trading_name: null, domains: ['moorland-print.co.uk'], vat_number: null,
      companies_house_number: '12345678', is_sole_trader: false, status: 'SUSPENDED', created_by_id: null, contacts: [], mandates: [],
    },
  ];

  const I = IDS.invoices;
  const invoices: MockInvoice[] = [];
  const add = (
    invoice: Omit<MockInvoice, 'currency' | 'scanned' | 'file_name' | 'lines' | 'callbacks_required'> &
      Partial<Pick<MockInvoice, 'currency' | 'scanned' | 'file_name' | 'lines' | 'callbacks_required'>>,
  ) => {
    invoices.push({
      currency: 'GBP',
      scanned: false,
      file_name: null,
      callbacks_required: invoice.hold_required && ['HELD', 'VERIFIED'].includes(invoice.state) ? 1 : 0,
      lines: [{ description: 'Services as agreed', amount: money(Math.round((invoice.amount_pence ?? 0) / 1.2)) }, { description: 'VAT at 20%', amount: money((invoice.amount_pence ?? 0) - Math.round((invoice.amount_pence ?? 0) / 1.2)) }],
      ...invoice,
    });
  };

  // 1. Lookalike-domain BEC with changed bank details (F1) - HELD, critical.
  const lookalikeBank = bank('040004', '71239904', 'MONZ', 'ACME OFFICE SUPPLIES');
  add({
    id: I.lookalike, supplierId: S.acme, invoice_number: 'ACM-1047', invoice_date: dateDaysAgo(now, 3), amount_pence: 1_248_000,
    state: 'HELD', state_version: 2, hold_required: true, uploaded_by: ref(amy), submitted_at: isoMinutesAgo(now, 25),
    risk: riskView(now, 96, [
      reason('BANK_DETAILS_CHANGED', 'rule', 0.85, 'Sort code and account number differ from the mandate active since February 2023.'),
      reason('LOOKALIKE_DOMAIN', 'rule', 0.9, 'acrne-supplies.co.uk imitates acme-supplies.co.uk.'),
      reason('NEW_DOMAIN', 'model', 0.41, 'Registered 9 days before the email arrived.'),
      reason('REPLY_TO_MISMATCH', 'model', 0.22, 'Replies go to acme-supplies-billing.com.'),
      // PHONE_MISMATCH is never a rule hit: only a model explanation (paycheck/ml/explain.py model_reasons), whose
      // detail names the feature, its value and its contribution - never the number itself.
      reason('PHONE_MISMATCH', 'model', 0.2, 'phone_mismatch=1 (+0.2)'),
      reason('PDF_PRODUCER_CHANGED', 'model', 0.12, 'Previous invoices from this supplier were produced by Xero.'),
      reason('BANK_CHANGE_LANGUAGE', 'model', 0.09),
      reason('URGENCY_LANGUAGE', 'model', 0.05),
      reason('ML_HIGH_RISK', 'model', 0.31),
    ], {
      ml_probability: 0.958, anomaly_score: 0.712, anomaly_flag: true, rule_floor: 85,
      contributions: contributions([
        ['lookalike_score', 0.94, 1.82], ['bank_details_changed', 1, 1.41], ['domain_age_log', 2.303, 0.97], ['reply_to_mismatch', 1, 0.55],
        ['pdf_producer_changed', 1, 0.38], ['sender_domain_known', 0, 0.33], ['urgency_score', 0.62, 0.21], ['phone_mismatch', 1, 0.2],
        ['amount_robust_z', 3.1, 0.18], ['history_count_log', 3.55, -0.42], ['dmarc_pass', 1, -0.27], ['spf_pass', 1, -0.15], ['hour_cos', 0.5, -0.04],
      ]),
    }),
    document: pdf(random, 'Microsoft: Print To PDF'),
    email: {
      present: true, from_address: 'accounts@acrne-supplies.co.uk', from_display_name: 'Acme Supplies Accounts', from_domain: 'acrne-supplies.co.uk',
      reply_to_domain: 'acme-supplies-billing.com', return_path_domain: 'acrne-supplies.co.uk', spf: 'pass', dkim: 'pass', dkim_domain: 'acrne-supplies.co.uk',
      dmarc: 'pass', dmarc_policy: 'none', lookalike: { domain: 'acrne-supplies.co.uk', resembles: 'acme-supplies.co.uk', score: 0.94, techniques: ['homoglyph rn→m'] },
      domain_age_days: 9, findings: ['LOOKALIKE_DOMAIN', 'NEW_DOMAIN', 'REPLY_TO_MISMATCH', 'SENDER_DOMAIN_UNKNOWN', 'BANK_CHANGE_LANGUAGE', 'URGENCY_LANGUAGE', 'DMARC_WEAK_POLICY'],
      boundary_trust: 'sealed',
    },
    fields: buildFields({
      supplierName: 'Acme Office Supplies Ltd', number: 'ACM-1047', date: dateDaysAgo(now, 3), due: dateDaysAgo(now, -4), amount: 1_248_000,
      vat: 'GB980780684', bank: lookalikeBank, phone: '+447700900666', email: 'accounts@acrne-supplies.co.uk', company: '08123456',
    }),
    incoming: lookalikeBank, callbacks_required: 2,
    callbacks: [], approvals: [], required_acknowledgements: ['BANK_DETAILS_CHANGED', 'LOOKALIKE_DOMAIN'],
    lines: [
      { description: 'A4 copier paper, 80gsm (200 reams)', amount: '£5,200.00' },
      { description: 'Toner cartridges, assorted (40)', amount: '£5,200.00' },
      { description: 'VAT at 20%', amount: '£2,080.00' },
    ],
  });

  // 2. Exact-domain spoof failing SPF/DKIM/DMARC (F2) - HELD, no answer on first callback. A later record says
  // Cara confirmed through "Accounts payable", but its signed statement no longer verifies (the row was edited
  // after signing), so it is never counted and the invoice stays held.
  const northwindContact = suppliers[1]?.contacts[0];
  const northwindPayables = suppliers[1]?.contacts[1];
  add({
    id: I.spoof, supplierId: S.northwind, invoice_number: 'NWL-2291', invoice_date: dateDaysAgo(now, 1), amount_pence: 321_540,
    state: 'HELD', state_version: 3, hold_required: true, uploaded_by: ref(dan), submitted_at: isoMinutesAgo(now, 190),
    risk: riskView(now, 81, [
      reason('DMARC_FAIL', 'rule', 0.6, 'Neither SPF nor DKIM authenticated northwind-logistics.co.uk.'),
      reason('SPF_FAIL', 'model', 0.35),
      reason('DKIM_MISSING', 'model', 0.2),
      reason('RETURN_PATH_MISMATCH', 'model', 0.14, 'Envelope sender: bulk-mailer-77.example.'),
      reason('HEADER_ANOMALY', 'model', 0.1, 'Message-ID domain does not match the sender.'),
      reason('DMARC_WEAK_POLICY', 'model', 0.05, 'dmarc_policy_strength=0 (+0.05)'),
    ], {
      contributions: contributions([
        ['dmarc_fail', 1, 1.12], ['spf_fail', 1, 0.74], ['dkim_present', 0, 0.52], ['return_path_mismatch', 1, 0.31], ['header_anomaly_count', 2, 0.24],
        ['history_count_log', 3.9, -0.51], ['bank_details_changed', 0, -0.33], ['sender_domain_known', 1, -0.12],
      ]),
    }),
    document: pdf(random, 'Sage Accounting'),
    email: {
      present: true, from_address: 'accounts@northwind-logistics.co.uk', from_display_name: 'Northwind Logistics', from_domain: 'northwind-logistics.co.uk',
      reply_to_domain: null, return_path_domain: 'bulk-mailer-77.example', spf: 'fail', dkim: 'none', dkim_domain: null, dmarc: 'fail', dmarc_policy: 'none',
      lookalike: null, domain_age_days: 3650, findings: ['DMARC_FAIL', 'SPF_FAIL', 'DKIM_MISSING', 'RETURN_PATH_MISMATCH', 'HEADER_ANOMALY', 'DMARC_WEAK_POLICY'],
      boundary_trust: 'sealed',
    },
    fields: buildFields({ supplierName: 'Northwind Logistics Ltd', number: 'NWL-2291', date: dateDaysAgo(now, 1), due: dateDaysAgo(now, -29), amount: 321_540, vat: 'GB314159260', bank: northwindBank, phone: '+441184960402', company: '09876543' }),
    incoming: northwindBank,
    callbacks: [
      ...(northwindContact ? [callback(random, 'NO_ANSWER', amy, isoMinutesAgo(now, 70), northwindContact, false, users)] : []),
      ...(northwindPayables ? [callback(extra, 'CONFIRMED', cara, isoMinutesAgo(now, 40), northwindPayables, true, users, false)] : []),
    ],
    approvals: [], required_acknowledgements: ['DMARC_FAIL'],
  });

  // 3. Tampered PDF: new sort code and account drawn over the genuine ones (the text layer still holds the
  // genuine values), IBAN left alone, and the account is already used by another supplier (F4).
  const tamperedBank = bank('230580', '12121299', null, 'J RIVERS', brightNew.iban);
  add({
    id: I.tampered, supplierId: S.brightwater, invoice_number: 'BWC-0311', invoice_date: dateDaysAgo(now, 2), amount_pence: 198_000,
    state: 'HELD', state_version: 2, hold_required: true, uploaded_by: ref(amy), submitted_at: isoMinutesAgo(now, 50),
    risk: riskView(now, 91, [
      reason('PDF_VISUAL_MISMATCH', 'rule', 0.85, 'The sort code and account number shown on the page differ from the PDF text layer.'),
      reason('IBAN_INCONSISTENT', 'rule', 0.9, 'The IBAN embeds a different sort code from the one printed.'),
      reason('MULE_ACCOUNT_REUSE', 'rule', 0.9, 'The printed account is already linked to another supplier.'),
      reason('BANK_DETAILS_CHANGED', 'rule', 0.85),
      reason('PDF_INCREMENTAL_UPDATE', 'model', 0.6, 'pdf_incremental_updates=2 (+0.6)'),
      reason('PDF_PRODUCER_CHANGED', 'model', 0.2, 'Previously produced by Wave; this file by iLovePDF.'),
      reason('RECENT_MANDATE_CHANGE', 'model', 0.1),
    ], {
      contributions: contributions([
        ['iban_inconsistent', 1, 1.65], ['pdf_visual_mismatch', 1, 1.44], ['payee_seen_other_supplier', 1, 1.31], ['pdf_incremental_updates', 2, 0.88], ['bank_details_changed', 1, 0.79],
        ['pdf_producer_changed', 1, 0.36], ['days_since_mandate_change_log', 3.71, 0.22], ['dkim_aligned_pass', 1, -0.31], ['dmarc_pass', 1, -0.29],
      ]),
    }),
    document: pdf(random, 'iLovePDF', { incremental_updates: 2, risk_flags: ['incremental-update', 'xmp-producer-mismatch', 'overprinted-text', 'text-layer-visual-mismatch'] }),
    email: genuineEmail('jamie@brightwater-clean.co.uk', 'Jamie Rivers', 'quarantine', 2900),
    fields: buildFields({
      supplierName: 'Brightwater Cleaning Services', number: 'BWC-0311', date: dateDaysAgo(now, 2), due: dateDaysAgo(now, -12), amount: 198_000, bank: tamperedBank,
      phone: '+447700900123', email: 'jamie@brightwater-clean.co.uk', visual: { sort_code: 'hidden-candidate', account_number: 'override' },
    }),
    incoming: tamperedBank, callbacks_required: 2,
    callbacks: [], approvals: [], required_acknowledgements: ['PDF_VISUAL_MISMATCH', 'IBAN_INCONSISTENT', 'MULE_ACCOUNT_REUSE', 'BANK_DETAILS_CHANGED'],
  });

  // 4. Just under the approval threshold and a possible duplicate (F5) - READY, medium.
  add({
    id: I.threshold, supplierId: S.kestrel, invoice_number: 'KIT-7790', invoice_date: dateDaysAgo(now, 1), amount_pence: 995_000,
    state: 'READY', state_version: 1, hold_required: false, uploaded_by: ref(dan), submitted_at: isoMinutesAgo(now, 130),
    risk: riskView(now, 52, [
      reason('DUPLICATE_INVOICE', 'rule', 0.5, 'Same amount as KIT-7789, received four days earlier.'),
      reason('OCR_LOW_CONFIDENCE', 'rule', 0.4, 'The total in the PDF text could not be seen on the rendered page.'),
      reason('DOCUMENT_NOT_IN_EMAIL', 'rule', 0.25, 'The uploaded PDF is not one of the 2 attachments of the uploaded email.'),
      reason('THRESHOLD_AVOIDANCE', 'model', 0.3, '£9,950.00 is 0.5% below the £10,000 high-value threshold.'),
      reason('AMOUNT_ANOMALY', 'model', 0.15),
      reason('ROUND_AMOUNT', 'model', 0.02),
    ], {
      contributions: contributions([
        ['amount_near_threshold', 1, 0.71], ['duplicate_suspect', 1, 0.66], ['amount_robust_z', 4.2, 0.4], ['round_amount', 1, 0.08],
        ['dmarc_pass', 1, -0.3], ['bank_details_changed', 0, -0.36], ['history_count_log', 3.2, -0.38],
      ]),
    }),
    document: pdf(random, 'QuickBooks Online'),
    email: { ...genuineEmail('billing@kestrel-it.co.uk', 'Kestrel IT Billing'), findings: ['DOCUMENT_NOT_IN_EMAIL'] },
    fields: buildFields({
      supplierName: 'Kestrel IT Consulting Ltd', number: 'KIT-7790', date: dateDaysAgo(now, 1), due: dateDaysAgo(now, -29), amount: 995_000, vat: 'GB271828182',
      bank: kestrelBank, phone: '+441632960555', company: 'SC612345', visual: { total_amount: 'unconfirmed' },
    }),
    incoming: kestrelBank, callbacks: [], approvals: [], required_acknowledgements: ['OCR_LOW_CONFIDENCE'],
  });

  // 5. Routine low-risk invoice - READY.
  add({
    id: I.routine, supplierId: S.acme, invoice_number: 'ACM-1046', invoice_date: dateDaysAgo(now, 1), amount_pence: 131_250,
    state: 'READY', state_version: 1, hold_required: false, uploaded_by: ref(amy), submitted_at: isoMinutesAgo(now, 1300),
    risk: riskView(now, 8, [], { contributions: contributions([['history_count_log', 3.55, -0.62], ['dmarc_pass', 1, -0.41], ['bank_details_changed', 0, -0.39], ['amount_robust_z', 0.3, 0.02]]) }),
    document: pdf(random, 'Xero'),
    email: genuineEmail('accounts@acme-supplies.co.uk', 'Acme Supplies Accounts'),
    fields: buildFields({ supplierName: 'Acme Office Supplies Ltd', number: 'ACM-1046', date: dateDaysAgo(now, 1), due: dateDaysAgo(now, -29), amount: 131_250, vat: 'GB980780684', bank: acmeBank, phone: '+441174960101', company: '08123456' }),
    incoming: acmeBank, callbacks: [], approvals: [], required_acknowledgements: [],
  });

  // 6. Genuine bank change: one of the two independent call-backs confirmed (by Amy) - still HELD. Dan uploaded
  // it and Amy has confirmed, so the second call must come from someone else (e.g. Ben or Cara).
  const harbourContact = suppliers[4]?.contacts[0];
  add({
    id: I.oneOfTwo, supplierId: S.harbour, invoice_number: 'HCC-554', invoice_date: dateDaysAgo(now, 2), amount_pence: 276_000,
    state: 'HELD', state_version: 3, hold_required: true, uploaded_by: ref(dan), submitted_at: isoMinutesAgo(now, 1500), callbacks_required: 2,
    risk: riskView(now, 85, [reason('BANK_DETAILS_CHANGED', 'rule', 0.85, 'New account at a different bank.'), reason('BANK_CHANGE_LANGUAGE', 'model', 0.1)], {
      contributions: contributions([['bank_details_changed', 1, 1.38], ['bank_change_language', 1, 0.29], ['dmarc_pass', 1, -0.33], ['history_count_log', 3.0, -0.35]]),
    }),
    document: pdf(random, 'Xero'),
    email: genuineEmail('office@harbour-catering.co.uk', 'Harbour Catering'),
    fields: buildFields({ supplierName: 'Harbour Catering Co Ltd', number: 'HCC-554', date: dateDaysAgo(now, 2), due: dateDaysAgo(now, -28), amount: 276_000, vat: 'GB161803398', bank: harbourNew, phone: '+442079460303', company: '07654321' }),
    incoming: harbourNew,
    callbacks: harbourContact ? [callback(random, 'CONFIRMED', amy, isoMinutesAgo(now, 30), harbourContact, true, users)] : [],
    approvals: [], required_acknowledgements: ['BANK_DETAILS_CHANGED'],
  });

  // 7. Signed by the maker - awaiting stage 2, nothing to acknowledge.
  add({
    id: I.stage1, supplierId: S.northwind, invoice_number: 'NWL-2288', invoice_date: dateDaysAgo(now, 5), amount_pence: 214_000,
    state: 'STAGE1_APPROVED', state_version: 2, hold_required: false, uploaded_by: ref(dan), submitted_at: isoDaysAgo(now, 4),
    risk: riskView(now, 12, [], { contributions: contributions([['history_count_log', 3.9, -0.55], ['dmarc_pass', 1, -0.4]]) }),
    document: pdf(random, 'Sage Accounting'),
    email: genuineEmail('accounts@northwind-logistics.co.uk', 'Northwind Logistics', 'none'),
    fields: buildFields({ supplierName: 'Northwind Logistics Ltd', number: 'NWL-2288', date: dateDaysAgo(now, 5), due: dateDaysAgo(now, -25), amount: 214_000, vat: 'GB314159260', bank: northwindBank }),
    incoming: northwindBank, callbacks: [], approvals: [approval(random, 1, dan, isoDaysAgo(now, 3))], required_acknowledgements: [],
  });

  // 8. Held, verified and signed by the maker - stage 2 must acknowledge two risks.
  const brightContact = suppliers[2]?.contacts[0];
  add({
    id: I.stage1Acks, supplierId: S.brightwater, invoice_number: 'BWC-0309', invoice_date: dateDaysAgo(now, 9), amount_pence: 64_000,
    state: 'STAGE1_APPROVED', state_version: 4, hold_required: true, uploaded_by: ref(amy), submitted_at: isoDaysAgo(now, 8),
    risk: riskView(now, 62, [
      reason('UNPROVEN_MANDATE', 'rule', 0.6, 'Nothing has been paid to this mandate since it was activated 40 days ago.'),
      reason('RECENT_MANDATE_CHANGE', 'model', 0.3, 'days_since_mandate_change_log=3.71 (+0.3)'),
      reason('ML_HIGH_RISK', 'model', 0.25),
      reason('NEW_SUPPLIER', 'model', 0.05),
    ], {
      contributions: contributions([['days_since_mandate_change_log', 3.71, 0.61], ['history_count_log', 1.6, 0.34], ['dmarc_pass', 1, -0.28]]),
    }),
    document: pdf(random, 'Wave'),
    email: genuineEmail('jamie@brightwater-clean.co.uk', 'Jamie Rivers', 'quarantine', 2900),
    fields: buildFields({ supplierName: 'Brightwater Cleaning Services', number: 'BWC-0309', date: dateDaysAgo(now, 9), due: dateDaysAgo(now, -5), amount: 64_000, bank: brightNew }),
    incoming: brightNew,
    callbacks: brightContact
      ? [callback(random, 'CONFIRMED', dan, isoDaysAgo(now, 7), brightContact, true, users), callback(random, 'CONFIRMED', cara, isoDaysAgo(now, 7), brightContact, true, users)]
      : [],
    callbacks_required: 2,
    approvals: [approval(random, 1, amy, isoDaysAgo(now, 6))],
    required_acknowledgements: ['RECENT_MANDATE_CHANGE', 'ML_HIGH_RISK'],
  });

  // 9-10. Authorised, ready for a payment batch.
  add({
    id: I.authorisedA, supplierId: S.brightwater, invoice_number: 'BWC-0310', invoice_date: dateDaysAgo(now, 6), amount_pence: 64_000,
    state: 'AUTHORISED', state_version: 3, hold_required: false, uploaded_by: ref(amy), submitted_at: isoDaysAgo(now, 6),
    risk: riskView(now, 5, []), document: pdf(random, 'Wave'), email: genuineEmail('jamie@brightwater-clean.co.uk', 'Jamie Rivers', 'quarantine', 2900),
    fields: buildFields({ supplierName: 'Brightwater Cleaning Services', number: 'BWC-0310', date: dateDaysAgo(now, 6), due: dateDaysAgo(now, -8), amount: 64_000, bank: brightNew }),
    incoming: brightNew, callbacks: [], approvals: [approval(random, 1, amy, isoDaysAgo(now, 5)), approval(random, 2, ben, isoDaysAgo(now, 4))], required_acknowledgements: [],
  });
  add({
    id: I.authorisedB, supplierId: S.kestrel, invoice_number: 'KIT-7781', invoice_date: dateDaysAgo(now, 12), amount_pence: 480_000,
    state: 'AUTHORISED', state_version: 3, hold_required: false, uploaded_by: ref(dan), submitted_at: isoDaysAgo(now, 11),
    risk: riskView(now, 18, []), document: pdf(random, 'QuickBooks Online'), email: genuineEmail('billing@kestrel-it.co.uk', 'Kestrel IT Billing'),
    fields: buildFields({ supplierName: 'Kestrel IT Consulting Ltd', number: 'KIT-7781', date: dateDaysAgo(now, 12), due: dateDaysAgo(now, -18), amount: 480_000, vat: 'GB271828182', bank: kestrelBank }),
    incoming: kestrelBank, callbacks: [], approvals: [approval(random, 1, dan, isoDaysAgo(now, 10)), approval(random, 2, cara, isoDaysAgo(now, 9))], required_acknowledgements: [],
  });

  // 11. Already paid in a signed batch.
  add({
    id: I.batched, supplierId: S.acme, invoice_number: 'ACM-1044', invoice_date: dateDaysAgo(now, 16), amount_pence: 119_000,
    state: 'BATCHED', state_version: 4, hold_required: false, uploaded_by: ref(amy), submitted_at: isoDaysAgo(now, 15),
    risk: riskView(now, 6, []), document: pdf(random, 'Xero'), email: genuineEmail('accounts@acme-supplies.co.uk', 'Acme Supplies Accounts'),
    fields: buildFields({ supplierName: 'Acme Office Supplies Ltd', number: 'ACM-1044', date: dateDaysAgo(now, 16), due: dateDaysAgo(now, -14), amount: 119_000, vat: 'GB980780684', bank: acmeBank }),
    incoming: acmeBank, callbacks: [], approvals: [approval(random, 1, amy, isoDaysAgo(now, 14)), approval(random, 2, cara, isoDaysAgo(now, 13))], required_acknowledgements: [],
  });

  // 12. The supplier denied sending it on the callback - REJECTED.
  const deniedBank = bank('089299', '65432108', 'COOP', 'NORTHWIND LOGISTICS');
  add({
    id: I.denied, supplierId: S.northwind, invoice_number: 'NWL-2290', invoice_date: dateDaysAgo(now, 8), amount_pence: 840_000,
    state: 'REJECTED', state_version: 3, hold_required: true, uploaded_by: ref(dan), submitted_at: isoDaysAgo(now, 7),
    risk: riskView(now, 93, [reason('BANK_DETAILS_CHANGED', 'rule', 0.85), reason('FREE_WEBMAIL', 'model', 0.3), reason('DISPLAY_NAME_SPOOF', 'model', 0.28)]),
    document: pdf(random, 'Microsoft Word'),
    email: {
      ...genuineEmail('northwind.accounts.dept@freemail.example', 'Northwind Logistics Accounts', 'none', 5000),
      findings: ['FREE_WEBMAIL', 'DISPLAY_NAME_SPOOF', 'SENDER_DOMAIN_UNKNOWN'],
    },
    fields: buildFields({ supplierName: 'Northwind Logistics Ltd', number: 'NWL-2290', date: dateDaysAgo(now, 8), due: dateDaysAgo(now, -1), amount: 840_000, bank: deniedBank }),
    incoming: deniedBank,
    callbacks: northwindContact ? [callback(random, 'DENIED', ben, isoDaysAgo(now, 6), northwindContact, true, users)] : [],
    callbacks_required: 2,
    approvals: [], required_acknowledgements: ['BANK_DETAILS_CHANGED'],
  });

  // 13. Sandbox failure - can be re-analysed by a clerk.
  add({
    id: I.failed, supplierId: null, invoice_number: null, invoice_date: null, amount_pence: null,
    state: 'ANALYSIS_FAILED', state_version: 1, hold_required: true, uploaded_by: ref(amy), submitted_at: isoMinutesAgo(now, 10),
    risk: null, document: null, email: NO_EMAIL, fields: [], incoming: null, callbacks: [], approvals: [], required_acknowledgements: [],
    lines: [], file_name: 'scan-0042.pdf',
  });

  // 14. Scanned image read by OCR with low-confidence fields - READY, medium.
  add({
    id: I.ocr, supplierId: S.harbour, invoice_number: 'HCC-555', invoice_date: dateDaysAgo(now, 3), amount_pence: 84_520,
    state: 'READY', state_version: 1, hold_required: false, uploaded_by: ref(dan), submitted_at: isoMinutesAgo(now, 40),
    risk: riskView(now, 41, [reason('OCR_LOW_CONFIDENCE', 'rule', 0.3, 'Account number and total read at 58-61% confidence.'), reason('EMAIL_MISSING', 'model', 0.12)], {
      contributions: contributions([['extraction_min_conf', 0.58, 0.52], ['email_missing', 1, 0.44], ['ocr_used', 1, 0.18], ['history_count_log', 3.0, -0.35]]),
    }),
    document: pdf(random, null, { media_type: 'image/png', ocr_used: true, size_bytes: 1_402_118 }),
    email: NO_EMAIL,
    fields: buildFields({
      supplierName: 'Harbour Catering Co Ltd', number: 'HCC-555', date: dateDaysAgo(now, 3), due: dateDaysAgo(now, -27), amount: 84_520, vat: 'GB161803398',
      bank: harbourOld, source: 'ocr', low: { total_amount: 0.58, account_number: 0.61, invoice_number: 0.66 },
    }),
    incoming: harbourOld, callbacks: [], approvals: [], required_acknowledgements: [], scanned: true,
  });

  // Historical, already-paid invoices give the queue, analytics and cluster explorer some depth.
  const history = prng(42);
  const historicSuppliers = [suppliers[0], suppliers[1], suppliers[3], suppliers[4]].filter((s): s is MockSupplier => s !== undefined);
  for (let i = 0; i < 60; i += 1) {
    const supplier = historicSuppliers[i % historicSuppliers.length];
    if (!supplier) continue;
    const active = supplier.mandates.find((m) => m.status === 'ACTIVE')?.bank ?? null;
    const days = 20 + Math.floor(history() * 300);
    const amount = 20_000 + Math.floor(history() * 400_000);
    const score = Math.floor(history() * 34);
    const prefix = supplier.legal_name.slice(0, 3).toUpperCase();
    const number = `${prefix}-${String(900 + i).padStart(4, '0')}`;
    add({
      id: uuidFrom(history), supplierId: supplier.id, invoice_number: number, invoice_date: dateDaysAgo(now, days), amount_pence: amount,
      state: i % 17 === 5 ? 'REJECTED' : 'BATCHED', state_version: 4, hold_required: false, uploaded_by: ref(i % 2 === 0 ? amy : dan), submitted_at: isoDaysAgo(now, days - 1),
      risk: riskView(now, score, score >= 30 ? [reason('AMOUNT_ANOMALY', 'model', 0.2)] : []),
      document: pdf(history, 'Xero'),
      email: genuineEmail(`accounts@${supplier.domains[0] ?? 'example.invalid'}`, supplier.trading_name ?? supplier.legal_name),
      fields: buildFields({ supplierName: supplier.legal_name, number, date: dateDaysAgo(now, days), due: dateDaysAgo(now, days - 30), amount, bank: active }),
      incoming: active, callbacks: [],
      approvals: [approval(history, 1, i % 2 === 0 ? amy : dan, isoDaysAgo(now, days - 2)), approval(history, 2, i % 3 === 0 ? cara : ben, isoDaysAgo(now, days - 3))],
      required_acknowledgements: [],
    });
  }

  const batchedInvoice = invoices.find((inv) => inv.id === I.batched);
  const exports: MockExport[] = [
    {
      id: 'd4000000-0000-4000-8000-000000000001', created_by: ref(cara), created_at: isoDaysAgo(now, 12), payment_date: dateDaysAgo(now, 11),
      item_count: 1, total_pence: batchedInvoice?.amount_pence ?? 0, file_sha256: hexFrom(random, 64), signature_b64: btoa(hexFrom(random, 64)).slice(0, 86),
      key_fingerprint: cara.key_fingerprint, signature_valid: true, invoice_ids: [I.batched],
    },
  ];

  const db: MockDatabase = { now, users, suppliers, invoices, exports, audit: [], checkpoints: [], usedCodes: new Map(), random };

  // A plausible, hash-linked audit history.
  const timeline: Omit<AuditEventView, 'seq' | 'hash' | 'prev_hash'>[] = [];
  for (const inv of invoices.slice(0, 14)) {
    const at = Date.parse(inv.submitted_at);
    const actor = inv.uploaded_by;
    timeline.push({ occurred_at: new Date(at).toISOString(), actor, action: 'invoice.uploaded', object_type: 'invoice', object_id: inv.id, details: { media_type: inv.document?.media_type ?? 'application/pdf', email_attached: inv.email.present } });
    timeline.push(
      inv.state === 'ANALYSIS_FAILED'
        ? { occurred_at: new Date(at + 4000).toISOString(), actor: null, action: 'invoice.analysis_failed', object_type: 'invoice', object_id: inv.id, details: { reason: 'sandbox_timeout' } }
        : { occurred_at: new Date(at + 2600).toISOString(), actor: null, action: 'invoice.analysed', object_type: 'invoice', object_id: inv.id, details: { score: inv.risk?.score ?? null, band: inv.risk?.band ?? null, hold: inv.hold_required, model_id: MODEL_ID } },
    );
    for (const cb of inv.callbacks) {
      timeline.push({ occurred_at: cb.performed_at, actor: cb.performed_by, action: 'callback.recorded', object_type: 'invoice', object_id: inv.id, details: { outcome: cb.outcome, contact_id: cb.contact.id } });
      if (cb.outcome === 'DENIED') timeline.push({ occurred_at: cb.performed_at, actor: null, action: 'security.callback_denied', object_type: 'invoice', object_id: inv.id, details: { severity: 'critical' } });
    }
    for (const ap of inv.approvals) {
      timeline.push({ occurred_at: ap.signed_at, actor: ap.approver, action: 'approval.signed', object_type: 'invoice', object_id: inv.id, details: { stage: ap.stage, decision: ap.decision, key_fingerprint: ap.key_fingerprint.slice(0, 23) } });
    }
  }
  for (const u of users.slice(0, 6)) {
    timeline.push({ occurred_at: isoMinutesAgo(now, 300 + u.username.length), actor: ref(u), action: 'auth.login.succeeded', object_type: 'session', object_id: null, details: { method: 'password' } });
    timeline.push({ occurred_at: isoMinutesAgo(now, 299 + u.username.length), actor: ref(u), action: 'auth.mfa.verified', object_type: 'session', object_id: null, details: { method: 'totp' } });
  }
  timeline.push({ occurred_at: isoMinutesAgo(now, 410), actor: null, action: 'auth.login.failed', object_type: 'session', object_id: null, details: { reason: 'invalid_credentials', count: 5 } });
  timeline.push({ occurred_at: isoMinutesAgo(now, 409), actor: null, action: 'auth.lockout', object_type: 'user', object_id: U.lee, details: { minutes: 30 } });
  // Rita's break-glass password reset (authenticator kept): the security notices she sees after her next sign-in.
  timeline.push({ occurred_at: isoMinutesAgo(now, 95), actor: ref(byId(U.eve)), action: 'admin.password.reset', object_type: 'user', object_id: U.rita, details: { method: 'temporary_password', client_net: '198.51.100.0/24' } });
  timeline.push({ occurred_at: isoMinutesAgo(now, 95), actor: null, action: 'auth.signing_key.revoked', object_type: 'user', object_id: U.rita, details: { reason: 'password_reset' } });
  timeline.push({ occurred_at: isoDaysAgo(now, 2), actor: ref(amy), action: 'mandate.proposed', object_type: 'mandate', object_id: IDS.kestrelProposal, details: { version: 2, source: 'MANUAL' } });
  timeline.push({ occurred_at: isoDaysAgo(now, 12), actor: ref(cara), action: 'export.created', object_type: 'export', object_id: exports[0]?.id ?? null, details: { item_count: 1 } });
  timeline.sort((a, b) => a.occurred_at.localeCompare(b.occurred_at));
  for (const event of timeline) {
    appendAudit(db, event);
    if (db.audit.length % 20 === 0) {
      const head = db.audit[db.audit.length - 1];
      // The first checkpoint predates format 2 (legacy, records no anomalies); later ones re-verify their segment.
      const previous = db.checkpoints[db.checkpoints.length - 1];
      if (head) {
        db.checkpoints.push({
          seq: head.seq, head_hash: head.hash, created_at: head.occurred_at, key_fingerprint: `SHA256:${hexFrom(random, 64)}`, signature_valid: true,
          version: previous ? 2 : 1, since: previous ? previous.seq : null, anomalies: [],
        });
      }
    }
  }
  return db;
}
