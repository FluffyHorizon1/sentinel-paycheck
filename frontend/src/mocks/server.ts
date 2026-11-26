/**
 * In-memory implementation of docs/specs/API.md for development and tests. It is deliberately strict -
 * sessions and stages, CSRF on unsafe methods, roles, `state_version` conflicts, step-up with one-time
 * TOTP codes (and the lockout that revokes every session), separation of duties, signed call-backs and
 * independently verified call-back numbers, reveal rate limits - so the console's security behaviour is
 * exercised rather than assumed. Development-only: never imported by production code paths.
 */
import { CORRECTABLE_STATES, ROLES, TOXIC_ROLE_PAIRS } from '../api/contracts';
import type { FieldName, InvoiceState, ReasonCode, Role } from '../api/contracts';
import type { Transport, UploadOptions } from '../api/client';
import { CONTACT_SOURCES } from '../api/types';
import type {
  AdminUserView,
  AllowedAction,
  AnalyticsSummary,
  ApprovalView,
  AuditEventView,
  BankDetailsView,
  CallbackChecklist,
  CallbackContactView,
  ChainProblem,
  ChainVerificationView,
  CheckpointView,
  ClusterExplorerView,
  ContactSource,
  ClusterPoint,
  ExportView,
  ExtractedFieldView,
  InvoiceDetail,
  InvoiceSummary,
  MandateDiffView,
  MandateFieldDiff,
  ModelCardView,
  Page,
  RevealResponse,
  SessionInfo,
  SessionStage,
  SupplierDetail,
  SupplierSummary,
} from '../api/types';
import { alignedSegments } from '../lib/diff';
import { hasRecoveryCodeForm } from '../lib/passwordStrength';
import { appendAudit, buildFields, contactViewOf, createDatabase, HOLD_THRESHOLD, IDS, MODEL_ID, printedValues, ref, riskView } from './data';
import type { MockContact, MockDatabase, MockInvoice, MockMandate, MockSupplier, MockUser } from './data';
import { renderPageSvg, svgDataUrl } from './pageImage';
import { mockQrSvg } from './qr';
import type { FullBank } from './util';
import { hexFrom, maskBank, maskEmail, maskName, maskPhone, MOCK_SENTINEL, prng, revealBank, uuidFrom } from './util';

export interface MockServerOptions {
  /** Artificial latency per request (ms). 0 in tests. */
  latencyMs?: number;
  /** Reveal window returned by `/reveal` (seconds). */
  revealSeconds?: number;
  /** How far the server's clock is ahead of the browser's (ms): exercises the Date-header correction. */
  serverClockSkewMs?: number;
}

interface Session {
  stage: SessionStage;
  userId: string;
  csrf: string;
  lastSeen: number;
  createdAt: number;
  reveals: number[];
  enrolmentSecret: string | null;
  /** The second factor was verified in this session (SessionContext.mfa_completed on the server). */
  mfaCompleted: boolean;
  /** Invoice id -> end of its active reveal window (server clock), which gates `?view=revealed` pages. */
  revealWindows: Map<string, number>;
}

const IDLE_MS = 15 * 60 * 1000;
const ABSOLUTE_MS = 8 * 60 * 60 * 1000;
/** Settings.session_pre_mfa_minutes: a session that has not completed MFA dies this long after login. */
const PRE_MFA_MS = 15 * 60 * 1000;
const MAX_DOCUMENT = 10 * 1024 * 1024;
const MAX_EMAIL = 2 * 1024 * 1024;

class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message);
  }
}

/** Settings.temporary_credential_ttl_hours (24): administrator-issued credentials expire after this. */
const RECOVERY_TTL_MS = 24 * 60 * 60 * 1000;
/** The network label the mock records for the browser it serves (audit records keep only a /24). */
const CLIENT_NET = '203.0.113.0/24';
/** As NOTICE_ACTIONS / NOTICE_WINDOW_DAYS / NOTICE_LIMIT in paycheck/auth/notifications.py. */
const NOTICE_ACTIONS: ReadonlySet<string> = new Set([
  'admin.mfa.reset', 'admin.password.reset', 'admin.user.unlocked', 'admin.role.granted', 'admin.role.revoked',
  'auth.recovery_code.redeemed', 'auth.password.changed', 'auth.mfa.enrolled', 'auth.lockout', 'auth.signing_key.revoked',
]);
/** Settings.callback_number_verifiers_required: distinct approver verifications a proposed number needs. */
const CONTACT_VERIFIERS_REQUIRED = 2;
/** UPLOAD_RETRY_AFTER_SECONDS in paycheck/api/middleware.py. */
const UPLOAD_RETRY_AFTER_SECONDS = 5;
const NOTICE_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;
const NOTICE_LIMIT = 20;
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/**
 * As paycheck.auth.recovery.canonical_code: four groups of five symbols, any case, separators only between
 * the groups, I/L read as 1 and O as 0 - one definition of "the form of a recovery code" (hasRecoveryCodeForm).
 */
export function canonicalRecoveryCode(text: string): string | null {
  if (!hasRecoveryCodeForm(text)) return null;
  const body = text.normalize('NFKC').replace(/[^0-9A-Za-z]/g, '').toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0');
  return body.replace(/(.{5})(?!$)/g, '$1-');
}

const errors = {
  unauthenticated: () => new HttpError(401, 'UNAUTHENTICATED', 'Authentication is required.'),
  invalidCredentials: () => new HttpError(401, 'INVALID_CREDENTIALS', 'The credentials supplied were not accepted.'),
  mfaRequired: () => new HttpError(403, 'MFA_REQUIRED', 'Multi-factor authentication must be completed first.'),
  forbidden: () => new HttpError(403, 'FORBIDDEN', 'You do not have permission to perform this action.'),
  sod: (message = 'This action would break separation of duties.') => new HttpError(403, 'SEPARATION_OF_DUTIES', message),
  csrf: () => new HttpError(403, 'CSRF_FAILED', 'The request failed cross-site request forgery validation.'),
  notFound: () => new HttpError(404, 'NOT_FOUND', 'The requested resource was not found.'),
  conflict: () => new HttpError(409, 'STATE_CONFLICT', 'The invoice is no longer in a state that allows this action.'),
  invalid: (message = 'The request was not valid.') => new HttpError(422, 'VALIDATION_ERROR', message),
  // paycheck.errors.ValidationFailed (e.g. a password-policy violation): 400, with a specific public message.
  policy: (message: string) => new HttpError(400, 'VALIDATION_ERROR', message),
  locked: () => new HttpError(423, 'ACCOUNT_LOCKED', 'The account is temporarily locked. Try again later.'),
  // POST /auth/login while sign-in is blocked: the same answer for unknown usernames, with Retry-After.
  signInBlocked: (seconds: number) =>
    new HttpError(423, 'ACCOUNT_LOCKED', 'Sign-in is temporarily blocked after repeated failed attempts. Try again later.', {
      'Retry-After': String(Math.max(1, Math.ceil(seconds))),
    }),
  rateLimited: () => new HttpError(429, 'RATE_LIMITED', 'Too many requests. Slow down and try again shortly.'),
};

interface Context {
  method: string;
  params: Record<string, string>;
  query: URLSearchParams;
  body: Record<string, unknown>;
  form: FormData | null;
  session: Session | null;
  user: MockUser | null;
}

/**
 * `session`: any signed-in stage. `account`: the password change, reachable when fully verified and in
 * `password_change_required` (the only other request that stage allows). `any`: fully verified, any role.
 */
type Access = 'public' | 'session' | 'account' | 'stage:mfa_enrolment' | 'stage:password_verified' | 'any' | readonly Role[];
interface Result {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
  text?: string;
}
type Handler = (ctx: Context) => Result | Promise<Result>;

interface Route {
  method: string;
  pattern: RegExp;
  keys: string[];
  access: Access;
  handler: Handler;
}

const C: Role = 'FINANCE_CLERK';
const A: Role = 'FINANCE_APPROVER';
const S: Role = 'SECURITY_AUDITOR';
const X: Role = 'SYSTEM_ADMIN';

function str(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

const SOURCES: ReadonlySet<string> = new Set(CONTACT_SOURCES);

function isSource(value: string | null): value is ContactSource {
  return value !== null && SOURCES.has(value);
}

/** A number that may be dialled: VERIFIED with a verification attestation that verifies. */
function dialable(contact: MockContact): boolean {
  return contact.status === 'VERIFIED' && contact.signature_valid;
}

/** UK national or international input -> E.164, or null (as paycheck/phone.py, simplified). */
function toE164(raw: string): string | null {
  const digits = raw.replace(/[\s().-]/g, '');
  if (!/^\+?\d{7,15}$/.test(digits)) return null;
  return digits.startsWith('+') ? digits : digits.startsWith('0') ? `+44${digits.slice(1)}` : `+${digits}`;
}

/** Step-up failures share the account's lockout budget (paycheck.auth.stepup). */
const STEP_UP_FAILURE_LIMIT = 5;

function bankKey(bank: FullBank | null): string | null {
  if (!bank) return null;
  if (bank.sort_code && bank.account_number) return `GB:${bank.sort_code}:${bank.account_number}`;
  if (bank.iban) {
    const m = /^GB\d{2}[A-Z]{4}(\d{6})(\d{8})$/.exec(bank.iban);
    return m ? `GB:${m[1] ?? ''}:${m[2] ?? ''}` : `IBAN:${bank.iban}`;
  }
  return null;
}

export function createMockServer(options: MockServerOptions = {}) {
  let db: MockDatabase = createDatabase();
  let session: Session | null = null;
  let requestCounter = 0;
  /** Audit-chain verification outcome to simulate (`setChainState`; `setTampered(true)` = integrity problem). */
  let chainState: ChainVerificationView['status'] = 'intact';
  const latency = options.latencyMs ?? 0;
  const revealSeconds = options.revealSeconds ?? 120;
  /** A user id whose "other upload" is in flight (test hook: the next upload by that user is answered 429). */
  let uploadInFlightFor: string | null = null;
  const random = prng(7);

  const skew = options.serverClockSkewMs ?? 0;
  const now = () => Date.now() + skew;
  const iso = (ms = now()) => new Date(ms).toISOString();
  const findUser = (id: string) => db.users.find((u) => u.id === id) ?? null;
  const findSupplier = (id: string | null) => (id ? (db.suppliers.find((s) => s.id === id) ?? null) : null);
  const activeMandate = (supplier: MockSupplier | null) => supplier?.mandates.find((m) => m.status === 'ACTIVE') ?? null;

  function invoiceOr404(id: string | undefined): MockInvoice {
    const invoice = db.invoices.find((inv) => inv.id === id);
    if (!invoice) throw errors.notFound();
    return invoice;
  }

  function audit(actor: MockUser | null, action: string, objectType: string | null, objectId: string | null, details: Record<string, unknown> = {}) {
    appendAudit(db, { occurred_at: iso(), actor: actor ? ref(actor) : null, action, object_type: objectType, object_id: objectId, details });
  }

  // ------------------------------------------------------------------ session ------------------
  function sessionInfo(): SessionInfo {
    if (!session) return { stage: 'anonymous', user: null, csrf_token: null, idle_expires_at: null, absolute_expires_at: null };
    const user = findUser(session.userId);
    if (!user) return { stage: 'anonymous', user: null, csrf_token: null, idle_expires_at: null, absolute_expires_at: null };
    // As SessionManager._idle_deadline: capped by the absolute limit and, before MFA, by the pre-MFA limit.
    const absolute = session.createdAt + ABSOLUTE_MS;
    let idle = Math.min(session.lastSeen + IDLE_MS, absolute);
    if (session.stage !== 'mfa_verified') idle = Math.min(idle, session.createdAt + PRE_MFA_MS);
    return {
      stage: session.stage,
      user: { id: user.id, username: user.username, display_name: user.display_name, roles: [...user.roles] },
      csrf_token: session.csrf,
      idle_expires_at: iso(idle),
      absolute_expires_at: iso(absolute),
    };
  }

  function liveSession(): Session | null {
    if (!session) return null;
    const t = now();
    const preMfaExpired = session.stage !== 'mfa_verified' && t - session.createdAt >= PRE_MFA_MS;
    if (t - session.lastSeen > IDLE_MS || t - session.createdAt > ABSOLUTE_MS || preMfaExpired) {
      session = null;
      return null;
    }
    return session;
  }

  function startSession(user: MockUser, stage: SessionStage, mfaCompleted = session?.mfaCompleted ?? false): Session {
    // A fresh token and CSRF secret on every privilege change (session-fixation defence).
    const started: Session = {
      stage, userId: user.id, csrf: hexFrom(random, 32), lastSeen: now(), createdAt: session?.createdAt ?? now(), reveals: [],
      enrolmentSecret: session?.enrolmentSecret ?? null, mfaCompleted, revealWindows: new Map(),
    };
    session = started;
    return started;
  }

  /**
   * As Authenticator._login_stage: a confirmed authenticator is always asked for first, even when the
   * password must be changed, so a holder of only an administrator-set password can never set the
   * account's password; an account without one changes its password before enrolling.
   */
  function loginStage(user: MockUser): SessionStage {
    if (user.mfa_enrolled) return 'password_verified';
    return user.must_change_password ? 'password_change_required' : 'mfa_enrolment';
  }

  /** After the second factor: on to the forced change if it is still pending (fail closed), else done. */
  function afterSecondFactor(user: MockUser): SessionStage {
    return user.must_change_password ? 'password_change_required' : 'mfa_verified';
  }

  function consumeTotp(user: MockUser, code: unknown): void {
    if (typeof code !== 'string' || !/^\d{6}$/.test(code) || code === '000000') throw errors.invalidCredentials();
    const used = db.usedCodes.get(user.id) ?? new Set<string>();
    if (used.has(code)) throw errors.invalidCredentials(); // a time-step can be used once only
    used.add(code);
    db.usedCodes.set(user.id, used);
  }

  /**
   * As paycheck.auth.stepup: a uniform 401 whichever factor failed (the code is checked only when the password
   * is right, and a used code is refused); the failure limit locks the account and revokes all its sessions.
   */
  function stepUp(user: MockUser, body: Record<string, unknown>): void {
    if (user.locked_until && Date.parse(user.locked_until) > now()) throw errors.locked();
    let passed = body['password'] === user.password;
    if (passed) {
      try {
        consumeTotp(user, body['totp_code']);
      } catch {
        passed = false;
      }
    }
    if (passed) {
      user.failed_logins = 0;
      audit(user, 'auth.stepup.succeeded', 'user', user.id);
      return;
    }
    user.failed_logins += 1;
    audit(user, 'auth.stepup.failed', 'user', user.id, { failures: user.failed_logins });
    if (user.failed_logins >= STEP_UP_FAILURE_LIMIT) {
      user.locked_until = iso(now() + 30 * 60_000);
      session = null;
      audit(user, 'auth.lockout', 'user', user.id, { source: 'step_up', minutes: 30 });
      throw errors.locked();
    }
    throw errors.invalidCredentials();
  }

  // ------------------------------------------------------------------ views --------------------
  function contactView(contact: MockContact): CallbackContactView {
    return contactViewOf(contact, db.users);
  }

  function bankChanged(invoice: MockInvoice): boolean {
    const ledger = activeMandate(findSupplier(invoice.supplierId))?.bank ?? null;
    return ledger !== null && invoice.incoming !== null && bankKey(ledger) !== bankKey(invoice.incoming);
  }

  function diffView(invoice: MockInvoice, revealed: boolean): MandateDiffView {
    const mandate = activeMandate(findSupplier(invoice.supplierId));
    const ledger = mandate?.bank ?? null;
    const view = (b: FullBank | null): BankDetailsView | null => (b ? (revealed ? revealBank(b) : maskBank(b)) : null);
    const lv = view(ledger);
    const iv = view(invoice.incoming);
    const fields: MandateFieldDiff[] = (['sort_code', 'account_number', 'iban', 'account_name'] as const).map((name) => {
      const l = lv?.[name] ?? null;
      const i = iv?.[name] ?? null;
      const rawL = ledger?.[name] ?? null;
      const rawI = invoice.incoming?.[name] ?? null;
      const equal = rawL !== null && rawI !== null && rawL.toUpperCase() === rawI.toUpperCase();
      return { field: name, ledger: l, incoming: i, equal, segments: l !== null && i !== null ? alignedSegments(l, i) : [] };
    });
    return { changed: bankChanged(invoice), ledger: lv, incoming: iv, fields, ledger_mandate_since: mandate?.activated_at ?? null };
  }

  function fieldViews(invoice: MockInvoice, revealed: boolean): ExtractedFieldView[] {
    return invoice.fields.map((field) => {
      let value = field.value;
      if (!revealed && value !== null) {
        if (field.name === 'sort_code') value = maskBank({ sort_code: value, account_number: null, iban: null, account_name: null }).sort_code;
        else if (field.name === 'account_number') value = maskBank({ sort_code: null, account_number: value, iban: null, account_name: null }).account_number;
        else if (field.name === 'iban') value = maskBank({ sort_code: null, account_number: null, iban: value, account_name: null }).iban;
        else if (field.name === 'account_name') value = maskName(value);
        else if (field.name === 'phone') value = maskPhone(value);
        else if (field.name === 'email') value = maskEmail(value);
      } else if (revealed && value !== null && field.name === 'sort_code') {
        value = `${value.slice(0, 2)}-${value.slice(2, 4)}-${value.slice(4, 6)}`;
      }
      return { ...field, value };
    });
  }

  function liveStage1(invoice: MockInvoice): ApprovalView | undefined {
    return invoice.approvals.find((a) => a.stage === 1 && !a.invalidated && a.decision === 'APPROVE');
  }

  /** Everyone with a live CONFIRMED call-back on this invoice, whatever its signature (separation of duties). */
  function verifiers(invoice: MockInvoice): Set<string> {
    return new Set(invoice.callbacks.filter((c) => c.outcome === 'CONFIRMED' && !c.invalidated).map((c) => c.performed_by.id));
  }

  /**
   * Confirmations that count: signature verifies, one per person, never the uploader's (two-person rule).
   * A call-back whose signed statement does not verify is never counted.
   */
  function independentConfirmations(invoice: MockInvoice): number {
    const uploader = invoice.uploaded_by?.id;
    const people = new Set(invoice.callbacks.filter((c) => c.outcome === 'CONFIRMED' && !c.invalidated && c.signature_valid).map((c) => c.performed_by.id));
    return [...people].filter((id) => id !== uploader).length;
  }

  function stage2Blocked(invoice: MockInvoice, user: MockUser): boolean {
    return liveStage1(invoice)?.approver.id === user.id || invoice.uploaded_by?.id === user.id || verifiers(invoice).has(user.id);
  }

  /**
   * Why `user` may not CONFIRM a call-back through `contact`, in the server's order (API.md: the uploader, the
   * supplier's creator, the proposer or verifier of the number dialled, the proposer of the payee mandate, or a
   * second confirmation of the same payee by the same person).
   */
  function confirmRefusal(invoice: MockInvoice, supplier: MockSupplier, contact: MockContact, user: MockUser): { reason: string; message: string } | null {
    if (invoice.uploaded_by?.id === user.id) return { reason: 'uploader', message: 'You uploaded this invoice; someone else must make the call-back.' };
    if (supplier.created_by_id === user.id) return { reason: 'supplier_creator', message: 'You created this supplier record; someone else must make the call-back.' };
    if (contact.proposed_by_id === user.id) return { reason: 'number_proposer', message: 'You added this call-back number to the supplier record; someone else must make the call-back.' };
    if (contact.verifier_ids.includes(user.id) || contact.verified_by_id === user.id) {
      return { reason: 'number_verifier', message: 'You verified this call-back number; someone else must make the call-back.' };
    }
    if (invoice.payee_proposed_by_id === user.id) return { reason: 'payee_proposer', message: 'You proposed these bank details; someone else must make the call-back.' };
    if (verifiers(invoice).has(user.id)) return { reason: 'repeat_confirmer', message: 'You already confirmed these details; the second call-back must be made by someone else.' };
    return null;
  }

  function allowedActions(invoice: MockInvoice, user: MockUser): AllowedAction[] {
    const clerk = user.roles.includes(C);
    const approver = user.roles.includes(A);
    const s = invoice.state;
    const actions: AllowedAction[] = [];
    if ((clerk || approver) && s !== 'RECEIVED' && s !== 'ANALYSIS_FAILED' && invoice.incoming) actions.push('reveal');
    if (clerk && CORRECTABLE_STATES.has(s)) actions.push('correct_fields');
    // As paycheck.policy.actions: never offered to the uploader or to someone who already confirmed this payee.
    if ((clerk || approver) && s === 'HELD' && invoice.uploaded_by?.id !== user.id && !verifiers(invoice).has(user.id)) actions.push('record_callback');
    if ((clerk || approver) && (s === 'READY' || s === 'VERIFIED')) actions.push('approve_stage1');
    if (approver && s === 'STAGE1_APPROVED' && !stage2Blocked(invoice, user)) actions.push('approve_stage2');
    if ((clerk || approver) && ['ANALYSIS_FAILED', 'READY', 'HELD', 'VERIFIED', 'STAGE1_APPROVED', 'AUTHORISED'].includes(s)) actions.push('reject');
    if (clerk && s === 'ANALYSIS_FAILED') actions.push('reanalyse');
    return actions;
  }

  const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 } as const;

  function summary(invoice: MockInvoice): InvoiceSummary {
    const supplier = findSupplier(invoice.supplierId);
    const reasons = [...(invoice.risk?.reasons ?? [])].sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
    return {
      id: invoice.id,
      supplier: supplier ? { id: supplier.id, legal_name: supplier.legal_name } : null,
      invoice_number: invoice.invoice_number,
      invoice_date: invoice.invoice_date,
      amount_pence: invoice.amount_pence,
      currency: invoice.currency,
      state: invoice.state,
      risk_score: invoice.risk?.score ?? null,
      risk_band: invoice.risk?.band ?? null,
      hold_required: invoice.hold_required,
      bank_details_changed: bankChanged(invoice),
      uploaded_by: invoice.uploaded_by,
      submitted_at: invoice.submitted_at,
      top_reasons: reasons.slice(0, 3).map((r) => r.code),
    };
  }

  function detail(invoice: MockInvoice, user: MockUser): InvoiceDetail {
    const supplier = findSupplier(invoice.supplierId);
    return {
      ...summary(invoice),
      document: invoice.document,
      fields: fieldViews(invoice, false),
      email: invoice.email,
      risk: invoice.risk,
      mandate_diff: diffView(invoice, false),
      // Every number on file, whatever its status: the console itself offers only verified ones.
      callback_contacts: (supplier?.contacts ?? []).map(contactView),
      // The number called, as it stands now (it may since have been retired).
      callbacks: invoice.callbacks.map((c) => {
        const current = supplier?.contacts.find((k) => k.id === c.contact.id);
        return current ? { ...c, contact: contactView(current) } : c;
      }),
      approvals: invoice.approvals,
      allowed_actions: allowedActions(invoice, user),
      callbacks_required: invoice.callbacks_required,
      callbacks_confirmed: Math.min(invoice.callbacks_required, independentConfirmations(invoice)),
      required_acknowledgements: invoice.required_acknowledgements,
      state_version: invoice.state_version,
    };
  }

  function supplierSummary(supplier: MockSupplier): SupplierSummary {
    const mandate = activeMandate(supplier);
    return {
      id: supplier.id,
      legal_name: supplier.legal_name,
      trading_name: supplier.trading_name,
      domains: supplier.domains,
      vat_number: supplier.vat_number,
      status: supplier.status,
      active_mandate: mandate ? maskBank(mandate.bank) : null,
      active_mandate_since: mandate?.activated_at ?? null,
      invoice_count: db.invoices.filter((inv) => inv.supplierId === supplier.id).length,
    };
  }

  function supplierDetail(supplier: MockSupplier): SupplierDetail {
    return {
      ...supplierSummary(supplier),
      contacts: supplier.contacts.map(contactView),
      mandate_history: [...supplier.mandates]
        .sort((a, b) => b.version - a.version)
        .map((m: MockMandate) => ({
          id: m.id,
          version: m.version,
          status: m.status,
          source: m.source,
          proposed_at: m.proposed_at,
          proposed_by: m.proposed_by,
          proposed_by_id: m.proposed_by_id,
          activated_at: m.activated_at,
          activated_by: m.activated_at ? (m.activated_by ?? null) : null,
          superseded_at: m.superseded_at ?? null,
        })),
    };
  }

  function adminView(user: MockUser): AdminUserView {
    return {
      id: user.id,
      username: user.username,
      display_name: user.display_name,
      roles: [...user.roles],
      is_active: user.is_active,
      mfa_enrolled: user.mfa_enrolled,
      locked_until: user.locked_until,
      created_at: user.created_at,
    };
  }

  function exportView(e: MockDatabase['exports'][number]): ExportView {
    return {
      id: e.id, created_by: e.created_by, created_at: e.created_at, payment_date: e.payment_date, item_count: e.item_count,
      total_pence: e.total_pence, file_sha256: e.file_sha256, signature_b64: e.signature_b64, key_fingerprint: e.key_fingerprint,
      signature_valid: e.signature_valid,
    };
  }

  function page<T>(items: readonly T[], query: URLSearchParams, defaultSize = 25): Page<T> {
    const size = Math.min(100, Math.max(1, Number(query.get('page_size') ?? defaultSize) || defaultSize));
    const p = Math.max(1, Number(query.get('page') ?? 1) || 1);
    return { items: items.slice((p - 1) * size, p * size), total: items.length, page: p, page_size: size };
  }

  function requireVersion(invoice: MockInvoice, body: Record<string, unknown>) {
    if (body['state_version'] !== invoice.state_version) throw errors.conflict();
  }

  function transition(invoice: MockInvoice, to: InvoiceState, actor: MockUser | null) {
    const from = invoice.state;
    invoice.state = to;
    invoice.state_version += 1;
    audit(actor, 'invoice.state.changed', 'invoice', invoice.id, { from, to, state_version: invoice.state_version });
  }

  function rescore(invoice: MockInvoice) {
    if (!invoice.risk) return;
    const changed = bankChanged(invoice);
    const reasons = invoice.risk.reasons.filter((r) => r.code !== 'BANK_DETAILS_CHANGED' && (r.code !== 'OCR_LOW_CONFIDENCE' || invoice.fields.some((f) => f.low_confidence)));
    const previous = invoice.risk.score;
    let score = changed ? Math.max(85, previous) : Math.max(4, previous - (invoice.risk.reasons.some((r) => r.code === 'BANK_DETAILS_CHANGED') ? 40 : 6));
    score = Math.min(100, score);
    const existing = invoice.risk.reasons.find((r) => r.code === 'BANK_DETAILS_CHANGED');
    invoice.risk = riskView(now(), score, changed && existing ? [existing, ...reasons] : reasons, { contributions: invoice.risk.contributions, assessed_at: iso() });
    invoice.hold_required = score >= HOLD_THRESHOLD;
  }

  // ------------------------------------------------------------------ routes -------------------
  const routes: Route[] = [];
  const on = (method: string, path: string, access: Access, handler: Handler) => {
    const keys: string[] = [];
    const pattern = new RegExp(`^${path.replace(/:([a-z_]+)/g, (_, key: string) => {
      keys.push(key);
      return '([^/]+)';
    })}$`);
    routes.push({ method, pattern, keys, access, handler });
  };
  const ok = (body: unknown, status = 200): Result => ({ status, body });

  on('GET', '/api/health', 'public', () => ok({ status: 'ok' }));

  // --- auth ---
  on('GET', '/api/auth/session', 'public', () => {
    const live = liveSession();
    if (live) live.lastSeen = now();
    return ok(sessionInfo());
  });

  /**
   * As Authenticator.login with a recovery code: only for an account whose password an administrator replaced,
   * before it expires, and only once - the first sign-in redeems it for that session alone.
   */
  function redeemableCode(user: MockUser, typed: string): boolean {
    const recovery = user.recovery;
    if (!user.must_change_password || !recovery) return false;
    return recovery.redeemedBy === null && now() < recovery.expiresAt && canonicalRecoveryCode(typed) === recovery.code;
  }

  /** The part of PasswordPolicy.check the mock mirrors: length, the recovery-code form, the obvious context words. */
  function passwordPolicyProblem(password: string, context: readonly string[]): string | null {
    const length = Array.from(password.normalize('NFKC')).length;
    if (length < 12) return 'The password must be at least 12 characters long.';
    if (length > 1024) return 'The password must be at most 1024 characters long.';
    if (hasRecoveryCodeForm(password)) {
      return 'The password must not have the form of a recovery code (four groups of five letters and digits). Make it longer or shorter, or use other characters.';
    }
    const folded = password.toLowerCase();
    // Stands for the breached-password list, which only the server holds: the console cannot pre-check this one.
    if (folded === 'correct horse battery staple') return 'The password is too common or appears in lists of breached passwords.';
    if (folded.includes('paycheck') || context.some((word) => word.length >= 4 && folded.includes(word.toLowerCase()))) {
      return 'The password must not contain the service name, your organisation or your username.';
    }
    return null;
  }

  on('POST', '/api/auth/login', 'public', ({ body }) => {
    const username = (str(body['username']) ?? '').trim().toLowerCase();
    const password = str(body['password']) ?? '';
    const user = db.users.find((u) => u.username === username);
    if (user?.locked_until && Date.parse(user.locked_until) > now()) throw errors.signInBlocked((Date.parse(user.locked_until) - now()) / 1000);
    const viaRecoveryCode = user ? redeemableCode(user, password) : false;
    if (!user || !user.is_active || (user.password !== password && !viaRecoveryCode)) {
      if (user) {
        user.failed_logins += 1;
        if (user.failed_logins >= 5) {
          user.locked_until = iso(now() + 30 * 60_000);
          audit(null, 'auth.lockout', 'user', user.id, { minutes: 30 });
        }
      }
      audit(null, 'auth.login.failed', 'session', null, { reason: 'invalid_credentials' });
      throw errors.invalidCredentials();
    }
    user.failed_logins = 0;
    session = null;
    const stage = loginStage(user);
    const started = startSession(user, stage);
    audit(user, 'auth.login.succeeded', 'session', null, { next: stage });
    if (viaRecoveryCode && user.recovery) {
      // Redeemed: from now on only this session, presenting the code again, can complete the change.
      user.recovery.redeemedBy = started.createdAt;
      audit(user, 'auth.recovery_code.redeemed', 'user', user.id, { client_net: CLIENT_NET });
    }
    return ok(sessionInfo());
  });

  on('GET', '/api/auth/mfa/enrolment', 'stage:mfa_enrolment', ({ user, session: s }) => {
    if (!user || !s) throw errors.unauthenticated();
    s.enrolmentSecret ??= Array.from({ length: 32 }, () => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[Math.floor(random() * 32)] ?? 'A').join('');
    return ok({
      otpauth_uri: `otpauth://totp/PayCheck:${encodeURIComponent(user.username)}?secret=${s.enrolmentSecret}&issuer=PayCheck&algorithm=SHA1&digits=6&period=30`,
      secret_base32: s.enrolmentSecret,
      qr_svg: mockQrSvg(s.enrolmentSecret),
    });
  });

  on('POST', '/api/auth/mfa/enrolment/confirm', 'stage:mfa_enrolment', ({ user, body }) => {
    if (!user) throw errors.unauthenticated();
    consumeTotp(user, body['code']);
    user.mfa_enrolled = true;
    startSession(user, afterSecondFactor(user), true);
    audit(user, 'auth.mfa.enrolled', 'user', user.id);
    return ok(sessionInfo());
  });

  on('POST', '/api/auth/mfa/verify', 'stage:password_verified', ({ user, body }) => {
    if (!user) throw errors.unauthenticated();
    try {
      consumeTotp(user, body['code']);
    } catch (error) {
      audit(user, 'auth.mfa.failed', 'session', null);
      throw error;
    }
    startSession(user, afterSecondFactor(user), true);
    audit(user, 'auth.mfa.verified', 'session', null, { method: 'totp' });
    return ok(sessionInfo());
  });

  on('POST', '/api/auth/logout', 'session', ({ user }) => {
    if (user) audit(user, 'auth.logout', 'session', null);
    session = null;
    // As the server: cache and storage only - the device cookie survives sign-out (it is not a credential).
    return { status: 204, headers: { 'Clear-Site-Data': '"cache", "storage"' } };
  });

  on('GET', '/api/auth/notices', 'any', ({ user, session: s }) => {
    if (!user || !s) throw errors.unauthenticated();
    const since = now() - NOTICE_WINDOW_MS;
    const notices = db.audit
      .filter((e) => e.object_type === 'user' && e.object_id === user.id && NOTICE_ACTIONS.has(e.action) && Date.parse(e.occurred_at) >= since)
      .sort((a, b) => b.seq - a.seq)
      .slice(0, NOTICE_LIMIT)
      .map((e) => ({ action: e.action, occurred_at: e.occurred_at, client_net: typeof e.details['client_net'] === 'string' ? e.details['client_net'] : null }));
    // As previous_sign_in: the last completed sign-in (second factor or enrolment) before this session began.
    const completed = db.audit
      .filter((e) => (e.action === 'auth.mfa.verified' && e.actor?.id === user.id) || (e.action === 'auth.mfa.enrolled' && e.object_id === user.id))
      .map((e) => Date.parse(e.occurred_at))
      .filter((at) => at < s.createdAt);
    return ok({ notices, previous_sign_in_at: completed.length > 0 ? iso(Math.max(...completed)) : null });
  });

  on('POST', '/api/auth/password', 'account', ({ user, session: s, body }) => {
    if (!user || !s) throw errors.unauthenticated();
    const current = str(body['current_password']) ?? '';
    const next = str(body['new_password']) ?? '';
    // Policy first (as the server does), so a policy failure never counts towards the lockout. Policy
    // violations are 400 VALIDATION_ERROR with the policy's own sentence (PasswordPolicyViolation).
    const problem = passwordPolicyProblem(next, [user.username]);
    if (problem) throw errors.policy(problem);
    if (next.normalize('NFKC') === current.normalize('NFKC')) throw errors.policy('The new password must differ from the current password.');
    // A forced change before the second factor is allowed only for an account with no authenticator yet.
    if (!s.mfaCompleted && user.mfa_enrolled) throw errors.mfaRequired();
    // After an authenticator reset the current credential is the recovery code - accepted only from the
    // session that redeemed it at sign-in.
    const recovery = user.recovery;
    const viaRecoveryCode = recovery?.redeemedBy === s.createdAt && canonicalRecoveryCode(current) === recovery.code;
    if (!viaRecoveryCode && current !== user.password) {
      audit(user, 'auth.password.change_failed', 'user', user.id, { reason: 'bad_password' });
      throw errors.invalidCredentials();
    }
    user.password = next;
    user.recovery = null;
    const forced = user.must_change_password;
    user.must_change_password = false;
    // The server rotates the session (new token and CSRF secret): fully verified once the second factor
    // is done, otherwise on to enrolment. The client must re-read GET /auth/session for the CSRF token.
    startSession(user, s.mfaCompleted ? 'mfa_verified' : 'mfa_enrolment');
    audit(user, 'auth.password.changed', 'user', user.id, { forced, client_net: CLIENT_NET });
    return { status: 204 };
  });

  // --- invoices ---
  on('GET', '/api/invoices', [C, A, S], ({ query }) => {
    const state = query.get('state');
    const band = query.get('band');
    const held = query.get('held');
    const q = (query.get('q') ?? '').toLowerCase();
    const sort = query.get('sort') === 'submitted' ? 'submitted' : 'risk';
    const list = db.invoices
      .filter((inv) => !state || inv.state === state)
      .filter((inv) => !band || inv.risk?.band === band)
      .filter((inv) => !held || String(inv.hold_required) === held)
      .filter((inv) => !q || (inv.invoice_number ?? '').toLowerCase().includes(q) || (findSupplier(inv.supplierId)?.legal_name.toLowerCase().includes(q) ?? false))
      .sort((a, b) => (sort === 'risk' ? (b.risk?.score ?? 101) - (a.risk?.score ?? 101) || b.submitted_at.localeCompare(a.submitted_at) : b.submitted_at.localeCompare(a.submitted_at)))
      .map(summary);
    return ok(page(list, query));
  });

  on('POST', '/api/invoices', [C], async ({ user, form }) => {
    if (!user || !form) throw errors.invalid();
    // As the request middleware: one upload in flight per user; a second is refused before its body is read.
    if (uploadInFlightFor === user.id) {
      throw new HttpError(429, 'RATE_LIMITED', 'Another upload of yours is still in progress. Try again shortly.', {
        'Retry-After': String(UPLOAD_RETRY_AFTER_SECONDS),
      });
    }
    const document = form.get('document');
    const email = form.get('email');
    if (!(document instanceof Blob)) throw errors.invalid('A document is required.');
    if (document.size > MAX_DOCUMENT || (email instanceof Blob && email.size > MAX_EMAIL)) throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'The uploaded file is too large.');
    const head = new Uint8Array(await document.slice(0, 8).arrayBuffer());
    const kind = head[0] === 0x25 && head[1] === 0x50 && head[2] === 0x44 && head[3] === 0x46 ? 'pdf' : head[0] === 0x89 && head[1] === 0x50 ? 'png' : head[0] === 0xff && head[1] === 0xd8 ? 'jpeg' : null;
    if (!kind) throw new HttpError(415, 'UNSUPPORTED_MEDIA_TYPE', 'The uploaded file type is not supported.');
    const name = document instanceof File ? document.name : 'upload';
    const duplicates = db.invoices.filter((inv) => inv.file_name === name && inv.state !== 'REJECTED').map((inv) => inv.id);
    const acme = findSupplier(IDS.suppliers.acme);
    const ledger = activeMandate(acme)?.bank ?? null;
    const id = uuidFrom(random);
    const n = 1048 + db.invoices.filter((inv) => inv.file_name !== null).length;
    const amount = 98_000 + Math.floor(random() * 90_000);
    const ocr = kind !== 'pdf';
    const failed = /fail|corrupt/i.test(name);
    const date = iso().slice(0, 10);
    const invoice: MockInvoice = {
      id, supplierId: failed ? null : IDS.suppliers.acme, invoice_number: failed ? null : `ACM-${n}`, invoice_date: failed ? null : date,
      amount_pence: failed ? null : amount, currency: 'GBP', state: failed ? 'ANALYSIS_FAILED' : 'READY', state_version: 1,
      risk: failed ? null : riskView(now(), ocr ? 38 : email ? 9 : 17, ocr ? [{ code: 'OCR_LOW_CONFIDENCE', title: 'Low extraction confidence', severity: 'medium', source: 'rule', contribution: 0.3, detail: 'Read by OCR.' }] : email ? [] : [{ code: 'EMAIL_MISSING', title: 'No email provenance', severity: 'low', source: 'model', contribution: 0.12, detail: '' }]),
      hold_required: failed, uploaded_by: ref(user), submitted_at: iso(),
      document: failed ? null : { sha256: hexFrom(random, 64), media_type: kind === 'pdf' ? 'application/pdf' : `image/${kind}`, size_bytes: document.size, page_count: 1, ocr_used: ocr, producer: kind === 'pdf' ? 'Xero' : null, incremental_updates: 0, active_content: false, risk_flags: [] },
      email: email instanceof Blob
        ? { present: true, from_address: 'accounts@acme-supplies.co.uk', from_display_name: 'Acme Supplies Accounts', from_domain: 'acme-supplies.co.uk', reply_to_domain: null, return_path_domain: 'acme-supplies.co.uk', spf: 'pass', dkim: 'pass', dkim_domain: 'acme-supplies.co.uk', dmarc: 'pass', dmarc_policy: 'reject', lookalike: null, domain_age_days: 5500, findings: [], boundary_trust: 'uploaded' }
        : { boundary_trust: null, present: false, from_address: null, from_display_name: null, from_domain: null, reply_to_domain: null, return_path_domain: null, spf: null, dkim: null, dkim_domain: null, dmarc: null, dmarc_policy: null, lookalike: null, domain_age_days: null, findings: ['EMAIL_MISSING'] },
      fields: failed ? [] : buildFields({ supplierName: 'Acme Office Supplies Ltd', number: `ACM-${n}`, date, due: new Date(now() + 30 * 86_400_000).toISOString().slice(0, 10), amount, vat: 'GB980780684', bank: ledger, phone: '+441174960101', source: ocr ? 'ocr' : 'text-layer', ...(ocr ? { low: { account_number: 0.62, total_amount: 0.57 } } : {}) }),
      incoming: failed ? null : ledger, callbacks: [], approvals: [], required_acknowledgements: [],
      lines: [{ description: 'Stationery and office supplies', amount: `£${(amount / 120).toFixed(2)}` }, { description: 'VAT at 20%', amount: `£${(amount / 600).toFixed(2)}` }],
      scanned: ocr, file_name: name, callbacks_required: 0,
    };
    db.invoices.push(invoice);
    audit(user, 'invoice.uploaded', 'invoice', id, { media_type: invoice.document?.media_type ?? 'unknown', email_attached: email instanceof Blob });
    audit(null, failed ? 'invoice.analysis_failed' : 'invoice.analysed', 'invoice', id, failed ? { reason: 'sandbox_timeout' } : { score: invoice.risk?.score ?? null });
    return ok({ invoice: detail(invoice, user), duplicate_of: duplicates }, 201);
  });

  on('GET', '/api/invoices/:id', [C, A, S], ({ params, user }) => {
    if (!user) throw errors.unauthenticated();
    return ok(detail(invoiceOr404(params['id']), user));
  });

  on('POST', '/api/invoices/:id/reveal', [C, A], ({ params, user, body, session: s }) => {
    const invoice = invoiceOr404(params['id']);
    if (!user || !s) throw errors.unauthenticated();
    if (!allowedActions(invoice, user).includes('reveal')) throw errors.forbidden();
    const purpose = str(body['purpose']);
    if (!purpose || !['payment_verification', 'callback', 'audit_investigation', 'data_subject_request'].includes(purpose)) throw errors.invalid();
    s.reveals = s.reveals.filter((t) => now() - t < 60_000);
    if (s.reveals.length >= 10) throw errors.rateLimited();
    s.reveals.push(now());
    audit(user, 'bank_details.revealed', 'invoice', invoice.id, { purpose });
    s.revealWindows.set(invoice.id, now() + revealSeconds * 1000);
    const diff = diffView(invoice, true);
    // On-file numbers are unmasked only for a callback, and only the supplier record's own verified numbers.
    const contacts = purpose === 'callback'
      ? (findSupplier(invoice.supplierId)?.contacts ?? []).filter(dialable).map((c) => ({ id: c.id, label: c.label, phone: c.phone }))
      : [];
    const response: RevealResponse = {
      incoming: diff.incoming, ledger: diff.ledger, mandate_diff: diff, fields: fieldViews(invoice, true), expires_in_seconds: revealSeconds, callback_contacts: contacts,
    };
    return ok(response);
  });

  on('POST', '/api/invoices/:id/fields/:field', [C], ({ params, user, body }) => {
    const invoice = invoiceOr404(params['id']);
    if (!user) throw errors.unauthenticated();
    requireVersion(invoice, body);
    if (!CORRECTABLE_STATES.has(invoice.state)) throw errors.conflict();
    const name = params['field'] as FieldName;
    const value = (str(body['value']) ?? '').trim();
    const why = (str(body['reason']) ?? '').trim();
    if (value.length < 1 || value.length > 200 || why.length < 3 || why.length > 500) throw errors.invalid();
    const field = invoice.fields.find((f) => f.name === name);
    if (!field) throw errors.notFound();
    field.value = value;
    field.source = 'operator';
    field.confidence = 1;
    field.low_confidence = false;
    // As paycheck/ingest/fields.py: an operator-keyed value was not cross-checked against the page.
    field.visual_check = 'not-applicable';
    if (invoice.incoming && ['sort_code', 'account_number', 'iban', 'account_name'].includes(name)) {
      invoice.incoming = { ...invoice.incoming, [name]: value };
      // A mandate proposed by a correction is the corrector's, who therefore may not confirm it by call-back.
      invoice.payee_proposed_by_id = user.id;
    }
    if (name === 'total_amount' && /^\d+$/.test(value)) invoice.amount_pence = Number(value);
    if (name === 'invoice_number') invoice.invoice_number = value;
    for (const a of invoice.approvals) a.invalidated = true;
    for (const c of invoice.callbacks) c.invalidated = true;
    audit(user, 'invoice.field.corrected', 'invoice', invoice.id, { field: name, reason_length: why.length });
    rescore(invoice);
    transition(invoice, invoice.hold_required ? 'HELD' : 'READY', user);
    return ok(detail(invoice, user));
  });

  on('POST', '/api/invoices/:id/callback', [C, A], ({ params, user, body }) => {
    const invoice = invoiceOr404(params['id']);
    if (!user) throw errors.unauthenticated();
    requireVersion(invoice, body);
    if (invoice.state !== 'HELD') throw errors.conflict();
    const supplier = findSupplier(invoice.supplierId);
    const contact = supplier?.contacts.find((c) => c.id === body['contact_id']);
    // Only a verified number on file whose verification attestation verifies - never a pending or retired one.
    if (!supplier || !contact || !dialable(contact)) throw errors.invalid('The call-back must use a verified number on file for this supplier.');
    const outcome = str(body['outcome']);
    const spokeTo = (str(body['spoke_to']) ?? '').trim();
    const checklist = (body['checklist'] ?? {}) as Partial<CallbackChecklist>;
    const keys: (keyof CallbackChecklist)[] = ['used_number_on_file', 'ignored_invoice_contact_details', 'confirmed_sort_code', 'confirmed_account_number', 'confirmed_account_name', 'confirmed_amount'];
    if (!outcome || !['CONFIRMED', 'DENIED', 'NO_ANSWER'].includes(outcome) || spokeTo.length < 1 || spokeTo.length > 200) throw errors.invalid();
    if (outcome === 'CONFIRMED' && !keys.every((k) => checklist[k] === true)) throw errors.invalid('A confirmed callback needs every checklist item.');
    // Independent confirmation (refused before step-up, so no code is consumed).
    const refusal = outcome === 'CONFIRMED' ? confirmRefusal(invoice, supplier, contact, user) : null;
    if (refusal) {
      audit(user, 'callback.denied', 'invoice', invoice.id, { reason: refusal.reason });
      throw errors.sod(refusal.message);
    }
    // Every outcome is the performer's signed statement (PAYCHECK-CALLBACK-V1).
    stepUp(user, body);
    invoice.callbacks.push({
      id: uuidFrom(random), outcome: outcome as 'CONFIRMED' | 'DENIED' | 'NO_ANSWER', performed_by: ref(user), performed_at: iso(),
      contact: contactView(contact), checks: Object.fromEntries(keys.map((k) => [k, checklist[k] === true])), invalidated: false,
      signature_valid: true, key_fingerprint: user.key_fingerprint,
    });
    audit(user, 'callback.recorded', 'invoice', invoice.id, { outcome, contact_id: contact.id });
    if (outcome === 'CONFIRMED') {
      // The invoice stays in the call-back flow until enough independent confirmations exist.
      if (independentConfirmations(invoice) >= Math.max(1, invoice.callbacks_required)) transition(invoice, 'VERIFIED', user);
      else invoice.state_version += 1;
    } else if (outcome === 'DENIED') {
      transition(invoice, 'REJECTED', user);
      audit(null, 'security.callback_denied', 'invoice', invoice.id, { severity: 'critical' });
    } else {
      invoice.state_version += 1;
    }
    return ok(detail(invoice, user));
  });

  on('POST', '/api/invoices/:id/approvals', [C, A], ({ params, user, body }) => {
    const invoice = invoiceOr404(params['id']);
    if (!user) throw errors.unauthenticated();
    requireVersion(invoice, body);
    const stage = body['stage'];
    const decision = str(body['decision']);
    if ((stage !== 1 && stage !== 2) || (decision !== 'APPROVE' && decision !== 'REJECT')) throw errors.invalid();
    const allowed = allowedActions(invoice, user);
    if (stage === 2 && invoice.state === 'STAGE1_APPROVED' && user.roles.includes(A) && stage2Blocked(invoice, user)) {
      throw errors.sod(
        liveStage1(invoice)?.approver.id === user.id
          ? 'You gave the stage-1 approval; a different approver must give the stage-2 approval.'
          : invoice.uploaded_by?.id === user.id
            ? 'You uploaded this invoice; a different approver must give the stage-2 approval.'
            : 'You confirmed a call-back for this invoice; a different approver must give the stage-2 approval.',
      );
    }
    if (!allowed.includes(stage === 1 ? 'approve_stage1' : 'approve_stage2')) throw stage === 2 && !user.roles.includes(A) ? errors.forbidden() : errors.conflict();
    // 409 while the required call-backs whose signatures verify are missing.
    if (decision === 'APPROVE' && independentConfirmations(invoice) < invoice.callbacks_required) throw errors.conflict();
    stepUp(user, body);
    const acknowledged = Array.isArray(body['acknowledged_reasons']) ? (body['acknowledged_reasons'] as ReasonCode[]) : [];
    if (stage === 2 && decision === 'APPROVE' && !invoice.required_acknowledgements.every((code) => acknowledged.includes(code))) {
      throw errors.invalid('Every required risk must be acknowledged.');
    }
    const view: ApprovalView = {
      id: uuidFrom(random), stage, decision, approver: ref(user), signed_at: iso(), signature_valid: true, key_fingerprint: user.key_fingerprint,
      acknowledged: decision === 'APPROVE' ? acknowledged : [], invalidated: false,
    };
    invoice.approvals.push(view);
    audit(user, 'approval.signed', 'invoice', invoice.id, { stage, decision, key_fingerprint: user.key_fingerprint.slice(0, 23) });
    transition(invoice, decision === 'REJECT' ? 'REJECTED' : stage === 1 ? 'STAGE1_APPROVED' : 'AUTHORISED', user);
    return ok(detail(invoice, user));
  });

  on('POST', '/api/invoices/:id/reject', [C, A], ({ params, user, body }) => {
    const invoice = invoiceOr404(params['id']);
    if (!user) throw errors.unauthenticated();
    requireVersion(invoice, body);
    if (!allowedActions(invoice, user).includes('reject')) throw errors.conflict();
    const why = (str(body['reason']) ?? '').trim();
    if (why.length < 3 || why.length > 500) throw errors.invalid();
    audit(user, 'invoice.rejected', 'invoice', invoice.id, { reason_length: why.length });
    transition(invoice, 'REJECTED', user);
    return ok(detail(invoice, user));
  });

  on('POST', '/api/invoices/:id/reanalyse', [C], ({ params, user, body }) => {
    const invoice = invoiceOr404(params['id']);
    if (!user) throw errors.unauthenticated();
    requireVersion(invoice, body);
    if (invoice.state !== 'ANALYSIS_FAILED') throw errors.conflict();
    invoice.document = { sha256: hexFrom(random, 64), media_type: 'application/pdf', size_bytes: 61_204, page_count: 1, ocr_used: false, producer: 'LibreOffice', incremental_updates: 0, active_content: false, risk_flags: [] };
    invoice.invoice_number = 'INV-88213';
    invoice.amount_pence = 412_500;
    invoice.invoice_date = iso().slice(0, 10);
    invoice.fields = buildFields({ supplierName: 'Moorgate Facilities Group', number: 'INV-88213', date: invoice.invoice_date, due: null, amount: 412_500, bank: { sort_code: '309950', account_number: '45127788', iban: null, account_name: 'MOORGATE FACILITIES GRP' } });
    invoice.incoming = { sort_code: '309950', account_number: '45127788', iban: null, account_name: 'MOORGATE FACILITIES GRP' };
    invoice.risk = riskView(now(), 68, [{ code: 'SUPPLIER_UNMATCHED', title: 'Supplier not recognised', severity: 'high', source: 'rule', contribution: 0.6, detail: 'No ledger supplier matches “Moorgate Facilities Group”.' }]);
    invoice.hold_required = true;
    invoice.callbacks_required = 2; // an unmatched supplier's payee has never been paid
    invoice.lines = [{ description: 'Facilities management, November', amount: '£3,437.50' }, { description: 'VAT at 20%', amount: '£687.50' }];
    transition(invoice, 'RECEIVED', user);
    transition(invoice, 'HELD', null);
    audit(null, 'invoice.analysed', 'invoice', invoice.id, { score: 68 });
    return ok(detail(invoice, user));
  });

  on('GET', '/api/invoices/:id/audit', [C, A, S], ({ params }) => {
    const invoice = invoiceOr404(params['id']);
    return ok(db.audit.filter((e) => e.object_id === invoice.id).sort((a, b) => b.seq - a.seq));
  });

  // --- suppliers ---
  on('GET', '/api/suppliers', [C, A, S], ({ query }) => {
    const q = (query.get('q') ?? '').toLowerCase();
    const list = db.suppliers
      .filter((s) => !q || [s.legal_name, s.trading_name ?? '', s.vat_number ?? '', ...s.domains].some((v) => v.toLowerCase().includes(q)))
      .sort((a, b) => a.legal_name.localeCompare(b.legal_name))
      .map(supplierSummary);
    return ok(page(list, query));
  });

  on('GET', '/api/suppliers/:id', [C, A, S], ({ params }) => {
    const supplier = findSupplier(params['id'] ?? null);
    if (!supplier) throw errors.notFound();
    return ok(supplierDetail(supplier));
  });

  /** A proposed number: PENDING_VERIFICATION until two approvers other than the proposer have each verified it. */
  function proposedContact(user: MockUser, label: string, phone: string, source: ContactSource, note: string): MockContact {
    return {
      id: uuidFrom(random), label, phone, status: 'PENDING_VERIFICATION', source, source_note: note, proposed_by_id: user.id, proposed_at: iso(),
      verified_by_id: null, verified_at: null, verifier_ids: [], verifications_required: CONTACT_VERIFIERS_REQUIRED,
      verification_source: null, verification_note: null, signature_valid: false, retired_at: null, retire_reason: null,
    };
  }

  function contactOr404(params: Record<string, string>): { supplier: MockSupplier; contact: MockContact } {
    const supplier = findSupplier(params['id'] ?? null);
    const contact = supplier?.contacts.find((c) => c.id === params['contact']);
    if (!supplier || !contact) throw errors.notFound();
    return { supplier, contact };
  }

  const noLongerPending = () => new HttpError(409, 'STATE_CONFLICT', 'This call-back number is no longer awaiting verification.');

  on('POST', '/api/suppliers', [C, A], ({ user, body }) => {
    if (!user) throw errors.unauthenticated();
    const legal = (str(body['legal_name']) ?? '').trim();
    const label = (str(body['callback_label']) ?? '').trim();
    const phone = toE164(str(body['callback_phone']) ?? '');
    const source = str(body['callback_source']);
    const note = (str(body['callback_source_note']) ?? '').trim();
    if (!legal || !label || !phone) throw errors.invalid();
    if (!isSource(source) || note.length < 1 || note.length > 500) {
      throw errors.invalid('callback_source and callback_source_note (1 to 500 characters) are required.');
    }
    // The first number is the creator's proposal: no call-back can use it until someone else verifies it.
    const contact = proposedContact(user, label, phone, source, note);
    const supplier: MockSupplier = {
      id: uuidFrom(random), legal_name: legal, trading_name: str(body['trading_name']), domains: Array.isArray(body['domains']) ? (body['domains'] as string[]) : [],
      vat_number: str(body['vat_number']), companies_house_number: str(body['companies_house_number']), is_sole_trader: body['is_sole_trader'] === true, status: 'ACTIVE',
      created_by_id: user.id, contacts: [contact], mandates: [],
    };
    db.suppliers.push(supplier);
    audit(user, 'supplier.created', 'supplier', supplier.id, { contact_id: contact.id, source });
    return ok(supplierDetail(supplier), 201);
  });

  on('POST', '/api/suppliers/:id/contacts', [C, A], ({ params, user, body }) => {
    const supplier = findSupplier(params['id'] ?? null);
    if (!supplier || !user) throw errors.notFound();
    const label = (str(body['label']) ?? '').trim();
    const phone = toE164(str(body['phone']) ?? '');
    const source = str(body['source']);
    const note = (str(body['source_note']) ?? '').trim();
    if (label.length < 1 || label.length > 200 || !phone) throw errors.invalid('label (1 to 200 characters) and a valid phone number are required.');
    if (!isSource(source) || note.length < 1 || note.length > 500) throw errors.invalid('source and source_note (1 to 500 characters) are required.');
    const contact = proposedContact(user, label, phone, source, note);
    supplier.contacts.push(contact);
    audit(user, 'supplier.contact.proposed', 'supplier', supplier.id, { contact_id: contact.id, source });
    return ok(supplierDetail(supplier));
  });

  on('POST', '/api/suppliers/:id/contacts/:contact/verify', [A], ({ params, user, body }) => {
    const { supplier, contact } = contactOr404(params);
    if (!user) throw errors.unauthenticated();
    const source = str(body['source']);
    const note = (str(body['source_note']) ?? '').trim();
    if (!isSource(source) || note.length < 1 || note.length > 500) throw errors.invalid('source and source_note (1 to 500 characters) are required.');
    if (contact.status !== 'PENDING_VERIFICATION') throw noLongerPending();
    // As paycheck.policy.contacts.verify_contact: refused before step-up, so no code is consumed.
    if (contact.proposed_by_id === user.id) {
      audit(user, 'supplier.contact.verification_denied', 'supplier', supplier.id, { contact_id: contact.id, reason: 'proposer' });
      throw errors.sod('You proposed this number; a different finance approver must look it up independently and verify it.');
    }
    if (contact.verifier_ids.includes(user.id)) {
      audit(user, 'supplier.contact.verification_denied', 'supplier', supplier.id, { contact_id: contact.id, reason: 'repeat_verifier' });
      throw errors.sod('You have already verified this number; another finance approver must verify it independently.');
    }
    // The verifier signs PAYCHECK-CONTACT-VERIFICATION-V1 with their own key: one verification per approver.
    stepUp(user, body);
    contact.verifier_ids = [...contact.verifier_ids, user.id];
    const verifications = contact.verifier_ids.length;
    const complete = verifications >= contact.verifications_required;
    if (complete) {
      // The last required verification: only now is the number VERIFIED and dialable.
      contact.status = 'VERIFIED';
      contact.verified_by_id = user.id;
      contact.verified_at = iso();
      contact.verification_source = source;
      contact.verification_note = note;
      contact.signature_valid = true;
    }
    audit(user, 'supplier.contact.verified', 'supplier', supplier.id, {
      contact_id: contact.id, source, verifications, verifications_required: contact.verifications_required, complete,
    });
    return ok(supplierDetail(supplier));
  });

  on('POST', '/api/suppliers/:id/contacts/:contact/retire', [C, A], ({ params, user, body }) => {
    const { supplier, contact } = contactOr404(params);
    if (!user) throw errors.unauthenticated();
    const reason = (str(body['reason']) ?? '').trim();
    if (reason.length < 3 || reason.length > 500) throw errors.invalid('reason must be 3 to 500 characters.');
    if (contact.status === 'RETIRED') throw new HttpError(409, 'STATE_CONFLICT', 'This call-back number is already retired.');
    const previous = contact.status;
    const wasDialable = dialable(contact);
    contact.status = 'RETIRED';
    contact.retired_at = iso();
    contact.retire_reason = reason;
    // Retiring the supplier's last dialable number is allowed, but it is a security event (R3-1): nothing held
    // for a call-back can proceed until two approvers have verified a replacement.
    const lastVerified = wasDialable && !supplier.contacts.some(dialable);
    audit(user, 'supplier.contact.retired', 'supplier', supplier.id, { contact_id: contact.id, previous_status: previous, last_verified: lastVerified });
    if (lastVerified) audit(user, 'security.callback_number_retired', 'supplier', supplier.id, { contact_id: contact.id, severity: 'critical' });
    return ok(supplierDetail(supplier));
  });

  on('POST', '/api/suppliers/:id/mandates', [C, A], ({ params, user, body }) => {
    const supplier = findSupplier(params['id'] ?? null);
    if (!supplier || !user) throw errors.notFound();
    const name = (str(body['account_name']) ?? '').trim();
    const evidence = (str(body['evidence']) ?? '').trim();
    const sort = str(body['sort_code']);
    const account = str(body['account_number']);
    const iban = str(body['iban']);
    if (!name || evidence.length < 10 || !((sort && account) || iban)) throw errors.invalid();
    const version = Math.max(0, ...supplier.mandates.map((m) => m.version)) + 1;
    const mandate: MockMandate = {
      id: uuidFrom(random), version, status: 'PROPOSED', source: 'MANUAL', proposed_at: iso(), proposed_by_id: user.id, proposed_by: user.display_name,
      activated_at: null, bank: { sort_code: sort, account_number: account, iban, account_name: name.toUpperCase() },
    };
    supplier.mandates.push(mandate);
    audit(user, 'mandate.proposed', 'mandate', mandate.id, { version, source: 'MANUAL' });
    return ok(supplierDetail(supplier));
  });

  on('POST', '/api/suppliers/:id/mandates/:mandate/activate', [A], ({ params, user, body }) => {
    const supplier = findSupplier(params['id'] ?? null);
    const mandate = supplier?.mandates.find((m) => m.id === params['mandate']);
    if (!supplier || !mandate || !user) throw errors.notFound();
    if (mandate.status !== 'PROPOSED') throw errors.conflict();
    if (mandate.proposed_by_id === user.id) throw errors.sod();
    stepUp(user, body);
    for (const m of supplier.mandates) {
      if (m.status === 'ACTIVE') {
        m.status = 'SUPERSEDED';
        m.superseded_at = iso();
        audit(user, 'mandate.superseded', 'mandate', m.id, { version: m.version });
      }
    }
    mandate.status = 'ACTIVE';
    mandate.activated_at = iso();
    mandate.activated_by = user.display_name;
    audit(user, 'mandate.activated', 'mandate', mandate.id, { version: mandate.version });
    return ok(supplierDetail(supplier));
  });

  // --- payment batches ---
  on('GET', '/api/exports', [A, S], () => ok(db.exports.map(exportView)));

  on('POST', '/api/exports', [A], ({ user, body }) => {
    if (!user) throw errors.unauthenticated();
    const ids = Array.isArray(body['invoice_ids']) ? (body['invoice_ids'] as string[]) : [];
    const date = str(body['payment_date']) ?? '';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date < iso().slice(0, 10)) throw errors.invalid('The payment date must be today or later.');
    stepUp(user, body);
    const chosen = ids.length === 0 ? db.invoices.filter((inv) => inv.state === 'AUTHORISED') : ids.map((id) => invoiceOr404(id));
    if (chosen.length === 0 || chosen.some((inv) => inv.state !== 'AUTHORISED')) throw errors.conflict();
    for (const inv of chosen) transition(inv, 'BATCHED', user);
    const batch = {
      id: uuidFrom(random), created_by: ref(user), created_at: iso(), payment_date: date, item_count: chosen.length,
      total_pence: chosen.reduce((sum, inv) => sum + (inv.amount_pence ?? 0), 0), file_sha256: hexFrom(random, 64),
      signature_b64: btoa(hexFrom(random, 64)).slice(0, 86), key_fingerprint: user.key_fingerprint, signature_valid: true, invoice_ids: chosen.map((inv) => inv.id),
    };
    db.exports.push(batch);
    audit(user, 'export.created', 'export', batch.id, { item_count: batch.item_count });
    return ok(exportView(batch), 201);
  });

  on('GET', '/api/exports/:id/file', [A], ({ params, user }) => {
    const batch = db.exports.find((e) => e.id === params['id']);
    if (!batch) throw errors.notFound();
    const rows = batch.invoice_ids.map((id) => db.invoices.find((inv) => inv.id === id)).filter((inv): inv is MockInvoice => inv !== undefined);
    const csv = ['payment_date,supplier,invoice_number,amount_pence,sort_code,account_number,account_name', ...rows.map((inv) => {
      const bankRow = inv.incoming;
      const cell = (v: string | number | null | undefined) => {
        const text = String(v ?? '');
        // Formula-injection safety, as the real exporter does: prefix risky leading characters.
        const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
        return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
      };
      return [batch.payment_date, findSupplier(inv.supplierId)?.legal_name, inv.invoice_number, inv.amount_pence, bankRow?.sort_code, bankRow?.account_number, bankRow?.account_name].map(cell).join(',');
    })].join('\r\n');
    audit(user, 'export.downloaded', 'export', batch.id);
    return { status: 200, text: `${csv}\r\n`, headers: { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="payment-batch-${batch.id}.csv"` } };
  });

  on('GET', '/api/exports/:id/signature', [A, S], ({ params }) => {
    const batch = db.exports.find((e) => e.id === params['id']);
    if (!batch) throw errors.notFound();
    return ok({ manifest: { batch_id: batch.id, file_sha256: batch.file_sha256, item_count: batch.item_count, total_pence: batch.total_pence, payment_date: batch.payment_date }, signature_b64: batch.signature_b64, public_key_b64: btoa(hexFrom(random, 32)) });
  });

  // --- audit ---
  on('GET', '/api/audit/events', [S], ({ query }) => {
    const action = query.get('action');
    const type = query.get('object_type');
    const objectId = query.get('object_id');
    const actor = (query.get('actor') ?? '').toLowerCase();
    const since = query.get('since');
    const until = query.get('until');
    const list = [...db.audit]
      .filter((e) => !action || e.action === action || e.action.startsWith(`${action}.`))
      .filter((e) => !type || e.object_type === type)
      .filter((e) => !objectId || e.object_id === objectId)
      .filter((e) => !actor || e.actor?.id === actor || (e.actor?.display_name.toLowerCase().includes(actor) ?? false))
      .filter((e) => !since || e.occurred_at >= since)
      .filter((e) => !until || e.occurred_at <= until)
      .sort((a, b) => b.seq - a.seq);
    return ok(page<AuditEventView>(list, query, 50));
  });

  /**
   * In the known-anomalies state: the newest version-2 checkpoint recorded (and alerted on) one forged event at
   * the start of its segment.
   */
  function recordedForgery(): { checkpoint: CheckpointView; seq: number } | null {
    const checkpoint = [...db.checkpoints].reverse().find((c) => c.signature_valid && c.version >= 2 && c.since !== null && c.seq > c.since);
    return checkpoint && checkpoint.since !== null ? { checkpoint, seq: checkpoint.since + 1 } : null;
  }

  /** Checkpoint rows as the API returns them: anomaly runs only on authentic v2 rows; forged rows are listed too. */
  function checkpointViews(): CheckpointView[] {
    const forged = chainState === 'known_anomalies' ? recordedForgery() : null;
    const rows = db.checkpoints.map((c) =>
      c === forged?.checkpoint ? { ...c, anomalies: [{ first_seq: forged.seq, last_seq: forged.seq, kind: 'mac_invalid' as const }] } : c,
    );
    if (chainState === 'integrity_problem') {
      // Inserted with the application's credentials alone: no valid signature, so it is not trusted.
      rows.push({
        seq: db.checkpoints[db.checkpoints.length - 1]?.seq ?? 0, head_hash: '0'.repeat(64), created_at: iso(), key_fingerprint: `SHA256:${'0f'.repeat(32)}`,
        signature_valid: false, version: 2, since: null, anomalies: [],
      });
    }
    return rows;
  }

  on('GET', '/api/audit/verify', [S], ({ user }) => {
    const head = db.audit[db.audit.length - 1];
    audit(user, 'audit.verified', 'audit', null, { events: db.audit.length });
    const checkpoints = checkpointViews();
    const authentic = checkpoints.filter((c) => c.signature_valid).sort((a, b) => b.seq - a.seq);
    let problems: ChainProblem[] = [];
    if (chainState === 'integrity_problem') {
      problems = [
        { seq: 17, kind: 'hash_mismatch', message: 'Stored hash does not match the recomputed hash.', category: 'structural', recorded_by: null },
        { seq: 18, kind: 'link_broken', message: 'prev_hash does not equal the hash of event 17.', category: 'structural', recorded_by: null },
        { seq: 21, kind: 'mac_invalid', message: 'The event MAC does not verify: it was not written by the application.', category: 'authenticity', recorded_by: null },
        { seq: authentic[0]?.seq ?? null, kind: 'checkpoint_invalid', message: 'An audit_checkpoint row does not carry a valid signature.', category: 'authenticity', recorded_by: null },
      ];
    } else if (chainState === 'known_anomalies') {
      const forged = recordedForgery();
      if (forged) {
        problems = [{
          seq: forged.seq, kind: 'mac_invalid', category: 'authenticity', recorded_by: forged.checkpoint.seq,
          message: `The event MAC does not verify: it was not written by the application (recorded by checkpoint ${String(forged.checkpoint.seq)}).`,
        }];
      }
    }
    const structural = problems.filter((p) => p.category === 'structural').length;
    const unrecorded = problems.filter((p) => p.recorded_by === null).length;
    const view: ChainVerificationView = {
      ok: problems.length === 0, events_checked: db.audit.length, head_seq: head?.seq ?? 0, head_hash: head?.hash ?? '0'.repeat(64),
      checkpoints_checked: checkpoints.length, last_checkpoint_seq: authentic[0]?.seq ?? null, problems, verified_at: iso(),
      status: problems.length === 0 ? 'intact' : unrecorded === 0 ? 'known_anomalies' : 'integrity_problem',
      problems_total: problems.length, structural_total: structural, unrecorded_total: unrecorded,
    };
    return ok(view);
  });

  on('GET', '/api/audit/checkpoints', [S], () => ok(checkpointViews().sort((a, b) => b.seq - a.seq)));

  on('POST', '/api/audit/checkpoints', [S], ({ user }) => {
    // Structural damage refuses signing (paycheck.audit.chain); forged events alone never do.
    if (chainState === 'integrity_problem') throw new HttpError(500, 'INTEGRITY_FAILURE', 'Checkpoint refused: the audit chain is structurally damaged.');
    audit(user, 'audit.checkpoint.created', 'audit', null);
    const head = db.audit[db.audit.length - 1];
    const previous = [...db.checkpoints].filter((c) => c.signature_valid).sort((a, b) => b.seq - a.seq)[0];
    const checkpoint: CheckpointView = {
      seq: head?.seq ?? 0, head_hash: head?.hash ?? '0'.repeat(64), created_at: iso(), key_fingerprint: `SHA256:${hexFrom(random, 64)}`, signature_valid: true,
      version: 2, since: previous?.seq ?? 0, anomalies: [],
    };
    db.checkpoints.push(checkpoint);
    return ok(checkpoint, 201);
  });

  // --- analytics ---
  on('GET', '/api/analytics/summary', [C, A, S], () => {
    const byState: Record<string, number> = {};
    const byBand: Record<string, number> = {};
    for (const inv of db.invoices) {
      byState[inv.state] = (byState[inv.state] ?? 0) + 1;
      if (inv.risk) byBand[inv.risk.band] = (byBand[inv.risk.band] ?? 0) + 1;
    }
    const body: AnalyticsSummary = {
      counts_by_state: byState, counts_by_band: byBand,
      held_value_pence: db.invoices.filter((inv) => inv.state === 'HELD').reduce((sum, inv) => sum + (inv.amount_pence ?? 0), 0),
      invoices_last_30d: db.invoices.filter((inv) => now() - Date.parse(inv.submitted_at) < 30 * 86_400_000).length,
      model_id: MODEL_ID, hold_threshold: HOLD_THRESHOLD,
    };
    return ok(body);
  });

  on('GET', '/api/analytics/clusters', [A, S], () => {
    const jitter = prng(99);
    const centres: Record<string, [number, number, number]> = {
      [IDS.suppliers.acme]: [-1.6, 0.9, 0], [IDS.suppliers.northwind]: [1.1, 1.4, 1], [IDS.suppliers.brightwater]: [-0.4, -1.5, 2],
      [IDS.suppliers.kestrel]: [1.8, -0.6, 3], [IDS.suppliers.harbour]: [0.2, 0.3, 4],
    };
    const points: ClusterPoint[] = db.invoices.filter((inv) => inv.risk).map((inv) => {
      const [cx, cy, cluster] = centres[inv.supplierId ?? ''] ?? [3, 3, 4];
      const anomalous = (inv.risk?.score ?? 0) >= 85;
      const spread = anomalous ? 2.6 : 0.55;
      const angle = jitter() * Math.PI * 2;
      const r = anomalous ? 2.4 + jitter() * 0.8 : Math.sqrt(jitter()) * spread;
      return { invoice_id: inv.id, x: Math.round((cx + Math.cos(angle) * r) * 1000) / 1000, y: Math.round((cy + Math.sin(angle) * r) * 1000) / 1000, cluster, anomaly: anomalous, band: inv.risk?.band ?? null };
    });
    const body: ClusterExplorerView = { method: 'PCA(2) of standardised features; k-means k=5; Isolation Forest (contamination 0.05)', points, explained_variance: [0.342, 0.207] };
    return ok(body);
  });

  on('GET', '/api/analytics/model', [A, S], () => {
    const body: ModelCardView = {
      model_id: MODEL_ID, created_at: '2026-11-25T13:00:00+00:00', kind: 'Gradient-boosted trees (calibrated, isotonic)', scorer: 'native', hold_threshold: HOLD_THRESHOLD,
      metrics: { test_recall: '0.9667', test_precision: '0.9355', test_fpr: '0.0212', test_auc_roc: '0.9871', test_auc_pr: '0.9702', brier_score: '0.0291', recall_at_hold_threshold: '0.9500' },
      feature_importances: [
        ['bank_details_changed', 'behaviour', 0.182], ['lookalike_score', 'email', 0.141], ['dmarc_fail', 'email', 0.097], ['payee_seen_other_supplier', 'behaviour', 0.081],
        ['iban_inconsistent', 'document', 0.074], ['domain_age_log', 'email', 0.066], ['pdf_incremental_updates', 'document', 0.052], ['reply_to_mismatch', 'email', 0.047],
        ['amount_robust_z', 'behaviour', 0.041], ['duplicate_suspect', 'behaviour', 0.036], ['spf_fail', 'email', 0.031], ['days_since_mandate_change_log', 'behaviour', 0.029],
        ['amount_near_threshold', 'behaviour', 0.024], ['pdf_producer_changed', 'document', 0.021], ['urgency_score', 'email', 0.017], ['off_hours', 'temporal', 0.006],
      ].map(([feature, group, importance]) => ({ feature: String(feature), group: String(group), importance: Number(importance) })),
      training: { corpus_sha256: hexFrom(prng(3), 64), n_train: '700', n_test: '300', seed: '20261125', sklearn: '1.9.1', feature_schema: 'fs-1' },
    };
    return ok(body);
  });

  // --- administration ---
  const checkRoles = (roles: unknown): Role[] => {
    if (!Array.isArray(roles) || roles.length < 1 || roles.length > 2 || !roles.every((r) => typeof r === 'string' && (ROLES as readonly string[]).includes(r))) throw errors.invalid();
    const list = roles as Role[];
    if (TOXIC_ROLE_PAIRS.some(([a, b]) => list.includes(a) && list.includes(b))) throw errors.invalid('That role combination is not allowed (separation of duties).');
    return list;
  };

  on('GET', '/api/admin/users', [X], () => ok(db.users.map(adminView)));

  on('POST', '/api/admin/users', [X], ({ user, body }) => {
    const username = str(body['username']) ?? '';
    if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(username) || db.users.some((u) => u.username === username)) throw errors.invalid('That username is not available.');
    const roles = checkRoles(body['roles']);
    const initialProblem = passwordPolicyProblem(str(body['initial_password']) ?? '', [username]);
    if (initialProblem) throw errors.policy(initialProblem);
    const created: MockUser = {
      id: uuidFrom(random), username, display_name: (str(body['display_name']) ?? username).trim(), roles, password: str(body['initial_password']) ?? '',
      mfa_enrolled: false, must_change_password: true, is_active: true, locked_until: null, created_at: iso(), key_fingerprint: `SHA256:${hexFrom(random, 64)}`, failed_logins: 0,
    };
    db.users.push(created);
    audit(user, 'admin.user.created', 'user', created.id, { roles });
    return ok(adminView(created), 201);
  });

  const target = (id: string | undefined, actor: MockUser | null) => {
    const found = db.users.find((u) => u.id === id);
    if (!found) throw errors.notFound();
    if (found.id === actor?.id) throw errors.forbidden();
    return found;
  };

  on('PUT', '/api/admin/users/:id/roles', [X], ({ params, user, body }) => {
    const found = target(params['id'], user);
    const roles = checkRoles(body['roles']);
    audit(user, 'admin.role.granted', 'user', found.id, { roles });
    found.roles = roles;
    return ok(adminView(found));
  });

  on('POST', '/api/admin/users/:id/deactivate', [X], ({ params, user }) => {
    const found = target(params['id'], user);
    found.is_active = false;
    audit(user, 'admin.user.deactivated', 'user', found.id);
    return ok(adminView(found));
  });

  /** 20 symbols of Crockford's base32 in four groups, as paycheck.auth.recovery.new_code. */
  function newRecoveryCode(): string {
    const body = Array.from({ length: 20 }, () => CROCKFORD[Math.floor(random() * CROCKFORD.length)] ?? '0').join('');
    return body.replace(/(.{5})(?!$)/g, '$1-');
  }

  on('POST', '/api/admin/users/:id/reset-mfa', [X], ({ params, user }) => {
    const found = target(params['id'], user);
    // As UserAdministration.reset_mfa: the authenticator is deleted and the password is replaced by a
    // one-time recovery code (so whoever knew the old password - perhaps the person who asked for the
    // reset - learns nothing useful), sessions are revoked and failure budgets cleared.
    const code = newRecoveryCode();
    const expiresAt = now() + RECOVERY_TTL_MS;
    found.mfa_enrolled = false;
    found.must_change_password = true;
    found.password = `\u0000replaced-${hexFrom(random, 16)}`; // nothing typed can match: the old password is gone
    found.recovery = { code, expiresAt, redeemedBy: null };
    found.locked_until = null;
    found.failed_logins = 0;
    if (session?.userId === found.id) session = null;
    audit(user, 'admin.mfa.reset', 'user', found.id, { method: 'recovery_code', expires_at: iso(expiresAt), client_net: CLIENT_NET });
    audit(null, 'auth.signing_key.revoked', 'user', found.id, { reason: 'mfa_reset' });
    return ok({ ...adminView(found), recovery_code: code, recovery_code_expires_at: iso(expiresAt) });
  });

  on('POST', '/api/admin/users/:id/unlock', [X], ({ params, user }) => {
    const found = target(params['id'], user);
    found.locked_until = null;
    found.failed_logins = 0;
    audit(user, 'admin.user.unlocked', 'user', found.id);
    return ok(adminView(found));
  });

  // ------------------------------------------------------------------ dispatch -----------------
  function respond(result: Result): Response {
    requestCounter += 1;
    const headers = new Headers({
      'Cache-Control': 'no-store',
      Date: new Date(now()).toUTCString(),
      'X-Request-ID': `mock-${requestCounter}`,
      ...(result.headers ?? {}),
    });
    if (result.status === 204) return new Response(null, { status: 204, headers });
    if (result.text !== undefined) return new Response(result.text, { status: result.status, headers });
    headers.set('Content-Type', 'application/json');
    return new Response(JSON.stringify(result.body ?? null), { status: result.status, headers });
  }

  function fail(error: HttpError): Response {
    return respond({ status: error.status, headers: error.headers, body: { error: { code: error.code, message: error.message, request_id: `mock-${requestCounter + 1}` } } });
  }

  async function dispatch(method: string, rawUrl: string, headers: Headers, body: unknown, form: FormData | null): Promise<Response> {
    const url = new URL(rawUrl, 'http://mock.invalid');
    const route = routes.find((r) => r.method === method && r.pattern.test(url.pathname));
    if (!route) return fail(errors.notFound());
    const match = route.pattern.exec(url.pathname);
    const params: Record<string, string> = {};
    route.keys.forEach((key, index) => {
      params[key] = decodeURIComponent(match?.[index + 1] ?? '');
    });
    try {
      const live = liveSession();
      const user = live ? findUser(live.userId) : null;
      const unsafe = method !== 'GET' && method !== 'HEAD';
      if (route.access !== 'public') {
        if (!live || !user?.is_active) throw errors.unauthenticated();
        if (unsafe && headers.get('X-CSRF-Token') !== live.csrf) throw errors.csrf();
        // As on the server: a session with an administrator-set password reaches only session, logout and
        // password change; everything else is a 403 subtype of MFA_REQUIRED.
        if (live.stage === 'password_change_required' && route.access !== 'session' && route.access !== 'account') {
          throw new HttpError(403, 'PASSWORD_CHANGE_REQUIRED', 'You must change your password before continuing.');
        }
        if (route.access === 'stage:mfa_enrolment' && live.stage !== 'mfa_enrolment') throw errors.forbidden();
        if (route.access === 'stage:password_verified' && live.stage !== 'password_verified') throw errors.forbidden();
        if (route.access === 'account' && live.stage !== 'mfa_verified' && live.stage !== 'password_change_required') throw errors.mfaRequired();
        const access = route.access;
        if (typeof access !== 'string' || access === 'any') {
          if (live.stage !== 'mfa_verified') throw errors.mfaRequired();
          if (typeof access !== 'string' && !access.some((role) => user.roles.includes(role))) throw errors.forbidden();
        }
        live.lastSeen = now();
      } else if (unsafe && url.pathname !== '/api/auth/login') {
        if (headers.get('X-CSRF-Token') !== live?.csrf) throw errors.csrf();
      }
      const record = typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : {};
      return respond(await route.handler({ method, params, query: url.searchParams, body: record, form, session: live, user }));
    } catch (error) {
      if (error instanceof HttpError) return fail(error);
      console.error(error);
      return fail(new HttpError(500, 'INTERNAL_ERROR', 'An internal error occurred.'));
    }
  }

  function wait(signal: AbortSignal | null | undefined): Promise<void> {
    if (latency <= 0) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(resolve, latency + Math.floor(random() * latency));
      signal?.addEventListener('abort', () => {
        clearTimeout(timer);
        reject(new DOMException('Aborted', 'AbortError'));
      }, { once: true });
    });
  }

  const transport: Transport = {
    async fetch(url, init) {
      if (init.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
      await wait(init.signal);
      const headers = new Headers(init.headers);
      const body = typeof init.body === 'string' ? (JSON.parse(init.body) as unknown) : null;
      return dispatch((init.method ?? 'GET').toUpperCase(), url, headers, body, null);
    },
    async upload(url, form, headers, uploadOptions: UploadOptions) {
      const steps = latency > 0 ? 8 : 2;
      const total = Array.from(form.values()).reduce((sum, value) => sum + (value instanceof Blob ? value.size : 0), 0) || 1;
      for (let i = 1; i <= steps; i += 1) {
        if (uploadOptions.signal?.aborted) throw new DOMException('The upload was cancelled.', 'AbortError');
        await wait(uploadOptions.signal);
        uploadOptions.onProgress?.(Math.round((total * i) / steps), total);
      }
      return dispatch('POST', url, new Headers(headers), null, form);
    },
    resourceUrl(path) {
      // Mirrors GET /api/invoices/{id}/pages/{n}: bank-detail regions are blacked out unless
      // `?view=revealed` is asked for inside an active reveal window of this session. Anything refused
      // becomes an unloadable image, as an error response would be for an <img>.
      const url = new URL(path, 'http://mock.invalid');
      const match = /^\/api\/invoices\/([^/]+)\/pages\/(\d+)$/.exec(url.pathname);
      const invoice = match ? db.invoices.find((inv) => inv.id === match[1]) : undefined;
      const live = liveSession();
      if (!invoice || live?.stage !== 'mfa_verified') return 'data:,';
      const wantsRevealed = url.searchParams.get('view') === 'revealed';
      if (wantsRevealed && (live.revealWindows.get(invoice.id) ?? 0) <= now()) return 'data:,';
      return svgDataUrl(
        renderPageSvg({ printed: printedValues(invoice.fields), lines: invoice.lines, scanned: invoice.scanned, redacted: !wantsRevealed }),
      );
    },
  };

  return {
    sentinel: MOCK_SENTINEL,
    transport,
    get db() {
      return db;
    },
    /** Fresh data and no session (call between tests). */
    reset() {
      db = createDatabase();
      session = null;
      chainState = 'intact';
      requestCounter = 0;
    },
    /**
     * Test helper: jump straight to a session for `username` at `stage` (fully verified by default).
     * `mfaCompleted` defaults to what the stage implies on the server.
     */
    signIn(username: string, stage: SessionStage = 'mfa_verified', mfaCompleted = stage === 'mfa_verified') {
      const user = db.users.find((u) => u.username === username);
      if (!user) throw new Error(`unknown mock user ${username}`);
      session = null;
      startSession(user, stage, mfaCompleted);
    },
    /** Simulate another upload of this user still in flight (e.g. in a second tab): the next upload is a 429. */
    setUploadInFlight(username: string | null) {
      uploadInFlightFor = username === null ? null : (db.users.find((u) => u.username === username)?.id ?? null);
    },
    /** Simulate a concurrent change by someone else (drives the 409 STATE_CONFLICT path). */
    bumpVersion(invoiceId: string) {
      const invoice = db.invoices.find((inv) => inv.id === invoiceId);
      if (invoice) invoice.state_version += 1;
    },
    /** Make chain verification report problems (auditor view). */
    setTampered(value: boolean) {
      chainState = value ? 'integrity_problem' : 'intact';
    },
    /** Simulate a verification outcome: forged events recorded by a signed checkpoint, or new / structural damage. */
    setChainState(state: ChainVerificationView['status']) {
      chainState = state;
    },
    get csrfToken() {
      return session?.csrf ?? null;
    },
  };
}

export type MockServer = ReturnType<typeof createMockServer>;
