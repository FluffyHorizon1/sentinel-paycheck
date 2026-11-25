/**
 * One typed function per route in docs/specs/API.md. Components call these, never `fetch` directly.
 */
import { apiPath, requestFile, requestJson, requestVoid, resourceUrl, uploadForm, uuidSegment, withQuery } from './client';
import type { DownloadedFile, UploadOptions } from './client';
import { FIELD_NAMES } from './contracts';
import type { FieldName, InvoiceState, RiskBand } from './contracts';
import type {
  AdminRecoveryView,
  AdminUserView,
  AnalyticsSummary,
  ApprovalRequest,
  AuditEventView,
  CallbackRequest,
  ChainVerificationView,
  CheckpointView,
  ClusterExplorerView,
  ContactProposalRequest,
  ContactRetireRequest,
  ContactVerificationRequest,
  ExportCreateRequest,
  ExportSignature,
  ExportView,
  FieldCorrectionRequest,
  HealthResponse,
  InvoiceDetail,
  InvoiceSummary,
  LoginRequest,
  MandateActivationRequest,
  MandateProposalRequest,
  MfaCodeRequest,
  MfaEnrolment,
  ModelCardView,
  Page,
  PasswordChangeRequest,
  RejectRequest,
  RevealRequest,
  RevealResponse,
  RoleChangeRequest,
  SecurityNoticesView,
  SessionInfo,
  SupplierCreateRequest,
  SupplierDetail,
  SupplierSummary,
  UploadResponse,
  UserCreateRequest,
} from './types';

export interface InvoiceQuery {
  state?: InvoiceState | undefined;
  band?: RiskBand | undefined;
  q?: string | undefined;
  held?: boolean | undefined;
  page?: number | undefined;
  page_size?: number | undefined;
  sort?: 'risk' | 'submitted' | undefined;
}

export interface SupplierQuery {
  q?: string | undefined;
  page?: number | undefined;
  page_size?: number | undefined;
}

export interface AuditQuery {
  action?: string | undefined;
  object_type?: string | undefined;
  object_id?: string | undefined;
  actor?: string | undefined;
  since?: string | undefined;
  until?: string | undefined;
  page?: number | undefined;
  page_size?: number | undefined;
}

const FIELD_SET: ReadonlySet<string> = new Set(FIELD_NAMES);

function fieldSegment(field: FieldName): string {
  if (!FIELD_SET.has(field)) throw new RangeError('unknown field');
  return field;
}

function pageIndex(n: number): number {
  if (!Number.isInteger(n) || n < 0 || n > 999) throw new RangeError('invalid page index');
  return n;
}

function clampPageSize<Q extends { page_size?: number | undefined }>(query: Q): Q {
  if (query.page_size === undefined) return query;
  return { ...query, page_size: Math.min(100, Math.max(1, Math.trunc(query.page_size))) };
}

export const api = {
  health: () => requestJson<HealthResponse>('GET', apiPath('health'), { quiet: true }),

  // --- authentication --------------------------------------------------------------------------
  session: () => requestJson<SessionInfo>('GET', apiPath('auth', 'session'), { quiet: true }),
  login: (body: LoginRequest) => requestJson<SessionInfo>('POST', apiPath('auth', 'login'), { body, quiet: true }),
  mfaEnrolment: () => requestJson<MfaEnrolment>('GET', apiPath('auth', 'mfa', 'enrolment')),
  confirmMfaEnrolment: (body: MfaCodeRequest) =>
    requestJson<SessionInfo>('POST', apiPath('auth', 'mfa', 'enrolment', 'confirm'), { body }),
  verifyMfa: (body: MfaCodeRequest) => requestJson<SessionInfo>('POST', apiPath('auth', 'mfa', 'verify'), { body }),
  logout: () => requestVoid('POST', apiPath('auth', 'logout'), { quiet: true }),
  changePassword: (body: PasswordChangeRequest) => requestVoid('POST', apiPath('auth', 'password'), { body }),
  /** Security events about the caller's own account (last 30 days, newest first, at most 20). */
  securityNotices: (signal?: AbortSignal) =>
    requestJson<SecurityNoticesView>('GET', apiPath('auth', 'notices'), signal ? { signal } : {}),

  // --- invoices --------------------------------------------------------------------------------
  listInvoices: (query: InvoiceQuery, signal?: AbortSignal) =>
    requestJson<Page<InvoiceSummary>>('GET', apiPath('invoices'), {
      query: { ...clampPageSize(query), held: query.held === undefined ? undefined : String(query.held) },
      ...(signal ? { signal } : {}),
    }),
  uploadInvoice: (document: File, email: File | null, options: UploadOptions = {}) => {
    const form = new FormData();
    form.append('document', document, document.name);
    if (email) form.append('email', email, email.name);
    return uploadForm<UploadResponse>(apiPath('invoices'), form, options);
  },
  getInvoice: (id: string, signal?: AbortSignal) =>
    requestJson<InvoiceDetail>('GET', apiPath('invoices', uuidSegment(id)), signal ? { signal } : {}),
  /** Sandbox-rendered PNG preview; loaded by the browser as an <img> (same-origin, cookie-authenticated). */
  /**
   * Sandbox-rendered page preview. By default the sandbox blacks out the bank- and contact-detail regions it
   * located (only those: never describe the preview as fully redacted); the unredacted
   * variant (`?view=revealed`) is served only within an active, audited reveal window, and the console
   * asks for it only while its own reveal countdown is running.
   */
  pageImageUrl: (id: string, page: number, view: 'redacted' | 'revealed' = 'redacted') =>
    resourceUrl(withQuery(apiPath('invoices', uuidSegment(id), 'pages', pageIndex(page)), view === 'revealed' ? { view: 'revealed' } : undefined)),
  reveal: (id: string, body: RevealRequest) =>
    requestJson<RevealResponse>('POST', apiPath('invoices', uuidSegment(id), 'reveal'), { body }),
  correctField: (id: string, field: FieldName, body: FieldCorrectionRequest) =>
    requestJson<InvoiceDetail>('POST', apiPath('invoices', uuidSegment(id), 'fields', fieldSegment(field)), { body }),
  recordCallback: (id: string, body: CallbackRequest) =>
    requestJson<InvoiceDetail>('POST', apiPath('invoices', uuidSegment(id), 'callback'), { body }),
  approve: (id: string, body: ApprovalRequest) =>
    requestJson<InvoiceDetail>('POST', apiPath('invoices', uuidSegment(id), 'approvals'), { body }),
  reject: (id: string, body: RejectRequest) =>
    requestJson<InvoiceDetail>('POST', apiPath('invoices', uuidSegment(id), 'reject'), { body }),
  reanalyse: (id: string, stateVersion: number) =>
    requestJson<InvoiceDetail>('POST', apiPath('invoices', uuidSegment(id), 'reanalyse'), {
      body: { state_version: stateVersion },
    }),
  invoiceAudit: (id: string, signal?: AbortSignal) =>
    requestJson<AuditEventView[]>('GET', apiPath('invoices', uuidSegment(id), 'audit'), signal ? { signal } : {}),

  // --- suppliers -------------------------------------------------------------------------------
  listSuppliers: (query: SupplierQuery, signal?: AbortSignal) =>
    requestJson<Page<SupplierSummary>>('GET', apiPath('suppliers'), {
      query: { ...clampPageSize(query) },
      ...(signal ? { signal } : {}),
    }),
  getSupplier: (id: string, signal?: AbortSignal) =>
    requestJson<SupplierDetail>('GET', apiPath('suppliers', uuidSegment(id)), signal ? { signal } : {}),
  createSupplier: (body: SupplierCreateRequest) => requestJson<SupplierDetail>('POST', apiPath('suppliers'), { body }),
  /** Propose an additional or replacement call-back number (created PENDING_VERIFICATION). */
  proposeContact: (supplierId: string, body: ContactProposalRequest) =>
    requestJson<SupplierDetail>('POST', apiPath('suppliers', uuidSegment(supplierId), 'contacts'), { body }),
  /** Step-up: the verifier signs that they found the number in an independent source. */
  verifyContact: (supplierId: string, contactId: string, body: ContactVerificationRequest) =>
    requestJson<SupplierDetail>(
      'POST',
      apiPath('suppliers', uuidSegment(supplierId), 'contacts', uuidSegment(contactId), 'verify'),
      { body },
    ),
  retireContact: (supplierId: string, contactId: string, body: ContactRetireRequest) =>
    requestJson<SupplierDetail>(
      'POST',
      apiPath('suppliers', uuidSegment(supplierId), 'contacts', uuidSegment(contactId), 'retire'),
      { body },
    ),
  proposeMandate: (supplierId: string, body: MandateProposalRequest) =>
    requestJson<SupplierDetail>('POST', apiPath('suppliers', uuidSegment(supplierId), 'mandates'), { body }),
  activateMandate: (supplierId: string, mandateId: string, body: MandateActivationRequest) =>
    requestJson<SupplierDetail>(
      'POST',
      apiPath('suppliers', uuidSegment(supplierId), 'mandates', uuidSegment(mandateId), 'activate'),
      { body },
    ),

  // --- payment batches -------------------------------------------------------------------------
  listExports: (signal?: AbortSignal) => requestJson<ExportView[]>('GET', apiPath('exports'), signal ? { signal } : {}),
  createExport: (body: ExportCreateRequest) => requestJson<ExportView>('POST', apiPath('exports'), { body }),
  downloadExportFile: (id: string): Promise<DownloadedFile> =>
    requestFile(apiPath('exports', uuidSegment(id), 'file'), 'text/csv', `payment-batch-${id}.csv`),
  exportSignature: (id: string) => requestJson<ExportSignature>('GET', apiPath('exports', uuidSegment(id), 'signature')),

  // --- audit -----------------------------------------------------------------------------------
  auditEvents: (query: AuditQuery, signal?: AbortSignal) =>
    requestJson<Page<AuditEventView>>('GET', apiPath('audit', 'events'), {
      query: { ...clampPageSize(query) },
      ...(signal ? { signal } : {}),
    }),
  verifyChain: () => requestJson<ChainVerificationView>('GET', apiPath('audit', 'verify')),
  checkpoints: (signal?: AbortSignal) =>
    requestJson<CheckpointView[]>('GET', apiPath('audit', 'checkpoints'), signal ? { signal } : {}),
  createCheckpoint: () => requestJson<CheckpointView>('POST', apiPath('audit', 'checkpoints')),

  // --- analytics -------------------------------------------------------------------------------
  analyticsSummary: (signal?: AbortSignal) =>
    requestJson<AnalyticsSummary>('GET', apiPath('analytics', 'summary'), signal ? { signal } : {}),
  clusters: (signal?: AbortSignal) =>
    requestJson<ClusterExplorerView>('GET', apiPath('analytics', 'clusters'), signal ? { signal } : {}),
  modelCard: (signal?: AbortSignal) =>
    requestJson<ModelCardView>('GET', apiPath('analytics', 'model'), signal ? { signal } : {}),

  // --- administration --------------------------------------------------------------------------
  adminUsers: (signal?: AbortSignal) =>
    requestJson<AdminUserView[]>('GET', apiPath('admin', 'users'), signal ? { signal } : {}),
  createUser: (body: UserCreateRequest) => requestJson<AdminUserView>('POST', apiPath('admin', 'users'), { body }),
  changeRoles: (id: string, body: RoleChangeRequest) =>
    requestJson<AdminUserView>('PUT', apiPath('admin', 'users', uuidSegment(id), 'roles'), { body }),
  deactivateUser: (id: string) => requestJson<AdminUserView>('POST', apiPath('admin', 'users', uuidSegment(id), 'deactivate')),
  /**
   * The response carries a one-time recovery code: callers show it once (RecoveryCodeDialog) and must never
   * store the response as is - see {@link withoutRecoveryCode}.
   */
  resetMfa: (id: string) => requestJson<AdminRecoveryView>('POST', apiPath('admin', 'users', uuidSegment(id), 'reset-mfa')),
  unlockUser: (id: string) => requestJson<AdminUserView>('POST', apiPath('admin', 'users', uuidSegment(id), 'unlock')),
};

/**
 * The user view inside a reset-MFA response, without the one-time recovery code and its expiry. An explicit
 * allow-list (compiler-checked against AdminUserView), so a field the server might add later is not copied
 * into the user list either.
 */
export function withoutRecoveryCode(view: AdminRecoveryView): AdminUserView {
  return {
    id: view.id,
    username: view.username,
    display_name: view.display_name,
    roles: view.roles,
    is_active: view.is_active,
    mfa_enrolled: view.mfa_enrolled,
    locked_until: view.locked_until,
    created_at: view.created_at,
  };
}

/** Trigger a browser download for a fetched file, then release the object URL. */
export function saveDownloadedFile(file: DownloadedFile): void {
  const url = URL.createObjectURL(file.blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = file.filename;
  anchor.rel = 'noopener';
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  // Revoke on the next task so the download has started; the blob is then unreachable.
  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 0);
}
