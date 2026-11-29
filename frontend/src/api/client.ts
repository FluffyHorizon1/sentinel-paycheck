/**
 * HTTP client for the PayCheck API.
 *
 * Security properties (see docs/specs/API.md "Session, CSRF and transport protocol"):
 *  - Authentication is the HttpOnly `__Host-` session cookie only. Script never sees it, and nothing here
 *    reads or writes web storage.
 *  - The CSRF token from `SessionInfo` lives in a module variable (memory only). It is sent as
 *    `X-CSRF-Token` on unsafe methods and is dropped on logout, 401 or reload (re-fetched from
 *    `GET /api/auth/session`).
 *  - Every request is `mode: 'same-origin'`, `credentials: 'same-origin'`, `cache: 'no-store'`,
 *    `redirect: 'error'` and `referrerPolicy: 'no-referrer'`, so a bug that builds an absolute or
 *    redirected URL can never leak the cookie or a bank-detail response to another origin or the cache.
 *  - Path segments are percent-encoded and resource ids must be UUIDs, so route parameters cannot
 *    traverse to other endpoints.
 */
import type { ErrorResponse } from './types';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface UploadOptions {
  onProgress?: (loaded: number, total: number) => void;
  signal?: AbortSignal;
}

/**
 * The seam between the client and the network. Production uses {@link browserTransport}; the dev-only
 * mock API and the test suite install an in-memory implementation with {@link setTransport}.
 */
export interface Transport {
  fetch(url: string, init: RequestInit): Promise<Response>;
  /** Multipart upload with progress (XMLHttpRequest in the browser - fetch has no upload progress). */
  upload(url: string, body: FormData, headers: Readonly<Record<string, string>>, options: UploadOptions): Promise<Response>;
  /** URL for a same-origin binary resource that the browser loads itself (e.g. an <img> page preview). */
  resourceUrl(path: string): string;
}

const UNSAFE_METHODS: ReadonlySet<HttpMethod> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NETWORK_MESSAGE = 'The PayCheck service could not be reached. Check your connection and try again.';
const MAX_MESSAGE_LENGTH = 400;

export const API_BASE = '/api';

// ------------------------------------------------------------------------------------------------
// Errors
// ------------------------------------------------------------------------------------------------

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly retryAfterSeconds: number | null;

  constructor(status: number, code: string, message: string, requestId: string | null, retryAfterSeconds: number | null = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function isApiError(value: unknown): value is ApiError {
  return value instanceof ApiError;
}

export function isAbortError(value: unknown): boolean {
  return value instanceof DOMException && value.name === 'AbortError';
}

/** Mirrors `_HTTP_CODES` in paycheck/api/errors.py (checked by tests/contract/errors-drift.test.ts). */
export const DEFAULT_ERRORS: Readonly<Record<number, readonly [string, string]>> = {
  400: ['VALIDATION_ERROR', 'The request was not valid.'],
  401: ['UNAUTHENTICATED', 'Authentication is required.'],
  403: ['FORBIDDEN', 'You do not have permission to perform this action.'],
  404: ['NOT_FOUND', 'The requested resource was not found.'],
  405: ['METHOD_NOT_ALLOWED', 'This operation is not supported.'],
  409: ['STATE_CONFLICT', 'The invoice is no longer in a state that allows this action.'],
  413: ['PAYLOAD_TOO_LARGE', 'The uploaded file is too large.'],
  415: ['UNSUPPORTED_MEDIA_TYPE', 'The uploaded file type is not supported.'],
  422: ['VALIDATION_ERROR', 'The request was not valid.'],
  423: ['ACCOUNT_LOCKED', 'The account is temporarily locked. Try again later.'],
  429: ['RATE_LIMITED', 'Too many requests. Slow down and try again shortly.'],
};

/**
 * Statuses that never come from `_HTTP_CODES`, only from the API's request middleware or the edge proxy
 * (deploy/nginx/nginx.conf), for the rare response that arrives without the JSON error body: a body that did
 * not arrive in time (`408`; nginx's own 408 page is HTML) and an upload without `Content-Length` (`411`; the
 * browser always sends one). A `503` without a body stays INTERNAL_ERROR: only the JSON `SERVICE_BUSY` body
 * says that nothing was attempted. Kept apart from DEFAULT_ERRORS, which must equal `_HTTP_CODES` exactly.
 */
export const EDGE_ERRORS: Readonly<Record<number, readonly [string, string]>> = {
  408: ['REQUEST_TIMEOUT', 'The request body was not received in time.'],
  411: ['VALIDATION_ERROR', 'The request was not valid.'],
};

/** Retry-After is bounded at a day: the longest sign-in block (API.md "Sign-in throttling"). */
export const MAX_RETRY_AFTER_SECONDS = 24 * 60 * 60;

function isErrorResponse(value: unknown): value is ErrorResponse {
  if (typeof value !== 'object' || value === null || !('error' in value)) return false;
  const error: unknown = value.error;
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    typeof error.code === 'string' &&
    'message' in error &&
    typeof error.message === 'string'
  );
}

function isJson(response: Response): boolean {
  const type = response.headers.get('Content-Type') ?? '';
  return /^application\/(?:[\w.+-]+\+)?json\b/i.test(type);
}

function parseRetryAfter(response: Response): number | null {
  const raw = response.headers.get('Retry-After');
  if (raw === null) return null;
  const seconds = Number.parseInt(raw, 10);
  return Number.isFinite(seconds) && seconds >= 0 ? Math.min(seconds, MAX_RETRY_AFTER_SECONDS) : null;
}

async function toApiError(response: Response): Promise<ApiError> {
  const [defaultCode, defaultMessage] = DEFAULT_ERRORS[response.status] ?? EDGE_ERRORS[response.status] ??
    (response.status >= 500 ? ['INTERNAL_ERROR', 'An internal error occurred.'] : ['HTTP_ERROR', 'The request failed.']);
  let code = defaultCode;
  let message = defaultMessage;
  let requestId = response.headers.get('X-Request-ID');
  if (isJson(response)) {
    try {
      const body: unknown = await response.json();
      if (isErrorResponse(body)) {
        code = body.error.code.slice(0, 64);
        // Server messages are designed to be safe to show; they are still bounded and rendered as text.
        message = body.error.message.slice(0, MAX_MESSAGE_LENGTH) || defaultMessage;
        if (typeof body.error.request_id === 'string' && body.error.request_id !== '') {
          requestId = body.error.request_id.slice(0, 128);
        }
      }
    } catch {
      // Malformed error bodies fall back to the status-derived defaults.
    }
  }
  return new ApiError(response.status, code, message, requestId, parseRetryAfter(response));
}

// ------------------------------------------------------------------------------------------------
// Session events and CSRF token (memory only)
// ------------------------------------------------------------------------------------------------

export type ApiEvent = { type: 'unauthenticated' } | { type: 'mfa-required' } | { type: 'activity'; at: number };

const listeners = new Set<(event: ApiEvent) => void>();

export function subscribeApiEvents(listener: (event: ApiEvent) => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function emit(event: ApiEvent): void {
  for (const listener of [...listeners]) listener(event);
}

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

// ------------------------------------------------------------------------------------------------
// Server clock
// ------------------------------------------------------------------------------------------------

/**
 * Estimated server clock minus local clock (ms), from the `Date` header of the latest API response.
 * Server deadlines (session expiry) are converted with it, so a wrong device clock can neither hide a
 * time limit nor make one look longer than it is. The header has one-second resolution and the response
 * took time to arrive, so the estimate leans towards a *later* server time (+999 ms): converted deadlines
 * err on the side of warning slightly early.
 */
let clockOffsetMs = 0;

function noteServerClock(response: Response): void {
  const header = response.headers.get('Date');
  const server = header === null ? Number.NaN : Date.parse(header);
  if (Number.isFinite(server)) clockOffsetMs = server + 999 - Date.now();
}

export function serverClockOffset(): number {
  return clockOffsetMs;
}

/** A server instant (ISO 8601) on the local clock, or null when absent or unparseable. */
export function serverInstantToLocal(value: string | null): number | null {
  if (value === null) return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms - clockOffsetMs;
}

export function hasCsrfToken(): boolean {
  return csrfToken !== null;
}

// ------------------------------------------------------------------------------------------------
// Transport
// ------------------------------------------------------------------------------------------------

function parseXhrHeaders(raw: string): Headers {
  const headers = new Headers();
  for (const line of raw.trim().split(/[\r\n]+/)) {
    const index = line.indexOf(':');
    if (index > 0) {
      try {
        headers.append(line.slice(0, index).trim(), line.slice(index + 1).trim());
      } catch {
        // Ignore header lines that the Headers class rejects.
      }
    }
  }
  return headers;
}

function xhrUpload(url: string, body: FormData, headers: Readonly<Record<string, string>>, options: UploadOptions): Promise<Response> {
  return new Promise<Response>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url, true);
    for (const [name, value] of Object.entries(headers)) xhr.setRequestHeader(name, value);
    xhr.responseType = 'text';
    xhr.timeout = 120_000;
    const { onProgress, signal } = options;
    if (onProgress) {
      xhr.upload.addEventListener('progress', (event) => {
        if (event.lengthComputable) onProgress(event.loaded, event.total);
      });
    }
    xhr.addEventListener('load', () => {
      // Mirror fetch's `redirect: 'error'`: the API never redirects, so a changed final URL is suspect.
      const finalUrl = xhr.responseURL === '' ? null : new URL(xhr.responseURL, window.location.href);
      const requested = new URL(url, window.location.href);
      if (finalUrl !== null && (finalUrl.origin !== requested.origin || finalUrl.pathname !== requested.pathname)) {
        reject(new TypeError('Unexpected redirect'));
        return;
      }
      const nullBody = xhr.status === 204 || xhr.status === 205 || xhr.status === 304;
      resolve(
        new Response(nullBody ? null : xhr.responseText, {
          status: xhr.status,
          statusText: xhr.statusText,
          headers: parseXhrHeaders(xhr.getAllResponseHeaders()),
        }),
      );
    });
    xhr.addEventListener('error', () => {
      reject(new TypeError('Network request failed'));
    });
    xhr.addEventListener('timeout', () => {
      reject(new TypeError('Network request timed out'));
    });
    xhr.addEventListener('abort', () => {
      reject(new DOMException('The upload was cancelled.', 'AbortError'));
    });
    if (signal) {
      if (signal.aborted) {
        xhr.abort();
        return;
      }
      signal.addEventListener('abort', () => {
        xhr.abort();
      }, { once: true });
    }
    xhr.send(body);
  });
}

export const browserTransport: Transport = {
  fetch: (url, init) => globalThis.fetch(url, init),
  upload: xhrUpload,
  resourceUrl: (path) => path,
};

let activeTransport: Transport = browserTransport;

export function setTransport(transport: Transport): void {
  activeTransport = transport;
}

export function resourceUrl(path: string): string {
  return activeTransport.resourceUrl(path);
}

// ------------------------------------------------------------------------------------------------
// URL building
// ------------------------------------------------------------------------------------------------

export type QueryValue = string | number | boolean | null | undefined;
export type Query = Readonly<Record<string, QueryValue>>;

/** Throws NOT_FOUND locally for anything that is not a canonical UUID (no request is made). */
export function uuidSegment(id: string): string {
  if (!UUID_PATTERN.test(id)) {
    throw new ApiError(404, 'NOT_FOUND', 'The requested resource was not found.', null);
  }
  return id;
}

export function isUuid(value: string): boolean {
  return UUID_PATTERN.test(value);
}

export function apiPath(...segments: readonly (string | number)[]): string {
  return `${API_BASE}/${segments.map((segment) => encodeURIComponent(String(segment))).join('/')}`;
}

export function withQuery(path: string, query: Query | undefined): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue;
    params.append(key, String(value));
  }
  const text = params.toString();
  return text === '' ? path : `${path}?${text}`;
}

// ------------------------------------------------------------------------------------------------
// Requests
// ------------------------------------------------------------------------------------------------

export interface RequestOptions {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  /**
   * Do not raise session events for this request. Used by the session probe and the logout call, whose
   * 401s are expected and must not trigger a "session expired" redirect loop.
   */
  quiet?: boolean;
}

function buildHeaders(method: HttpMethod, accept: string, jsonBody: boolean): Record<string, string> {
  const headers: Record<string, string> = { Accept: accept };
  if (jsonBody) headers['Content-Type'] = 'application/json';
  if (UNSAFE_METHODS.has(method) && csrfToken !== null) headers['X-CSRF-Token'] = csrfToken;
  return headers;
}

async function settle(response: Response, quiet: boolean): Promise<Response> {
  noteServerClock(response);
  if (response.ok) {
    if (!quiet) emit({ type: 'activity', at: Date.now() });
    return response;
  }
  const error = await toApiError(response);
  if (!quiet) {
    // INVALID_CREDENTIALS (wrong step-up password) is a form error, not the end of the session.
    if (error.status === 401 && error.code !== 'INVALID_CREDENTIALS') emit({ type: 'unauthenticated' });
    // PASSWORD_CHANGE_REQUIRED is a 403 subtype of MFA_REQUIRED on the server: both mean "this session is
    // at an earlier sign-in stage", so the session is re-read and the guards route to the right step.
    else if (error.code === 'MFA_REQUIRED' || error.code === 'PASSWORD_CHANGE_REQUIRED') emit({ type: 'mfa-required' });
  }
  throw error;
}

async function send(method: HttpMethod, path: string, accept: string, options: RequestOptions): Promise<Response> {
  const init: RequestInit = {
    method,
    headers: buildHeaders(method, accept, options.body !== undefined),
    credentials: 'same-origin',
    mode: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
  };
  if (options.body !== undefined) init.body = JSON.stringify(options.body);
  if (options.signal) init.signal = options.signal;
  let response: Response;
  try {
    response = await activeTransport.fetch(withQuery(path, options.query), init);
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new ApiError(0, 'NETWORK_ERROR', NETWORK_MESSAGE, null);
  }
  return settle(response, options.quiet === true);
}

export async function requestJson<T>(method: HttpMethod, path: string, options: RequestOptions = {}): Promise<T> {
  const response = await send(method, path, 'application/json', options);
  if (!isJson(response)) {
    throw new ApiError(response.status, 'INVALID_RESPONSE', 'The server sent an unexpected response.', response.headers.get('X-Request-ID'));
  }
  return (await response.json()) as T;
}

export async function requestVoid(method: HttpMethod, path: string, options: RequestOptions = {}): Promise<void> {
  const response = await send(method, path, 'application/json', options);
  // Drain the body so the connection can be reused.
  await response.arrayBuffer().catch(() => undefined);
}

export interface DownloadedFile {
  blob: Blob;
  filename: string;
}

/** Keep only a conservative character set from Content-Disposition (no paths, no control characters). */
export function safeFilename(header: string | null, fallback: string): string {
  const match = header ? /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(header) : null;
  let candidate = fallback;
  if (match?.[1]) {
    try {
      candidate = decodeURIComponent(match[1]);
    } catch {
      candidate = match[1];
    }
  }
  const cleaned = candidate.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '').slice(0, 100);
  return cleaned === '' ? fallback : cleaned;
}

export async function requestFile(path: string, accept: string, fallbackName: string, options: RequestOptions = {}): Promise<DownloadedFile> {
  const response = await send('GET', path, accept, options);
  const blob = await response.blob();
  return { blob, filename: safeFilename(response.headers.get('Content-Disposition'), fallbackName) };
}

export async function uploadForm<T>(path: string, form: FormData, options: UploadOptions = {}): Promise<T> {
  const headers = buildHeaders('POST', 'application/json', false);
  let response: Response;
  try {
    response = await activeTransport.upload(path, form, headers, options);
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new ApiError(0, 'NETWORK_ERROR', NETWORK_MESSAGE, null);
  }
  await settle(response, false);
  if (!isJson(response)) {
    throw new ApiError(response.status, 'INVALID_RESPONSE', 'The server sent an unexpected response.', response.headers.get('X-Request-ID'));
  }
  return (await response.json()) as T;
}
