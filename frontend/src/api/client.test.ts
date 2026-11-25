import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, apiPath, browserTransport, requestJson, requestVoid, safeFilename, setCsrfToken, setTransport, subscribeApiEvents, uuidSegment } from './client';
import type { ApiEvent, Transport } from './client';
import { errorMessage } from '../lib/errors';
import { api } from './endpoints';

interface Captured {
  url: string;
  init: RequestInit;
}

function stubTransport(response: () => Response): { calls: Captured[]; transport: Transport } {
  const calls: Captured[] = [];
  return {
    calls,
    transport: {
      fetch: (url, init) => {
        calls.push({ url, init });
        return Promise.resolve(response());
      },
      upload: () => Promise.resolve(response()),
      resourceUrl: (path) => path,
    },
  };
}

const json = (status: number, body: unknown) => () => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const header = (init: RequestInit, name: string) => new Headers(init.headers).get(name);

afterEach(() => {
  setTransport(browserTransport);
  setCsrfToken(null);
});

describe('API client', () => {
  it('sends the in-memory CSRF token on unsafe methods only', async () => {
    const { calls, transport } = stubTransport(json(200, { ok: true }));
    setTransport(transport);
    setCsrfToken('csrf-123');
    await requestJson('GET', '/api/invoices');
    await requestJson('POST', '/api/invoices/x/reject', { body: { reason: 'no' } });
    await requestJson('PUT', '/api/admin/users/x/roles', { body: { roles: [] } });
    expect(header(calls[0]?.init ?? {}, 'X-CSRF-Token')).toBeNull();
    expect(header(calls[1]?.init ?? {}, 'X-CSRF-Token')).toBe('csrf-123');
    expect(header(calls[2]?.init ?? {}, 'X-CSRF-Token')).toBe('csrf-123');
    expect(header(calls[1]?.init ?? {}, 'Content-Type')).toBe('application/json');
  });

  it('pins every request to same-origin, uncached, non-redirecting, referrer-free', async () => {
    const { calls, transport } = stubTransport(json(200, {}));
    setTransport(transport);
    await requestJson('GET', '/api/health');
    const init = calls[0]?.init ?? {};
    expect(init.credentials).toBe('same-origin');
    expect(init.mode).toBe('same-origin');
    expect(init.cache).toBe('no-store');
    expect(init.redirect).toBe('error');
    expect(init.referrerPolicy).toBe('no-referrer');
  });

  it('parses the error envelope and raises a session event for 401 but not for bad step-up credentials', async () => {
    const events: ApiEvent['type'][] = [];
    const unsubscribe = subscribeApiEvents((event) => events.push(event.type));
    let next = json(401, { error: { code: 'INVALID_CREDENTIALS', message: 'The credentials supplied were not accepted.', request_id: 'r-1' } });
    setTransport({ ...stubTransport(() => next()).transport });
    const failure = await requestJson('POST', '/api/invoices/x/approvals', { body: {} }).catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).code).toBe('INVALID_CREDENTIALS');
    expect((failure as ApiError).requestId).toBe('r-1');
    expect(events).not.toContain('unauthenticated');

    next = json(401, { error: { code: 'UNAUTHENTICATED', message: 'Authentication is required.', request_id: 'r-2' } });
    await requestJson('GET', '/api/invoices').catch(() => undefined);
    expect(events).toContain('unauthenticated');
    unsubscribe();
  });

  it('survives a malformed error body and maps the status to a stable code', async () => {
    setTransport(stubTransport(() => new Response('<html>proxy error</html>', { status: 502, headers: { 'Content-Type': 'text/html' } })).transport);
    const failure = (await requestJson('GET', '/api/invoices').catch((e: unknown) => e)) as ApiError;
    expect(failure.code).toBe('INTERNAL_ERROR');
    expect(failure.message).not.toContain('<html>');
  });

  it('maps a body-less 405 to METHOD_NOT_ALLOWED with an actionable message', async () => {
    setTransport(stubTransport(() => new Response(null, { status: 405 })).transport);
    const failure = (await requestVoid('POST', '/api/invoices').catch((e: unknown) => e)) as ApiError;
    expect(failure.code).toBe('METHOD_NOT_ALLOWED');
    expect(errorMessage(failure)).toMatch(/not available in this version of PayCheck\. Reload the page/);
  });

  it('words a busy server (503 SERVICE_BUSY) with its Retry-After, and never signs out for it', async () => {
    const events: ApiEvent['type'][] = [];
    const unsubscribe = subscribeApiEvents((event) => events.push(event.type));
    const busy = () =>
      new Response(JSON.stringify({ error: { code: 'SERVICE_BUSY', message: 'The service is busy. Please try again in a moment.', request_id: 'r-7' } }), {
        status: 503,
        headers: { 'Content-Type': 'application/json', 'Retry-After': '7' },
      });
    setTransport(stubTransport(busy).transport);
    const failure = (await requestVoid('POST', '/api/auth/login').catch((e: unknown) => e)) as ApiError;
    expect(failure.code).toBe('SERVICE_BUSY');
    expect(errorMessage(failure)).toBe('PayCheck is busy right now and nothing was changed. Please wait 7 seconds and try again.');
    expect(errorMessage(new ApiError(503, 'SERVICE_BUSY', 'busy', null))).toMatch(/^PayCheck is busy right now and nothing was changed\. Please wait a moment/);
    expect(events).not.toContain('unauthenticated');
    unsubscribe();
  });

  it('words a body timeout (408 REQUEST_TIMEOUT), with or without the JSON body', async () => {
    const timeout = () =>
      new Response(JSON.stringify({ error: { code: 'REQUEST_TIMEOUT', message: 'The request body was not received in time.', request_id: 'r-8' } }), {
        status: 408,
        headers: { 'Content-Type': 'application/json' },
      });
    setTransport(stubTransport(timeout).transport);
    const failure = (await requestVoid('POST', '/api/invoices').catch((e: unknown) => e)) as ApiError;
    expect(failure.code).toBe('REQUEST_TIMEOUT');
    expect(errorMessage(failure)).toMatch(/^The request took too long to reach PayCheck, so it was not processed and nothing was changed\./);
    // nginx's own 408 page is HTML: the status alone still maps to the same code.
    setTransport(stubTransport(() => new Response('<html>408</html>', { status: 408, headers: { 'Content-Type': 'text/html' } })).transport);
    const bare = (await requestVoid('POST', '/api/invoices').catch((e: unknown) => e)) as ApiError;
    expect(bare.code).toBe('REQUEST_TIMEOUT');
  });

  it('shows a generic message for the edge proxy 411, never its technical text', async () => {
    const lengthRequired = () =>
      new Response(JSON.stringify({ error: { code: 'VALIDATION_ERROR', message: 'Uploads must declare their length (Content-Length).', request_id: 'edge-1' } }), {
        status: 411,
        headers: { 'Content-Type': 'application/json' },
      });
    setTransport(stubTransport(lengthRequired).transport);
    const failure = (await requestVoid('POST', '/api/invoices').catch((e: unknown) => e)) as ApiError;
    expect(failure.status).toBe(411);
    expect(failure.requestId).toBe('edge-1');
    expect(errorMessage(failure)).toMatch(/^The upload did not reach PayCheck in a form it accepts, so nothing was saved\./);
    expect(errorMessage(failure)).not.toMatch(/Content-Length/);
    expect(errorMessage(failure, { VALIDATION_ERROR: 'an override' })).not.toBe('an override');
  });

  it('keeps long Retry-After values (sign-in blocks last up to a day) and words them readably', async () => {
    const locked = (seconds: string) => () =>
      new Response(JSON.stringify({ error: { code: 'RATE_LIMITED', message: 'Too many requests.', request_id: 'r-1' } }), {
        status: 429,
        headers: { 'Content-Type': 'application/json', 'Retry-After': seconds },
      });
    setTransport(stubTransport(locked('7200')).transport);
    const hours = (await requestVoid('POST', '/api/auth/login').catch((e: unknown) => e)) as ApiError;
    expect(hours.retryAfterSeconds).toBe(7200);
    expect(errorMessage(hours)).toBe('Too many requests. Please wait about 2 hours and try again.');
    setTransport(stubTransport(locked('900')).transport);
    expect(errorMessage(await requestVoid('POST', '/api/auth/login').catch((e: unknown) => e))).toBe(
      'Too many requests. Please wait about 15 minutes and try again.',
    );
    setTransport(stubTransport(locked('999999')).transport);
    expect(((await requestVoid('POST', '/api/auth/login').catch((e: unknown) => e)) as ApiError).retryAfterSeconds).toBe(86_400);
  });

  it('treats PASSWORD_CHANGE_REQUIRED like MFA_REQUIRED: re-read the session rather than sign out', async () => {
    const events: ApiEvent['type'][] = [];
    const unsubscribe = subscribeApiEvents((event) => events.push(event.type));
    setTransport(stubTransport(json(403, { error: { code: 'PASSWORD_CHANGE_REQUIRED', message: 'You must change your password before continuing.', request_id: 'r-9' } })).transport);
    await requestJson('GET', '/api/invoices').catch(() => undefined);
    expect(events).toEqual(['mfa-required']);
    unsubscribe();
  });

  it('turns network failures into a friendly NETWORK_ERROR', async () => {
    setTransport({ ...browserTransport, fetch: () => Promise.reject(new TypeError('Failed to fetch')) });
    const failure = (await requestVoid('POST', '/api/auth/logout').catch((e: unknown) => e)) as ApiError;
    expect(failure.code).toBe('NETWORK_ERROR');
  });

  it('refuses non-UUID ids locally so route parameters cannot traverse to other endpoints', () => {
    expect(() => uuidSegment('../admin/users')).toThrow(ApiError);
    expect(() => api.getInvoice('..%2Fadmin')).toThrow(ApiError);
    expect(apiPath('invoices', 'a/b?c')).toBe('/api/invoices/a%2Fb%3Fc');
    expect(uuidSegment('0f1e2d3c-4b5a-4968-8776-655443322110')).toBe('0f1e2d3c-4b5a-4968-8776-655443322110');
  });

  it('sanitises download filenames from Content-Disposition', () => {
    expect(safeFilename('attachment; filename="../../etc/passwd"', 'x.csv')).toBe('_.._etc_passwd');
    expect(safeFilename('attachment; filename="batch 1.csv"', 'x.csv')).toBe('batch_1.csv');
    expect(safeFilename(null, 'fallback.csv')).toBe('fallback.csv');
  });

  it('uploads via the transport with the CSRF header and without forcing a Content-Type', async () => {
    const upload = vi.fn<Transport['upload']>(() => Promise.resolve(json(201, { invoice: { id: 'x' }, duplicate_of: [] })()));
    setTransport({ ...browserTransport, upload });
    setCsrfToken('csrf-xyz');
    await api.uploadInvoice(new File(['%PDF-'], 'a.pdf'), null);
    const [, form, headers] = upload.mock.calls[0] ?? [];
    expect(form).toBeInstanceOf(FormData);
    expect(headers?.['X-CSRF-Token']).toBe('csrf-xyz');
    expect(headers?.['Content-Type']).toBeUndefined();
  });
});
