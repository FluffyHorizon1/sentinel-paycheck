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
