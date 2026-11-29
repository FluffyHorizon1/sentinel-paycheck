/**
 * Error-code drift: the status-to-code fallbacks used when a response has no JSON body must equal
 * `_HTTP_CODES` in paycheck/api/errors.py, and every code the server can emit (those and each
 * `PayCheckError.code` in paycheck/errors.py) must have a user-facing message in the console, so a new
 * server error is never shown to a user as a bare machine code.
 */
import { describe, expect, it } from 'vitest';
import { DEFAULT_ERRORS, EDGE_ERRORS } from '../../src/api/client';
import { FRIENDLY_MESSAGES } from '../../src/lib/errors';
import { pythonFiles, readPython } from './python-source';

const apiErrors = readPython('paycheck/api/errors.py');
const domainErrors = readPython('paycheck/errors.py');
const middleware = readPython('paycheck/api/middleware.py');
const nginx = readPython('deploy/nginx/nginx.conf');

/** Codes errorMessage() words itself (with the server's text or a Retry-After hint) rather than via the map. */
const HANDLED_SPECIALLY = new Set(['VALIDATION_ERROR', 'RATE_LIMITED']);

/**
 * Errors written directly by code that bypasses the exception handlers - the request middleware's
 * `send_error(send, 408, "REQUEST_TIMEOUT", ...)` and `Rejection(503, "SERVICE_BUSY", ...)` - as [status, code].
 */
function directErrors(source: string): [number, string][] {
  const pattern = /\b(?:send_error\([^,()]+,|Rejection\(|error_response\()\s*(\d{3}),\s*"([A-Z_]+)"/g;
  return [...source.matchAll(pattern)].map((m) => [Number(m[1]), m[2] ?? '']);
}

/** The edge proxy's own JSON error bodies: `return 411 '{"error":{"code":"VALIDATION_ERROR",...}}'`. */
function edgeErrors(source: string): [number, string][] {
  return [...source.matchAll(/\breturn (\d{3}) '\{"error":\{"code":"([A-Z_]+)"/g)].map((m) => [Number(m[1]), m[2] ?? '']);
}

function httpCodes(source: string): Map<number, string> {
  const block = /^_HTTP_CODES[^=]*= \{([\s\S]*?)^\}/m.exec(source)?.[1] ?? '';
  return new Map([...block.matchAll(/^\s+(\d{3}): \("([A-Z_]+)",/gm)].map((m) => [Number(m[1]), m[2] ?? '']));
}

describe.skipIf(apiErrors === null || domainErrors === null)('paycheck error codes ↔ src/api/client.ts and src/lib/errors.ts', () => {
  it('status fallbacks match _HTTP_CODES exactly', () => {
    const python = httpCodes(apiErrors ?? '');
    expect(python.size, '_HTTP_CODES not found in paycheck/api/errors.py').toBeGreaterThan(5);
    const mirror = new Map(Object.entries(DEFAULT_ERRORS).map(([status, [code]]) => [Number(status), code]));
    expect([...mirror.entries()].sort((a, b) => a[0] - b[0])).toEqual([...python.entries()].sort((a, b) => a[0] - b[0]));
  });

  it('every server error code has a user-facing message', () => {
    // Error classes are not all in paycheck/errors.py (PasswordChangeRequired lives in auth/sessions.py).
    const domain = pythonFiles().flatMap((file) =>
      [...(readPython(file) ?? '').matchAll(/^\s+code(?:: str)? = "([A-Z_]+)"/gm)].map((m) => m[1] ?? ''),
    );
    expect(domain.length, 'no error classes found under paycheck/').toBeGreaterThan(5);
    const direct = pythonFiles().flatMap((file) => directErrors(readPython(file) ?? '')).map(([, code]) => code);
    expect(direct, 'no middleware errors found under paycheck/').toEqual(expect.arrayContaining(['REQUEST_TIMEOUT', 'SERVICE_BUSY']));
    const all = new Set([...domain, ...direct, ...httpCodes(apiErrors ?? '').values()]);
    const missing = [...all].filter((code) => !HANDLED_SPECIALLY.has(code) && !(code in FRIENDLY_MESSAGES));
    expect(missing).toEqual([]);
  });
});

describe.skipIf(middleware === null || nginx === null || apiErrors === null)('statuses outside _HTTP_CODES ↔ EDGE_ERRORS', () => {
  it('a body-less 408 or 411 maps to the code the middleware or the edge proxy sends with it', () => {
    const emitted = new Map<number, Set<string>>();
    for (const [status, code] of [...directErrors(middleware ?? ''), ...edgeErrors(nginx ?? '')]) {
      emitted.set(status, (emitted.get(status) ?? new Set()).add(code));
    }
    for (const [status, [code]] of Object.entries(EDGE_ERRORS)) {
      expect([...(emitted.get(Number(status)) ?? [])], `status ${status}`).toEqual([code]);
    }
  });

  it('EDGE_ERRORS never shadows _HTTP_CODES', () => {
    const python = httpCodes(apiErrors ?? '');
    expect(Object.keys(EDGE_ERRORS).map(Number).filter((status) => python.has(status))).toEqual([]);
  });
});
