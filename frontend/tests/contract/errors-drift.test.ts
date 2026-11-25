/**
 * Error-code drift: the status-to-code fallbacks used when a response has no JSON body must equal
 * `_HTTP_CODES` in paycheck/api/errors.py, and every code the server can emit (those and each
 * `PayCheckError.code` in paycheck/errors.py) must have a user-facing message in the console, so a new
 * server error is never shown to a user as a bare machine code.
 */
import { describe, expect, it } from 'vitest';
import { DEFAULT_ERRORS } from '../../src/api/client';
import { FRIENDLY_MESSAGES } from '../../src/lib/errors';
import { pythonFiles, readPython } from './python-source';

const apiErrors = readPython('paycheck/api/errors.py');
const domainErrors = readPython('paycheck/errors.py');

/** Codes errorMessage() words itself (with the server's text or a Retry-After hint) rather than via the map. */
const HANDLED_SPECIALLY = new Set(['VALIDATION_ERROR', 'RATE_LIMITED']);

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
    const all = new Set([...domain, ...httpCodes(apiErrors ?? '').values()]);
    const missing = [...all].filter((code) => !HANDLED_SPECIALLY.has(code) && !(code in FRIENDLY_MESSAGES));
    expect(missing).toEqual([]);
  });
});
