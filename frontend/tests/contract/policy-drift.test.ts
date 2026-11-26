/**
 * Policy drift: small server rules the console mirrors for fast feedback or relies on by their wording.
 *
 *  - "The form of a recovery code" (paycheck/auth/recovery.py `_CODE_FORM`), which the password policy refuses
 *    and `hasRecoveryCodeForm` in src/lib/passwordStrength.ts pre-checks.
 *  - Every password-policy sentence begins "The password" / "The new password": the admin page uses that to
 *    show a `400` from user creation on the password field rather than as a general error.
 *  - The request middleware's refusal of a second concurrent upload, which the upload page recognises by its
 *    message (the edge proxy's rate limits answer 429 too).
 */
import { describe, expect, it } from 'vitest';
import { hasRecoveryCodeForm } from '../../src/lib/passwordStrength';
import { uploadErrors } from '../../src/features/upload/uploadErrors';
import { ApiError } from '../../src/api/client';
import { pythonFiles, readPython } from './python-source';

const recovery = readPython('paycheck/auth/recovery.py');
const middleware = readPython('paycheck/api/middleware.py');

describe.skipIf(recovery === null || middleware === null)('server policies mirrored by the console', () => {
  it('the recovery-code form is the one hasRecoveryCodeForm() mirrors', () => {
    const py = recovery ?? '';
    expect(py).toContain('CODE_SYMBOLS = 20');
    expect(py).toContain('GROUP = 5');
    expect(py).toContain('_SYMBOL = "[0-9A-TV-Za-tv-z]"');
    expect(py).toContain('_GAP = r"[\\s\\-_.]*"');
    expect(py).toContain('_MAX_INPUT = 64');
    // re.ASCII with \s* around the groups, matched in full on the NFKC-normalised text.
    expect(py).toContain('r"\\s*" + _GAP.join(f"({_SYMBOL}{{{GROUP}}})" for _ in range(CODE_SYMBOLS // GROUP)) + r"\\s*", re.ASCII');
    expect(py).toContain('_CODE_FORM.fullmatch(unicodedata.normalize("NFKC", text))');
    // The example in the module's own docstring has the form; a 21st symbol or a U does not.
    expect(hasRecoveryCodeForm('7KQ2M-X9TRC-4HWBN-ZD3FP')).toBe(true);
    expect(hasRecoveryCodeForm('7KQ2M-X9TRC-4HWBN-ZD3FPX')).toBe(false);
    expect(hasRecoveryCodeForm('7KQ2M-X9TRC-4HWBN-ZD3FU')).toBe(false);
  });

  it('every password-policy sentence starts "The password" or "The new password"', () => {
    const sentences = pythonFiles().flatMap((file) =>
      [...(readPython(file) ?? '').matchAll(/PasswordPolicyViolation\(\s*"[a-z_]+",\s*f?"([^"]+)"/g)].map((m) => m[1] ?? ''),
    );
    expect(sentences.length, 'no PasswordPolicyViolation found under paycheck/').toBeGreaterThanOrEqual(7);
    expect(sentences.filter((sentence) => !/^The (?:new )?password\b/.test(sentence))).toEqual([]);
    expect(sentences.some((sentence) => sentence.includes('must not have the form of a recovery code'))).toBe(true);
  });

  it("the upload page recognises the middleware's one-upload-per-user refusal by its message", () => {
    const message = /Rejection\(429, "RATE_LIMITED", "([^"]*upload[^"]*)"/.exec(middleware ?? '')?.[1];
    expect(message, 'the concurrent-upload refusal was not found in paycheck/api/middleware.py').toBeDefined();
    expect(middleware ?? '').toMatch(/^UPLOADS_PER_USER = 1\b/m);
    expect(uploadErrors(new ApiError(429, 'RATE_LIMITED', message ?? '', null, 5))).toMatchObject({
      RATE_LIMITED: expect.stringMatching(/^Another upload of yours is still in progress - wait for it to finish/) as unknown,
    });
    // The edge proxy's own 429 keeps the general wording.
    expect(uploadErrors(new ApiError(429, 'RATE_LIMITED', 'Too many requests. Please wait and try again.', null, 5))).not.toHaveProperty('RATE_LIMITED');
  });
});
