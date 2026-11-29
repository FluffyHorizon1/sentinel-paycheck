import { describe, expect, it } from 'vitest';
import { assessPassword, codePointLength, hasRecoveryCodeForm, MIN_PASSWORD_LENGTH } from './passwordStrength';

describe('advisory password strength (mirrors paycheck/auth/passwords.py structure rules)', () => {
  it('counts code points after NFKC normalisation, as the server does', () => {
    expect(codePointLength('ﬁ')).toBe(2); // the ligature normalises to "fi"
    expect(codePointLength('😀😀')).toBe(2); // astral characters count once, not as UTF-16 halves
  });

  it.each([
    ['short one', 'too-short'],
    ['aaaaaaaaaaaaaaaa', 'predictable'],
    ['abcabcabcabcabc', 'predictable'],
    ['1234567890123', 'predictable'], // wraps around the digit row, as the server's doubled sequences do
    ['zyxwvutsrqponm', 'predictable'], // reversed
    ['qazwsxedcrfvtgb', 'predictable'], // keyboard columns
    ['qwertyuiop', 'too-short'],
    ['abcdefghijklmnopqrstuvwxyz', 'predictable'],
    ['harbour-paycheck-2026', 'contains-context'],
    ['my-p4ych3ck-is-great', 'contains-context'], // leetspeak is undone first
    ['tab\tinside-password', 'invalid-character'],
    ['correct horse', 'fair'],
    ['correct horse batt', 'strong'],
    ['correct horse battery staple', 'very-strong'],
  ] as const)('%s → %s', (password, level) => {
    expect(assessPassword(password).level).toBe(level);
  });

  it('rejects the username and parts of the display name', () => {
    expect(assessPassword('nia-starter-likes-tea', ['new.starter', 'Nia Starter']).level).toBe('contains-context');
    expect(assessPassword('my starter kit for tea', ['new.starter']).level).toBe('contains-context'); // username part
    expect(assessPassword('nia-starter-likes-tea', []).level).toBe('very-strong');
  });

  it('never imposes composition rules (NIST SP 800-63B): a long lowercase passphrase is fine', () => {
    const result = assessPassword('the quiet river runs under old stone bridges');
    expect(result.level).toBe('very-strong');
    expect(MIN_PASSWORD_LENGTH).toBe(12);
  });

  it.each([
    ['7KQ2M-X9TRC-4HWBN-ZD3FP', true],
    ['7kq2mx9trc4hwbnzd3fp', true], // any case, no separators
    ['7KQ2M X9TRC 4HWBN ZD3FP', true],
    ['7KQ2M--X9TRC__4HWBN..ZD3FP', true], // any run of - _ . or space between the groups
    [' 7KQ2M-X9TRC-4HWBN-ZD3FP ', true],
    ['ILOILOILOILOILOILOIL', true], // I, L and O are read as 1, 1 and 0
    ['７ＫＱ２Ｍ-X9TRC-4HWBN-ZD3FP', true], // NFKC first, as every password is before hashing
    ['7KQ2-MX9TRC-4HWBN-ZD3FP', false], // separators only between the groups of five
    ['7KQ2M-X9TRC-4HWBN-ZD3FU', false], // never U
    ['abcdefghijklmnopqrstu', false], // 21 symbols
    ['abcdefghijklmnopqrs', false], // 19 symbols
    ['7KQ2M,X9TRC,4HWBN,ZD3FP', false],
    ['-7KQ2M-X9TRC-4HWBN-ZD3FP', false],
    ['correct horse battery staple', false],
  ] as const)('recovery-code form (has_recovery_code_form): %j → %s', (text, expected) => {
    expect(hasRecoveryCodeForm(text)).toBe(expected);
  });

  it('refuses a new password that has the form of a recovery code, as the server does (400)', () => {
    const result = assessPassword('harbr-light-coppr-ketls');
    expect(result).toMatchObject({ level: 'recovery-code-form', acceptable: false, label: 'Looks like a recovery code' });
    expect(result.advice).toMatch(/four groups of five letters and digits.*Make it longer or shorter, or use other characters/);
    // One character more or less, or another character, and the form is gone.
    expect(assessPassword('harbr-light-coppr-ketlss').acceptable).toBe(true);
    expect(assessPassword('harbr-light-coppr-ketl!').acceptable).toBe(true);
  });
});
