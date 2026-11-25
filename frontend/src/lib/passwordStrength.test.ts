import { describe, expect, it } from 'vitest';
import { assessPassword, codePointLength, MIN_PASSWORD_LENGTH } from './passwordStrength';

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
});
