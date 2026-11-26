/**
 * Advisory password check and strength meter (ASVS 2.1.8), mirroring the structural rules of the
 * server's NIST SP 800-63B rev. 4 policy in paycheck/auth/passwords.py: NFKC normalisation, length in
 * code points, no composition rules, no control characters, not the form of a recovery code (review round
 * 3), no trivially predictable structure and no context words (service, organisation, the user's own
 * names) - including inside leetspeak "cores".
 *
 * The server's breached-password blocklist is deliberately not shipped to the browser, and JavaScript has
 * no exact equivalent of Python's casefold(), so the server's answer is always authoritative: this module
 * only spares the user a round trip for the obvious cases and gives feedback while typing.
 */
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 1024;

/** SERVICE_CONTEXT_WORDS in paycheck/auth/passwords.py. */
const SERVICE_WORDS = ['paycheck', 'harbourside', 'sentinel'];

/** _SEQUENCES in paycheck/auth/passwords.py (alphabet, keyboard rows and columns, digits). */
const SEQUENCES = [
  'abcdefghijklmnopqrstuvwxyz',
  'qwertyuiopasdfghjklzxcvbnm',
  '1234567890',
  '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p',
  'qazwsxedcrfvtgbyhnujmikolp',
];

const LEET_COMMON: Readonly<Record<string, string>> = { '0': 'o', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '9': 'g', '@': 'a', $: 's', '!': 'i', '|': 'l', '+': 't' };
const LEET_TO_I: Readonly<Record<string, string>> = { ...LEET_COMMON, '1': 'i' };
const LEET_TO_L: Readonly<Record<string, string>> = { ...LEET_COMMON, '1': 'l' };

export type StrengthLevel =
  | 'too-short'
  | 'too-long'
  | 'invalid-character'
  | 'recovery-code-form'
  | 'predictable'
  | 'contains-context'
  | 'fair'
  | 'strong'
  | 'very-strong';

/**
 * `_CODE_FORM` in paycheck/auth/recovery.py (checked by tests/contract/policy-drift.test.ts): four groups of
 * five Crockford symbols - letters and digits, either case, never U - with nothing or any run of ASCII
 * whitespace, "-", "_" or "." between the groups, and optional whitespace around.
 */
const RECOVERY_CODE_FORM = /^[ \t\n\r\f\v]*[0-9A-TV-Za-tv-z]{5}(?:[ \t\n\r\f\v_.-]*[0-9A-TV-Za-tv-z]{5}){3}[ \t\n\r\f\v]*$/;
const RECOVERY_CODE_MAX_INPUT = 64;

/**
 * has_recovery_code_form() in paycheck/auth/passwords.py: whether the text - NFKC-normalised, as every
 * password is before hashing - has the form of an administrator's recovery code. The server refuses such a
 * password (400): sign-in attempts of this form are kept out of the account-wide failure budget so that a
 * recovery code can always be redeemed, so no chosen password may be guessable through that path.
 */
export function hasRecoveryCodeForm(text: string): boolean {
  const normalised = text.normalize('NFKC');
  return Array.from(normalised).length <= RECOVERY_CODE_MAX_INPUT && RECOVERY_CODE_FORM.test(normalised);
}

export const RECOVERY_CODE_FORM_ADVICE =
  'Do not use four groups of five letters and digits: that is the form of a recovery code. Make it longer or shorter, or use other characters.';

export interface StrengthAssessment {
  level: StrengthLevel;
  /** 0..4 for the meter. */
  score: number;
  label: string;
  advice: string;
  /** False when the server would certainly refuse the password. */
  acceptable: boolean;
}

function fold(text: string): string {
  return text.normalize('NFKC').toLowerCase().replace(/ß/g, 'ss');
}

export function codePointLength(password: string): number {
  return Array.from(password.normalize('NFKC')).length;
}

function isSequence(text: string): boolean {
  return SEQUENCES.some((seq) => {
    const doubled = seq + seq;
    return doubled.includes(text) || Array.from(doubled).reverse().join('').includes(text);
  });
}

function isRepeatedUnit(text: string): boolean {
  const chars = Array.from(text);
  for (let size = 1; size <= chars.length / 2; size += 1) {
    if (chars.length % size === 0 && chars.slice(0, size).join('').repeat(chars.length / size) === text) return true;
  }
  return false;
}

function translate(text: string, table: Readonly<Record<string, string>>): string {
  return Array.from(text, (ch) => table[ch] ?? ch).join('');
}

/** Candidate "cores": edge noise (non-letters) stripped, then leetspeak undone (as _cores()). */
function cores(text: string): Set<string> {
  const stripped = text.replace(/^[^\p{L}\p{M}]+|[^\p{L}\p{M}]+$/gu, '');
  return new Set([text, stripped, translate(stripped, LEET_TO_I), translate(stripped, LEET_TO_L), translate(text, LEET_TO_I), translate(text, LEET_TO_L)].filter(Boolean));
}

/** As context_words(): each value and each of its parts split on spaces and . _ - @, when 4+ characters. */
export function contextWords(values: readonly (string | null | undefined)[]): string[] {
  const words = new Set<string>();
  for (const value of values) {
    if (!value) continue;
    const folded = fold(value);
    if (Array.from(folded).length >= 4) words.add(folded);
    for (const part of folded.split(/[\s._\-@]+/)) if (Array.from(part).length >= 4) words.add(part);
  }
  return [...words];
}

/**
 * @param context The user's username and display name (raw); split into words as the server does.
 */
export function assessPassword(password: string, context: readonly (string | null | undefined)[] = []): StrengthAssessment {
  const length = codePointLength(password);
  const folded = fold(password);
  if (length < MIN_PASSWORD_LENGTH) {
    return {
      level: 'too-short',
      score: 0,
      label: 'Too short',
      advice: `Use at least ${MIN_PASSWORD_LENGTH} characters. Three or four unrelated words work well.`,
      acceptable: false,
    };
  }
  if (length > MAX_PASSWORD_LENGTH) {
    return { level: 'too-long', score: 0, label: 'Too long', advice: `Use at most ${MAX_PASSWORD_LENGTH} characters.`, acceptable: false };
  }
  if (/\p{Cc}/u.test(password)) {
    return { level: 'invalid-character', score: 0, label: 'Contains a control character', advice: 'Remove tabs, line breaks and other control characters.', acceptable: false };
  }
  if (hasRecoveryCodeForm(password)) {
    return { level: 'recovery-code-form', score: 1, label: 'Looks like a recovery code', advice: RECOVERY_CODE_FORM_ADVICE, acceptable: false };
  }
  if (new Set(folded).size < 4 || isRepeatedUnit(folded) || isSequence(folded)) {
    return { level: 'predictable', score: 1, label: 'Predictable', advice: 'Avoid repeated or sequential characters.', acceptable: false };
  }
  const words = [...SERVICE_WORDS, ...contextWords(context)];
  const candidates = cores(folded);
  if (words.some((word) => [...candidates].some((core) => core.includes(word)))) {
    return {
      level: 'contains-context',
      score: 1,
      label: 'Contains your name or the service name',
      advice: 'Do not include your username, your name, PayCheck or the organisation name.',
      acceptable: false,
    };
  }
  if (length >= 20) return { level: 'very-strong', score: 4, label: 'Very strong', advice: 'Long and unpredictable.', acceptable: true };
  if (length >= 16) return { level: 'strong', score: 3, label: 'Strong', advice: 'A longer passphrase is stronger still.', acceptable: true };
  return { level: 'fair', score: 2, label: 'Acceptable', advice: 'Longer is stronger: consider 16 or more characters.', acceptable: true };
}
