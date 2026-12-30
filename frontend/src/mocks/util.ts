/**
 * Helpers for the development-only mock API. All data is fictional; masking mirrors
 * paycheck/banking.py (BankDetails.masked) and paycheck/phone.py (mask_phone) so the console sees the
 * exact shapes the real server produces.
 */
import type { BankDetailsView } from '../api/types';

/** Marker string that tests/dist greps for: it must never appear in a production bundle. */
export const MOCK_SENTINEL = '__PAYCHECK_MOCK_API__';

/** Deterministic PRNG (mulberry32) so sample data is identical on every load and in every test. */
export function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function uuidFrom(random: () => number): string {
  const hex = Array.from({ length: 32 }, () => Math.floor(random() * 16).toString(16));
  hex[12] = '4';
  hex[16] = ((Math.floor(random() * 4) + 8) & 0xf).toString(16);
  const s = hex.join('');
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20, 32)}`;
}

export function hexFrom(random: () => number, length = 64): string {
  return Array.from({ length }, () => Math.floor(random() * 16).toString(16)).join('');
}

export interface FullBank {
  sort_code: string | null;
  account_number: string | null;
  iban: string | null;
  account_name: string | null;
}

function groupIban(iban: string): string {
  return iban.replace(/(.{4})/g, '$1 ').trim();
}

/** Account holder names are masked too: the first character of each word, the rest hidden. */
export function maskName(name: string | null): string | null {
  if (!name) return null;
  return name.replace(/[\p{L}\p{N}]+/gu, (word) => (Array.from(word)[0] ?? '') + '*'.repeat(Math.max(0, Array.from(word).length - 1)));
}

export function maskBank(bank: FullBank): BankDetailsView {
  const tail = (value: string | null, keep: number) => (value ? '*'.repeat(Math.max(0, value.length - keep)) + value.slice(-keep) : null);
  return {
    sort_code: bank.sort_code ? `**-**-${bank.sort_code.slice(-2)}` : null,
    account_number: tail(bank.account_number, 4),
    iban: bank.iban ? groupIban(bank.iban.slice(0, 2) + '*'.repeat(Math.max(0, bank.iban.length - 6)) + bank.iban.slice(-4)) : null,
    account_name: maskName(bank.account_name),
    masked: true,
  };
}

export function revealBank(bank: FullBank): BankDetailsView {
  const sc = bank.sort_code;
  return {
    sort_code: sc ? `${sc.slice(0, 2)}-${sc.slice(2, 4)}-${sc.slice(4, 6)}` : null,
    account_number: bank.account_number,
    iban: bank.iban ? groupIban(bank.iban) : null,
    account_name: bank.account_name,
    masked: false,
  };
}

export function maskPhone(e164: string): string {
  return e164.slice(0, 3) + '*'.repeat(Math.max(0, e164.length - 6)) + e164.slice(-3);
}

export function maskEmail(address: string): string {
  const [local = '', domain = ''] = address.split('@');
  return `${local.slice(0, 1)}***@${domain}`;
}

/** ISO 13616 check digits for a GB IBAN from bank code, sort code and account number. */
export function gbIban(bankCode: string, sortCode: string, account: string): string {
  const bban = `${bankCode}${sortCode}${account}`;
  const rearranged = `${bban}GB00`;
  let remainder = 0;
  for (const ch of rearranged) {
    const digits = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const d of digits) remainder = (remainder * 10 + Number(d)) % 97;
  }
  return `GB${String(98 - remainder).padStart(2, '0')}${bban}`;
}

export function isoMinutesAgo(now: number, minutes: number): string {
  return new Date(now - minutes * 60_000).toISOString();
}

export function isoDaysAgo(now: number, days: number): string {
  return new Date(now - days * 86_400_000).toISOString();
}

export function dateDaysAgo(now: number, days: number): string {
  return new Date(now - days * 86_400_000).toISOString().slice(0, 10);
}

/**
 * Case-insensitive equality for bank fields. A missing value never matches anything, including another
 * missing value: two absent fields must not show as "unchanged" in the mandate diff.
 */
export function sameIgnoringCase(a: string | null, b: string | null): boolean {
  if (a === null || b === null) return false;
  return a.toUpperCase() === b.toUpperCase();
}
