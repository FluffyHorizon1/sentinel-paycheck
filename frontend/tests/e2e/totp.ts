import { createHmac } from 'node:crypto';

/** RFC 4648 alphabet. PayCheck TOTP secrets are unpadded base32 (paycheck/auth/totp.py). */
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Decode an unpadded or padded base32 secret. The accumulator is masked after every byte so the
 * shift stays inside JavaScript's 32-bit bitwise range (a 160-bit secret never sits in one number).
 */
export function decodeBase32(input: string): Buffer {
  const cleaned = input.replace(/[\s=]/g, '').toUpperCase();
  if (cleaned.length === 0 || !/^[A-Z2-7]+$/.test(cleaned)) {
    throw new Error('TOTP secret is not base32');
  }
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of cleaned) {
    const index = ALPHABET.indexOf(char);
    if (index < 0) throw new Error('TOTP secret is not base32');
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
      buffer &= (1 << bits) - 1;
    }
  }
  return Buffer.from(bytes);
}

/**
 * RFC 6238 TOTP: HMAC-SHA1, 6 digits, 30-second step. Matches `paycheck.auth.totp` (pyotp defaults).
 * `unixSeconds` is the verifier's clock; callers avoid the last few seconds of a step.
 */
export function totpCode(secretBase32: string, unixSeconds: number): string {
  const key = decodeBase32(secretBase32);
  const counter = Math.floor(unixSeconds / 30);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac('sha1', key).update(message).digest();
  const last = hmac[hmac.length - 1];
  if (last === undefined) throw new Error('TOTP HMAC was empty');
  const offset = last & 0x0f;
  const binary = hmac.readUInt32BE(offset) & 0x7fffffff;
  return (binary % 1_000_000).toString().padStart(6, '0');
}

/** Seconds remaining in the current 30-second step. */
export function secondsLeftInStep(unixMs: number): number {
  return 30 - (Math.floor(unixMs / 1000) % 30);
}
