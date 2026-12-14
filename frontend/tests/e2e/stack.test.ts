/**
 * Frontend journeys against a real Compose stack (CI job `frontend-e2e`).
 *
 * Skipped unless both PAYCHECK_E2E_ORIGIN (https://localhost:8443) and PAYCHECK_E2E_USERS
 * (the 0600 file from `paycheck seed`) are set. The stack must be the repo's compose file plus
 * deploy/docker-compose.e2e.yml, seeded only from data/fixtures/ledger_seed.json. Traces start
 * after sign-in so the generated password is not recorded in the artifact.
 */
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Browser, BrowserContext, ConsoleMessage, Page } from 'playwright-core';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { CHROME, horizontalOverflow, launchChrome } from './chrome';
import { secondsLeftInStep, totpCode } from './totp';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const SHOTS = join(ROOT, 'test-results', 'screenshots');
const TRACES = join(ROOT, 'test-results', 'traces');

const ORIGIN_ENV = process.env.PAYCHECK_E2E_ORIGIN ?? '';
const USERS_ENV = process.env.PAYCHECK_E2E_USERS ?? '';

if ((ORIGIN_ENV === '') !== (USERS_ENV === '')) {
  throw new Error('Set both PAYCHECK_E2E_ORIGIN and PAYCHECK_E2E_USERS, or neither');
}

const LIVE = ORIGIN_ENV !== '' && USERS_ENV !== '';
const ORIGIN = ORIGIN_ENV.replace(/\/$/, '');

/** Synthetic Brackenridge mandate in data/fixtures/ledger_seed.json. The console must keep it masked. */
const BRACKENRIDGE_ACCOUNT = '12666209';
const BRACKENRIDGE_IBAN = 'GB21PNCB60171312666209';

interface SeedUser {
  username: string;
  password: string;
  totp_secret: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function loadUsers(path: string): SeedUser[] {
  const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (!isRecord(parsed) || !Array.isArray(parsed.users)) {
    throw new Error('Seed users file has no users array');
  }
  return parsed.users.map((entry: unknown) => {
    if (!isRecord(entry)) throw new Error('Seed users file has an incomplete user');
    const username = entry.username;
    const password = entry.password;
    const totpSecret = entry.totp_secret;
    if (typeof username !== 'string' || typeof password !== 'string' || typeof totpSecret !== 'string') {
      throw new Error('Seed users file has an incomplete user');
    }
    return { username, password, totp_secret: totpSecret };
  });
}

function userNamed(users: readonly SeedUser[], username: string): SeedUser {
  const found = users.find((user) => user.username === username);
  if (found === undefined) throw new Error(`Seed users file has no ${username}`);
  return found;
}

function collectProblems(page: Page): string[] {
  const problems: string[] = [];
  page.on('console', (message: ConsoleMessage) => {
    if (message.type() === 'error') problems.push(`console: ${message.text()}`);
  });
  page.on('pageerror', (error: Error) => problems.push(`pageerror: ${error.message}`));
  return problems;
}

/** Chrome requests /favicon.ico even when the document links an SVG icon. */
function unexpected(problems: readonly string[]): string[] {
  return problems.filter((problem) => !problem.includes('favicon.ico'));
}

async function shot(page: Page, name: string): Promise<void> {
  await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true });
}

async function freshCode(page: Page, secret: string): Promise<string> {
  const left = secondsLeftInStep(Date.now());
  if (left < 5) await page.waitForTimeout((left + 1) * 1000);
  return totpCode(secret, Date.now() / 1000);
}

/**
 * Password then TOTP. One retry covers a step boundary the wait above missed. A third attempt
 * would risk the account lockout (five failures). The password stays out of traces: callers start
 * tracing only after this returns.
 */
async function signIn(page: Page, user: SeedUser): Promise<void> {
  await page.goto(`${ORIGIN}/login`);
  await page.getByRole('heading', { level: 1, name: 'Sign in to PayCheck' }).waitFor();
  await page.getByLabel('Username').fill(user.username);
  await page.getByLabel('Password', { exact: true }).fill(user.password);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByLabel('6-digit code').waitFor();
  const queue = page.getByRole('heading', { level: 1, name: 'Approval queue' });
  const rejected = page.getByText('That code was not accepted');
  for (let attempt = 0; attempt < 2; attempt += 1) {
    await page.getByLabel('6-digit code').fill(await freshCode(page, user.totp_secret));
    await page.getByRole('button', { name: 'Verify and sign in' }).click();
    const deadline = Date.now() + 25_000;
    let denied = false;
    while (Date.now() < deadline) {
      if ((await queue.count()) > 0) return;
      if ((await rejected.count()) > 0) {
        denied = true;
        break;
      }
      await page.waitForTimeout(250);
    }
    if (!denied || attempt === 1) {
      throw new Error(`Sign-in did not reach the approval queue for ${user.username}`);
    }
  }
}

function openContext(browser: Browser): Promise<BrowserContext> {
  return browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1360, height: 900 },
  });
}

/** Stop a trace that was started. A context closed after a failed start must not throw again. */
async function stopTrace(context: BrowserContext, path: string, started: boolean): Promise<void> {
  if (!started) return;
  await context.tracing.stop({ path });
}

/**
 * RFC 4648 base32, no padding. Twenty bytes are 32 characters, the same encoding as
 * Python `base64.b32encode` (the accumulator stays under JavaScript's 32-bit shift).
 */
function encodeBase32(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let buffer = 0;
  let bits = 0;
  let encoded = '';
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      encoded += alphabet.charAt((buffer >> bits) & 31);
      buffer &= (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    encoded += alphabet.charAt((buffer << (5 - bits)) & 31);
  }
  return encoded;
}

/** RFC 6238 Appendix B seed: twenty ASCII digit bytes, 1..9 then 0, repeated. Not a source literal. */
function rfc6238Seed(): Uint8Array {
  const bytes = new Uint8Array(20);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = ((index % 10) + 1) % 10 + 0x30;
  }
  return bytes;
}

describe('TOTP matches RFC 6238 (HMAC-SHA1, 6 digits, 30 s)', () => {
  const secret = encodeBase32(rfc6238Seed());

  it.each([
    [59, '287082'],
    [1111111109, '081804'],
    [1111111111, '050471'],
    [1234567890, '005924'],
    [2000000000, '279037'],
    [20000000000, '353130'],
  ] as const)('T = %s yields %s', (unixSeconds, code) => {
    expect(totpCode(secret, unixSeconds)).toBe(code);
  });
});

describe.skipIf(!LIVE)('ephemeral compose stack seeded from the synthetic ledger', () => {
  let browser: Browser;
  let users: SeedUser[];

  beforeAll(async () => {
    if (!existsSync(CHROME)) throw new Error(`Chrome not found at ${CHROME} (set PAYCHECK_CHROME)`);
    mkdirSync(SHOTS, { recursive: true });
    mkdirSync(TRACES, { recursive: true });
    users = loadUsers(USERS_ENV);
    browser = await launchChrome();
  });

  afterAll(async () => {
    await browser.close();
  });

  it('serves the sign-in page under the API content-security policy', async () => {
    const context = await openContext(browser);
    const page = await context.newPage();
    page.setDefaultTimeout(45_000);
    let tracing = false;
    try {
      await page.addInitScript(() => {
        const store: string[] = [];
        (window as unknown as { __csp: string[] }).__csp = store;
        document.addEventListener('securitypolicyviolation', (event) => {
          store.push(`${event.violatedDirective} ${event.blockedURI}`);
        });
      });
      // No credentials on this page, so the trace can cover the whole visit.
      await context.tracing.start({ screenshots: true, snapshots: false, sources: false });
      tracing = true;
      const problems = collectProblems(page);
      const response = await page.goto(`${ORIGIN}/login`);
      const policy = response?.headers()['content-security-policy'] ?? '';
      expect(policy).toContain("script-src 'self'");
      expect(policy).toContain("require-trusted-types-for 'script'");
      await page.getByRole('heading', { level: 1, name: 'Sign in to PayCheck' }).waitFor();
      // First Tab, before any field is focused: the skip link is the first control.
      await page.keyboard.press('Tab');
      const skip = await page.evaluate(() => {
        const el = document.activeElement;
        if (!(el instanceof HTMLElement)) return { text: '', outline: '', width: '0' };
        const style = getComputedStyle(el);
        return { text: el.textContent, outline: style.outlineStyle, width: style.outlineWidth };
      });
      expect(skip.text).toBe('Skip to main content');
      expect(skip.outline).toBe('solid');
      expect(Number.parseFloat(skip.width)).toBeGreaterThanOrEqual(3);
      await page.getByLabel('Username').fill('someone');
      await shot(page, 'stack-01-login');
      const violations = await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp);
      expect(violations).toEqual([]);
      expect(unexpected(problems)).toEqual([]);
      await page.setViewportSize({ width: 320, height: 720 });
      const overflow = await horizontalOverflow(page);
      await shot(page, 'stack-02-login-320');
      expect(overflow).toBeLessThanOrEqual(1);
    } finally {
      await stopTrace(context, join(TRACES, 'login.zip'), tracing);
      await context.close();
    }
  });

  it('clerk sees an empty upload queue and the seeded supplier, with bank details masked', async () => {
    const clerk = userNamed(users, 'clerk.amira');
    const context = await openContext(browser);
    const page = await context.newPage();
    page.setDefaultTimeout(45_000);
    page.setDefaultNavigationTimeout(45_000);
    let tracing = false;
    try {
      const problems = collectProblems(page);
      await signIn(page, clerk);
      await context.tracing.start({ screenshots: true, snapshots: false, sources: false });
      tracing = true;
      await page.getByText('No invoices match these filters').waitFor();
      await shot(page, 'stack-03-queue-empty');
      await page.getByRole('link', { name: 'Suppliers' }).click();
      await page.getByRole('heading', { level: 1, name: 'Suppliers' }).waitFor();
      await page.getByLabel('Supplier name, domain or VAT number').fill('Brackenridge');
      await page.getByRole('button', { name: 'Search' }).click();
      await page.getByRole('link', { name: /Brackenridge Office Supplies Ltd/ }).click();
      await page.getByRole('heading', { level: 1, name: 'Brackenridge Office Supplies Ltd' }).waitFor();
      await page.getByText('****6209').waitFor();
      const text = await page.locator('main').innerText();
      expect(text).not.toContain(BRACKENRIDGE_ACCOUNT);
      expect(text).not.toContain(BRACKENRIDGE_IBAN);
      await shot(page, 'stack-04-supplier-masked');
      expect(unexpected(problems)).toEqual([]);
    } finally {
      await stopTrace(context, join(TRACES, 'clerk.zip'), tracing);
      await context.close();
    }
  });

  it('auditor verifies the seeded audit chain', async () => {
    const auditor = userNamed(users, 'auditor.grace');
    const context = await openContext(browser);
    const page = await context.newPage();
    page.setDefaultTimeout(45_000);
    page.setDefaultNavigationTimeout(45_000);
    let tracing = false;
    try {
      const problems = collectProblems(page);
      await signIn(page, auditor);
      await context.tracing.start({ screenshots: true, snapshots: false, sources: false });
      tracing = true;
      await page.getByRole('link', { name: 'Security audit' }).click();
      await page.getByRole('heading', { level: 1, name: 'Security audit' }).waitFor();
      await page.getByRole('button', { name: 'Verify the chain now' }).click();
      await page.getByText('The audit chain is intact').waitFor();
      await shot(page, 'stack-05-audit');
      expect(unexpected(problems)).toEqual([]);
    } finally {
      await stopTrace(context, join(TRACES, 'auditor.zip'), tracing);
      await context.close();
    }
  });
});
