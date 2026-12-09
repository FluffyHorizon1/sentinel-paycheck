/**
 * Browser smoke tests in real Chrome (playwright-core + the system Chrome; no browser download).
 *
 *  1. Dev server in mock mode: sign in, MFA, queue, invoice, reveal with countdown, callback dialog,
 *     extraction review, analytics - with zero console errors, plus reflow at 320 CSS px.
 *  2. The production build served with the strict CSP header (and Trusted Types enforced) loads and
 *     renders with zero CSP violations.
 *
 * Screenshots are written to test-results/screenshots for visual review (not committed).
 */
import { existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Browser, ConsoleMessage, Page } from 'playwright-core';
import { createServer, preview } from 'vite';
import type { PreviewServer, ViteDevServer } from 'vite';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PRODUCTION_CSP } from '../../vite.config';
import { launchChrome } from './chrome';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SHOTS = join(ROOT, 'test-results', 'screenshots');

let browser: Browser;

beforeAll(async () => {
  mkdirSync(SHOTS, { recursive: true });
  browser = await launchChrome();
});

afterAll(async () => {
  await browser.close();
});

function collectProblems(page: Page): string[] {
  const problems: string[] = [];
  page.on('console', (message: ConsoleMessage) => {
    if (message.type() === 'error') problems.push(`console: ${message.text()}`);
  });
  page.on('pageerror', (error) => problems.push(`pageerror: ${error.message}`));
  return problems;
}

async function shot(page: Page, name: string) {
  await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true });
}

describe('dev server with the mock API', () => {
  let server: ViteDevServer;
  let base = '';

  beforeAll(async () => {
    // `.env.mock` is gitignored, so a clean checkout (and CI) has no VITE_USE_MOCKS. process.env wins
    // over env files in Vite's loadEnv, which is what turns the in-browser mock on for this server.
    process.env.VITE_USE_MOCKS = '1';
    server = await createServer({ root: ROOT, mode: 'mock', logLevel: 'error', server: { port: 5791, strictPort: false } });
    await server.listen();
    base = (server.resolvedUrls?.local[0] ?? 'http://127.0.0.1:5791/').replace(/\/$/, '');
  });

  afterAll(async () => {
    await server.close();
  });

  it('signs in and completes the main review journey without console errors', async () => {
    const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
    const problems = collectProblems(page);
    await page.goto(`${base}/login`);
    // Dan, not Amy: Amy uploaded ACM-1047, so she may not make its call-back.
    await page.getByLabel('Username').fill('clerk.dan');
    await page.getByLabel('Password', { exact: true }).fill('paycheck-demo');
    await shot(page, '01-login');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByLabel('6-digit code').fill('246810');
    await page.getByRole('button', { name: 'Verify and sign in' }).click();
    await page.getByRole('table', { name: /Invoices/ }).waitFor();
    await shot(page, '02-queue');

    await page.getByRole('link', { name: 'ACM-1047' }).click();
    await page.getByRole('heading', { level: 1, name: 'Invoice ACM-1047' }).waitFor();
    await page.getByText('Why this score').waitFor();
    await shot(page, '03-invoice-overview');

    await page.getByRole('tab', { name: /Email authentication/ }).click();
    await page.getByText('Lookalike sender domain').waitFor();
    await shot(page, '04-email');

    await page.getByRole('tab', { name: /Bank mandate/ }).click();
    await page.getByRole('table', { name: /Ledger mandate/ }).waitFor();
    expect(await page.locator('main').innerText()).not.toContain('71239904');
    await page.getByRole('button', { name: 'Reveal for verification' }).first().click();
    await page.getByRole('radio', { name: /Verifying the payment details/ }).check();
    await page.getByRole('button', { name: 'Reveal and record access' }).click();
    await page.getByText('Full bank details are visible').waitFor();
    expect(await page.getByTestId('reveal-countdown').innerText()).toMatch(/^[12]:\d\d$/);
    await shot(page, '05-mandate-revealed');
    await page.getByRole('button', { name: 'Mask now' }).click();

    await page.getByRole('button', { name: 'Record callback' }).click();
    await page.getByRole('dialog', { name: 'Record a supplier callback' }).waitFor();
    await shot(page, '06-callback-dialog');
    await page.keyboard.press('Escape');
    await expect.poll(() => page.getByRole('dialog').count()).toBe(0);

    await page.getByRole('link', { name: 'Review extraction' }).click();
    await page.getByRole('heading', { level: 1, name: 'Review the extracted fields' }).waitFor();
    await page.locator('.page-viewer__image').waitFor();
    await shot(page, '07-review');

    expect(problems).toEqual([]);
    await page.close();
  });

  it('auditor analytics and audit views render without console errors', async () => {
    const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
    const problems = collectProblems(page);
    await page.goto(`${base}/login`);
    await page.getByLabel('Username').fill('auditor.sam');
    await page.getByLabel('Password', { exact: true }).fill('paycheck-demo');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByLabel('6-digit code').fill('135790');
    await page.getByRole('button', { name: 'Verify and sign in' }).click();
    await page.getByRole('link', { name: 'Fraud analytics' }).click();
    await page.locator('.scatter__point').first().waitFor();
    await page.locator('.scatter__point[tabindex="0"]').focus();
    await page.keyboard.press('ArrowRight');
    await shot(page, '08-analytics');
    await page.getByRole('link', { name: 'Security audit' }).click();
    await page.getByRole('button', { name: 'Verify the chain now' }).click();
    await page.getByText('The audit chain is intact').waitFor();
    await shot(page, '09-audit');
    expect(problems).toEqual([]);
    await page.close();
  });

  it('new starter: forced password change, then authenticator set-up, without console errors', async () => {
    const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
    const problems = collectProblems(page);
    await page.goto(`${base}/login`);
    await page.getByLabel('Username').fill('new.starter');
    await page.getByLabel('Password', { exact: true }).fill('paycheck-demo');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('heading', { level: 1, name: 'Choose a new password' }).waitFor();
    await page.getByLabel('Temporary password or recovery code', { exact: true }).fill('paycheck-demo');
    await page.getByLabel('New password', { exact: true }).fill('harbour lights over copper kettles');
    await page.getByText('Very strong.').waitFor();
    await page.getByLabel('Confirm new password', { exact: true }).fill('harbour lights over copper kettles');
    await shot(page, '20-change-password');
    // Reflow (WCAG 1.4.10) for the new page, with the strength meter and error summary present.
    await page.setViewportSize({ width: 320, height: 720 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
    await shot(page, '21-change-password-320px');
    await page.setViewportSize({ width: 1360, height: 900 });
    await page.getByRole('button', { name: 'Save and continue' }).click();
    await page.getByRole('heading', { level: 1, name: 'Set up two-step verification' }).waitFor();
    await page.getByRole('img', { name: /QR code/ }).waitFor();
    await shot(page, '22-enrolment');
    expect(problems).toEqual([]);
    await page.close();
  });

  it('a tampered PDF shows the page-check warning and the forensics flags', async () => {
    const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
    const problems = collectProblems(page);
    await page.goto(`${base}/login`);
    await page.getByLabel('Username').fill('clerk.dan');
    await page.getByLabel('Password', { exact: true }).fill('paycheck-demo');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByLabel('6-digit code').fill('975310');
    await page.getByRole('button', { name: 'Verify and sign in' }).click();
    await page.getByRole('link', { name: 'BWC-0311' }).click();
    await page.getByText('What this PDF displays differs from its hidden text').waitFor();
    await shot(page, '23-tampered-overview');
    await page.getByRole('tab', { name: /Document forensics/ }).click();
    await page.getByText('Text differs from what the page shows').waitFor();
    await shot(page, '24-tampered-forensics');
    await page.getByRole('link', { name: 'Review extraction' }).click();
    await page.getByRole('heading', { level: 1, name: 'Review the extracted fields' }).waitFor();
    await page.locator('.page-viewer__image').waitFor();
    await shot(page, '25-tampered-review');

    // Dan uploaded HCC-554, whose first independent call-back Amy confirmed: progress shown, his call-back greyed out.
    await page.getByRole('link', { name: 'Approval queue' }).click();
    await page.getByRole('link', { name: 'HCC-554' }).click();
    await page.getByText('1 of 2 independent call-backs confirmed').waitFor();
    expect(await page.getByRole('button', { name: 'Record callback' }).getAttribute('aria-disabled')).toBe('true');
    await shot(page, '26-callback-progress');
    expect(problems).toEqual([]);
    await page.close();
  });

  it('reflows at 320 CSS px without page-level horizontal scrolling (WCAG 1.4.10)', async () => {
    const page = await browser.newPage({ viewport: { width: 320, height: 720 } });
    await page.goto(`${base}/login`);
    await page.getByLabel('Username').fill('approver.ben');
    await page.getByLabel('Password', { exact: true }).fill('paycheck-demo');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByLabel('6-digit code').fill('975310');
    await page.getByRole('button', { name: 'Verify and sign in' }).click();
    await page.getByRole('table', { name: /Invoices/ }).waitFor();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    await shot(page, '10-queue-320px');
    expect(overflow).toBeLessThanOrEqual(1);

    await page.getByRole('link', { name: 'BWC-0309' }).click();
    await page.getByRole('heading', { level: 1, name: 'Invoice BWC-0309' }).waitFor();
    const overflowInvoice = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    await shot(page, '11-invoice-320px');
    expect(overflowInvoice).toBeLessThanOrEqual(1);
    await page.close();
  });

  it('keyboard focus is visible (outline drawn on the focused control)', async () => {
    const page = await browser.newPage({ viewport: { width: 1200, height: 800 } });
    await page.goto(`${base}/login`);
    await page.getByRole('heading', { level: 1, name: 'Sign in to PayCheck' }).waitFor();
    await page.keyboard.press('Tab');
    const skip = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement;
      const style = getComputedStyle(el);
      return { text: el.textContent, outline: style.outlineStyle, width: style.outlineWidth };
    });
    expect(skip.text).toBe('Skip to main content');
    expect(skip.outline).toBe('solid');
    expect(Number.parseFloat(skip.width)).toBeGreaterThanOrEqual(3);
    await page.close();
  });
});

describe.skipIf(!existsSync(join(ROOT, 'dist', 'index.html')))('production build under the strict CSP', () => {
  let server: PreviewServer;
  let base = '';

  beforeAll(async () => {
    server = await preview({
      root: ROOT,
      logLevel: 'silent',
      preview: {
        port: 4791,
        strictPort: false,
        // The real policy plus Trusted Types: any DOM-XSS sink use would be blocked and reported.
        headers: { 'Content-Security-Policy': `${PRODUCTION_CSP}; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'` },
      },
    });
    base = (server.resolvedUrls?.local[0] ?? 'http://127.0.0.1:4791/').replace(/\/$/, '');
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => {
      server.httpServer.close(() => {
        resolve();
      });
    });
  });

  it('renders the sign-in page with zero CSP or Trusted Types violations', async () => {
    const page = await browser.newPage();
    await page.addInitScript(() => {
      const store: string[] = [];
      (window as unknown as { __csp: string[] }).__csp = store;
      document.addEventListener('securitypolicyviolation', (event) => {
        store.push(`${event.violatedDirective} ${event.blockedURI}`);
      });
    });
    const problems = collectProblems(page);
    const response = await page.goto(`${base}/login`);
    expect(response?.headers()['content-security-policy']).toContain("script-src 'self'");
    await page.getByRole('heading', { level: 1, name: 'Sign in to PayCheck' }).waitFor();
    // Styles from the external stylesheet applied (not blocked by style-src 'self').
    const background = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(background).toBe('rgb(243, 245, 248)');
    await page.getByLabel('Username').fill('someone');
    await page.getByRole('button', { name: 'High contrast' }).click();
    await shot(page, '12-production-login-csp');
    const violations = await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp);
    expect(violations).toEqual([]);
    // With no back end running, the only console errors allowed are the failed /api requests.
    expect(problems.filter((p) => !/\/api\/|Failed to load resource|50\d/.test(p))).toEqual([]);
    await page.close();
  });
});
