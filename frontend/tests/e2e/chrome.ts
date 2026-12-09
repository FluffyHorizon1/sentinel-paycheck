import { chromium } from 'playwright-core';
import type { Browser } from 'playwright-core';

/** System Chrome. playwright-core does not download a browser. */
export const CHROME = process.env.PAYCHECK_CHROME ?? '/usr/bin/google-chrome';

/**
 * Headless Chrome. GitHub-hosted runners reject the default sandbox, so CI adds the usual
 * runner-only flags. Local runs keep Chrome's sandbox.
 */
export function launchChrome(): Promise<Browser> {
  const ci = process.env.CI === 'true' || process.env.CI === '1';
  const args = ci ? ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'] : [];
  return chromium.launch({ executablePath: CHROME, headless: true, args });
}
