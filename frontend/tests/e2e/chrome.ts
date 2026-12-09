import { chromium } from 'playwright-core';
import type { Browser, Page } from 'playwright-core';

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

/**
 * Horizontal overflow of the page, in CSS pixels, after subtracting a classic vertical scrollbar.
 *
 * Chrome on GitHub-hosted runners draws a scrollbar gutter (about 10px). Content sized to the
 * viewport then reports that gutter as scrollWidth - clientWidth even when nothing scrolls sideways.
 * Overlay scrollbars (gutter 0) keep the original strict check.
 */
export async function horizontalOverflow(page: Page): Promise<number> {
  return page.evaluate(() => {
    const doc = document.documentElement;
    const overflow = doc.scrollWidth - doc.clientWidth;
    const gutter = Math.max(0, window.innerWidth - doc.clientWidth);
    return overflow - gutter;
  });
}
