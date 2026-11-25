/**
 * WCAG 2.2 contrast proof for the design tokens (1.4.3 text >= 4.5:1, 1.4.11 UI and graphics >= 3:1).
 * Parses src/styles/tokens.css itself, so the test checks the colours that actually ship, in both
 * the standard and the high-contrast theme.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const tokensCss = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../src/styles/tokens.css'), 'utf8');

type Theme = Record<string, string>;

function parseThemes(css: string): { standard: Theme; highContrast: Theme } {
  const block = (selector: RegExp): Theme => {
    const match = selector.exec(css);
    if (!match?.[1]) throw new Error(`theme block not found: ${String(selector)}`);
    return Object.fromEntries([...match[1].matchAll(/(--[\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)].map((m) => [m[1] ?? '', (m[2] ?? '').toLowerCase()]));
  };
  const standard = block(/:root,\s*\[data-theme='standard'\]\s*\{([^}]*)\}/);
  // The high-contrast block overrides the standard one; unspecified tokens inherit.
  const highContrast = { ...standard, ...block(/\[data-theme='high-contrast'\]\s*\{([^}]*)\}/) };
  return { standard, highContrast };
}

function luminance(hex: string): number {
  const channels = [0, 2, 4].map((i) => Number.parseInt(hex.slice(1 + i, 3 + i), 16) / 255);
  const [r = 0, g = 0, b = 0] = channels.map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
}

const WHITE = '#ffffff';

/** [foreground token or literal, background token or literal, minimum ratio, what it is] */
const PAIRS: readonly (readonly [string, string, number, string])[] = [
  // Body text
  ['--color-text', '--color-bg', 4.5, 'body text on page'],
  ['--color-text', '--color-surface', 4.5, 'body text on cards'],
  ['--color-text', '--color-surface-sunken', 4.5, 'text on table headers'],
  ['--color-text-muted', '--color-bg', 4.5, 'secondary text on page'],
  ['--color-text-muted', '--color-surface', 4.5, 'secondary text on cards'],
  ['--color-text-muted', '--color-surface-sunken', 4.5, 'secondary text on sunken panels'],
  ['--color-link', '--color-bg', 4.5, 'links on page'],
  ['--color-link', '--color-surface', 4.5, 'links on cards'],
  ['--color-link-visited', '--color-surface', 4.5, 'visited links'],
  ['--color-on-primary', '--color-primary', 4.5, 'primary button label'],
  ['--color-on-primary', '--color-primary-hover', 4.5, 'primary button label (hover)'],
  [WHITE, '--color-danger', 4.5, 'danger button label'],
  ['--color-on-masthead', '--color-masthead', 4.5, 'masthead text'],
  ['--color-on-masthead-muted', '--color-masthead', 4.5, 'masthead secondary text'],
  ['--color-primary', '--color-surface', 4.5, 'current navigation item'],
  // Feedback tones
  ['--color-danger', '--color-danger-bg', 4.5, 'danger alert text'],
  ['--color-danger', '--color-surface', 4.5, 'field error messages'],
  ['--color-warning', '--color-warning-bg', 4.5, 'warning alert text'],
  ['--color-success', '--color-success-bg', 4.5, 'success alert text'],
  ['--color-info', '--color-info-bg', 4.5, 'info alert text'],
  ['--color-neutral', '--color-neutral-bg', 4.5, 'neutral badge text'],
  ['--color-text', '--color-info-bg', 4.5, 'body text inside info alerts'],
  ['--color-text', '--color-warning-bg', 4.5, 'body text inside warning alerts'],
  ['--color-text', '--color-danger-bg', 4.5, 'body text inside danger alerts'],
  ['--color-text', '--color-success-bg', 4.5, 'body text inside success alerts'],
  ['--color-danger', '--color-warning-bg', 4.5, 'not-counted call-back in the call-back progress panel'],
  ['--color-danger', '--color-success-bg', 4.5, 'not-counted call-back in a completed progress panel'],
  ['--color-text-muted', '--color-danger-bg', 4.5, 'secondary text in a record row whose signature does not verify'],
  ['--color-link', '--color-warning-bg', 4.5, 'link in the no-verified-number note'],
  // Risk bands and severities
  ['--band-low-text', '--band-low-bg', 4.5, 'LOW badge'],
  ['--band-medium-text', '--band-medium-bg', 4.5, 'MEDIUM badge'],
  ['--band-high-text', '--band-high-bg', 4.5, 'HIGH badge'],
  ['--band-critical-text', '--band-critical-bg', 4.5, 'CRITICAL badge'],
  // Diff and highlights
  ['--diff-del-text', '--diff-del-bg', 4.5, 'removed characters'],
  ['--diff-ins-text', '--diff-ins-bg', 4.5, 'added characters'],
  ['--mark-text', '--mark-bg', 4.5, 'confusable-character highlight'],
  ['--chart-text', '--chart-surface', 4.5, 'chart axis labels'],
  // UI component boundaries and focus (1.4.11)
  ['--color-border', '--color-surface', 3, 'input borders on cards'],
  ['--color-border', '--color-bg', 3, 'input borders on page'],
  ['--color-focus', '--color-surface', 3, 'focus ring on cards'],
  ['--color-focus', '--color-bg', 3, 'focus ring on page'],
  ['--color-focus-on-dark', '--color-masthead', 3, 'focus ring in masthead'],
  ['--color-primary', '--color-bg', 3, 'primary button boundary'],
  ['--color-danger', '--color-surface', 3, 'invalid-field border'],
  ['--color-warning', '--color-surface', 3, 'warning icon beside a recorded anomaly run'],
  // Data marks (1.4.11 graphics)
  ['--chart-series', '--chart-surface', 3, 'series / normal points'],
  ['--chart-anomaly', '--chart-surface', 3, 'anomaly points'],
  ['--chart-up', '--chart-surface', 3, 'contribution: raises risk'],
  ['--chart-down', '--chart-surface', 3, 'contribution: lowers risk'],
  ['--mark-good', '--chart-surface', 3, 'LOW band bar'],
  ['--mark-warning', '--chart-surface', 3, 'MEDIUM band bar / low-confidence meter'],
  ['--mark-serious', '--chart-surface', 3, 'HIGH band bar'],
  ['--mark-critical', '--chart-surface', 3, 'CRITICAL band bar'],
  ['--bbox', WHITE, 3, 'field outline on the page image'],
  ['--bbox-low', WHITE, 3, 'low-confidence outline on the page image'],
];

const { standard, highContrast } = parseThemes(tokensCss);

function resolve(theme: Theme, token: string): string {
  if (token.startsWith('#')) return token;
  const value = theme[token];
  if (!value) throw new Error(`token ${token} is not defined as a hex colour`);
  return value;
}

describe.each([
  ['standard', standard],
  ['high contrast', highContrast],
])('%s theme contrast', (_name, theme) => {
  it.each(PAIRS)('%s on %s ≥ %d:1 (%s)', (fg, bg, min) => {
    const ratio = contrast(resolve(theme, fg), resolve(theme, bg));
    expect(ratio, `${fg} on ${bg} is ${ratio.toFixed(2)}:1`).toBeGreaterThanOrEqual(min);
  });
});

describe('contrast maths', () => {
  it('matches the WCAG reference values', () => {
    expect(contrast('#000000', '#ffffff')).toBeCloseTo(21, 5);
    expect(contrast('#767676', '#ffffff')).toBeCloseTo(4.54, 2);
  });

  it('the high-contrast theme is at least as strong as the standard one for body text', () => {
    expect(contrast(resolve(highContrast, '--color-text'), resolve(highContrast, '--color-bg'))).toBeGreaterThanOrEqual(
      contrast(resolve(standard, '--color-text'), resolve(standard, '--color-bg')),
    );
  });
});
