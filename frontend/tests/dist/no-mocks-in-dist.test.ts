/**
 * Post-build checks of the production bundle (run by `npm run build` and `npm run test:dist`).
 * Proves the console ships no mock API, no source maps, a CSP meta tag, and no eval.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const FRONTEND = join(dirname(fileURLToPath(import.meta.url)), '../..');
const DIST = join(FRONTEND, 'dist');
const MOCK_SENTINEL = '__PAYCHECK_MOCK_API__';

function listFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(path));
    else out.push(path);
  }
  return out;
}

function textFiles(dir: string): string[] {
  const textExt = new Set(['.js', '.css', '.html', '.map', '.txt', '.json', '.svg']);
  return listFiles(dir).filter((path) => textExt.has(extname(path)));
}

function assertNoMocksOrEval(dir: string): void {
  for (const file of textFiles(dir)) {
    const text = readFileSync(file, 'utf8');
    expect(text, file).not.toContain(MOCK_SENTINEL);
    if (file.endsWith('.js')) {
      expect(text, file).not.toMatch(/\beval\s*\(/);
      expect(text, file).not.toMatch(/new\s+Function\s*\(/);
    }
  }
}

describe('production bundle', () => {
  it('has been built', () => {
    expect(existsSync(join(DIST, 'index.html'))).toBe(true);
  });

  it('index.html is CSP-compatible: policy meta present, no inline script or style', () => {
    const html = readFileSync(join(DIST, 'index.html'), 'utf8');
    expect(html).toMatch(/<meta\s+http-equiv="Content-Security-Policy"/i);
    expect(html).toContain("default-src 'self'");
    expect(html).not.toContain('unsafe-inline');
    expect(html).not.toMatch(/<style[\s>]/i);
    expect(html).not.toMatch(/\sstyle="/);
    expect(html).not.toMatch(/<script(?![^>]*\ssrc=)[^>]*>/i);
  });

  it('loads scripts and styles only from this origin', () => {
    const html = readFileSync(join(DIST, 'index.html'), 'utf8');
    for (const match of html.matchAll(/\s(?:src|href)="([^"]+)"/g)) {
      const url = match[1] ?? '';
      if (url.startsWith('data:')) continue;
      expect(url, url).toMatch(/^(?:\/|\.\/)/);
      expect(url, url).not.toMatch(/^https?:/i);
    }
  });

  it('does not ship source maps', () => {
    expect(listFiles(DIST).filter((path) => path.endsWith('.map'))).toEqual([]);
    for (const file of textFiles(DIST)) {
      expect(readFileSync(file, 'utf8'), file).not.toMatch(/sourceMappingURL/);
    }
  });

  it('does not contain the mock API sentinel', () => {
    assertNoMocksOrEval(DIST);
  });

  it('JavaScript uses no eval or Function constructor', () => {
    // Covered with the sentinel scan above; kept as its own proof for the hand-off inventory.
    for (const file of listFiles(DIST).filter((path) => path.endsWith('.js'))) {
      const text = readFileSync(file, 'utf8');
      expect(text, file).not.toMatch(/\beval\s*\(/);
      expect(text, file).not.toMatch(/new\s+Function\s*\(/);
    }
  });
});

describe('forced-mocks production build', () => {
  it('still excludes mocks when VITE_USE_MOCKS=1', () => {
    const outDir = join(tmpdir(), `paycheck-dist-forced-${process.pid}`);
    rmSync(outDir, { recursive: true, force: true });
    try {
      execFileSync(
        join(FRONTEND, 'node_modules/.bin/vite'),
        ['build', '--outDir', outDir, '--emptyOutDir'],
        {
          cwd: FRONTEND,
          env: { ...process.env, VITE_USE_MOCKS: '1' },
          stdio: 'pipe',
        },
      );
      expect(existsSync(join(outDir, 'index.html'))).toBe(true);
      assertNoMocksOrEval(outDir);
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  });
});
