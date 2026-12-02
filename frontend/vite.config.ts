/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react';
import { defineConfig, loadEnv, type Plugin } from 'vite';

/**
 * Content-Security-Policy for the production console.
 *
 * The API server is expected to send this (plus `frame-ancestors 'none'`, which a <meta> policy cannot
 * carry) as a response header. The build also embeds it as a <meta> tag as defence in depth: if the
 * header is ever lost by a proxy, the browser still refuses inline script, inline style, eval and
 * third-party origins. `img-src data:` is needed only for the MFA enrolment QR code, which is shown as
 * an <img> (an SVG loaded as an image can never run script).
 */
export const PRODUCTION_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-src 'none'",
  "worker-src 'none'",
  "manifest-src 'self'",
].join('; ');

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'X-Frame-Options': 'DENY',
};

/** Injects the CSP <meta> tag into the built index.html only (the dev server needs HMR inline code). */
function cspMetaTag(): Plugin {
  return {
    name: 'paycheck-csp-meta',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler(html) {
        const tag = `<meta http-equiv="Content-Security-Policy" content="${PRODUCTION_CSP}" />`;
        if (!html.includes('<!--csp-->')) {
          throw new Error('index.html is missing the <!--csp--> placeholder');
        }
        return html.replace('<!--csp-->', tag);
      },
    },
  };
}

const API_PROXY = {
  '/api': {
    target: 'http://127.0.0.1:8000',
    // Keep the browser's Host/Origin so the back end's Origin allow-list and SameSite cookie logic
    // see exactly what they will see in production (same origin as the console).
    changeOrigin: false,
    ws: false,
  },
};

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  // Compile-time switch for the in-browser mock API. It can only ever be true for the dev server:
  // every `vite build` (whatever NODE_ENV or --mode says) gets `false`, so the dynamic import of
  // src/mocks is dead code and Rolldown never emits it. tests/dist proves this on the real output.
  const mocksEnabled = command === 'serve' && env.VITE_USE_MOCKS === '1';

  return {
    plugins: [react(), cspMetaTag()],
    define: {
      __PAYCHECK_MOCKS__: JSON.stringify(mocksEnabled),
    },
    server: {
      // Loopback only. "localhost" (not 127.0.0.1) because the browser's Origin header must match the
      // API's allow-list (Settings.allowed_origins defaults to http://localhost:5173 for development):
      // the proxy keeps the browser's Origin, so unsafe requests from http://127.0.0.1:5173 would be
      // refused with 403 CSRF_FAILED.
      host: 'localhost',
      port: 5173,
      strictPort: true,
      proxy: API_PROXY,
      headers: SECURITY_HEADERS,
    },
    preview: {
      // http://localhost:4173 is in the API's default allowed_origins too (see above).
      host: 'localhost',
      port: 4173,
      strictPort: true,
      proxy: API_PROXY,
      // The preview server serves the production bundle, so it can enforce the real policy.
      headers: { ...SECURITY_HEADERS, 'Content-Security-Policy': `${PRODUCTION_CSP}; frame-ancestors 'none'` },
    },
    build: {
      outDir: 'dist',
      emptyOutDir: true,
      sourcemap: false,
      // Never inline assets as data: URLs; everything is served from 'self'.
      assetsInlineLimit: 0,
      target: 'es2022',
      reportCompressedSize: true,
      rolldownOptions: {
        output: {
          // Framework code changes rarely: separate chunks stay cached across console releases.
          codeSplitting: {
            groups: [
              { name: 'router', test: /[\\/]node_modules[\\/]react-router[\\/]/, priority: 30 },
              { name: 'react', test: /[\\/]node_modules[\\/](react|react-dom|scheduler)[\\/]/, priority: 20 },
              { name: 'vendor', test: /[\\/]node_modules[\\/]/, priority: 10 },
            ],
          },
        },
      },
    },
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      include: ['src/**/*.test.{ts,tsx}', 'tests/contract/**/*.test.ts', 'tests/design/**/*.test.ts'],
      restoreMocks: true,
      testTimeout: 30_000,
      hookTimeout: 30_000,
      maxWorkers: 2,
      // Coverage (Vitest v8 provider) is opt-in: `npm run test:coverage`, which CI runs. Plain `npm test` stays fast.
      coverage: {
        provider: 'v8',
        // Measure the shipped console only: dev-only mocks, test helpers, type files and tests are not product code.
        include: ['src/**/*.{ts,tsx}'],
        exclude: ['src/**/*.test.{ts,tsx}', 'src/**/*.d.ts', 'src/test/**', 'src/mocks/**'],
        reporter: ['text-summary', 'json-summary', 'lcov', 'html'],
        reportsDirectory: './coverage',
        // Floors about 5 points under the first measured numbers (statements 80.75, branches 73.77, functions
        // 82.84, lines 83.22; 2 Dec 2026): they catch a collapse without blocking ordinary work. Raise them as
        // coverage grows; never lower one without a reason in the pull request.
        thresholds: { statements: 75, branches: 68, functions: 78, lines: 78 },
      },
    },
  };
});
