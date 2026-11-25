import { defineConfig } from 'vitest/config';

/**
 * Post-build verification of `dist/`, run by `npm run build` straight after `vite build` (an explicit
 * `&&`, not a `postbuild` hook: .npmrc sets ignore-scripts, which also suppresses pre/post scripts).
 * Kept separate from the unit-test config: it needs a finished production build and runs in Node.
 */
export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/dist/**/*.test.ts'],
    testTimeout: 180_000,
    maxWorkers: 1,
  },
});
