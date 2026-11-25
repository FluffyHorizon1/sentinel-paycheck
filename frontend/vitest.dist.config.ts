import { defineConfig } from 'vitest/config';

/**
 * Post-build verification of `dist/` (run automatically by `npm run build` via `postbuild`).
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
