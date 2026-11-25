import { defineConfig } from 'vitest/config';

/** Browser smoke tests (real Chrome via playwright-core). Run with `npm run test:e2e`. */
export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/e2e/**/*.test.ts'],
    testTimeout: 120_000,
    hookTimeout: 120_000,
    maxWorkers: 1,
  },
});
