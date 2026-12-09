import { defineConfig } from 'vitest/config';

const ci = process.env.CI === 'true' || process.env.CI === '1';

/** Browser smoke tests (real Chrome via playwright-core). Run with `npm run test:e2e`. */
export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/e2e/**/*.test.ts'],
    testTimeout: 120_000,
    hookTimeout: 120_000,
    maxWorkers: 1,
    fileParallelism: false,
    // CI uploads this JUnit file with the Playwright traces. Local runs keep the default reporter.
    ...(ci
      ? {
          reporters: ['default', 'junit'],
          outputFile: { junit: 'test-results/e2e-junit.xml' },
        }
      : {}),
  },
});
