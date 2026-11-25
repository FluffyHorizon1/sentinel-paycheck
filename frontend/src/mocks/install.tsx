/**
 * Dev-only entry point for the mock API (`npm run dev:mock`). main.tsx imports this module dynamically
 * behind the compile-time `__PAYCHECK_MOCKS__ && import.meta.env.DEV` guard, so production builds never
 * contain it; tests/dist verifies that on every build.
 */
import type { ReactNode } from 'react';
import { setTransport } from '../api/client';
import { MOCK_PASSWORD } from './data';
import './mock.css';
import { createMockServer } from './server';
import type { MockServer } from './server';

const CHAIN_STATES = ['intact', 'known_anomalies', 'integrity_problem'] as const;

/** Lets a demo show each audit-chain verification outcome on the Security audit page. */
function ChainDemo({ server }: { server: MockServer }) {
  return (
    <label className="mock-banner__control">
      Audit chain demo:{' '}
      <select
        defaultValue="intact"
        onChange={(event) => {
          const next = CHAIN_STATES.find((state) => state === event.target.value);
          if (next) server.setChainState(next);
        }}
      >
        <option value="intact">intact</option>
        <option value="known_anomalies">known anomalies (recorded forgery)</option>
        <option value="integrity_problem">integrity problem</option>
      </select>
    </label>
  );
}

export function installMockApi(): ReactNode {
  if (import.meta.env.PROD) {
    // Belt and braces: refuse to run even if a misconfigured build somehow included this chunk.
    throw new Error('The PayCheck mock API must never run in a production build.');
  }
  const server = createMockServer({ latencyMs: 120 });
  setTransport(server.transport);
  return (
    <aside className="mock-banner" aria-label="Mock environment">
      Mock API – fictional data only. Sign in as <code>clerk.amy</code>, <code>clerk.dan</code>, <code>approver.ben</code>,{' '}
      <code>approver.cara</code>, <code>auditor.sam</code>, <code>admin.eve</code>, <code>new.starter</code> or{' '}
      <code>reset.rita</code> with password{' '}
      <code>{MOCK_PASSWORD}</code> and any 6-digit code (each code works once; <code>000000</code> always fails).{' '}
      <ChainDemo server={server} />
    </aside>
  );
}
