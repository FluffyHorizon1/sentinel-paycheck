/** Test helpers: render the real app (all providers and routes) against an in-memory mock API. */
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { setTransport } from '../api/client';
import { AppProviders, AppRoutes } from '../app/App';
import { createMockServer } from '../mocks/server';
import type { MockServer, MockServerOptions } from '../mocks/server';

export { IDS, MOCK_PASSWORD } from '../mocks/data';

export interface RenderAppOptions {
  /** Start with a fully verified session for this mock username. */
  as?: string;
  server?: MockServer;
  serverOptions?: MockServerOptions;
  /** For fake timers: user-event must advance them while it waits between keystrokes. */
  advanceTimers?: (ms: number) => unknown;
}

export function renderApp(path = '/', options: RenderAppOptions = {}) {
  const server = options.server ?? createMockServer(options.serverOptions);
  if (options.as) server.signIn(options.as);
  setTransport(server.transport);
  const user = userEvent.setup(options.advanceTimers ? { advanceTimers: options.advanceTimers } : {});
  const view = render(
    <AppProviders>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </AppProviders>,
  );
  return { ...view, user, server };
}

/** The open modal dialog (native <dialog open>). */
export function getDialog(name?: string | RegExp): HTMLElement {
  return name ? screen.getByRole('dialog', { name }) : screen.getByRole('dialog');
}

export async function findDialog(name?: string | RegExp): Promise<HTMLElement> {
  return name ? screen.findByRole('dialog', { name }) : screen.findByRole('dialog');
}

export function inDialog(name?: string | RegExp) {
  return within(getDialog(name));
}

/** A unique, never-reused 6-digit code (the mock enforces one use per TOTP code). */
let codeCounter = 100_000;
export function freshCode(): string {
  codeCounter += 7;
  return String(codeCounter);
}
