import { act, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createMockServer } from '../mocks/server';
import { freshCode, renderApp } from '../test/render';

const MINUTE = 60_000;
const advanceTimers = (ms: number) => vi.advanceTimersByTime(ms);

async function advance(ms: number) {
  await act(async () => {
    vi.advanceTimersByTime(ms);
    await Promise.resolve();
  });
}

const WARNING = 'Less than 2 minutes left to finish signing in';

describe('time limit on the sign-in steps before MFA completes (WCAG 2.2.1)', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('states the deadline, warns two minutes before, then offers a clear way to start again', async () => {
    const server = createMockServer();
    server.signIn('new.starter', 'password_change_required');
    const { user } = renderApp('/change-password', { server, advanceTimers });
    await screen.findByRole('heading', { level: 1, name: 'Choose a new password' });
    // A static clock time, not a ticking countdown, for most of the window.
    expect(screen.getByText(/finish signing in by/)).toBeInTheDocument();
    expect(screen.queryByText(WARNING)).not.toBeInTheDocument();

    await advance(13 * MINUTE + 2000);
    expect(await screen.findByText(WARNING)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByTestId('announcer-assertive')).toHaveTextContent(/1 minute 5\d seconds left to finish signing in/);
    });
    expect(screen.getByLabelText('New password')).toBeEnabled(); // the step stays usable during the warning

    await advance(2 * MINUTE);
    const heading = await screen.findByRole('heading', { level: 2, name: 'Signing in timed out' });
    await waitFor(() => {
      expect(heading).toHaveFocus();
    });
    expect(screen.queryByLabelText('New password')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Start again' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Sign in to PayCheck' })).toBeInTheDocument();
    expect(screen.getByText(/Signing in took longer than the time allowed/)).toBeInTheDocument();
  });

  it.each([
    ['ahead of', 10 * MINUTE],
    ['behind', -10 * MINUTE],
  ])('uses the server clock (Date header) when the device clock is 10 minutes %s it', async (_label, skew) => {
    const server = createMockServer({ serverClockSkewMs: skew });
    server.signIn('new.starter', 'password_change_required');
    renderApp('/change-password', { server, advanceTimers });
    await screen.findByRole('heading', { level: 1, name: 'Choose a new password' });

    // Taken at face value the server's timestamps would put the deadline 10 minutes too late or too early.
    await advance(6 * MINUTE);
    expect(screen.queryByText(WARNING)).not.toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Signing in timed out' })).not.toBeInTheDocument();
    await advance(7 * MINUTE + 2000);
    expect(await screen.findByText(WARNING)).toBeInTheDocument();
  });

  it('covers the code step too, and is gone once signed in', async () => {
    const server = createMockServer();
    server.signIn('clerk.amy', 'password_verified');
    const { user } = renderApp('/mfa', { server, advanceTimers });
    await screen.findByRole('heading', { level: 1, name: 'Two-step verification' });
    expect(screen.getByText(/finish signing in by/)).toBeInTheDocument();

    await user.type(screen.getByLabelText('6-digit code'), freshCode());
    await user.click(screen.getByRole('button', { name: 'Verify and sign in' }));
    await screen.findByRole('heading', { level: 1, name: 'Approval queue' });
    expect(screen.queryByText(/finish signing in by/)).not.toBeInTheDocument();
  });

  it('the server enforces the same limit: a late request finds the session gone', async () => {
    const server = createMockServer();
    server.signIn('new.starter', 'password_change_required');
    renderApp('/change-password', { server, advanceTimers });
    await screen.findByRole('heading', { level: 1, name: 'Choose a new password' });
    await advance(15 * MINUTE + 1000);
    await screen.findByRole('heading', { level: 2, name: 'Signing in timed out' });
    const response = await server.transport.fetch('/api/auth/session', { method: 'GET' });
    expect(((await response.json()) as { stage: string }).stage).toBe('anonymous');
  });
});
