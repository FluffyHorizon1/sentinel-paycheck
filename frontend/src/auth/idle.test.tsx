import { act, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderApp } from '../test/render';

const MINUTE = 60_000;

/** Wait until the queue has loaded, so every effect (including the idle timer) has been scheduled. */
async function settled() {
  await screen.findByRole('table', { name: /Invoices/ });
}

async function advance(ms: number) {
  await act(async () => {
    vi.advanceTimersByTime(ms);
    await Promise.resolve();
  });
}

describe('idle timeout (mirrors the 15-minute server limit, WCAG 2.2.1)', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('warns two minutes before, lets the user stay signed in, and extends the server session', async () => {
    const { user } = renderApp('/queue', { as: 'clerk.amy', advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
    await settled();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();

    await advance(13 * MINUTE + 1000);
    const dialog = await screen.findByRole('alertdialog', { name: 'Are you still there?' });
    expect(within(dialog).getByText(/Signing out in 1 minute 59 seconds/)).toBeInTheDocument();
    expect(within(dialog).getByText('1:59')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByTestId('announcer-assertive')).toHaveTextContent(/signed out in 1 minute 59 seconds/);
    });

    await user.click(within(dialog).getByRole('button', { name: 'Stay signed in' }));
    await waitFor(() => {
      expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    });

    // The extension is real: 13 more minutes later we are still signed in (warning again, not out).
    await advance(13 * MINUTE + 1000);
    expect(await screen.findByRole('alertdialog', { name: 'Are you still there?' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: 'Approval queue' })).toBeInTheDocument();
  });

  it('signs out at 15 minutes and explains why on the sign-in page', async () => {
    renderApp('/queue', { as: 'clerk.amy', advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
    await settled();
    await advance(13 * MINUTE + 1000);
    await screen.findByRole('alertdialog', { name: 'Are you still there?' });
    await advance(2 * MINUTE + 1000);
    expect(await screen.findByRole('heading', { level: 1, name: 'Sign in to PayCheck' })).toBeInTheDocument();
    expect(screen.getByText(/signed out after 15 minutes without activity/)).toBeInTheDocument();
  });

  it('a 401 from any API call returns to sign-in', async () => {
    const { server, user } = renderApp('/queue', { as: 'clerk.amy', advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
    await screen.findByRole('heading', { level: 1, name: 'Approval queue' });
    server.reset(); // the server forgets the session (e.g. revoked by an administrator)
    await user.click(screen.getByRole('link', { name: 'Suppliers' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Sign in to PayCheck' })).toBeInTheDocument();
    expect(screen.getByText('Your session has ended. Please sign in again.')).toBeInTheDocument();
  });
});
