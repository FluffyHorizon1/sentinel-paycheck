/**
 * Security notices (GET /api/auth/notices): shown after a sign-in completed in this tab - the previous
 * sign-in and every change to the account's security since then - dismissible, announced once, never
 * colour-only; and listed in full on the Account page.
 */
import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { SecurityNoticesView } from '../../api/types';
import { freshCode, MOCK_PASSWORD, renderApp } from '../../test/render';
import { newNotices } from './SecurityNotices';

async function signIn(username: string, path = '/queue') {
  const app = renderApp(path);
  await app.user.type(await screen.findByLabelText('Username'), username);
  await app.user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
  await app.user.click(screen.getByRole('button', { name: 'Continue' }));
  await app.user.type(await screen.findByLabelText('6-digit code'), freshCode());
  await app.user.click(screen.getByRole('button', { name: 'Verify and sign in' }));
  return app;
}

describe('security notices after sign-in', () => {
  it('show the previous sign-in, say when nothing changed, and can be dismissed (focus to the page heading)', async () => {
    const { user } = await signIn('clerk.amy');
    expect(await screen.findByRole('heading', { level: 1, name: 'Approval queue' })).toBeInTheDocument();
    const panel = await screen.findByRole('region', { name: 'Security notices' });
    expect(panel).toHaveTextContent(/^Security noticesDismiss security noticesYour previous sign-in was on .+\. Nothing about the security of your account has changed since then\./);
    expect(within(panel).getByRole('link', { name: 'See all security events for your account' })).toHaveAttribute('href', '/account');
    // After the page's own announcement ("N invoices found."), not instead of it.
    await waitFor(
      () => {
        expect(screen.getByTestId('announcer-polite')).toHaveTextContent('Security notices: your previous sign-in is shown at the top of the page.');
      },
      { timeout: 4000 },
    );

    await user.click(within(panel).getByRole('button', { name: 'Dismiss security notices' }));
    expect(screen.queryByRole('region', { name: 'Security notices' })).not.toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: 'Approval queue' })).toHaveFocus();

    // Dismissed for this sign-in: navigating on does not bring it back.
    await user.click(within(screen.getByRole('navigation', { name: 'Primary' })).getByRole('link', { name: 'Upload invoice' }));
    await screen.findByRole('heading', { level: 1, name: 'Upload an invoice' });
    expect(screen.queryByRole('region', { name: 'Security notices' })).not.toBeInTheDocument();
  });

  it('are not shown when an existing session is picked up (a reload), only after a sign-in', async () => {
    renderApp('/queue', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Approval queue' });
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(screen.queryByRole('region', { name: 'Security notices' })).not.toBeInTheDocument();
  });

  it('list each change since the previous sign-in in words, with time and network, and say what to do', async () => {
    // Rita's password was reset by an administrator (authenticator kept): MFA, then the forced change.
    const app = renderApp('/payments');
    const { user } = app;
    await user.type(await screen.findByLabelText('Username'), 'reset.rita');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.type(await screen.findByLabelText('6-digit code'), freshCode());
    await user.click(screen.getByRole('button', { name: 'Verify and sign in' }));
    await screen.findByRole('heading', { level: 1, name: 'Choose a new password' });
    await user.type(screen.getByLabelText('Temporary password or recovery code'), MOCK_PASSWORD);
    await user.type(screen.getByLabelText('New password'), 'harbour lights over copper kettles');
    await user.type(screen.getByLabelText('Confirm new password'), 'harbour lights over copper kettles');
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));
    await screen.findByRole('heading', { level: 1, name: 'Payment batches' });

    const panel = await screen.findByRole('region', { name: 'Security notices' });
    expect(panel).toHaveTextContent(
      'There is no earlier sign-in to your account on record. In the last 30 days, 3 changes were made to the security of your account:',
    );
    // Newest first, as the server orders them (the reset revoked the signing key right after it).
    const items = within(panel).getAllByRole('listitem');
    expect(items.map((item) => item.firstChild?.nextSibling?.firstChild?.textContent)).toEqual([
      'The password of your account was changed.',
      'Your approval signing key was revoked. You get a new one the next time you sign in with your password.',
      'An administrator reset your password.',
    ]);
    const meta = items[2]?.querySelector('.security-notices__meta');
    expect(meta).toHaveTextContent(/· from network 198\.51\.100\.0\/24$/);
    expect(meta?.querySelector('time')?.getAttribute('datetime')).toMatch(/^2\d{3}-\d\d-\d\dT/);
    expect(items[1]?.querySelector('.security-notices__meta')).not.toHaveTextContent(/network/);
    // Every notice carries an icon as well as its sentence; the instruction is in words.
    for (const item of items) expect(item.querySelector('svg')).not.toBeNull();
    expect(within(panel).getByText(/If you do not recognise one of these, tell your PayCheck administrator or the security team straight away\./)).toBeInTheDocument();
    await waitFor(
      () => {
        expect(screen.getByTestId('announcer-polite')).toHaveTextContent(
          'Security notices: 3 changes to the security of your account since your previous sign-in. They are listed at the top of the page.',
        );
      },
      { timeout: 4000 },
    );

    // The Account page lists them all, marking in words which are new.
    await user.click(within(panel).getByRole('link', { name: 'See all security events for your account' }));
    await screen.findByRole('heading', { level: 1, name: 'Your account' });
    const table = await screen.findByRole('table', { name: 'Security events for your account, newest first' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    for (const row of rows) expect(within(row).getByText('New since your previous sign-in')).toBeInTheDocument();
    expect(within(rows[2]!).getByText('198.51.100.0/24')).toBeInTheDocument();
    expect(within(rows[1]!).getByText('Not recorded')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('203.0.113.0/24')).toBeInTheDocument();
  });
});

describe('security events on the Account page', () => {
  it('say when there are none, with the previous sign-in', async () => {
    renderApp('/account', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 2, name: 'Security events' });
    expect(await screen.findByText('No security events in the last 30 days.')).toBeInTheDocument();
    expect(screen.getByText(/^Your previous sign-in was on /)).toBeInTheDocument();
  });
});

describe('newNotices', () => {
  const view = (previous: string | null): SecurityNoticesView => ({
    previous_sign_in_at: previous,
    notices: [
      { action: 'auth.password.changed', occurred_at: '2026-11-25T10:00:00+00:00', client_net: null },
      { action: 'admin.mfa.reset', occurred_at: '2026-11-24T10:00:00+00:00', client_net: '203.0.113.0/24' },
    ],
  });

  it('keeps the notices after the previous sign-in, or all of them without one', () => {
    expect(newNotices(view('2026-11-24T12:00:00Z')).map((n) => n.action)).toEqual(['auth.password.changed']);
    expect(newNotices(view(null))).toHaveLength(2);
    expect(newNotices(view('2026-11-26T00:00:00Z'))).toEqual([]);
  });
});
