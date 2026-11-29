/**
 * User administration, round 2: the authenticator reset returns a one-time recovery code that is shown once
 * for out-of-band hand-over and kept nowhere else, and `locked_until` is presented as a sign-in block of the
 * account (it also covers failed sign-ins by anyone), not as something the person did.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { setCsrfToken, setTransport } from '../../api/client';
import { api, withoutRecoveryCode } from '../../api/endpoints';
import type { AdminRecoveryView } from '../../api/types';
import { createMockServer } from '../../mocks/server';
import { hasRecoveryCodeForm } from '../../lib/passwordStrength';
import { findDialog, IDS, MOCK_PASSWORD, renderApp } from '../../test/render';
import { generatePassword } from './AdminUsersPage';

const CODE = /^[0-9A-HJKMNP-TV-Z]{5}(?:-[0-9A-HJKMNP-TV-Z]{5}){3}$/;

async function openReset(name = 'Dan Okafor') {
  const app = renderApp('/admin/users', { as: 'admin.eve' });
  await screen.findByRole('heading', { level: 1, name: 'User administration' });
  await app.user.click(await screen.findByRole('button', { name: `Reset authenticator for ${name}` }));
  const confirm = within(await findDialog(`Reset the authenticator of ${name}?`));
  return { ...app, confirm };
}

describe('authenticator reset: the one-time recovery code', () => {
  it('says beforehand that the password is replaced by a code shown once', async () => {
    const { confirm } = await openReset();
    expect(confirm.getByText(/password is replaced by a one-time recovery code, which you will see once/)).toBeInTheDocument();
    expect(confirm.getByText(/their old password stops working/)).toBeInTheDocument();
  });

  it('is shown once in a hand-over dialog, copied only on request, and kept nowhere else', async () => {
    const { user, confirm, server } = await openReset();
    await user.click(confirm.getByRole('button', { name: 'Reset and show the recovery code' }));

    const dialog = await findDialog('One-time recovery code for Dan Okafor');
    const shown = within(dialog).getByText(CODE);
    const code = shown.textContent;
    expect(within(dialog).getByRole('group', { name: 'Recovery code' })).toContainElement(shown);
    expect(shown).toHaveAttribute('translate', 'no');
    expect(dialog).toHaveAccessibleDescription(/^Shown only this once\. Hand it over in person, or read it out on a call/);
    expect(within(dialog).getByText(/^Expires /)).toHaveTextContent(/\(in about 24 hours\)$/);
    expect(within(dialog).getByText(/and works for one sign-in only/)).toBeInTheDocument();
    expect(within(dialog).getByText('Their old password no longer works, and their authenticator has been removed.')).toBeInTheDocument();
    expect(within(dialog).getByText(/They sign in with their username/)).toHaveTextContent('clerk.dan');
    expect(within(dialog).getByText(/once you close this dialog it cannot be shown again/)).toBeInTheDocument();

    // It cannot be thrown away by accident: no close button, and Escape (the dialog's cancel event) is ignored.
    expect(within(dialog).queryByRole('button', { name: 'Close dialog' })).not.toBeInTheDocument();
    fireEvent(dialog, new Event('cancel', { cancelable: true }));
    expect(screen.getByRole('dialog', { name: 'One-time recovery code for Dan Okafor' })).toBeInTheDocument();

    // Copy on request; the announcement says that it was copied, never what.
    await user.click(within(dialog).getByRole('button', { name: 'Copy code' }));
    expect(await navigator.clipboard.readText()).toBe(code);
    await waitFor(() => {
      expect(screen.getByTestId('announcer-polite')).toHaveTextContent('Recovery code copied to the clipboard.');
    });
    expect(within(dialog).getByRole('button', { name: 'Copied' })).toBeInTheDocument();
    expect(within(dialog).getByText(/The clipboard keeps the code until you copy something else/)).toBeInTheDocument();

    // The list already reflects the reset (no authenticator); only the dialog holds the code.
    const row = screen.getByRole('row', { name: /Dan Okafor/ });
    expect(within(row).getByText('Not set up')).toBeInTheDocument();
    expect(row).not.toHaveTextContent(code);

    await user.click(within(dialog).getByRole('button', { name: 'Done - hide the code' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(screen.getByRole('status')).toHaveTextContent('Authenticator reset for Dan Okafor. The recovery code is no longer shown anywhere.');
    expect(document.body.textContent).not.toContain(code);
    for (const region of document.querySelectorAll('[aria-live]')) expect(region.textContent).not.toContain(code);
    expect(`${window.location.href} ${JSON.stringify(window.history.state)}`).not.toContain(code);
    expect(screen.getByRole('button', { name: 'Reset authenticator for Dan Okafor' })).toHaveFocus();

    // On the server the old password is gone and the authenticator removed.
    const dan = server.db.users.find((u) => u.username === 'clerk.dan');
    expect(dan?.password).not.toBe(MOCK_PASSWORD);
    expect(dan?.mfa_enrolled).toBe(false);
    expect(dan?.must_change_password).toBe(true);
  });

  it('the user view stored for the list is an allow-list without the code', async () => {
    const server = createMockServer();
    server.signIn('admin.eve');
    setTransport(server.transport);
    setCsrfToken((await api.session()).csrf_token);
    const response: AdminRecoveryView = await api.resetMfa(IDS.users.dan);
    expect(response.recovery_code).toMatch(CODE);
    expect(Date.parse(response.recovery_code_expires_at)).toBeGreaterThan(Date.now() + 23 * 3600_000);
    // Even a field the server might add later is not copied into the list.
    const later = { ...response, future_secret: 'x' };
    const stored = withoutRecoveryCode(later);
    expect(Object.keys(stored).sort()).toEqual(['created_at', 'display_name', 'id', 'is_active', 'locked_until', 'mfa_enrolled', 'roles', 'username']);
    expect(JSON.stringify(stored)).not.toContain(response.recovery_code);
  });

  it('a refused reset shows the error and no code', async () => {
    const { user, confirm, server } = await openReset();
    const dan = server.db.users.find((u) => u.username === 'clerk.dan');
    if (dan) dan.id = '9f9f9f9f-0000-4000-8000-000000000000'; // gone in the meantime -> 404
    await user.click(confirm.getByRole('button', { name: 'Reset and show the recovery code' }));
    expect(await confirm.findByText('Nothing was changed')).toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: /One-time recovery code/ })).not.toBeInTheDocument();
  });
});

describe('sign-in blocks (locked_until)', () => {
  it('are labelled as a block on signing in to the account, and lifted with the reason explained', async () => {
    const { user } = renderApp('/admin/users', { as: 'admin.eve' });
    const row = await screen.findByRole('row', { name: /Lee Locked/ });
    expect(within(row).getByText(/^Sign-in blocked until /)).toBeInTheDocument();
    expect(within(row).getByText('After repeated failed attempts, perhaps by someone else')).toBeInTheDocument();
    expect(row).not.toHaveTextContent(/Locked until/);

    await user.click(within(row).getByRole('button', { name: 'Unlock sign-in for Lee Locked' }));
    const dialog = within(await findDialog('Unlock Lee Locked?'));
    expect(dialog.getByText(/^Lifts the block on signing in to this account now, instead of at /)).toBeInTheDocument();
    expect(dialog.getByText(/may have come from someone else trying their password/)).toBeInTheDocument();
    await user.click(dialog.getByRole('button', { name: 'Lift the sign-in block' }));

    expect(await screen.findByRole('status')).toHaveTextContent('Sign-in block lifted for Lee Locked.');
    expect(within(screen.getByRole('row', { name: /Lee Locked/ })).queryByText(/Sign-in blocked/)).not.toBeInTheDocument();
  });
});

describe('creating a user: the initial password may not have the form of a recovery code (round 3)', () => {
  it('generates passwords that never have that form', () => {
    for (let i = 0; i < 200; i += 1) {
      const password = generatePassword();
      expect(password).toHaveLength(24);
      expect(hasRecoveryCodeForm(password)).toBe(false);
    }
    // At the former length of 20 about half would have had the form: the guard discards those.
    for (let i = 0; i < 300; i += 1) expect(hasRecoveryCodeForm(generatePassword(20))).toBe(false);
  });

  it('refuses a code-shaped password before sending, shows a server policy refusal on the field, and accepts a generated one', async () => {
    const { user, server } = renderApp('/admin/users', { as: 'admin.eve' });
    await screen.findByRole('heading', { level: 1, name: 'User administration' });
    await user.type(screen.getByLabelText('Username'), 'tess.tester');
    await user.type(screen.getByLabelText('Display name'), 'Tess Tester');
    await user.click(screen.getByRole('checkbox', { name: 'Finance clerk' }));
    const password = screen.getByLabelText('Initial password');

    await user.type(password, 'ABCDE-FGHJK-MNPQR-STVWX');
    await user.click(screen.getByRole('button', { name: 'Create user' }));
    expect(await screen.findByRole('link', { name: /^Do not use four groups of five letters and digits: that is the form of a recovery code.*Or generate a password\.$/ })).toHaveAttribute(
      'href',
      '#new-user-password',
    );
    expect(server.db.users.some((u) => u.username === 'tess.tester')).toBe(false);

    // Only the server knows its breached-password list: its sentence is shown on the field, not as a general error.
    await user.clear(password);
    await user.type(password, 'correct horse battery staple');
    await user.click(screen.getByRole('button', { name: 'Create user' }));
    expect(await screen.findByRole('link', { name: 'The password is too common or appears in lists of breached passwords.' })).toHaveAttribute('href', '#new-user-password');
    expect(password).toHaveAttribute('aria-invalid', 'true');
    expect(screen.queryByText('The user was not created')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Generate a strong password' }));
    await user.click(screen.getByRole('button', { name: 'Create user' }));
    expect(await screen.findByRole('status')).toHaveTextContent('User tess.tester created.');
    const created = server.db.users.find((u) => u.username === 'tess.tester');
    expect(created?.password).toHaveLength(24);
    expect(hasRecoveryCodeForm(created?.password ?? '')).toBe(false);
  });
});
