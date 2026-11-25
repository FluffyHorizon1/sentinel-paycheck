import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { findDialog, freshCode, IDS, MOCK_PASSWORD, renderApp } from '../../test/render';

const INVOICE = IDS.invoices.stage1Acks; // STAGE1_APPROVED, two required acknowledgements

async function openApproval(as = 'approver.ben') {
  const app = renderApp(`/invoices/${INVOICE}`, { as });
  await screen.findByRole('heading', { level: 1, name: 'Invoice BWC-0309' });
  await app.user.click(screen.getByRole('button', { name: 'Sign stage 2' }));
  const dialog = await findDialog('Sign this invoice');
  return { ...app, dialog: within(dialog) };
}

describe('approval modal', () => {
  it('validates every required input with linked, described errors', async () => {
    const { user, dialog } = await openApproval();
    await user.click(dialog.getByRole('button', { name: 'Sign' }));

    const summary = dialog.getByRole('alert');
    expect(within(summary).getByText('Choose whether to approve or reject')).toBeInTheDocument();
    expect(within(summary).getByText('Enter your password')).toBeInTheDocument();
    expect(within(summary).getByText('Enter the 6-digit code from your authenticator app')).toBeInTheDocument();

    const password = dialog.getByLabelText('Password');
    expect(password).toHaveAttribute('aria-invalid', 'true');
    expect(password).toHaveAttribute('autocomplete', 'current-password');
    expect(password.getAttribute('aria-describedby')).toContain('approval-password-error');
    expect(dialog.getByLabelText('Authenticator code')).toHaveAttribute('autocomplete', 'one-time-code');
  });

  it('requires every acknowledgement before approving at stage 2', async () => {
    const { user, dialog } = await openApproval();
    await user.click(dialog.getByRole('radio', { name: 'Approve' }));
    await user.type(dialog.getByLabelText('Password'), MOCK_PASSWORD);
    await user.type(dialog.getByLabelText('Authenticator code'), freshCode());
    await user.click(dialog.getByRole('button', { name: 'Sign' }));
    expect(within(dialog.getByRole('alert')).getByText('Tick every risk you acknowledge before approving')).toBeInTheDocument();
    // Nothing was sent, so the typed secrets are kept (no redundant re-entry).
    expect(dialog.getByLabelText('Password')).toHaveValue(MOCK_PASSWORD);
  });

  it('clears the password and code after a rejected step-up attempt', async () => {
    const { user, dialog } = await openApproval();
    await user.click(dialog.getByRole('radio', { name: 'Approve' }));
    await user.click(dialog.getByRole('checkbox', { name: /Recent mandate change/ }));
    await user.click(dialog.getByRole('checkbox', { name: /Model risk score high/ }));
    await user.type(dialog.getByLabelText('Password'), 'wrong-password');
    await user.type(dialog.getByLabelText('Authenticator code'), freshCode());
    await user.click(dialog.getByRole('button', { name: 'Sign' }));

    expect(await dialog.findByText('The signature was not created')).toBeInTheDocument();
    expect(dialog.getByLabelText('Password')).toHaveValue('');
    expect(dialog.getByLabelText('Authenticator code')).toHaveValue('');
    expect(dialog.getByLabelText('Password')).toHaveFocus();
    // Wrong step-up credentials are a form error, never a sign-out.
    expect(screen.queryByRole('heading', { name: 'Sign in to PayCheck' })).not.toBeInTheDocument();
  });

  it('signs, shows the Ed25519 key fingerprint and removes the secrets', async () => {
    const { user, dialog, server } = await openApproval();
    expect(dialog.getByText(/Ed25519 signing key/)).toBeInTheDocument();
    await user.click(dialog.getByRole('radio', { name: 'Approve' }));
    await user.click(dialog.getByRole('checkbox', { name: /Recent mandate change/ }));
    await user.click(dialog.getByRole('checkbox', { name: /Model risk score high/ }));
    await user.type(dialog.getByLabelText('Password'), MOCK_PASSWORD);
    await user.type(dialog.getByLabelText('Authenticator code'), freshCode());
    await user.click(dialog.getByRole('button', { name: 'Sign' }));

    const done = within(await findDialog('Approval signed'));
    const ben = server.db.users.find((u) => u.username === 'approver.ben');
    expect(ben).toBeDefined();
    expect(done.getByText('Signing key fingerprint')).toBeInTheDocument();
    expect(done.getByText(ben?.key_fingerprint ?? '')).toBeInTheDocument();
    expect(document.querySelectorAll('input[type="password"]')).toHaveLength(0);
    expect(document.body.textContent).not.toContain(MOCK_PASSWORD);
    expect([...document.querySelectorAll('input')].some((input) => input.value === MOCK_PASSWORD)).toBe(false);

    await user.click(done.getByRole('button', { name: 'Done' }));
    expect(await screen.findByText('Authorised')).toBeInTheDocument();
  });

  it('offers no signing action to the maker (separation of duties is reflected from allowed_actions)', async () => {
    renderApp(`/invoices/${INVOICE}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice BWC-0309' });
    expect(screen.queryByRole('button', { name: /Sign stage/ })).not.toBeInTheDocument();
  });
});
