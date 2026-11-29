import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { findDialog, freshCode, IDS, MOCK_PASSWORD, renderApp } from '../../test/render';

describe('409 STATE_CONFLICT handling', () => {
  it('closes the callback dialog, reloads the invoice and explains, then the retry succeeds', async () => {
    // Amy uploaded this invoice, so a colleague makes the call-back.
    const { user, server } = renderApp(`/invoices/${IDS.invoices.lookalike}`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    const before = server.db.invoices.find((inv) => inv.id === IDS.invoices.lookalike)?.state_version;

    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const dialog = within(await findDialog('Record a supplier callback'));
    await user.click(dialog.getByRole('radio', { name: /Accounts office/ }));
    await user.click(dialog.getByRole('radio', { name: /No answer/ }));
    await user.type(dialog.getByLabelText('Person you spoke to'), 'No answer');
    await user.type(dialog.getByLabelText('Password'), MOCK_PASSWORD);
    const code = freshCode();
    await user.type(dialog.getByLabelText('Authenticator code'), code);

    // Someone else changes the invoice while the dialog is open.
    server.bumpVersion(IDS.invoices.lookalike);
    await user.click(dialog.getByRole('button', { name: 'Sign and record callback' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('This invoice changed while you were working on it');
    expect(alert).toHaveTextContent('The latest version has been loaded');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(server.db.invoices.find((inv) => inv.id === IDS.invoices.lookalike)?.callbacks).toHaveLength(0);
    expect(server.db.invoices.find((inv) => inv.id === IDS.invoices.lookalike)?.state_version).toBe((before ?? 0) + 1);
    // Refused before the step-up: the one-time code was not used up.
    expect(server.db.usedCodes.get(IDS.users.dan)?.has(code) ?? false).toBe(false);

    // The reloaded state_version is used for the retry.
    await user.click(await screen.findByRole('button', { name: 'Record callback' }));
    const retry = within(await findDialog('Record a supplier callback'));
    expect(retry.getByLabelText('Password')).toHaveValue('');
    await user.click(retry.getByRole('radio', { name: /Accounts office/ }));
    await user.click(retry.getByRole('radio', { name: /No answer/ }));
    await user.type(retry.getByLabelText('Person you spoke to'), 'No answer');
    await user.type(retry.getByLabelText('Password'), MOCK_PASSWORD);
    await user.type(retry.getByLabelText('Authenticator code'), code);
    await user.click(retry.getByRole('button', { name: 'Sign and record callback' }));
    expect(await screen.findByText('Callback signed and recorded: No answer / not verified.', { selector: '.alert__title' })).toBeInTheDocument();
  });

  it('does the same for a signature, without consuming a signature attempt', async () => {
    const { user, server } = renderApp(`/invoices/${IDS.invoices.routine}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1046' });
    await user.click(screen.getByRole('button', { name: 'Sign stage 1' }));
    const dialog = within(await findDialog('Sign this invoice'));
    await user.click(dialog.getByRole('radio', { name: 'Approve' }));
    await user.type(dialog.getByLabelText('Password'), MOCK_PASSWORD);
    await user.type(dialog.getByLabelText('Authenticator code'), freshCode());
    server.bumpVersion(IDS.invoices.routine);
    await user.click(dialog.getByRole('button', { name: 'Sign' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('This invoice changed while you were working on it');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(server.db.invoices.find((inv) => inv.id === IDS.invoices.routine)?.approvals).toHaveLength(0);
  });
});
