import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { findDialog, IDS, renderApp } from '../../test/render';

const INVOICE = IDS.invoices.lookalike; // prints the fraudster's phone +447700900666

describe('callback modal', () => {
  it('lists only the numbers on file and never the number printed on the invoice', async () => {
    const { user, server } = renderApp(`/invoices/${INVOICE}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const dialogElement = await findDialog('Record a supplier callback');
    const dialog = within(dialogElement);

    expect(dialog.getByText('Only call a number on file')).toBeInTheDocument();
    expect(dialog.getByText(/Never/)).toBeInTheDocument();

    const group = dialog.getByRole('group', { name: 'Number on file that you called' });
    const options = within(group).getAllByRole('radio');
    const onFile = server.db.suppliers.find((s) => s.id === IDS.suppliers.acme)?.contacts ?? [];
    expect(options).toHaveLength(onFile.length);
    for (const contact of onFile) {
      expect(within(group).getByText(contact.phone.slice(0, 3) + '*'.repeat(contact.phone.length - 6) + contact.phone.slice(-3))).toBeInTheDocument();
    }
    // The invoice's own number appears in no form - not in full, not masked.
    expect(dialogElement.textContent).not.toContain('7700900666');
    expect(dialogElement.textContent).not.toContain('666');
    expect(dialog.getByText(/This invoice prints its own phone number/)).toBeInTheDocument();
  });

  it('requires the full checklist for a confirmed outcome, then records it', async () => {
    const { user } = renderApp(`/invoices/${INVOICE}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const dialog = within(await findDialog('Record a supplier callback'));

    await user.click(dialog.getByRole('radio', { name: /Accounts office/ }));
    await user.click(dialog.getByRole('radio', { name: 'Confirmed' }));
    await user.type(dialog.getByLabelText('Person you spoke to'), 'Jo Bloggs, accounts');
    await user.click(dialog.getByRole('button', { name: 'Record callback' }));
    expect(within(dialog.getByRole('alert')).getByText(/needs every checklist item/)).toBeInTheDocument();

    for (const box of dialog.getAllByRole('checkbox')) await user.click(box);
    await user.click(dialog.getByRole('button', { name: 'Record callback' }));

    expect(await screen.findByText('Callback recorded: Confirmed.', { selector: '.alert__title' })).toBeInTheDocument();
    expect(screen.getByText('Verified by callback')).toBeInTheDocument();
  });

  it('warns that a denied outcome rejects the invoice', async () => {
    const { user } = renderApp(`/invoices/${INVOICE}`, { as: 'approver.cara' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const dialog = within(await findDialog('Record a supplier callback'));
    await user.click(dialog.getByRole('radio', { name: 'Denied' }));
    expect(dialog.getByText('This will reject the invoice and raise a security incident')).toBeInTheDocument();
  });
});
