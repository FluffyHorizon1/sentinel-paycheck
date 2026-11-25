import { act, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { findDialog, IDS, renderApp } from '../../test/render';
import { dialableNumbers } from './CallbackDialog';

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

  it('shows the full on-file numbers only after an audited reveal for a callback, then masks them again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
    try {
      const { user, server } = renderApp(`/invoices/${INVOICE}`, {
        as: 'clerk.amy',
        serverOptions: { revealSeconds: 60 },
        advanceTimers: (ms) => vi.advanceTimersByTime(ms),
      });
      await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
      await user.click(screen.getByRole('button', { name: 'Record callback' }));
      const dialogElement = await findDialog('Record a supplier callback');
      const dialog = within(dialogElement);
      const onFile = server.db.suppliers.find((s) => s.id === IDS.suppliers.acme)?.contacts ?? [];
      for (const contact of onFile) expect(dialogElement.textContent).not.toContain(contact.phone);

      await user.click(dialog.getByRole('button', { name: 'Show the full numbers to dial' }));
      for (const contact of onFile) expect(await dialog.findByText(contact.phone)).toBeInTheDocument();
      expect(dialog.getByText(/Full numbers are shown for 1:00 more/)).toBeInTheDocument();
      expect(server.db.audit.at(-1)).toMatchObject({ action: 'bank_details.revealed', details: { purpose: 'callback' } });
      // Still never the number printed on the invoice.
      expect(dialogElement.textContent).not.toContain('7700900666');

      await act(async () => {
        vi.advanceTimersByTime(61_000);
        await Promise.resolve();
      });
      for (const contact of onFile) expect(dialogElement.textContent).not.toContain(contact.phone);
      expect(dialog.getByRole('button', { name: 'Show the full numbers to dial' })).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('never presents a revealed number that is not already on file', () => {
    const onFile = [{ id: 'a', label: 'Accounts', phone_masked: '+44*******101', verified_at: '2026-01-01T00:00:00Z' }];
    const numbers = dialableNumbers(onFile, [
      { id: 'a', label: 'Accounts', phone: '+441174960101' },
      { id: 'b', label: 'Injected', phone: '+447700900666' },
      { id: 'a', label: 'Malformed', phone: 'call me on 07700 900666' },
    ]);
    expect([...numbers.entries()]).toEqual([['a', '+441174960101']]);
  });
});
