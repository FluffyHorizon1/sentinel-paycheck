import { act, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { setCsrfToken, setTransport } from '../../api/client';
import { api } from '../../api/endpoints';
import type { CallbackChecklist } from '../../api/types';
import { createMockServer } from '../../mocks/server';
import { findDialog, IDS, MOCK_PASSWORD, renderApp } from '../../test/render';
import { dialableNumbers } from './CallbackDialog';
import { callbackProgress } from './callbackRules';

const INVOICE = IDS.invoices.lookalike; // prints the fraudster's phone +447700900666; uploaded by Amy, needs 2 call-backs
const CALLER = 'clerk.dan'; // Amy uploaded it, so a colleague makes the calls

describe('callback modal', () => {
  it('lists only the numbers on file and never the number printed on the invoice', async () => {
    const { user, server } = renderApp(`/invoices/${INVOICE}`, { as: CALLER });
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

  it('requires the full checklist for a confirmed outcome, then records it as the first of two', async () => {
    const { user } = renderApp(`/invoices/${INVOICE}`, { as: CALLER });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const dialog = within(await findDialog('Record a supplier callback'));
    expect(dialog.getByText(/This is independent call-back 1 of 2/)).toBeInTheDocument();

    await user.click(dialog.getByRole('radio', { name: /Accounts office/ }));
    await user.click(dialog.getByRole('radio', { name: 'Confirmed' }));
    await user.type(dialog.getByLabelText('Person you spoke to'), 'Jo Bloggs, accounts');
    await user.click(dialog.getByRole('button', { name: 'Record callback' }));
    expect(within(dialog.getByRole('alert')).getByText(/needs every checklist item/)).toBeInTheDocument();

    for (const box of dialog.getAllByRole('checkbox')) await user.click(box);
    await user.click(dialog.getByRole('button', { name: 'Record callback' }));

    // One confirmation is not enough for a payee change: the invoice stays in the call-back flow.
    expect(
      await screen.findByText(
        'Callback recorded: Confirmed. 1 of 2 independent call-backs confirmed – a different colleague must make the second call.',
        { selector: '.alert__title' },
      ),
    ).toBeInTheDocument();
    expect(screen.getByText('Held for callback')).toBeInTheDocument();
    const progress = screen.getByRole('region', { name: 'Independent call-backs' });
    expect(within(progress).getByText(/Call-back 1: confirmed by Dan Okafor/)).toBeInTheDocument();
    expect(within(progress).getByText('Call-back 2: not yet made')).toBeInTheDocument();
    // Dan cannot make the second call himself.
    const again = screen.getByRole('button', { name: 'Record callback' });
    expect(again).toHaveAttribute('aria-disabled', 'true');
    expect(again).toHaveAccessibleDescription(/already confirmed a call-back for this invoice/);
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
        as: CALLER,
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

const HALF = IDS.invoices.oneOfTwo; // HCC-554: payee change uploaded by Dan; Amy confirmed the first call
const ALL_CHECKED: CallbackChecklist = {
  used_number_on_file: true,
  ignored_invoice_contact_details: true,
  confirmed_sort_code: true,
  confirmed_account_number: true,
  confirmed_account_name: true,
  confirmed_amount: true,
};

describe('independent call-backs: two people, neither the uploader', () => {
  it.each([
    ['clerk.amy', /already confirmed a call-back for this invoice/],
    ['clerk.dan', /You uploaded this invoice/],
  ])('shows 1 of 2 and greys out the call-back for %s, saying why', async (who, reason) => {
    const { user } = renderApp(`/invoices/${HALF}`, { as: who });
    await screen.findByRole('heading', { level: 1, name: 'Invoice HCC-554' });
    const progress = screen.getByRole('region', { name: 'Independent call-backs' });
    expect(within(progress).getByText('1 of 2 independent call-backs confirmed – a different colleague must make the second call.')).toBeInTheDocument();
    expect(within(progress).getByText(/Call-back 1: confirmed by Amy Clerk/)).toBeInTheDocument();

    const button = screen.getByRole('button', { name: 'Record callback' });
    expect(button).toHaveAttribute('aria-disabled', 'true');
    expect(button).toHaveAccessibleDescription(reason);
    await user.click(button);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('a different colleague makes the second call; the invoice is verified and a confirmer may still sign stage 1', async () => {
    const { user } = renderApp(`/invoices/${HALF}`, { as: 'approver.ben' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice HCC-554' });
    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const dialog = within(await findDialog('Record a supplier callback'));
    expect(dialog.getByText(/This is independent call-back 2 of 2/)).toBeInTheDocument();
    await user.click(dialog.getByRole('radio', { name: /Office manager/ }));
    await user.click(dialog.getByRole('radio', { name: 'Confirmed' }));
    await user.type(dialog.getByLabelText('Person you spoke to'), 'Office manager');
    for (const box of dialog.getAllByRole('checkbox')) await user.click(box);
    await user.click(dialog.getByRole('button', { name: 'Record callback' }));

    expect(await screen.findByText('Callback recorded: Confirmed.', { selector: '.alert__title' })).toBeInTheDocument();
    expect(screen.getByText('Verified by callback')).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'Independent call-backs' })).getByText('2 of 2 independent call-backs confirmed.')).toBeInTheDocument();
    // Being a confirmer does not stop the stage-1 signature (only the stage-2 checker must be someone else).
    expect(screen.getByRole('button', { name: 'Sign stage 1' })).not.toHaveAttribute('aria-disabled');
  });

  it('greys out the stage-2 signature for a call-back confirmer, saying why', async () => {
    // BWC-0309 awaits stage 2; Dan and Cara confirmed its two call-backs, Amy uploaded it and signed stage 1.
    const { user } = renderApp(`/invoices/${IDS.invoices.stage1Acks}`, { as: 'approver.cara' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice BWC-0309' });
    const sign = screen.getByRole('button', { name: 'Sign stage 2' });
    expect(sign).toHaveAttribute('aria-disabled', 'true');
    expect(sign).toHaveAccessibleDescription('You confirmed a call-back for this invoice; a different approver must give the stage-2 approval.');
    await user.click(sign);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('the server refuses what the console greys out', async () => {
    const server = createMockServer();
    setTransport(server.transport);
    for (const who of ['clerk.amy', 'clerk.dan']) {
      server.signIn(who);
      setCsrfToken(server.csrfToken);
      const invoice = await api.getInvoice(HALF);
      const contact = invoice.callback_contacts[0];
      await expect(
        api.recordCallback(HALF, { contact_id: contact?.id ?? '', outcome: 'CONFIRMED', spoke_to: 'Office manager', checklist: ALL_CHECKED, state_version: invoice.state_version }),
      ).rejects.toMatchObject({ code: 'SEPARATION_OF_DUTIES' });
    }
    // A confirmer may not be the stage-2 checker (refused before step-up, so no code is consumed).
    const waiting = server.db.invoices.find((inv) => inv.id === IDS.invoices.stage1Acks);
    server.signIn('approver.cara');
    setCsrfToken(server.csrfToken);
    await expect(
      api.approve(IDS.invoices.stage1Acks, {
        stage: 2, decision: 'APPROVE', password: MOCK_PASSWORD, totp_code: '123456', acknowledged_reasons: waiting?.required_acknowledgements ?? [], state_version: waiting?.state_version ?? 0,
      }),
    ).rejects.toMatchObject({ code: 'SEPARATION_OF_DUTIES', message: expect.stringMatching(/confirmed a call-back/) as unknown });
  });

  it('words the progress for every count', () => {
    expect(callbackProgress({ callbacks_required: 0, callbacks_confirmed: 0 })).toBeNull();
    expect(callbackProgress({ callbacks_required: 1, callbacks_confirmed: 0 })?.text).toBe('A call-back to a number on file is needed before anyone can sign.');
    expect(callbackProgress({ callbacks_required: 2, callbacks_confirmed: 0 })?.text).toMatch(/^0 of 2 independent call-backs confirmed – each must be made by a different colleague/);
    expect(callbackProgress({ callbacks_required: 2, callbacks_confirmed: 5 })).toMatchObject({ confirmed: 2, complete: true });
  });
});

