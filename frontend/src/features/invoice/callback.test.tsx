import { act, screen, within } from '@testing-library/react';
import type { BoundFunctions, queries } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { setCsrfToken, setTransport } from '../../api/client';
import { api } from '../../api/endpoints';
import type { CallbackChecklist, CallbackContactView } from '../../api/types';
import { createMockServer } from '../../mocks/server';
import { maskPhone } from '../../mocks/util';
import { findDialog, freshCode, IDS, MOCK_PASSWORD, renderApp } from '../../test/render';
import { dialableNumbers } from './CallbackDialog';
import { callbackProgress, contactBlocker, isDialable, verificationProgress, verifiedByText } from './callbackRules';

const INVOICE = IDS.invoices.lookalike; // prints the fraudster's phone +447700900666; uploaded by Amy, needs 2 call-backs
const CALLER = 'clerk.dan'; // Amy uploaded it, so a colleague makes the calls
const SUBMIT = 'Sign and record callback';

type Within = BoundFunctions<typeof queries>;

async function openCallback(path = `/invoices/${INVOICE}`, as = CALLER, heading = 'Invoice ACM-1047', server = createMockServer()) {
  const app = renderApp(path, { as, server });
  await screen.findByRole('heading', { level: 1, name: heading });
  await app.user.click(screen.getByRole('button', { name: 'Record callback' }));
  const element = await findDialog('Record a supplier callback');
  return { ...app, element, dialog: within(element) };
}

/** Everything a CONFIRMED call-back needs except the step-up secrets. */
async function fillConfirmed(user: ReturnType<typeof renderApp>['user'], dialog: Within, number: RegExp) {
  await user.click(dialog.getByRole('radio', { name: number }));
  await user.click(dialog.getByRole('radio', { name: 'Confirmed' }));
  await user.type(dialog.getByLabelText('Person you spoke to'), 'Jo Bloggs, accounts');
  for (const box of dialog.getAllByRole('checkbox')) await user.click(box);
}

async function stepUp(user: ReturnType<typeof renderApp>['user'], dialog: Within, password = MOCK_PASSWORD, code = freshCode()) {
  await user.type(dialog.getByLabelText('Password'), password);
  await user.type(dialog.getByLabelText('Authenticator code'), code);
}

function contactsOf(server: ReturnType<typeof createMockServer>, supplierId: string) {
  return server.db.suppliers.find((s) => s.id === supplierId)?.contacts ?? [];
}

describe('callback modal', () => {
  it('lists only verified numbers on file and never the number printed on the invoice', async () => {
    const { element, dialog, server } = await openCallback();
    expect(dialog.getByText('Only call a number on file')).toBeInTheDocument();
    expect(dialog.getByText(/Never/)).toBeInTheDocument();

    const group = dialog.getByRole('group', { name: 'Verified number on file that you called' });
    const options = within(group).getAllByRole('radio');
    const onFile = contactsOf(server, IDS.suppliers.acme);
    const verified = onFile.filter((c) => c.status === 'VERIFIED' && c.signature_valid);
    expect(verified).toHaveLength(2);
    expect(options).toHaveLength(verified.length);
    for (const contact of verified) expect(within(group).getByText(maskPhone(contact.phone))).toBeInTheDocument();
    // An imported number is attested by the ledger import, not by a person.
    expect(within(group).getByRole('radio', { name: /Accounts office/ })).toHaveAccessibleDescription(
      /by the ledger import · Source: Imported from the previous supplier ledger/,
    );
    // Pending and retired numbers are on the supplier record but can never be dialled.
    for (const contact of onFile.filter((c) => !verified.includes(c))) {
      expect(element.textContent).not.toContain(maskPhone(contact.phone));
      expect(element.textContent).not.toContain(contact.label);
    }
    // The invoice's own number appears in no form - not in full, not masked.
    expect(element.textContent).not.toContain('7700900666');
    expect(element.textContent).not.toContain('666');
    expect(dialog.getByText(/This invoice prints its own phone number/)).toBeInTheDocument();
  });

  it('requires the full checklist and step-up for a confirmed outcome, then records it signed as the first of two', async () => {
    const { user, dialog, server } = await openCallback();
    expect(dialog.getByText(/This is independent call-back 1 of 2/)).toBeInTheDocument();
    expect(dialog.getByText(/signs it with your personal key, as your statement of exactly what you did and what the supplier confirmed/)).toBeInTheDocument();

    await user.click(dialog.getByRole('radio', { name: /Accounts office/ }));
    await user.click(dialog.getByRole('radio', { name: 'Confirmed' }));
    await user.type(dialog.getByLabelText('Person you spoke to'), 'Jo Bloggs, accounts');
    await user.click(dialog.getByRole('button', { name: SUBMIT }));
    const summary = within(dialog.getByRole('alert'));
    expect(summary.getByText(/needs every checklist item/)).toBeInTheDocument();
    expect(summary.getByText('Enter your password')).toBeInTheDocument();
    expect(summary.getByText('Enter the 6-digit code from your authenticator app')).toBeInTheDocument();

    for (const box of dialog.getAllByRole('checkbox')) await user.click(box);
    await stepUp(user, dialog);
    await user.click(dialog.getByRole('button', { name: SUBMIT }));

    // One confirmation is not enough for a payee change: the invoice stays in the call-back flow.
    expect(
      await screen.findByText(
        'Callback signed and recorded: Confirmed. 1 of 2 independent call-backs confirmed – a different colleague must make the second call.',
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

    // The record is Dan's signed statement, shown with his key's fingerprint; no secret is left behind.
    const dan = server.db.users.find((u) => u.username === CALLER);
    const recorded = server.db.invoices.find((inv) => inv.id === INVOICE)?.callbacks.at(-1);
    expect(recorded).toMatchObject({ outcome: 'CONFIRMED', signature_valid: true, key_fingerprint: dan?.key_fingerprint });
    const history = screen.getByRole('table', { name: /Signed callback records/ });
    const row = within(history).getByRole('cell', { name: 'Dan Okafor' }).closest('tr') as HTMLElement;
    expect(within(row).getByText('Signature valid')).toBeInTheDocument();
    expect(within(row).getByText(dan?.key_fingerprint ?? '')).toBeInTheDocument();
    expect(document.querySelectorAll('input[type="password"]')).toHaveLength(0);
    expect(document.body.textContent).not.toContain(MOCK_PASSWORD);
  });

  it('warns that a denied outcome rejects the invoice', async () => {
    const { user, dialog } = await openCallback(`/invoices/${INVOICE}`, 'approver.cara');
    await user.click(dialog.getByRole('radio', { name: 'Denied' }));
    expect(dialog.getByText('This will reject the invoice and raise a security incident')).toBeInTheDocument();
  });

  it('shows the full verified numbers only after an audited reveal for a callback, then masks them again', async () => {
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
      const onFile = contactsOf(server, IDS.suppliers.acme);
      const verified = onFile.filter((c) => c.status === 'VERIFIED');
      for (const contact of onFile) expect(dialogElement.textContent).not.toContain(contact.phone);

      await user.click(dialog.getByRole('button', { name: 'Show the full numbers to dial' }));
      for (const contact of verified) expect(await dialog.findByText(contact.phone)).toBeInTheDocument();
      expect(dialog.getByText(/Full numbers are shown for 1:00 more/)).toBeInTheDocument();
      expect(server.db.audit.at(-1)).toMatchObject({ action: 'bank_details.revealed', details: { purpose: 'callback' } });
      // Never a pending or retired number, and never the number printed on the invoice.
      for (const contact of onFile.filter((c) => c.status !== 'VERIFIED')) expect(dialogElement.textContent).not.toContain(contact.phone);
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

  it('never presents a revealed number that is not a verified number on file', () => {
    const base: CallbackContactView = {
      id: 'a', label: 'Accounts', phone_masked: '+44*******101', status: 'VERIFIED', source: 'SIGNED_CONTRACT',
      proposed_by: { id: 'u1', display_name: 'Amy' }, proposed_at: '2026-01-01T00:00:00Z',
      verified_by: { id: 'u2', display_name: 'Ben' }, verified_at: '2026-01-02T00:00:00Z', signature_valid: true,
      verifiers: [{ id: 'u3', display_name: 'Cara' }, { id: 'u2', display_name: 'Ben' }], verifications_required: 2,
    };
    const onFile: CallbackContactView[] = [
      base,
      // One of two verifications recorded: still pending, so never dialable.
      { ...base, id: 'p', status: 'PENDING_VERIFICATION', verified_by: null, verified_at: null, signature_valid: false, verifiers: [{ id: 'u3', display_name: 'Cara' }] },
      { ...base, id: 'r', status: 'RETIRED' },
      { ...base, id: 't', signature_valid: false },
    ];
    const numbers = dialableNumbers(onFile, [
      { id: 'a', label: 'Accounts', phone: '+441174960101' },
      { id: 'b', label: 'Injected', phone: '+447700900666' },
      { id: 'a', label: 'Malformed', phone: 'call me on 07700 900666' },
      { id: 'p', label: 'Pending', phone: '+441174960188' },
      { id: 'r', label: 'Retired', phone: '+441174960100' },
      { id: 't', label: 'Tampered', phone: '+441174960199' },
    ]);
    expect([...numbers.entries()]).toEqual([['a', '+441174960101']]);
  });
});

describe('callback step-up', () => {
  it('links each step-up error to its field and uses the right autocomplete tokens', async () => {
    const { user, dialog, server } = await openCallback();
    await user.click(dialog.getByRole('radio', { name: /Accounts office/ }));
    await user.click(dialog.getByRole('radio', { name: /No answer/ }));
    await user.type(dialog.getByLabelText('Person you spoke to'), 'No answer');
    await user.click(dialog.getByRole('button', { name: SUBMIT }));

    const password = dialog.getByLabelText('Password');
    expect(password).toHaveAttribute('aria-invalid', 'true');
    expect(password).toHaveAttribute('autocomplete', 'current-password');
    expect(password.getAttribute('aria-describedby')).toContain('callback-password-error');
    expect(dialog.getByLabelText('Authenticator code')).toHaveAttribute('autocomplete', 'one-time-code');
    expect(dialog.getByLabelText('Authenticator code').getAttribute('aria-describedby')).toContain('callback-totp-error');
    // Nothing was sent: every outcome is signed, so even "no answer" needs the step-up.
    expect(server.db.invoices.find((inv) => inv.id === INVOICE)?.callbacks).toHaveLength(0);
  });

  it('clears the password and code after a refused attempt, keeps the rest and puts focus back on the password', async () => {
    const { user, dialog, server } = await openCallback();
    await fillConfirmed(user, dialog, /Accounts office/);
    await stepUp(user, dialog, 'wrong-password');
    await user.click(dialog.getByRole('button', { name: SUBMIT }));

    const alert = await dialog.findByText('The callback could not be recorded');
    expect(alert.closest('.alert')).toHaveTextContent(/Your password or authenticator code was not accepted, so nothing was signed/);
    expect(dialog.getByLabelText('Password')).toHaveValue('');
    expect(dialog.getByLabelText('Authenticator code')).toHaveValue('');
    expect(dialog.getByLabelText('Password')).toHaveFocus();
    // Everything else is kept (no redundant entry), and a wrong step-up is a form error, never a sign-out.
    expect(dialog.getByLabelText('Person you spoke to')).toHaveValue('Jo Bloggs, accounts');
    for (const box of dialog.getAllByRole('checkbox')) expect(box).toBeChecked();
    expect(screen.queryByRole('heading', { name: 'Sign in to PayCheck' })).not.toBeInTheDocument();
    expect(server.db.invoices.find((inv) => inv.id === INVOICE)?.callbacks).toHaveLength(0);
  });

  it('refuses a reused authenticator code with the same message', async () => {
    const server = createMockServer();
    server.db.usedCodes.set(IDS.users.dan, new Set(['424242']));
    const { user, dialog } = await openCallback(`/invoices/${INVOICE}`, CALLER, 'Invoice ACM-1047', server);
    await fillConfirmed(user, dialog, /Accounts office/);
    await stepUp(user, dialog, MOCK_PASSWORD, '424242');
    await user.click(dialog.getByRole('button', { name: SUBMIT }));
    expect((await dialog.findByText('The callback could not be recorded')).closest('.alert')).toHaveTextContent(/Each code can be used only once/);
    expect(server.db.invoices.find((inv) => inv.id === INVOICE)?.callbacks).toHaveLength(0);
  });

  it('explains a lockout after repeated failures', async () => {
    const server = createMockServer();
    const dan = server.db.users.find((u) => u.username === CALLER);
    if (dan) dan.failed_logins = 4;
    const { user, dialog } = await openCallback(`/invoices/${INVOICE}`, CALLER, 'Invoice ACM-1047', server);
    await fillConfirmed(user, dialog, /Accounts office/);
    await stepUp(user, dialog, 'wrong-password');
    await user.click(dialog.getByRole('button', { name: SUBMIT }));
    expect((await dialog.findByText('The callback could not be recorded')).closest('.alert')).toHaveTextContent(
      /temporarily locked and signed out everywhere, so nothing was signed/,
    );
    expect(dan?.locked_until).not.toBeNull();
    expect(server.db.invoices.find((inv) => inv.id === INVOICE)?.callbacks).toHaveLength(0);
  });

  it('closing the dialog discards what was typed into the step-up fields', async () => {
    const { user, dialog } = await openCallback();
    await stepUp(user, dialog);
    await user.click(dialog.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(document.querySelectorAll('input[type="password"]')).toHaveLength(0);

    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const reopened = within(await findDialog('Record a supplier callback'));
    expect(reopened.getByLabelText('Password')).toHaveValue('');
    expect(reopened.getByLabelText('Authenticator code')).toHaveValue('');
  });
});

describe('separation of duties for confirmations', () => {
  it('warns on a number you verified and refuses to send a confirmation through it (no code is used)', async () => {
    // Cara verified Acme's "Finance director (direct line)", so she may not confirm a call-back made to it.
    const { user, dialog, server } = await openCallback(`/invoices/${INVOICE}`, 'approver.cara');
    const option = dialog.getByRole('radio', { name: /Finance director/ });
    expect(option).toHaveAccessibleDescription(/You verified this number, so you cannot confirm a call-back made to it/);
    expect(dialog.getByRole('radio', { name: /Accounts office/ })).not.toHaveAccessibleDescription(/cannot confirm/);

    await fillConfirmed(user, dialog, /Finance director/);
    const code = freshCode();
    await stepUp(user, dialog, MOCK_PASSWORD, code);
    await user.click(dialog.getByRole('button', { name: SUBMIT }));
    expect(within(dialog.getByRole('alert')).getByText(/You verified this number.*Choose another verified number/)).toBeInTheDocument();
    expect(dialog.getByLabelText('Password')).toHaveValue(MOCK_PASSWORD);
    expect(server.db.usedCodes.get(IDS.users.cara)?.has(code) ?? false).toBe(false);
    expect(server.db.invoices.find((inv) => inv.id === INVOICE)?.callbacks).toHaveLength(0);
  });

  it('bars every verifier of the number, not only the one who completed its verification (round 3)', async () => {
    // Ben gave the first of the two verifications of "Finance director (direct line)"; Cara completed it.
    const server = createMockServer();
    const director = contactsOf(server, IDS.suppliers.acme).find((c) => c.label.startsWith('Finance director'));
    if (director) director.verifier_ids = [IDS.users.ben, IDS.users.cara];
    const { dialog } = await openCallback(`/invoices/${INVOICE}`, 'approver.ben', 'Invoice ACM-1047', server);
    const option = dialog.getByRole('radio', { name: /Finance director/ });
    expect(option).toHaveAccessibleDescription(/by Ben Approver and Cara Singh/);
    expect(option).toHaveAccessibleDescription(/You verified this number, so you cannot confirm a call-back made to it/);

    // The server says the same, before any step-up.
    setTransport(server.transport);
    setCsrfToken(server.csrfToken);
    const invoice = await api.getInvoice(INVOICE);
    const code = freshCode();
    await expect(
      api.recordCallback(INVOICE, {
        contact_id: director?.id ?? '', outcome: 'CONFIRMED', spoke_to: 'Finance director', checklist: ALL_CHECKED, state_version: invoice.state_version,
        password: MOCK_PASSWORD, totp_code: code,
      }),
    ).rejects.toMatchObject({ code: 'SEPARATION_OF_DUTIES', message: expect.stringMatching(/^You verified this call-back number/) as unknown });
    expect(server.db.usedCodes.get(IDS.users.ben)?.has(code) ?? false).toBe(false);
  });

  it("shows the server's refusal clearly when a rule the console cannot see applies (the supplier's creator)", async () => {
    // Ben created Northwind's supplier record; nothing in the invoice says so, so only the server can refuse.
    const { user, dialog, server } = await openCallback(`/invoices/${IDS.invoices.spoof}`, 'approver.ben', 'Invoice NWL-2291');
    await fillConfirmed(user, dialog, /Credit control/);
    await stepUp(user, dialog);
    await user.click(dialog.getByRole('button', { name: SUBMIT }));

    const title = await dialog.findByText('A colleague must make this call-back');
    const alert = title.closest('.alert');
    expect(alert).toHaveAttribute('role', 'alert');
    expect(alert).toHaveTextContent('You created this supplier record; someone else must make the call-back.');
    expect(alert).toHaveTextContent('Nothing was recorded or signed.');
    expect(dialog.getByLabelText('Password')).toHaveValue('');
    expect(server.db.invoices.find((inv) => inv.id === IDS.invoices.spoof)?.callbacks).toHaveLength(2);
    expect(server.db.audit.at(-1)).toMatchObject({ action: 'callback.denied', details: { reason: 'supplier_creator' } });
  });
});

describe('signed call-back records', () => {
  it('shows a call-back whose signature does not verify as not counted, prominently', async () => {
    // NWL-2291: a record says Cara confirmed, but its signed statement no longer verifies.
    renderApp(`/invoices/${IDS.invoices.spoof}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice NWL-2291' });
    const progress = screen.getByRole('region', { name: 'Call-back' });
    expect(within(progress).getByText('A call-back to a verified number on file is needed before anyone can sign.')).toBeInTheDocument();
    expect(within(progress).getByText(/Call-back 1: not yet made/)).toBeInTheDocument();
    expect(within(progress).getByText(/the confirmed call-back recorded for Cara Singh/)).toHaveTextContent(/Not counted:.*its signature does not verify/);

    expect(screen.getByText('A callback signature does not verify').closest('.alert')).toHaveTextContent(
      /Not counted: Confirmed recorded for Cara Singh.*cannot support an approval or a payment.*report it to the security team/,
    );
    const history = screen.getByRole('table', { name: /Signed callback records/ });
    const row = within(history).getByRole('cell', { name: 'Cara Singh' }).closest('tr') as HTMLElement;
    expect(row).toHaveClass('row--invalid');
    expect(within(row).getByText('Signature INVALID')).toBeInTheDocument();
    expect(within(row).getByText('Not counted')).toBeInTheDocument();
    const amyRow = within(history).getByRole('cell', { name: 'Amy Clerk' }).closest('tr') as HTMLElement;
    expect(within(amyRow).getByText('Signature valid')).toBeInTheDocument();
    // The invoice stays held, and Amy may still make the call.
    expect(screen.getByText('Held for callback')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Record callback' })).not.toHaveAttribute('aria-disabled');
  });

  it('words a record that was never signed without showing a key, and does not count it', async () => {
    // The schema's key_fingerprint is "unsigned" when there is no signature (e.g. recorded before signing began).
    const server = createMockServer();
    const first = server.db.invoices.find((inv) => inv.id === IDS.invoices.oneOfTwo)?.callbacks[0];
    if (first) Object.assign(first, { signature_valid: false, key_fingerprint: 'unsigned' });
    renderApp(`/invoices/${IDS.invoices.oneOfTwo}`, { as: 'approver.ben', server });
    await screen.findByRole('heading', { level: 1, name: 'Invoice HCC-554' });
    const history = screen.getByRole('table', { name: /Signed callback records/ });
    const row = within(history).getByRole('cell', { name: 'Amy Clerk' }).closest('tr') as HTMLElement;
    expect(within(row).getByText('Not signed')).toBeInTheDocument();
    expect(within(row).getByText('None')).toBeInTheDocument();
    expect(within(row).queryByText('unsigned')).not.toBeInTheDocument();
    expect(screen.getByText(/Not counted: Confirmed recorded for Amy Clerk.*it was never signed\./)).toBeInTheDocument();
    const progress = screen.getByRole('region', { name: 'Independent call-backs' });
    expect(within(progress).getByText(/^0 of 2 independent call-backs confirmed/)).toBeInTheDocument();
    expect(within(progress).getByText(/recorded for Amy Clerk.*it was never signed/)).toBeInTheDocument();
  });

  it('tells the person whose name is on the unverified record why they cannot call again', async () => {
    renderApp(`/invoices/${IDS.invoices.spoof}`, { as: 'approver.cara' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice NWL-2291' });
    const button = screen.getByRole('button', { name: 'Record callback' });
    expect(button).toHaveAttribute('aria-disabled', 'true');
    expect(button).toHaveAccessibleDescription(/recorded in your name, but its signature does not verify, so it is not counted/);
  });

  it('without a verified number the call-back is unavailable and points to the supplier record', async () => {
    const server = createMockServer();
    for (const contact of contactsOf(server, IDS.suppliers.acme)) {
      if (contact.status === 'VERIFIED') Object.assign(contact, { status: 'PENDING_VERIFICATION', verified_by_id: null, verified_at: null, signature_valid: false });
    }
    const { user } = renderApp(`/invoices/${INVOICE}`, { as: CALLER, server });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    const button = screen.getByRole('button', { name: 'Record callback' });
    expect(button).toHaveAttribute('aria-disabled', 'true');
    expect(button).toHaveAccessibleDescription(/No verified call-back number is on file for Acme Office Supplies Ltd.*3 numbers are awaiting verification/);
    expect(screen.getByRole('link', { name: 'Open the call-back numbers of Acme Office Supplies Ltd' })).toHaveAttribute('href', `/suppliers/${IDS.suppliers.acme}`);
    await user.click(button);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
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
    const { user, dialog } = await openCallback(`/invoices/${HALF}`, 'approver.ben', 'Invoice HCC-554');
    expect(dialog.getByText(/This is independent call-back 2 of 2/)).toBeInTheDocument();
    await fillConfirmed(user, dialog, /Office manager/);
    await stepUp(user, dialog);
    await user.click(dialog.getByRole('button', { name: SUBMIT }));

    expect(await screen.findByText('Callback signed and recorded: Confirmed.', { selector: '.alert__title' })).toBeInTheDocument();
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
        api.recordCallback(HALF, {
          contact_id: contact?.id ?? '', outcome: 'CONFIRMED', spoke_to: 'Office manager', checklist: ALL_CHECKED, state_version: invoice.state_version,
          password: MOCK_PASSWORD, totp_code: freshCode(),
        }),
      ).rejects.toMatchObject({ code: 'SEPARATION_OF_DUTIES' });
    }
    // A pending number cannot be dialled at all, whoever calls.
    server.signIn('approver.ben');
    setCsrfToken(server.csrfToken);
    const lookalike = await api.getInvoice(INVOICE);
    const pending = lookalike.callback_contacts.find((c) => c.status === 'PENDING_VERIFICATION');
    await expect(
      api.recordCallback(INVOICE, {
        contact_id: pending?.id ?? '', outcome: 'NO_ANSWER', spoke_to: 'No answer', checklist: ALL_CHECKED, state_version: lookalike.state_version,
        password: MOCK_PASSWORD, totp_code: freshCode(),
      }),
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR', message: expect.stringMatching(/verified number on file/) as unknown });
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
    expect(callbackProgress({ callbacks_required: 1, callbacks_confirmed: 0 })?.text).toBe('A call-back to a verified number on file is needed before anyone can sign.');
    expect(callbackProgress({ callbacks_required: 2, callbacks_confirmed: 0 })?.text).toMatch(/^0 of 2 independent call-backs confirmed – each must be made by a different colleague/);
    expect(callbackProgress({ callbacks_required: 2, callbacks_confirmed: 5 })).toMatchObject({ confirmed: 2, complete: true });
  });
});

describe('two-person verified numbers (round 3): rules from the view', () => {
  const cara = { id: 'u3', display_name: 'Cara' };
  const ben = { id: 'u2', display_name: 'Ben' };
  const contact: CallbackContactView = {
    id: 'a', label: 'Accounts', phone_masked: '+44*******101', status: 'VERIFIED', source: 'SIGNED_CONTRACT',
    proposed_by: { id: 'u1', display_name: 'Amy' }, proposed_at: '2026-01-01T00:00:00Z',
    verified_by: ben, verified_at: '2026-01-02T00:00:00Z', signature_valid: true, verifiers: [cara, ben], verifications_required: 2,
  };

  it('bars the proposer and every verifier from confirming through the number', () => {
    expect(contactBlocker(contact, 'u1')).toBe('number-proposer');
    expect(contactBlocker(contact, 'u2')).toBe('number-verifier');
    expect(contactBlocker(contact, 'u3')).toBe('number-verifier'); // not `verified_by`, still a verifier
    expect(contactBlocker(contact, 'u4')).toBeNull();
    expect(contactBlocker(contact, null)).toBeNull();
    // A pending number's first verifier is barred too, should it ever become dialable.
    expect(contactBlocker({ ...contact, status: 'PENDING_VERIFICATION', verified_by: null, verified_at: null, verifiers: [cara] }, 'u3')).toBe('number-verifier');
  });

  it('only a VERIFIED number whose attestations verify is dialable, whatever the count says', () => {
    expect(isDialable(contact)).toBe(true);
    expect(isDialable({ ...contact, status: 'PENDING_VERIFICATION', signature_valid: false })).toBe(false);
    expect(isDialable({ ...contact, signature_valid: false })).toBe(false);
    expect(isDialable({ ...contact, status: 'RETIRED' })).toBe(false);
  });

  it('words how far a pending number is, and names every verifier', () => {
    const text = (verifiers: (typeof cara)[], required: number) => verificationProgress({ verifiers, verifications_required: required })?.text;
    expect(text([], 2)).toBe('0 of 2 verifications recorded - two finance approvers who did not add it must each verify it independently');
    expect(text([cara], 2)).toBe('1 of 2 verifications recorded - another approver must verify independently');
    expect(text([cara], 3)).toBe('1 of 3 verifications recorded - 2 more approvers must verify independently');
    expect(text([cara, cara], 2)).toBe('1 of 2 verifications recorded - another approver must verify independently');
    expect(text([], 1)).toBe('0 of 1 verification recorded - a finance approver who did not add it must verify it');
    expect(verificationProgress({ verifiers: [], verifications_required: 0 })).toBeNull(); // a historical import needs none
    expect(verifiedByText(contact)).toBe('by Cara and Ben');
    expect(verifiedByText({ ...contact, verifiers: [], verified_by: null, source: 'HISTORICAL_IMPORT' })).toBe('by the ledger import');
    expect(verifiedByText({ ...contact, verifiers: [], verified_by: null, verified_at: null })).toBe('');
  });
});
