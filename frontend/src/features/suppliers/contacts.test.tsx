/**
 * Call-back numbers on the supplier record (security review round 2): proposed numbers wait for an
 * independent, signed verification by a finance approver who did not propose them; only verified numbers
 * may be dialled; retired numbers never again.
 */
import { screen, within } from '@testing-library/react';
import type { BoundFunctions, queries } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { setCsrfToken, setTransport } from '../../api/client';
import { api } from '../../api/endpoints';
import { createMockServer } from '../../mocks/server';
import { maskPhone } from '../../mocks/util';
import { findDialog, freshCode, IDS, MOCK_PASSWORD, renderApp } from '../../test/render';
import { CONTACT_CONFLICT_MESSAGE, FIRST_OF_TWO_VERIFICATIONS } from './CallbackNumbers';
import { labelError, phoneError, retireReasonError, sourceError, sourceNoteError } from './contactInput';

const KESTREL = IDS.suppliers.kestrel;

async function openKestrel(as: string, server = createMockServer()) {
  const app = renderApp(`/suppliers/${KESTREL}`, { as, server });
  await screen.findByRole('heading', { level: 1, name: 'Kestrel IT Consulting Ltd' });
  const table = await screen.findByRole('table', { name: /Call-back numbers/ });
  return { ...app, table };
}

function rowOf(table: HTMLElement, label: string): HTMLElement {
  return within(table).getByRole('rowheader', { name: label }).closest('tr') as HTMLElement;
}

function numbersTable(): HTMLElement {
  return screen.getByRole('table', { name: /Call-back numbers/ });
}

describe('call-back numbers on the supplier record', () => {
  it('lists every number with its status, masked number, source, proposer, verifier and verification signature', async () => {
    const { table, server } = await openKestrel('approver.ben');

    const desk = rowOf(table, 'Service desk');
    expect(within(desk).getByText('Verified')).toBeInTheDocument();
    expect(within(desk).getByText(maskPhone('+441632960555'))).toBeInTheDocument();
    expect(within(desk).getByText('Signed contract')).toBeInTheDocument();
    expect(within(desk).getByText('by Ben Approver')).toBeInTheDocument();
    expect(within(desk).getByText('by Cara Singh')).toBeInTheDocument();
    expect(within(desk).getByText('Signature valid')).toBeInTheDocument();

    const pending = rowOf(table, 'Accounts receivable');
    expect(within(pending).getByText('Awaiting verification')).toBeInTheDocument();
    expect(within(pending).getByText('by Amy Clerk')).toBeInTheDocument();
    expect(within(pending).getByText('Not signed yet')).toBeInTheDocument();
    expect(within(pending).getByText('Not verified')).toHaveClass('visually-hidden');

    const retired = rowOf(table, 'Old service desk');
    expect(within(retired).getByText('Retired')).toBeInTheDocument();
    expect(retired).toHaveClass('row--muted');
    expect(within(retired).queryByRole('button')).not.toBeInTheDocument();

    // A verified number whose verification attestation no longer verifies is flagged, not usable.
    const tampered = rowOf(table, 'Out-of-hours line');
    expect(tampered).toHaveClass('row--invalid');
    expect(within(tampered).getByText('Signature INVALID')).toBeInTheDocument();
    expect(within(tampered).getByText('Cannot be used for call-backs')).toBeInTheDocument();

    // Only masked numbers are ever on this page; the source notes are write-only.
    for (const contact of server.db.suppliers.find((s) => s.id === KESTREL)?.contacts ?? []) {
      expect(document.body.textContent).not.toContain(contact.phone);
    }
    expect(document.body.textContent).not.toContain('Seed data');
  });

  it.each([
    ['auditor.sam', false, false, false],
    ['clerk.amy', true, false, true],
    ['approver.cara', true, true, true],
  ])('offers %s: add %s, verify %s, retire %s', async (as, add, verify, retire) => {
    const { table } = await openKestrel(as);
    expect(screen.queryByRole('button', { name: 'Add call-back number' }) !== null).toBe(add);
    expect(within(table).queryAllByRole('button', { name: /^Verify number/ }).length > 0).toBe(verify);
    expect(within(table).queryAllByRole('button', { name: /^Retire number/ }).length > 0).toBe(retire);
    if (!verify) {
      expect(within(rowOf(table, 'Accounts receivable')).getByText('A finance approver who did not add it must verify it.')).toBeInTheDocument();
    }
  });

  it('keeps "Verify number" visible but unavailable, with the reason, for the person who proposed the number', async () => {
    const { user, table } = await openKestrel('approver.ben');
    const own = within(table).getByRole('button', { name: 'Verify number for Billing manager (mobile)' });
    expect(own).toHaveAttribute('aria-disabled', 'true');
    expect(own).toHaveAccessibleDescription('You proposed this number, so a different finance approver must verify it.');
    await user.click(own);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(within(table).getByRole('button', { name: 'Verify number for Accounts receivable' })).not.toHaveAttribute('aria-disabled');
  });

  it("verifying needs the verifier's own source, a note and step-up, and the secrets never outlive an attempt", async () => {
    const { user, table, server } = await openKestrel('approver.ben');
    await user.click(within(table).getByRole('button', { name: 'Verify number for Accounts receivable' }));
    const dialog = within(await findDialog('Verify a call-back number'));
    expect(dialog.getByText(maskPhone('+441632960577'))).toBeInTheDocument();
    expect(dialog.getByText(/signs a statement that you found this number in the independent source you name/)).toBeInTheDocument();

    await user.click(dialog.getByRole('button', { name: 'Sign and verify number' }));
    const summary = within(dialog.getByRole('alert'));
    expect(summary.getByText('Choose where you found this number')).toBeInTheDocument();
    expect(summary.getByText(/Say exactly where you found the number/)).toBeInTheDocument();
    expect(summary.getByText('Enter your password')).toBeInTheDocument();
    expect(summary.getByText('Enter the 6-digit code from your authenticator app')).toBeInTheDocument();
    const select = dialog.getByLabelText('Where you found this number');
    expect(select).toHaveAttribute('aria-invalid', 'true');
    expect(select.getAttribute('aria-describedby')).toContain('verify-source-error');
    expect(dialog.getByLabelText('Exactly where you found it').getAttribute('aria-describedby')).toContain('verify-source-note-error');

    await user.selectOptions(select, 'OFFICIAL_WEBSITE');
    await user.type(dialog.getByLabelText('Exactly where you found it'), 'Kestrel website contact page, opened from my own bookmark');
    await user.type(dialog.getByLabelText('Password'), 'wrong-password');
    await user.type(dialog.getByLabelText('Authenticator code'), freshCode());
    await user.click(dialog.getByRole('button', { name: 'Sign and verify number' }));
    expect((await dialog.findByText('The number was not verified')).closest('.alert')).toHaveTextContent(/not accepted, so nothing was signed/);
    expect(dialog.getByLabelText('Password')).toHaveValue('');
    expect(dialog.getByLabelText('Authenticator code')).toHaveValue('');
    expect(dialog.getByLabelText('Password')).toHaveFocus();
    expect(select).toHaveValue('OFFICIAL_WEBSITE');

    await user.type(dialog.getByLabelText('Password'), MOCK_PASSWORD);
    await user.type(dialog.getByLabelText('Authenticator code'), freshCode());
    await user.click(dialog.getByRole('button', { name: 'Sign and verify number' }));
    expect(
      await screen.findByText('Call-back number verified and signed: Accounts receivable can now be used for call-backs.', { selector: '.alert__title' }),
    ).toBeInTheDocument();
    const row = rowOf(numbersTable(), 'Accounts receivable');
    expect(within(row).getByText('Verified')).toBeInTheDocument();
    expect(within(row).getByText('by Ben Approver')).toBeInTheDocument();
    expect(within(row).getByText('Signature valid')).toBeInTheDocument();
    // The button that opened the dialog is gone, so focus goes to the section heading.
    expect(screen.getByRole('heading', { level: 2, name: 'Call-back numbers' })).toHaveFocus();
    expect(document.querySelectorAll('input[type="password"]')).toHaveLength(0);
    expect(server.db.audit.at(-1)).toMatchObject({ action: 'supplier.contact.verified' });
  });

  it('tolerates a number that stays pending after one verification (round 3: two independent approvers)', async () => {
    const server = createMockServer({ contactVerifications: 2 });
    const { user, table } = await openKestrel('approver.ben', server);
    const verify = async (as: BoundFunctions<typeof queries>) => {
      await user.selectOptions(as.getByLabelText('Where you found this number'), 'OFFICIAL_WEBSITE');
      await user.type(as.getByLabelText('Exactly where you found it'), 'Kestrel website contact page, from my own bookmark');
      await user.type(as.getByLabelText('Password'), MOCK_PASSWORD);
      await user.type(as.getByLabelText('Authenticator code'), freshCode());
      await user.click(as.getByRole('button', { name: 'Sign and verify number' }));
    };
    await user.click(within(table).getByRole('button', { name: 'Verify number for Accounts receivable' }));
    await verify(within(await findDialog('Verify a call-back number')));

    expect(
      await screen.findByText(
        '1 of 2 verifications recorded - a second approver must verify independently. Accounts receivable cannot be used for call-backs until then.',
        { selector: '.alert__title' },
      ),
    ).toBeInTheDocument();
    const row = rowOf(numbersTable(), 'Accounts receivable');
    expect(within(row).getByText('Awaiting verification')).toBeInTheDocument();
    expect(within(row).getByText(FIRST_OF_TWO_VERIFICATIONS)).toBeInTheDocument();
    expect(within(row).getByText('Second signature needed')).toBeInTheDocument();
    // The button stays (and keeps focus), now unavailable to the approver who recorded the first verification.
    const again = within(row).getByRole('button', { name: 'Verify number for Accounts receivable' });
    expect(again).toHaveFocus();
    expect(again).toHaveAttribute('aria-disabled', 'true');
    expect(again).toHaveAccessibleDescription('You recorded the first verification, so a second finance approver must verify it independently.');
    await user.click(again);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    // The server refuses the same approver anyway (its message is shown as sent), and accepts a second one.
    setTransport(server.transport);
    const contactId = server.db.suppliers.find((s) => s.id === KESTREL)?.contacts.find((c) => c.label === 'Accounts receivable')?.id ?? '';
    setCsrfToken(server.csrfToken);
    await expect(
      api.verifyContact(KESTREL, contactId, { source: 'SIGNED_CONTRACT', source_note: 'Contract', password: MOCK_PASSWORD, totp_code: freshCode() }),
    ).rejects.toMatchObject({ code: 'SEPARATION_OF_DUTIES', message: expect.stringMatching(/second approver must verify it independently/) as unknown });
    server.signIn('approver.cara');
    setCsrfToken(server.csrfToken);
    const after = await api.verifyContact(KESTREL, contactId, { source: 'SIGNED_CONTRACT', source_note: 'Contract', password: MOCK_PASSWORD, totp_code: freshCode() });
    expect(after.contacts.find((c) => c.id === contactId)?.status).toBe('VERIFIED');
  });

  it('reloads and explains when someone else verified the number first', async () => {
    const { user, table, server } = await openKestrel('approver.ben');
    await user.click(within(table).getByRole('button', { name: 'Verify number for Accounts receivable' }));
    const dialog = within(await findDialog('Verify a call-back number'));
    const contact = server.db.suppliers.find((s) => s.id === KESTREL)?.contacts.find((c) => c.label === 'Accounts receivable');
    if (contact) Object.assign(contact, { status: 'VERIFIED', verified_by_id: IDS.users.cara, verified_at: new Date().toISOString(), signature_valid: true });

    await user.selectOptions(dialog.getByLabelText('Where you found this number'), 'SIGNED_CONTRACT');
    await user.type(dialog.getByLabelText('Exactly where you found it'), 'Contract');
    await user.type(dialog.getByLabelText('Password'), MOCK_PASSWORD);
    await user.type(dialog.getByLabelText('Authenticator code'), freshCode());
    await user.click(dialog.getByRole('button', { name: 'Sign and verify number' }));

    // Scoped to the notice: the same sentence also reaches the assertive live region a moment later.
    const notice = (await screen.findByText('This supplier record changed while you were working on it')).closest('.alert');
    expect(notice).toHaveAttribute('role', 'alert');
    expect(notice).toHaveTextContent(CONTACT_CONFLICT_MESSAGE);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(await within(rowOf(numbersTable(), 'Accounts receivable')).findByText('by Cara Singh')).toBeInTheDocument();
  });

  it('the server refuses a verification by the proposer (before the step-up) and by a clerk', async () => {
    const server = createMockServer();
    setTransport(server.transport);
    server.signIn('approver.ben');
    setCsrfToken(server.csrfToken);
    const supplier = await api.getSupplier(KESTREL);
    const own = supplier.contacts.find((c) => c.label === 'Billing manager (mobile)');
    const code = freshCode();
    await expect(
      api.verifyContact(KESTREL, own?.id ?? '', { source: 'SIGNED_CONTRACT', source_note: 'Contract', password: MOCK_PASSWORD, totp_code: code }),
    ).rejects.toMatchObject({ code: 'SEPARATION_OF_DUTIES', message: expect.stringMatching(/a different approver must verify it/) as unknown });
    expect(server.db.audit.at(-1)).toMatchObject({ action: 'supplier.contact.verification_denied' });
    expect(server.db.usedCodes.get(IDS.users.ben)?.has(code) ?? false).toBe(false);

    server.signIn('clerk.amy');
    setCsrfToken(server.csrfToken);
    const other = supplier.contacts.find((c) => c.label === 'Accounts receivable');
    await expect(
      api.verifyContact(KESTREL, other?.id ?? '', { source: 'SIGNED_CONTRACT', source_note: 'Contract', password: MOCK_PASSWORD, totp_code: freshCode() }),
    ).rejects.toMatchObject({ code: 'FORBIDDEN' });
  });

  it('adding a number explains the source rule, validates every field and leaves the number awaiting verification', async () => {
    const { user, server } = await openKestrel('clerk.amy');
    await user.click(screen.getByRole('button', { name: 'Add call-back number' }));
    const dialog = within(await findDialog('Add a call-back number'));
    expect(dialog.getAllByText(/never a number printed on an invoice, in an e-mail signature/).length).toBeGreaterThan(0);

    await user.click(dialog.getByRole('button', { name: 'Add number' }));
    const summary = within(dialog.getByRole('alert'));
    expect(summary.getByText(/Describe who this number reaches/)).toBeInTheDocument();
    expect(summary.getByText(/Enter a phone number/)).toBeInTheDocument();
    expect(summary.getByText('Choose where you found this number')).toBeInTheDocument();
    expect(summary.getByText(/Say exactly where you found the number/)).toBeInTheDocument();
    expect(dialog.getByLabelText('Phone number')).toHaveAttribute('aria-invalid', 'true');

    await user.type(dialog.getByLabelText('Who it reaches'), 'Accounts payable');
    await user.type(dialog.getByLabelText('Phone number'), '01632 960 444');
    await user.selectOptions(dialog.getByLabelText('Where you found this number'), 'SIGNED_CONTRACT');
    await user.type(dialog.getByLabelText('Exactly where you found it'), 'Master services agreement, schedule 2');
    await user.click(dialog.getByRole('button', { name: 'Add number' }));

    expect(await screen.findByText(/^Call-back number added\./, { selector: '.alert__title' })).toBeInTheDocument();
    const row = rowOf(numbersTable(), 'Accounts payable');
    expect(within(row).getByText('Awaiting verification')).toBeInTheDocument();
    expect(within(row).getByText('by Amy Clerk')).toBeInTheDocument();
    expect(within(row).getByText(maskPhone('+441632960444'))).toBeInTheDocument();
    expect(server.db.suppliers.find((s) => s.id === KESTREL)?.contacts.at(-1)).toMatchObject({
      status: 'PENDING_VERIFICATION', source: 'SIGNED_CONTRACT', proposed_by_id: IDS.users.amy, signature_valid: false,
    });
    expect(document.body.textContent).not.toContain('Master services agreement');
  });

  it('retiring needs a reason and warns when it is the last verified number', async () => {
    const { user } = await openKestrel('clerk.amy');
    await user.click(screen.getByRole('button', { name: 'Retire number for Service desk' }));
    const dialog = within(await findDialog('Retire a call-back number'));
    expect(dialog.getByText('This is the only verified number for this supplier.')).toBeInTheDocument();
    expect(dialog.getByText('Call-backs already confirmed through it remain valid evidence.')).toBeInTheDocument();

    await user.click(dialog.getByRole('button', { name: 'Retire number' }));
    expect(within(dialog.getByRole('alert')).getByText(/Explain why this number is being retired/)).toBeInTheDocument();
    await user.type(dialog.getByLabelText('Reason'), 'The supplier closed this line');
    await user.click(dialog.getByRole('button', { name: 'Retire number' }));

    expect(await screen.findByText('Call-back number retired: Service desk can no longer be dialled.', { selector: '.alert__title' })).toBeInTheDocument();
    expect(within(rowOf(numbersTable(), 'Service desk')).getByText('Retired')).toBeInTheDocument();
    expect(screen.getByText('No verified call-back number')).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 2, name: 'Call-back numbers' })).toHaveFocus();
  });
});

describe('supplier creation', () => {
  it('asks where the first number came from and, once created, explains that it must be verified independently', async () => {
    const { user, server } = renderApp('/suppliers/new', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Add a supplier' });
    expect(screen.getByRole('group', { name: 'Callback number on file' })).toHaveAccessibleDescription(/awaiting verification/);

    await user.click(screen.getByRole('button', { name: 'Create supplier' }));
    const summary = within(screen.getByRole('alert'));
    expect(summary.getByText('Choose where you found this number')).toBeInTheDocument();
    expect(summary.getByText(/Say exactly where you found the number/)).toBeInTheDocument();

    await user.type(screen.getByLabelText('Legal name'), 'Fernhill Stationery Ltd');
    await user.type(screen.getByLabelText('Who it reaches'), 'Accounts office');
    await user.type(screen.getByLabelText('Phone number'), '0117 496 0222');
    await user.selectOptions(screen.getByLabelText('Where you found this number'), 'SIGNED_CONTRACT');
    await user.type(screen.getByLabelText('Exactly where you found it'), 'Supply contract signed 3 March 2026, page 4');
    await user.click(screen.getByRole('button', { name: 'Create supplier' }));

    await screen.findByRole('heading', { level: 1, name: 'Fernhill Stationery Ltd' });
    expect(screen.getByText('Supplier created').closest('.alert')).toHaveTextContent(
      /A finance approver who did not add it must find the number in an independent source and verify it before any call-back can use it/,
    );
    expect(screen.getByText('No verified call-back number')).toBeInTheDocument();
    expect(within(rowOf(await screen.findByRole('table', { name: /Call-back numbers/ }), 'Accounts office')).getByText('Awaiting verification')).toBeInTheDocument();
    const created = server.db.suppliers.at(-1);
    expect(created).toMatchObject({ legal_name: 'Fernhill Stationery Ltd', created_by_id: IDS.users.amy });
    expect(created?.contacts[0]).toMatchObject({
      status: 'PENDING_VERIFICATION', source: 'SIGNED_CONTRACT', proposed_by_id: IDS.users.amy, phone: '+441174960222',
      source_note: 'Supply contract signed 3 March 2026, page 4',
    });
    expect(await screen.findByText(/Supplier created\. Its call-back number is awaiting verification/, { selector: '[data-testid="announcer-polite"]' })).toBeInTheDocument();
  });
});

describe('call-back number input rules', () => {
  it('bounds every field as API.md does', () => {
    expect(labelError('')).toBeDefined();
    expect(labelError('x'.repeat(201))).toBeDefined();
    expect(labelError('Accounts office')).toBeUndefined();
    expect(phoneError('12345')).toBeDefined();
    expect(phoneError('call 0117 496 0101')).toBeDefined();
    expect(phoneError('+44 117 496 0101')).toBeUndefined();
    // Only a person's choice of independent source: never the ledger import marker or an invoice.
    expect(sourceError('')).toBeDefined();
    expect(sourceError('HISTORICAL_IMPORT')).toBeDefined();
    expect(sourceError('INVOICE')).toBeDefined();
    expect(sourceError('PUBLIC_DIRECTORY')).toBeUndefined();
    expect(sourceNoteError('   ')).toBeDefined();
    expect(sourceNoteError('x'.repeat(501))).toBeDefined();
    expect(sourceNoteError('Contract, page 4')).toBeUndefined();
    expect(retireReasonError('no')).toBeDefined();
    expect(retireReasonError('x'.repeat(501))).toBeDefined();
    expect(retireReasonError('Line closed')).toBeUndefined();
  });
});
