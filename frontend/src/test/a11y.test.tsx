/**
 * Automated WCAG checks with axe-core on every main view and the key dialogs. The gate is zero
 * serious or critical violations; anything less severe is reported so it stays visible.
 *
 * jsdom has no layout engine, so axe's colour-contrast rule cannot run here - contrast is proven
 * separately from the design tokens in tests/design/token-contrast.test.ts.
 */
import { screen, within } from '@testing-library/react';
import axe from 'axe-core';
import { describe, expect, it } from 'vitest';
import { createMockServer } from '../mocks/server';
import { findDialog, freshCode, IDS, MOCK_PASSWORD, renderApp } from './render';

interface Finding {
  id: string;
  impact: string | null | undefined;
  help: string;
  targets: string[];
}

async function audit(): Promise<Finding[]> {
  const results = await axe.run(document, {
    rules: { 'color-contrast': { enabled: false } },
    resultTypes: ['violations'],
  });
  return results.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help, targets: v.nodes.slice(0, 3).map((n) => n.target.join(' ')) }));
}

async function expectAccessible(label: string) {
  const findings = await audit();
  const blocking = findings.filter((f) => f.impact === 'serious' || f.impact === 'critical');
  const minor = findings.filter((f) => !blocking.includes(f));
  if (minor.length > 0) console.warn(`[axe] ${label}: ${minor.map((f) => `${f.id} (${f.impact ?? 'n/a'})`).join(', ')}`);
  expect(blocking, `${label}: ${JSON.stringify(blocking, null, 2)}`).toEqual([]);
}

const I = IDS.invoices;

const PAGES: readonly (readonly [string, string, string, string])[] = [
  ['approval queue', '/queue', 'clerk.amy', 'Approval queue'],
  ['invoice overview', `/invoices/${I.lookalike}`, 'clerk.amy', 'Invoice ACM-1047'],
  ['bank mandate tab', `/invoices/${I.lookalike}?tab=mandate`, 'clerk.amy', 'Invoice ACM-1047'],
  ['email authentication tab', `/invoices/${I.lookalike}?tab=email`, 'clerk.amy', 'Invoice ACM-1047'],
  ['document forensics tab', `/invoices/${I.tampered}?tab=forensics`, 'clerk.amy', 'Invoice BWC-0311'],
  ['overview with page-check alerts', `/invoices/${I.tampered}`, 'clerk.amy', 'Invoice BWC-0311'],
  ['call-back progress with blocked actions', `/invoices/${I.oneOfTwo}`, 'clerk.amy', 'Invoice HCC-554'],
  ['call-back whose signature does not verify', `/invoices/${I.spoof}`, 'clerk.amy', 'Invoice NWL-2291'],
  ['email tab: document not in the email', `/invoices/${I.threshold}?tab=email`, 'clerk.dan', 'Invoice KIT-7790'],
  ['extraction review with eyes-on prompt', `/invoices/${I.threshold}/review`, 'clerk.dan', 'Review the extracted fields'],
  ['audit trail tab', `/invoices/${I.lookalike}?tab=audit`, 'auditor.sam', 'Invoice ACM-1047'],
  ['extraction review', `/invoices/${I.ocr}/review`, 'clerk.dan', 'Review the extracted fields'],
  ['upload', '/upload', 'clerk.amy', 'Upload an invoice'],
  ['suppliers', '/suppliers', 'approver.ben', 'Suppliers'],
  ['supplier detail with every call-back number state', `/suppliers/${IDS.suppliers.kestrel}`, 'approver.ben', 'Kestrel IT Consulting Ltd'],
  ['supplier detail as a clerk', `/suppliers/${IDS.suppliers.kestrel}`, 'clerk.amy', 'Kestrel IT Consulting Ltd'],
  ['add supplier', '/suppliers/new', 'clerk.amy', 'Add a supplier'],
  ['payment batches', '/payments', 'approver.cara', 'Payment batches'],
  ['fraud analytics', '/analytics', 'auditor.sam', 'Fraud analytics'],
  ['security audit', '/audit', 'auditor.sam', 'Security audit'],
  ['user administration', '/admin/users', 'admin.eve', 'User administration'],
  ['account', '/account', 'clerk.amy', 'Your account'],
  ['help', '/help', 'clerk.amy', 'Help'],
  ['no access', '/audit', 'clerk.amy', "You don't have access to this page"],
];

/** Wait for loading indicators to finish so axe sees the populated page. */
async function settle() {
  await screen.findByRole('main');
  for (let i = 0; i < 50 && document.querySelector('.loading'); i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

describe('axe-core: zero serious/critical violations', () => {
  it('sign-in page', async () => {
    renderApp('/login');
    await screen.findByRole('heading', { level: 1, name: 'Sign in to PayCheck' });
    await expectAccessible('sign-in');
  });

  it('sign-in page with validation errors', async () => {
    const { user } = renderApp('/login');
    await user.click(await screen.findByRole('button', { name: 'Continue' }));
    await screen.findByRole('alert');
    await expectAccessible('sign-in errors');
  });

  it('forced password change', async () => {
    const server = createMockServer();
    server.signIn('new.starter', 'password_change_required');
    renderApp('/change-password', { server });
    await screen.findByRole('heading', { level: 1, name: 'Choose a new password' });
    await expectAccessible('password change');
  });

  it('forced password change with errors and the strength meter', async () => {
    const server = createMockServer();
    server.signIn('new.starter', 'password_change_required');
    const { user } = renderApp('/change-password', { server });
    await user.type(await screen.findByLabelText('New password'), 'short');
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));
    await screen.findByRole('alert');
    await expectAccessible('password change errors');
  });

  it('MFA verification', async () => {
    const server = createMockServer();
    server.signIn('clerk.amy', 'password_verified');
    renderApp('/mfa', { server });
    await screen.findByRole('heading', { level: 1, name: 'Two-step verification' });
    await expectAccessible('mfa verify');
  });

  it('MFA enrolment', async () => {
    const server = createMockServer();
    server.signIn('new.starter', 'mfa_enrolment');
    renderApp('/mfa', { server });
    await screen.findByRole('img', { name: /QR code/ });
    await expectAccessible('mfa enrolment');
  });

  it.each(PAGES)('%s', async (label, path, as, heading) => {
    renderApp(path, { as });
    await screen.findByRole('heading', { level: 1, name: heading });
    await settle();
    await expectAccessible(label);
  });

  it('approval dialog with errors', async () => {
    const { user } = renderApp(`/invoices/${I.stage1Acks}`, { as: 'approver.ben' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice BWC-0309' });
    await user.click(screen.getByRole('button', { name: 'Sign stage 2' }));
    const dialog = within(await findDialog('Sign this invoice'));
    await user.click(dialog.getByRole('button', { name: 'Sign' }));
    await dialog.findByRole('alert');
    await expectAccessible('approval dialog');
  });

  it('callback dialog', async () => {
    const { user } = renderApp(`/invoices/${I.lookalike}`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    await findDialog('Record a supplier callback');
    await expectAccessible('callback dialog');
  });

  it('callback dialog with step-up and checklist errors, and a separation-of-duties hint', async () => {
    // Cara verified one of the two numbers, so its option carries a note.
    const { user } = renderApp(`/invoices/${I.lookalike}`, { as: 'approver.cara' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const dialog = within(await findDialog('Record a supplier callback'));
    await user.click(dialog.getByRole('radio', { name: 'Confirmed' }));
    await user.click(dialog.getByRole('button', { name: 'Sign and record callback' }));
    await dialog.findByRole('alert');
    await expectAccessible('callback dialog with errors');
  });

  it('callback dialog after a separation-of-duties refusal from the server', async () => {
    const { user } = renderApp(`/invoices/${I.spoof}`, { as: 'approver.ben' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice NWL-2291' });
    await user.click(screen.getByRole('button', { name: 'Record callback' }));
    const dialog = within(await findDialog('Record a supplier callback'));
    await user.click(dialog.getByRole('radio', { name: /Credit control/ }));
    await user.click(dialog.getByRole('radio', { name: 'Confirmed' }));
    await user.type(dialog.getByLabelText('Person you spoke to'), 'Credit controller');
    for (const box of dialog.getAllByRole('checkbox')) await user.click(box);
    await user.type(dialog.getByLabelText('Password'), MOCK_PASSWORD);
    await user.type(dialog.getByLabelText('Authenticator code'), freshCode());
    await user.click(dialog.getByRole('button', { name: 'Sign and record callback' }));
    await dialog.findByText('A colleague must make this call-back');
    await expectAccessible('callback dialog after a refusal');
  });

  it('invoice whose supplier has no verified call-back number', async () => {
    const server = createMockServer();
    for (const contact of server.db.suppliers.find((s) => s.id === IDS.suppliers.acme)?.contacts ?? []) {
      if (contact.status === 'VERIFIED') Object.assign(contact, { status: 'PENDING_VERIFICATION', verified_by_id: null, verified_at: null, signature_valid: false });
    }
    renderApp(`/invoices/${I.lookalike}`, { as: 'clerk.dan', server });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await screen.findByRole('link', { name: /Open the call-back numbers of/ });
    await expectAccessible('no verified number');
  });

  it('verify call-back number dialog with errors', async () => {
    const { user } = renderApp(`/suppliers/${IDS.suppliers.kestrel}`, { as: 'approver.ben' });
    await screen.findByRole('heading', { level: 1, name: 'Kestrel IT Consulting Ltd' });
    await user.click(await screen.findByRole('button', { name: 'Verify number for Accounts receivable' }));
    const dialog = within(await findDialog('Verify a call-back number'));
    await user.click(dialog.getByRole('button', { name: 'Sign and verify number' }));
    await dialog.findByRole('alert');
    await expectAccessible('verify number dialog');
  });

  it('add call-back number dialog with errors', async () => {
    const { user } = renderApp(`/suppliers/${IDS.suppliers.kestrel}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Kestrel IT Consulting Ltd' });
    await user.click(await screen.findByRole('button', { name: 'Add call-back number' }));
    const dialog = within(await findDialog('Add a call-back number'));
    await user.click(dialog.getByRole('button', { name: 'Add number' }));
    await dialog.findByRole('alert');
    await expectAccessible('add number dialog');
  });

  it('retire call-back number dialog', async () => {
    const { user } = renderApp(`/suppliers/${IDS.suppliers.kestrel}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Kestrel IT Consulting Ltd' });
    await user.click(await screen.findByRole('button', { name: 'Retire number for Service desk' }));
    await findDialog('Retire a call-back number');
    await expectAccessible('retire number dialog');
  });

  it.each([
    ['known_anomalies', /^Known anomalies:/],
    ['integrity_problem', /^Integrity problem:/],
  ] as const)('security audit after verification: %s', async (state, title) => {
    const server = createMockServer();
    server.setChainState(state);
    const { user } = renderApp('/audit', { as: 'auditor.sam', server });
    await screen.findByRole('heading', { level: 1, name: 'Security audit' });
    await settle();
    await user.click(screen.getByRole('button', { name: 'Verify the chain now' }));
    await screen.findByText(title);
    await expectAccessible(`security audit ${state}`);
  });

  it('add supplier with errors', async () => {
    const { user } = renderApp('/suppliers/new', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Add a supplier' });
    await user.click(screen.getByRole('button', { name: 'Create supplier' }));
    await screen.findByRole('alert');
    await expectAccessible('add supplier errors');
  });

  it('reveal dialog', async () => {
    const { user } = renderApp(`/invoices/${I.lookalike}?tab=mandate`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getAllByRole('button', { name: 'Reveal for verification' })[0]!);
    await findDialog('Reveal bank details for verification');
    await expectAccessible('reveal dialog');
  });

  it('one-time recovery code dialog after an authenticator reset', async () => {
    const { user } = renderApp('/admin/users', { as: 'admin.eve' });
    await user.click(await screen.findByRole('button', { name: 'Reset authenticator for Dan Okafor' }));
    const confirm = within(await findDialog('Reset the authenticator of Dan Okafor?'));
    await user.click(confirm.getByRole('button', { name: 'Reset and show the recovery code' }));
    await findDialog('One-time recovery code for Dan Okafor');
    await expectAccessible('recovery code dialog');
  });

  it('security notices after a sign-in, with changes since the previous one', async () => {
    const { user } = renderApp('/payments');
    await user.type(await screen.findByLabelText('Username'), 'reset.rita');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.type(await screen.findByLabelText('6-digit code'), freshCode());
    await user.click(screen.getByRole('button', { name: 'Verify and sign in' }));
    await user.type(await screen.findByLabelText('Temporary password or recovery code'), MOCK_PASSWORD);
    await user.type(screen.getByLabelText('New password'), 'harbour lights over copper kettles');
    await user.type(screen.getByLabelText('Confirm new password'), 'harbour lights over copper kettles');
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));
    const panel = await screen.findByRole('region', { name: 'Security notices' });
    await within(panel).findAllByRole('listitem');
    await settle();
    await expectAccessible('security notices');

    // The Account page's full list, with "new" markers.
    await user.click(within(panel).getByRole('link', { name: 'See all security events for your account' }));
    await screen.findByRole('table', { name: 'Security events for your account, newest first' });
    await settle();
    await expectAccessible('account security events');
  });

  it('high-contrast theme markup', async () => {
    const { user } = renderApp('/queue', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Approval queue' });
    await user.click(screen.getByRole('button', { name: 'High contrast' }));
    expect(document.documentElement.dataset['theme']).toBe('high-contrast');
    expect(screen.getByRole('button', { name: 'High contrast' })).toHaveAttribute('aria-pressed', 'true');
    await expectAccessible('high contrast');
  });
});
