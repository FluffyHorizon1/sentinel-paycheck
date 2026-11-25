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
import { findDialog, IDS, renderApp } from './render';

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
  ['email tab: document not in the email', `/invoices/${I.threshold}?tab=email`, 'clerk.dan', 'Invoice KIT-7790'],
  ['extraction review with eyes-on prompt', `/invoices/${I.threshold}/review`, 'clerk.dan', 'Review the extracted fields'],
  ['audit trail tab', `/invoices/${I.lookalike}?tab=audit`, 'auditor.sam', 'Invoice ACM-1047'],
  ['extraction review', `/invoices/${I.ocr}/review`, 'clerk.dan', 'Review the extracted fields'],
  ['upload', '/upload', 'clerk.amy', 'Upload an invoice'],
  ['suppliers', '/suppliers', 'approver.ben', 'Suppliers'],
  ['supplier detail', `/suppliers/${IDS.suppliers.kestrel}`, 'approver.ben', 'Kestrel IT Consulting Ltd'],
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

  it('reveal dialog', async () => {
    const { user } = renderApp(`/invoices/${I.lookalike}?tab=mandate`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getAllByRole('button', { name: 'Reveal for verification' })[0]!);
    await findDialog('Reveal bank details for verification');
    await expectAccessible('reveal dialog');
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
