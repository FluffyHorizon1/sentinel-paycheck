/**
 * Evidence added to the contract in the security-core hand-off: the text-layer vs rendered-page
 * cross-check per field, the trust level of the headers SPF was evaluated from, the model score next to
 * the threshold that decided the hold, and graceful rendering of reason codes newer than this build.
 */
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ReasonCode } from '../../api/contracts';
import type { EmailAuthView } from '../../api/types';
import { createMockServer } from '../../mocks/server';
import { findDialog, IDS, renderApp } from '../../test/render';
import { EmailTab } from './EmailTab';

describe('text-layer vs rendered-page cross-check (visual_check)', () => {
  it('warns explicitly when the visible page contradicts the PDF text, naming each field', async () => {
    renderApp(`/invoices/${IDS.invoices.tampered}`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice BWC-0311' });

    expect(screen.getByText('Page differs from PDF text')).toBeInTheDocument();
    const alert = screen.getByText('What this PDF displays differs from its hidden text').closest('.alert');
    expect(alert).not.toBeNull();
    const items = within(alert as HTMLElement).getAllByRole('listitem');
    expect(items.map((item) => item.textContent)).toEqual([
      expect.stringMatching(/^Sort code: The PDF contained an invisible value/),
      expect.stringMatching(/^Account number: The PDF's hidden text layer contained a different value/),
    ]);
    // The new critical reason renders with its catalogue title.
    expect(screen.getByRole('heading', { level: 3, name: 'Invoice text differs from what is displayed' })).toBeInTheDocument();

    // The fields table says, in words, which values were checked against the page and how.
    const table = screen.getByRole('table', { name: 'Fields extracted from the document' });
    const row = (label: string) => within(table).getByRole('rowheader', { name: label }).closest('tr') as HTMLElement;
    expect(within(row('Account number')).getByText('Page shows a different value')).toBeInTheDocument();
    expect(within(row('Sort code')).getByText('Hidden value in the PDF')).toBeInTheDocument();
    expect(within(row('IBAN')).getByText('Matches the page')).toBeInTheDocument();
    expect(within(row('Invoice number')).getByText('Not cross-checked')).toHaveClass('visually-hidden');
  });

  it('labels the sandbox flags in plain English, with the identifier kept as text', async () => {
    const { user } = renderApp(`/invoices/${IDS.invoices.tampered}`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice BWC-0311' });
    await user.click(screen.getByRole('tab', { name: /Document forensics/ }));
    expect(screen.getByText('The text inside this PDF is not what the page shows')).toBeInTheDocument();
    const flag = screen.getByText('Text differs from what the page shows').closest('li');
    expect(flag).toHaveTextContent('text-layer-visual-mismatch');
  });

  it('prompts an eyes-on check where the value could not be seen on the page', async () => {
    renderApp(`/invoices/${IDS.invoices.threshold}/review`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Review the extracted fields' });
    const prompt = screen.getByText('Check these values against the page yourself').closest<HTMLElement>('.alert')!;
    expect(within(prompt).getByRole('listitem')).toHaveTextContent('Total amount');

    const card = screen.getByRole('heading', { level: 3, name: 'Total amount' }).closest('li') as HTMLElement;
    expect(within(card).getByText('Not visible on the page')).toBeInTheDocument();
    expect(within(card).getByText(/Compare it with the page image yourself/)).toBeInTheDocument();
    expect(within(card).getByText('Confidence 30% – low')).toBeInTheDocument();
  });
});

describe('SPF boundary trust (boundary_trust)', () => {
  const base: EmailAuthView = {
    present: true,
    from_address: 'accounts@example.co.uk',
    from_display_name: 'Accounts',
    from_domain: 'example.co.uk',
    reply_to_domain: null,
    return_path_domain: 'example.co.uk',
    spf: 'pass',
    dkim: 'pass',
    dkim_domain: 'example.co.uk',
    dmarc: 'pass',
    dmarc_policy: 'reject',
    lookalike: null,
    domain_age_days: 4000,
    findings: [],
    boundary_trust: null,
  };

  it.each([
    ['sealed', 'SPF verified from sealed headers'],
    ['uploaded', 'SPF evaluated from uploaded headers (unverifiable)'],
    ['absent', 'SPF could not be evaluated (no boundary headers)'],
  ] as const)('%s → "%s"', (trust, text) => {
    render(<EmailTab email={{ ...base, boundary_trust: trust }} />);
    expect(screen.getByText(text)).toBeInTheDocument();
  });

  it('says nothing for records without the field, and shows a newer value verbatim', () => {
    const { unmount } = render(<EmailTab email={base} />);
    expect(screen.queryByText(/headers/)).not.toBeInTheDocument();
    unmount();
    render(<EmailTab email={{ ...base, boundary_trust: 'notarised' as EmailAuthView['boundary_trust'] }} />);
    expect(screen.getByText('Boundary header trust: notarised')).toBeInTheDocument();
  });

  it('a DMARC temporary error (DMARC_TEMPERROR) renders like every other finding: catalogue title, severity in words', () => {
    render(<EmailTab email={{ ...base, dmarc: 'temperror', findings: ['DMARC_TEMPERROR', 'DMARC_WEAK_POLICY'] }} />);
    const findings = screen.getAllByRole('listitem');
    expect(findings.map((item) => item.textContent)).toEqual(['MediumDMARC could not be checked', 'LowWeak DMARC policy']);
    expect(screen.getByRole('heading', { level: 3, name: 'DMARC could not be checked' })).toBeInTheDocument();
    expect(screen.queryByText('DMARC_TEMPERROR')).not.toBeInTheDocument();
    // The DMARC row says what happened in words, not only by colour.
    const row = screen.getByRole('rowheader', { name: 'DMARC' }).closest('tr');
    expect(row).toHaveTextContent('Temporary error');
  });

  it('is shown for the seeded lookalike email, which arrived through the sealing gateway', async () => {
    const { user } = renderApp(`/invoices/${IDS.invoices.lookalike}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    await user.click(screen.getByRole('tab', { name: /Email authentication/ }));
    expect(screen.getByText('SPF verified from sealed headers')).toBeInTheDocument();
  });
});

describe('model score and the hold threshold that was applied', () => {
  it('prints "model score N / hold threshold T" and what it meant', async () => {
    renderApp(`/invoices/${IDS.invoices.lookalike}`, { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1047' });
    const model = screen.getByText('Model', { selector: 'dt' }).nextElementSibling as HTMLElement;
    expect(model).toHaveTextContent('Model score 96 / hold threshold 55 – at or above the threshold, so the model alone requires a hold');
  });

  it('says "rules only" when no model scored the invoice', async () => {
    const app = renderApp(`/invoices/${IDS.invoices.routine}`, { as: 'clerk.amy' });
    const invoice = app.server.db.invoices.find((inv) => inv.id === IDS.invoices.routine);
    if (invoice?.risk) invoice.risk = { ...invoice.risk, scorer: 'rules-only', ml_probability: null, ml_score: null, hold_threshold_applied: null };
    await screen.findByRole('heading', { level: 1, name: 'Invoice ACM-1046' });
    const model = screen.getByText('Model', { selector: 'dt' }).nextElementSibling as HTMLElement;
    expect(model).toHaveTextContent('Not available (rules only)');
  });
});

describe('reason codes newer than this build', () => {
  it('render as their code, with a generic explanation where an acknowledgement is required', async () => {
    // Stage 2 (the checker) is where acknowledgements are collected.
    const app = renderApp(`/invoices/${IDS.invoices.stage1}`, { as: 'approver.ben' });
    const invoice = app.server.db.invoices.find((inv) => inv.id === IDS.invoices.stage1);
    const future = 'QUANTUM_INVOICE_SIGNAL' as ReasonCode;
    if (invoice?.risk) {
      invoice.risk.reasons.push({ code: future, title: '', severity: 'high', source: 'rule', contribution: 0.7, detail: '' });
      invoice.required_acknowledgements = [future];
    }
    await screen.findByRole('heading', { level: 1, name: 'Invoice NWL-2288' });
    expect(screen.getByRole('heading', { level: 3, name: 'QUANTUM_INVOICE_SIGNAL' })).toBeInTheDocument();

    await app.user.click(screen.getByRole('button', { name: 'Sign stage 2' }));
    const dialog = within(await findDialog('Sign this invoice'));
    await app.user.click(dialog.getByRole('radio', { name: 'Approve' }));
    const box = dialog.getByRole('checkbox', { name: 'I acknowledge: QUANTUM_INVOICE_SIGNAL' });
    expect(box).toHaveAccessibleDescription(/does not describe yet/);
  });
});

describe('round 3: call-back number recently changed (CALLBACK_NUMBER_RECENTLY_CHANGED)', () => {
  it('renders as a critical reason with its catalogue wording, and must be acknowledged at stage 2', async () => {
    const app = renderApp(`/invoices/${IDS.invoices.stage1}`, { as: 'approver.ben' });
    const invoice = app.server.db.invoices.find((inv) => inv.id === IDS.invoices.stage1);
    const code: ReasonCode = 'CALLBACK_NUMBER_RECENTLY_CHANGED';
    if (invoice?.risk) {
      invoice.risk.reasons.unshift({ code, title: 'Call-back number recently changed', severity: 'critical', source: 'rule', contribution: 1, detail: '' });
      invoice.required_acknowledgements = [code, ...invoice.required_acknowledgements];
    }
    await screen.findByRole('heading', { level: 1, name: 'Invoice NWL-2288' });
    const heading = screen.getByRole('heading', { level: 3, name: 'Call-back number recently changed' });
    expect(heading.closest('li')).toHaveTextContent(/^Critical/);

    await app.user.click(screen.getByRole('button', { name: 'Sign stage 2' }));
    const dialog = within(await findDialog('Sign this invoice'));
    await app.user.click(dialog.getByRole('radio', { name: 'Approve' }));
    const box = dialog.getByRole('checkbox', { name: 'I acknowledge: Call-back number recently changed' });
    expect(box).toHaveAccessibleDescription(/^The supplier's call-back numbers changed shortly before this change of bank details - the classic e-mail compromise sequence/);
    expect(box).not.toBeChecked();
  });
});

describe('email authentication ignored for a document that was not attached to the email', () => {
  it('says so before the results, and marks the tab and the results table', async () => {
    const { user } = renderApp(`/invoices/${IDS.invoices.threshold}`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Invoice KIT-7790' });
    const tab = screen.getByRole('tab', { name: /Email authentication/ });
    expect(tab).toHaveTextContent('Ignored');
    await user.click(tab);
    expect(screen.getByText('The invoice document was not attached to this email')).toBeInTheDocument();
    expect(screen.getByRole('table', { name: /not applied to the invoice document/ })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 3, name: 'Document not attached to the email' })).toBeInTheDocument();
  });
});

describe('account holder name masked by default', () => {
  it('appears in full only after an audited reveal', async () => {
    const { user } = renderApp(`/invoices/${IDS.invoices.lookalike}?tab=mandate`, { as: 'clerk.amy' });
    const table = await screen.findByRole('table', { name: /Ledger mandate/ });
    expect(table.textContent).not.toContain('OFFICE SUPPLIES');
    expect(within(table).getByRole('row', { name: /Account name/ }).textContent).toContain('A*** O***** S*******');

    await user.click(screen.getAllByRole('button', { name: 'Reveal for verification' })[0]!);
    const dialog = within(await findDialog('Reveal bank details for verification'));
    await user.click(dialog.getByRole('radio', { name: /Verifying the payment details/ }));
    await user.click(dialog.getByRole('button', { name: 'Reveal and record access' }));
    await screen.findByText('Full bank details are visible');
    expect(screen.getByRole('table', { name: /Ledger mandate/ }).textContent).toContain('ACME OFFICE SUPPLIES LTD');
  });
});

describe('audit chain: events the application did not write', () => {
  it('names a MAC failure as tampering', async () => {
    const server = createMockServer();
    server.setTampered(true);
    const { user } = renderApp('/audit', { as: 'auditor.sam', server });
    await screen.findByRole('heading', { level: 1, name: 'Security audit' });
    await user.click(screen.getByRole('button', { name: 'Verify the chain now' }));
    expect(await screen.findByText(/At least one event was not written by PayCheck/)).toBeInTheDocument();
    expect(screen.getByText(/Event was not written by PayCheck \(its authentication code is invalid\)/)).toBeInTheDocument();
  });
});

