/**
 * Audit-chain integrity view (security review round 2): verification status, per-class totals, each problem's
 * class and recording checkpoint, and each checkpoint's format, re-verified segment and signed anomaly runs.
 */
import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ChainVerificationStatus } from '../../api/types';
import { AUDIT_ACTION_LABELS } from '../../lib/labels';
import { createMockServer } from '../../mocks/server';
import { renderApp } from '../../test/render';
import { chainStatus, problemsCaption } from './AuditPage';

async function openAudit(state: ChainVerificationStatus = 'intact') {
  const server = createMockServer();
  server.setChainState(state);
  const app = renderApp('/audit', { as: 'auditor.sam', server });
  await screen.findByRole('heading', { level: 1, name: 'Security audit' });
  await screen.findByRole('table', { name: /Signed checkpoints/ });
  return app;
}

async function verify(state: ChainVerificationStatus = 'intact') {
  const app = await openAudit(state);
  await app.user.click(screen.getByRole('button', { name: 'Verify the chain now' }));
  return app;
}

/** The value beside a term in a DefinitionList. */
function definition(term: string): HTMLElement {
  return screen.getByText(term, { selector: 'dt' }).nextElementSibling as HTMLElement;
}

/** The newest version-2 checkpoint, which the mock's known-anomalies state uses as the recorder. */
function recorder(server: ReturnType<typeof createMockServer>) {
  const checkpoint = [...server.db.checkpoints].reverse().find((c) => c.version === 2 && c.since !== null);
  return { seq: checkpoint?.seq ?? -1, forgedSeq: (checkpoint?.since ?? -2) + 1 };
}

describe('audit chain verification', () => {
  it('intact: an all-clear, with every class total at zero', async () => {
    await verify();
    const title = await screen.findByText('The audit chain is intact');
    expect(title.closest('.alert')).toHaveClass('alert--success');
    expect(definition('Result')).toHaveTextContent('Intact');
    for (const term of ['Problems found', 'Structural (hash chain altered)', 'Authenticity (not written by PayCheck)', 'Not recorded by any checkpoint']) {
      expect(definition(term)).toHaveTextContent(/^0$/);
    }
    expect(screen.queryByRole('table', { name: /Problems found/ })).not.toBeInTheDocument();
    expect(await screen.findByText(/^Audit chain intact: \d+ events checked\.$/, { selector: '[data-testid="announcer-polite"]' })).toBeInTheDocument();
  });

  it('known anomalies: never an all-clear; forged events exist, and each says which signed checkpoint recorded it', async () => {
    const { server } = await verify('known_anomalies');
    const { seq, forgedSeq } = recorder(server);
    const title = await screen.findByText('Known anomalies: the chain contains forged or altered events');
    const alert = title.closest('.alert');
    expect(alert).toHaveClass('alert--warning');
    expect(alert).not.toHaveClass('alert--success');
    expect(alert).toHaveTextContent(
      "The chain's structure is intact, but it contains forged or altered events (1 in total): a signed checkpoint recorded each of them, and raised a security alert, when it was found, so none is new - but none of them can be trusted.",
    );
    expect(definition('Result')).toHaveTextContent('Known anomalies');
    expect(definition('Problems found')).toHaveTextContent(/^1$/);
    expect(definition('Structural (hash chain altered)')).toHaveTextContent(/^0$/);
    expect(definition('Authenticity (not written by PayCheck)')).toHaveTextContent(/^1$/);
    expect(definition('Not recorded by any checkpoint')).toHaveTextContent(/^0$/);

    const problems = screen.getByRole('table', { name: 'Problems found' });
    const row = within(problems).getByRole('row', { name: /Authenticity/ });
    expect(row).toHaveTextContent(`#${String(forgedSeq)}`);
    expect(within(row).getByText('Authenticity')).toBeInTheDocument();
    expect(within(row).getByText(`Recorded by checkpoint #${String(seq)}`)).toBeInTheDocument();

    const checkpoints = screen.getByRole('table', { name: /Signed checkpoints/ });
    const recording = within(checkpoints).getByRole('rowheader', { name: `#${String(seq)}` }).closest('tr') as HTMLElement;
    expect(within(recording).getByRole('listitem')).toHaveTextContent(`Event #${String(forgedSeq)}: not written by PayCheck (authentication code invalid)`);
    expect(await screen.findByText(/^Audit chain verified with known anomalies/, { selector: '[data-testid="announcer-polite"]' })).toBeInTheDocument();
  });

  it('integrity problem: structural damage and new anomalies, announced assertively; signing is refused', async () => {
    const { user } = await verify('integrity_problem');
    const title = await screen.findByText('Integrity problem: treat this as a security incident');
    const alert = title.closest('.alert');
    expect(alert).toHaveClass('alert--danger');
    expect(alert).toHaveTextContent(/2 structural problems: the hash chain itself was altered\. PayCheck refuses to sign new checkpoints/);
    expect(alert).toHaveTextContent(/2 anomalies not recorded by any signed checkpoint yet/);
    expect(alert).toHaveTextContent(/At least one event was not written by PayCheck/);
    expect(definition('Structural (hash chain altered)')).toHaveTextContent(/^2$/);
    expect(definition('Authenticity (not written by PayCheck)')).toHaveTextContent(/^2$/);
    expect(definition('Not recorded by any checkpoint')).toHaveTextContent(/^4$/);

    const problems = screen.getByRole('table', { name: 'Problems found' });
    const classes = within(problems).getAllByRole('row').slice(1).map((r) => within(r).getAllByRole('cell')[2]?.textContent);
    expect(classes).toEqual(['Structural', 'Structural', 'Authenticity', 'Authenticity']);
    expect(within(problems).getAllByText('Not recorded by any checkpoint')).toHaveLength(4);
    expect(await screen.findByText(/^Audit chain integrity problem: 4 problems found, 4 not recorded/, { selector: '[data-testid="announcer-assertive"]' })).toBeInTheDocument();

    // A checkpoint row whose signature fails: its segment and anomaly record are not trusted, and it says so.
    const checkpoints = screen.getByRole('table', { name: /Signed checkpoints/ });
    const forged = within(checkpoints).getByText('Signature INVALID').closest('tr') as HTMLElement;
    expect(forged).toHaveClass('row--invalid');
    expect(within(forged).getByText("Not shown: anomalies are listed only when the checkpoint's own signature verifies")).toBeInTheDocument();
    expect(within(forged).getByText('Not trusted: the signature does not verify')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Sign a checkpoint now' }));
    expect((await screen.findByText('The checkpoint was not created')).closest('.alert')).toHaveTextContent(/integrity check failed/);
  });
});

describe('checkpoints', () => {
  it("shows each checkpoint's version, the events it re-verified and the anomalies it recorded", async () => {
    const { user, server } = await openAudit();
    const table = screen.getByRole('table', { name: /Signed checkpoints/ });
    const sorted = [...server.db.checkpoints].sort((a, b) => a.seq - b.seq);
    const legacy = sorted[0];
    const latest = sorted.at(-1);
    expect(legacy?.version).toBe(1);
    expect(latest?.version).toBe(2);
    const legacyRow = within(table).getByRole('rowheader', { name: `#${String(legacy?.seq)}` }).closest('tr') as HTMLElement;
    expect(within(legacyRow).getByText('1 (legacy)')).toBeInTheDocument();
    expect(within(legacyRow).getAllByText('Not recorded by version 1')).toHaveLength(2);
    const latestRow = within(table).getByRole('rowheader', { name: `#${String(latest?.seq)}` }).closest('tr') as HTMLElement;
    expect(within(latestRow).getAllByRole('cell')[1]).toHaveTextContent(/^2$/);
    expect(within(latestRow).getByText(`#${String((latest?.since ?? 0) + 1)}–#${String(latest?.seq)}`)).toBeInTheDocument();
    expect(within(latestRow).getByText('None found')).toBeInTheDocument();
    expect(screen.getByText(/that record is shown only when the checkpoint's own signature verifies/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Sign a checkpoint now' }));
    const created = server.db.checkpoints.at(-1);
    expect(created).toMatchObject({ version: 2, since: latest?.seq, anomalies: [] });
    expect(await screen.findByText(`Checkpoint signed at event ${String(created?.seq)}.`, { selector: '[data-testid="announcer-polite"]' })).toBeInTheDocument();
  });

  it('words a capped problem list, reads an unknown status conservatively and labels the new audit actions', () => {
    expect(problemsCaption(4, 4)).toBe('Problems found');
    expect(problemsCaption(200, 1234)).toBe('Problems found: the first 200 of 1,234, structural problems first');
    const unknown = 'quarantined' as unknown as ChainVerificationStatus;
    expect(chainStatus({ status: unknown, ok: true })).toBe('intact');
    expect(chainStatus({ status: unknown, ok: false })).toBe('integrity_problem');
    expect(AUDIT_ACTION_LABELS['security.audit_event_forged']).toBe('Security: forged or altered audit events recorded by a checkpoint');
    expect(AUDIT_ACTION_LABELS['audit.witness.rotated']).toBe('Checkpoint witness file rotated');
  });
});
