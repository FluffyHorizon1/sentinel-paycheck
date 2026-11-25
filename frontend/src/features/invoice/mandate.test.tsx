import { act, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { findDialog, IDS, renderApp } from '../../test/render';

const INVOICE = IDS.invoices.lookalike; // incoming 04-00-04 / 71239904 vs ledger 60-16-13 / 31926819

describe('bank mandate diff inspector', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('is masked by default, reveals for a stated purpose, counts down and re-masks', async () => {
    const { user } = renderApp(`/invoices/${INVOICE}?tab=mandate`, {
      as: 'clerk.amy',
      serverOptions: { revealSeconds: 90 },
      advanceTimers: (ms) => vi.advanceTimersByTime(ms),
    });
    const table = await screen.findByRole('table', { name: /Ledger mandate/ });

    // Masked: only the last digits are present anywhere on the page.
    expect(document.body.textContent).not.toContain('71239904');
    expect(document.body.textContent).not.toContain('31926819');
    const accountRow = within(table).getByRole('row', { name: /Account number/ });
    expect(accountRow.textContent).toContain('681');
    expect(accountRow.textContent).toContain('904');
    expect(accountRow.textContent).toContain('Changed – 4 of 8 characters differ');
    expect(within(table).getAllByText(/Changed/).length).toBeGreaterThan(0);
    // Change marked with semantic <del>/<ins> plus text, not colour alone.
    expect(table.querySelector('del.diff-del')).not.toBeNull();
    expect(table.querySelector('ins.diff-ins')).not.toBeNull();
    // Screen readers get the plain value and a positional summary instead of the fragmented diff.
    expect(accountRow.textContent).toContain('(characters 5\u20138)');
    expect(accountRow.querySelector('del')?.closest('[aria-hidden="true"]')).not.toBeNull();

    await user.click(screen.getAllByRole('button', { name: 'Reveal for verification' })[0]!);
    const dialog = within(await findDialog('Reveal bank details for verification'));
    await user.click(dialog.getByRole('button', { name: 'Reveal and record access' }));
    expect(dialog.getByText('Choose why you need to see the full bank details', { selector: 'a' })).toBeInTheDocument();
    await user.click(dialog.getByRole('radio', { name: /Verifying the payment details/ }));
    await user.click(dialog.getByRole('button', { name: 'Reveal and record access' }));

    expect(await screen.findByText('Full bank details are visible')).toBeInTheDocument();
    expect(document.body.textContent).toContain('71239904');
    expect(document.body.textContent).toContain('31926819');
    expect(screen.getByTestId('reveal-countdown')).toHaveTextContent('1:30');

    await act(async () => {
      vi.advanceTimersByTime(30_000);
      await Promise.resolve();
    });
    expect(screen.getByTestId('reveal-countdown')).toHaveTextContent('1:00');

    await act(async () => {
      vi.advanceTimersByTime(61_000);
      await Promise.resolve();
    });
    expect(screen.queryByText('Full bank details are visible')).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain('71239904');
    expect(document.body.textContent).not.toContain('31926819');
    await waitFor(() => {
      expect(screen.getByTestId('announcer-polite')).toHaveTextContent(/masked again/);
    });
  });

  it('caps an implausible server reveal window at five minutes', async () => {
    const { user } = renderApp(`/invoices/${INVOICE}?tab=mandate`, {
      as: 'clerk.amy',
      serverOptions: { revealSeconds: 86_400 },
      advanceTimers: (ms) => vi.advanceTimersByTime(ms),
    });
    await screen.findByRole('table', { name: /Ledger mandate/ });
    await user.click(screen.getAllByRole('button', { name: 'Reveal for verification' })[0]!);
    const dialog = within(await findDialog('Reveal bank details for verification'));
    await user.click(dialog.getByRole('radio', { name: /Audit or fraud investigation/ }));
    await user.click(dialog.getByRole('button', { name: 'Reveal and record access' }));
    expect(await screen.findByTestId('reveal-countdown')).toHaveTextContent('5:00');
  });

  it('"Mask now" discards the revealed values immediately', async () => {
    const { user } = renderApp(`/invoices/${INVOICE}?tab=mandate`, { as: 'approver.ben', advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
    await screen.findByRole('table', { name: /Ledger mandate/ });
    await user.click(screen.getAllByRole('button', { name: 'Reveal for verification' })[0]!);
    const dialog = within(await findDialog('Reveal bank details for verification'));
    await user.click(dialog.getByRole('radio', { name: /Reading details to the supplier/ }));
    await user.click(dialog.getByRole('button', { name: 'Reveal and record access' }));
    await screen.findByText('Full bank details are visible');
    await user.click(screen.getByRole('button', { name: 'Mask now' }));
    expect(document.body.textContent).not.toContain('71239904');
  });

  it('auditors can read the diff but are never offered a reveal', async () => {
    renderApp(`/invoices/${INVOICE}?tab=mandate`, { as: 'auditor.sam' });
    await screen.findByRole('table', { name: /Ledger mandate/ });
    expect(screen.queryByRole('button', { name: 'Reveal for verification' })).not.toBeInTheDocument();
  });
});
