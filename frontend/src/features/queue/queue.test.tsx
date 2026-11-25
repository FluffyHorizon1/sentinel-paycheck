import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { renderApp } from '../../test/render';

async function openQueue() {
  const app = renderApp('/queue', { as: 'clerk.amy' });
  const table = await screen.findByRole('table', { name: /Invoices/ });
  const links = within(table).getAllByRole('link');
  return { ...app, table, links };
}

describe('approval queue', () => {
  it('sorts by risk, combines icon + text + colour in band badges, and paginates', async () => {
    const { table } = await openQueue();
    const rows = within(table).getAllByRole('row').slice(1);
    // Unscored invoices (analysis failed) sort first: they cannot be assessed and need attention.
    const scored = rows.filter((row) => !row.textContent.includes('Not scored'));
    expect(scored[0]?.textContent).toContain('Critical 96');
    // Band text is always present next to the score - never colour alone.
    expect(within(table).getAllByText('Critical').length).toBeGreaterThan(0);
    expect(table.querySelector('.badge--band-critical svg')).not.toBeNull();
    expect(screen.getByRole('navigation', { name: 'Invoice pages' })).toHaveTextContent(/Showing 1–25 of \d+/);
  });

  it('summary tiles filter the queue', async () => {
    const { user } = await openQueue();
    await user.click(screen.getByRole('button', { name: /Held for callback/ }));
    const table = await screen.findByRole('table', { name: /Held for callback/ });
    for (const row of within(table).getAllByRole('row').slice(1)) expect(row.textContent).toContain('Held for callback');
  });

  it('moves between invoices with arrow keys and j/k only while focus is in the table', async () => {
    const { user, links } = await openQueue();
    links[0]?.focus();
    await user.keyboard('j');
    expect(links[1]).toHaveFocus();
    await user.keyboard('{ArrowDown}');
    expect(links[2]).toHaveFocus();
    await user.keyboard('k');
    expect(links[1]).toHaveFocus();
    await user.keyboard('{Home}');
    expect(links[0]).toHaveFocus();

    // Outside the table the same key does nothing (WCAG 2.1.4: shortcuts are scoped).
    const search = screen.getByLabelText(/Invoice number or supplier/);
    search.focus();
    await user.keyboard('j');
    expect(search).toHaveValue('j');
  });

  it('single-key shortcuts can be switched off, arrow keys keep working', async () => {
    const { user, unmount } = renderApp('/account', { as: 'clerk.amy' });
    await user.click(await screen.findByRole('checkbox', { name: /Single-key shortcuts/ }));
    expect(window.localStorage.getItem('paycheck.ui-preferences.v1')).toBe('{"theme":"system","shortcuts":false}');
    unmount();

    const { links, user: user2 } = await openQueue();
    links[0]?.focus();
    await user2.keyboard('j');
    expect(links[0]).toHaveFocus();
    await user2.keyboard('{ArrowDown}');
    expect(links[1]).toHaveFocus();
  });

  it('keeps filters in the URL-driven form and reports the result count politely', async () => {
    const { user } = await openQueue();
    await user.selectOptions(screen.getByLabelText('Risk band'), 'LOW');
    await user.click(screen.getByRole('button', { name: 'Apply filters' }));
    expect(await screen.findByRole('table', { name: /Low risk/ })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByTestId('announcer-polite').textContent).toMatch(/invoices? found/);
    });
  });
});
