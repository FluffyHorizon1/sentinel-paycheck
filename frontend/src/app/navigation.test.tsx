import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { renderApp } from '../test/render';

const ALL = ['Approval queue', 'Upload invoice', 'Suppliers', 'Payment batches', 'Fraud analytics', 'Security audit', 'User administration'];

async function navLinks(as: string, path = '/') {
  renderApp(path, { as });
  const nav = await screen.findByRole('navigation', { name: 'Primary' });
  return within(nav)
    .getAllByRole('link')
    .map((link) => link.textContent);
}

describe('role-based navigation', () => {
  it.each([
    ['clerk.amy', ['Approval queue', 'Upload invoice', 'Suppliers', 'Fraud analytics']],
    ['approver.ben', ['Approval queue', 'Suppliers', 'Payment batches', 'Fraud analytics']],
    ['auditor.sam', ['Approval queue', 'Suppliers', 'Payment batches', 'Fraud analytics', 'Security audit']],
    ['admin.eve', ['User administration']],
  ])('%s sees exactly their areas', async (as, expected) => {
    const links = await navLinks(as);
    expect(links).toEqual(expected);
    for (const hidden of ALL.filter((name) => !expected.includes(name))) expect(links).not.toContain(hidden);
  });

  it('sends each role to its own start page', async () => {
    renderApp('/', { as: 'admin.eve' });
    expect(await screen.findByRole('heading', { level: 1, name: 'User administration' })).toBeInTheDocument();
  });

  it('shows a friendly explanation for a page the role cannot use', async () => {
    renderApp('/audit', { as: 'clerk.amy' });
    expect(await screen.findByRole('heading', { level: 1, name: "You don't have access to this page" })).toBeInTheDocument();
    expect(screen.getByText('Security auditor')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Go to your start page' })).toHaveAttribute('href', '/queue');
  });

  it('admins cannot reach finance pages even by URL', async () => {
    renderApp('/payments', { as: 'admin.eve' });
    expect(await screen.findByRole('heading', { level: 1, name: "You don't have access to this page" })).toBeInTheDocument();
  });

  it('marks the current page in the navigation', async () => {
    renderApp('/suppliers', { as: 'clerk.amy' });
    const nav = await screen.findByRole('navigation', { name: 'Primary' });
    expect(within(nav).getByRole('link', { name: 'Suppliers' })).toHaveAttribute('aria-current', 'page');
  });

  it('keeps the help link in the same place signed in and signed out (WCAG 3.2.6)', async () => {
    const signedOut = renderApp('/login');
    const outBanner = await screen.findByRole('banner');
    expect(within(outBanner).getByRole('link', { name: 'Help' })).toHaveAttribute('href', '/help');
    signedOut.unmount();
    renderApp('/queue', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Approval queue' });
    expect(within(screen.getByRole('banner')).getByRole('link', { name: 'Help' })).toHaveAttribute('href', '/help');
  });

  it('provides a skip link to the main landmark', async () => {
    const { user } = renderApp('/queue', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Approval queue' });
    await user.tab();
    const skip = screen.getByRole('link', { name: 'Skip to main content' });
    expect(skip).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(screen.getByRole('main')).toHaveFocus();
  });
});
