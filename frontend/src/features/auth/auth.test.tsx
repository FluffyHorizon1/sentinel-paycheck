import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { freshCode, MOCK_PASSWORD, renderApp } from '../../test/render';
import { qrImageSource } from './MfaPage';

describe('sign-in: password then MFA', () => {
  it('walks login → MFA verify → the clerk start page', async () => {
    const { user } = renderApp('/queue');

    // Unauthenticated deep link lands on the sign-in page.
    expect(await screen.findByRole('heading', { level: 1, name: 'Sign in to PayCheck' })).toBeInTheDocument();
    const username = screen.getByLabelText('Username');
    const password = screen.getByLabelText('Password');
    expect(username).toHaveAttribute('autocomplete', 'username');
    expect(password).toHaveAttribute('autocomplete', 'current-password');

    await user.type(username, 'clerk.amy');
    await user.type(password, MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(await screen.findByRole('heading', { level: 1, name: 'Two-step verification' })).toBeInTheDocument();
    const code = screen.getByLabelText('6-digit code');
    expect(code).toHaveAttribute('autocomplete', 'one-time-code');
    expect(code).toHaveAttribute('inputmode', 'numeric');

    await user.type(code, freshCode());
    await user.click(screen.getByRole('button', { name: 'Verify and sign in' }));

    // Back to the originally requested page, now with role-specific navigation.
    expect(await screen.findByRole('heading', { level: 1, name: 'Approval queue' })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Primary' })).toBeInTheDocument();
  });

  it('shows one uniform message for a wrong password and clears the password field', async () => {
    const { user } = renderApp('/login');
    await user.type(await screen.findByLabelText('Username'), 'clerk.amy');
    await user.type(screen.getByLabelText('Password'), 'not-the-password');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('The username or password is not correct.');
    expect(screen.getByLabelText('Password')).toHaveValue('');
    expect(screen.getByLabelText('Password')).toHaveFocus();
  });

  it('validates empty fields with an error summary linked to each control (WCAG 3.3.1)', async () => {
    const { user } = renderApp('/login');
    await user.click(await screen.findByRole('button', { name: 'Continue' }));
    const summary = await screen.findByRole('alert');
    expect(within(summary).getByRole('link', { name: /Enter your username/ })).toHaveAttribute('href', '#login-username');
    const username = screen.getByLabelText('Username');
    expect(username).toHaveAttribute('aria-invalid', 'true');
    expect(username.getAttribute('aria-describedby')).toContain('login-username-error');
    expect(summary).toHaveFocus();
  });

  it('allows pasting the one-time code (accessible authentication, WCAG 3.3.8)', async () => {
    const { user } = renderApp('/login');
    await user.type(await screen.findByLabelText('Username'), 'clerk.dan');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    const code = await screen.findByLabelText('6-digit code');

    // Nothing cancels the paste event...
    const pasteEvent = new Event('paste', { bubbles: true, cancelable: true });
    code.dispatchEvent(pasteEvent);
    expect(pasteEvent.defaultPrevented).toBe(false);
    // ...and a pasted "123 456" style value is normalised rather than rejected.
    await user.click(code);
    await user.paste('482 913');
    expect(code).toHaveValue('482913');
  });

  it('enrols an authenticator: QR as an <img> data URL (never injected markup) plus the manual key', async () => {
    const { user } = renderApp('/login');
    await user.type(await screen.findByLabelText('Username'), 'new.starter');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(await screen.findByRole('heading', { level: 1, name: 'Set up two-step verification' })).toBeInTheDocument();
    const qr = await screen.findByRole('img', { name: /QR code that adds PayCheck/ });
    const src = qr.getAttribute('src') ?? '';
    expect(src.startsWith('data:image/svg+xml;base64,')).toBe(true);
    // The server markup (which in the mock even contains a <script>) is never parsed into the page.
    expect(document.querySelector('main svg script')).toBeNull();
    expect(document.querySelectorAll('script')).toHaveLength(0);
    expect((window as unknown as Record<string, unknown>)['__qrScriptRan']).toBeUndefined();
    expect(atob(src.split(',')[1] ?? '')).toContain('<svg');

    expect(screen.getByText(/Set-up key/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('6-digit code'), freshCode());
    await user.click(screen.getByRole('button', { name: 'Confirm and continue' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Approval queue' })).toBeInTheDocument();
  });

  it('refuses QR markup that is not a bounded SVG document', () => {
    expect(qrImageSource('<svg xmlns="http://www.w3.org/2000/svg"></svg>')).toMatch(/^data:image\/svg\+xml;base64,/);
    expect(qrImageSource('<img src=x onerror=alert(1)>')).toBeNull();
    expect(qrImageSource(`<svg>${'x'.repeat(300 * 1024)}</svg>`)).toBeNull();
  });

  it('keeps the CSRF token and session out of web storage and cookies readable by script', async () => {
    const { user } = renderApp('/login');
    await user.type(await screen.findByLabelText('Username'), 'clerk.amy');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.type(await screen.findByLabelText('6-digit code'), freshCode());
    await user.click(screen.getByRole('button', { name: 'Verify and sign in' }));
    await screen.findByRole('heading', { level: 1, name: 'Approval queue' });

    const stored = [...Object.keys(window.localStorage), ...Object.keys(window.sessionStorage)];
    expect(stored.every((key) => key === 'paycheck.ui-preferences.v1')).toBe(true);
    expect(document.cookie).toBe('');
  });

  it('signs out from the header and returns to sign-in with a notice', async () => {
    const { user } = renderApp('/queue', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Approval queue' });
    await user.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Sign in to PayCheck' })).toBeInTheDocument();
    expect(screen.getByText('You have signed out.')).toBeInTheDocument();
  });

  it('a locked account gets the lockout message', async () => {
    const { user } = renderApp('/login');
    await user.type(await screen.findByLabelText('Username'), 'locked.lee');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    fireEvent.submit(screen.getByRole('form', { name: 'Sign in' }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/temporarily locked/);
    });
  });
});
