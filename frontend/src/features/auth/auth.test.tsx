import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ApiError, setCsrfToken, setTransport } from '../../api/client';
import { api } from '../../api/endpoints';
import { createMockServer } from '../../mocks/server';
import { errorMessage } from '../../lib/errors';
import { freshCode, IDS, MOCK_PASSWORD, renderApp } from '../../test/render';
import { loginErrors } from './LoginPage';
import { qrImageSource } from './MfaPage';

const NEW_PASSWORD = 'harbour lights over copper kettles';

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
    const { user, server } = renderApp('/login');
    const starter = server.db.users.find((u) => u.username === 'new.starter');
    if (starter) starter.must_change_password = false; // the forced password change is covered below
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

  it('a locked account gets a lockout message that does not confirm the account exists', async () => {
    const { user } = renderApp('/login');
    await user.type(await screen.findByLabelText('Username'), 'locked.lee');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    fireEvent.submit(screen.getByRole('form', { name: 'Sign in' }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/Sign-in is temporarily blocked/);
    });
    expect(screen.getByRole('alert')).not.toHaveTextContent(/account/i);
    // The wait comes from Retry-After (the block doubles each time), never a fixed figure.
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Sign-in is temporarily blocked after repeated failed attempts. Try again later - in about 20 minutes - or ask your administrator to lift the block.',
    );
    expect(screen.getByRole('alert')).not.toHaveTextContent(/15 minutes/);
  });

  it('words a block without Retry-After as "try again later", and every 401 the same way', () => {
    expect(loginErrors(new ApiError(423, 'ACCOUNT_LOCKED', 'x', null)).ACCOUNT_LOCKED).toBe(
      'Sign-in is temporarily blocked after repeated failed attempts. Try again later, or ask your administrator to lift the block.',
    );
    expect(loginErrors(new ApiError(423, 'ACCOUNT_LOCKED', 'x', null, 7200)).ACCOUNT_LOCKED).toMatch(/Try again later - in about 2 hours - /);
    const errors = loginErrors(null);
    expect(errors.INVALID_CREDENTIALS).toBe(errors.UNAUTHENTICATED);
  });

  it('says to retry shortly when the server is busy with sign-ins (503), and that the attempt was not counted', () => {
    const busy = new ApiError(503, 'SERVICE_BUSY', 'The service is busy. Please try again in a moment.', 'r-1', 3);
    expect(errorMessage(busy, loginErrors(busy))).toBe(
      'PayCheck is busy with other sign-ins right now, so yours was not checked and does not count as a failed attempt. Try again shortly - in 3 seconds.',
    );
    const noWait = new ApiError(503, 'SERVICE_BUSY', 'The service is busy. Please try again in a moment.', 'r-2');
    expect(errorMessage(noWait, loginErrors(noWait))).toMatch(/does not count as a failed attempt\. Try again shortly\.$/);
  });

  it('tells the user where a one-time recovery code goes, and that capitals and dashes do not matter', async () => {
    renderApp('/login');
    expect(await screen.findByLabelText('Password')).toHaveAccessibleDescription(
      'If your administrator gave you a one-time recovery code, enter it here. Capitals do not matter, and the dashes between its four groups can be left out or typed as spaces.',
    );
  });
});

describe('after an authenticator reset: signing in with the one-time recovery code', () => {
  /** An administrator resets Dan's authenticator; the code is what they would read out over the phone. */
  async function resetDan(server: ReturnType<typeof createMockServer>): Promise<string> {
    server.signIn('admin.eve');
    setTransport(server.transport);
    setCsrfToken((await api.session()).csrf_token);
    const { recovery_code: code } = await api.resetMfa(IDS.users.dan);
    await api.logout();
    setCsrfToken(null);
    return code;
  }

  async function signInWith(user: ReturnType<typeof renderApp>['user'], password: string) {
    await user.type(await screen.findByLabelText('Username'), 'clerk.dan');
    await user.type(screen.getByLabelText('Password'), password);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
  }

  it('code as the password (any case, no dashes) → new password (the code again) → new authenticator → notices', async () => {
    const server = createMockServer();
    const code = await resetDan(server);
    const { user } = renderApp('/queue', { server });

    await signInWith(user, code.replaceAll('-', '').toLowerCase());
    expect(await screen.findByRole('heading', { level: 1, name: 'Choose a new password' })).toBeInTheDocument();
    expect(screen.getByText(/signed in with a temporary password or a one-time recovery code/)).toBeInTheDocument();
    expect(screen.getByText(/a recovery code cannot be used for another sign-in/)).toBeInTheDocument();
    const current = screen.getByLabelText('Temporary password or recovery code');
    expect(current).toHaveAccessibleDescription(/In a recovery code capitals do not matter, and the dashes between its groups can be left out or typed as spaces/);

    await user.type(current, code.replaceAll('-', ' '));
    await user.type(screen.getByLabelText('New password'), NEW_PASSWORD);
    await user.type(screen.getByLabelText('Confirm new password'), NEW_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));

    // No authenticator any more: enrolment comes after the change.
    expect(await screen.findByRole('heading', { level: 1, name: 'Set up two-step verification' })).toBeInTheDocument();
    await user.type(await screen.findByLabelText('6-digit code'), freshCode());
    await user.click(screen.getByRole('button', { name: 'Confirm and continue' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Approval queue' })).toBeInTheDocument();

    const notices = await screen.findByRole('region', { name: 'Security notices' });
    for (const text of [
      /^An administrator reset your authenticator and replaced your password with a one-time recovery code\.$/,
      /^A one-time recovery code was used to sign in to your account\.$/,
      /^The password of your account was changed\.$/,
      /^An authenticator app was set up for your account\.$/,
    ]) {
      expect(within(notices).getByText(text)).toBeInTheDocument();
    }
    expect(server.db.users.find((u) => u.username === 'clerk.dan')?.password).toBe(NEW_PASSWORD);
  });

  it('the old password no longer works after the reset', async () => {
    const server = createMockServer();
    await resetDan(server);
    const { user } = renderApp('/login', { server });
    await signInWith(user, MOCK_PASSWORD);
    expect(await screen.findByRole('alert')).toHaveTextContent(/^You could not be signed inThe username or password is not correct\./);
  });

  it('a used or expired code is a plain 401 that mentions both possibilities without saying which', async () => {
    const server = createMockServer();
    const code = await resetDan(server);
    const { user } = renderApp('/login', { server });
    await signInWith(user, code);
    expect(await screen.findByRole('heading', { level: 1, name: 'Choose a new password' })).toBeInTheDocument();
    // Signing out before the change: the redeemed code opens nothing any more.
    await user.click(screen.getByRole('button', { name: 'Sign out' }));
    await signInWith(user, code);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(
      'The username or password is not correct. A one-time recovery code works for one sign-in only, until it expires: if yours was used already or has expired, ask your administrator for a new one.',
    );

    // A fresh code past its expiry is refused the same way.
    const again = await resetDan(server);
    const dan = server.db.users.find((u) => u.username === 'clerk.dan');
    if (dan?.recovery) dan.recovery.expiresAt = Date.now() - 1;
    await signInWith(user, again);
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/^You could not be signed inThe username or password is not correct\./);
    });
  });

  it('the forced change accepts the code only from the session that redeemed it, and says what to enter', async () => {
    const server = createMockServer();
    const code = await resetDan(server);
    const { user } = renderApp('/login', { server });
    await signInWith(user, code);
    await screen.findByRole('heading', { level: 1, name: 'Choose a new password' });
    await user.type(screen.getByLabelText('Temporary password or recovery code'), 'AAAAA-AAAAA-AAAAA-AAAAA');
    await user.type(screen.getByLabelText('New password'), NEW_PASSWORD);
    await user.type(screen.getByLabelText('Confirm new password'), NEW_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));
    expect(await screen.findByText(/^The temporary password or recovery code is not correct\. Enter the one you signed in with just now/)).toBeInTheDocument();
    expect(screen.getByLabelText('Temporary password or recovery code')).toHaveValue('');
  });
});

describe('administrator-set password: change before two-step verification', () => {
  async function signInAsNewStarter() {
    const rendered = renderApp('/queue');
    const { user } = rendered;
    await user.type(await screen.findByLabelText('Username'), 'new.starter');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Choose a new password' })).toBeInTheDocument();
    return rendered;
  }

  it('walks login → choose a new password → authenticator set-up → the originally requested page', async () => {
    const { user, server } = await signInAsNewStarter();
    const csrfBefore = server.csrfToken;

    const current = screen.getByLabelText('Temporary password or recovery code');
    const next = screen.getByLabelText('New password');
    expect(current).toHaveAttribute('autocomplete', 'current-password');
    expect(next).toHaveAttribute('autocomplete', 'new-password');
    expect(screen.getByLabelText('Confirm new password')).toHaveAttribute('autocomplete', 'new-password');

    await user.type(current, MOCK_PASSWORD);
    await user.type(next, NEW_PASSWORD);
    expect(screen.getByText(/Password strength:/).closest('p')).toHaveTextContent('Very strong');
    await user.type(screen.getByLabelText('Confirm new password'), NEW_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));

    // The server rotated the session; the console re-read it (new CSRF token) and moved on to MFA set-up.
    expect(await screen.findByRole('heading', { level: 1, name: 'Set up two-step verification' })).toBeInTheDocument();
    expect(server.csrfToken).not.toBe(csrfBefore);
    expect(server.db.users.find((u) => u.username === 'new.starter')?.password).toBe(NEW_PASSWORD);

    // The confirm request is an unsafe POST: it only succeeds with the rotated token.
    await user.type(await screen.findByLabelText('6-digit code'), freshCode());
    await user.click(screen.getByRole('button', { name: 'Confirm and continue' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Approval queue' })).toBeInTheDocument();
  });

  it('after an administrator reset (authenticator kept): password → code → new password → the requested page', async () => {
    const { user, server } = renderApp('/payments');
    await user.type(await screen.findByLabelText('Username'), 'reset.rita');
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    // The second factor comes first, so the temporary password alone can never set the account's password.
    expect(await screen.findByRole('heading', { level: 1, name: 'Two-step verification' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('6-digit code'), freshCode());
    await user.click(screen.getByRole('button', { name: 'Verify and sign in' }));

    expect(await screen.findByRole('heading', { level: 1, name: 'Choose a new password' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Temporary password or recovery code'), MOCK_PASSWORD);
    await user.type(screen.getByLabelText('New password'), NEW_PASSWORD);
    await user.type(screen.getByLabelText('Confirm new password'), NEW_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));

    expect(await screen.findByRole('heading', { level: 1, name: 'Payment batches' })).toBeInTheDocument();
    expect(server.db.users.find((u) => u.username === 'reset.rita')?.must_change_password).toBe(false);
  });

  it('the server refuses a forced change before the code when the account has an authenticator', async () => {
    const server = createMockServer();
    server.signIn('reset.rita', 'password_change_required', false);
    setTransport(server.transport);
    const session = await api.session();
    setCsrfToken(session.csrf_token);
    await expect(api.changePassword({ current_password: MOCK_PASSWORD, new_password: NEW_PASSWORD })).rejects.toMatchObject({ code: 'MFA_REQUIRED' });
  });

  it.each(['/queue', '/mfa', '/account'])('keeps a session at the password step there: %s redirects to the password page', async (path) => {
    const server = createMockServer();
    server.signIn('new.starter', 'password_change_required');
    renderApp(path, { server });
    expect(await screen.findByRole('heading', { level: 1, name: 'Choose a new password' })).toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: 'Primary' })).not.toBeInTheDocument();
  });

  it('the API itself refuses everything but session, logout and password change in that stage', async () => {
    const server = createMockServer();
    server.signIn('new.starter', 'password_change_required');
    setTransport(server.transport);
    await expect(api.listInvoices({})).rejects.toMatchObject({ status: 403, code: 'PASSWORD_CHANGE_REQUIRED' });
    await expect(api.mfaEnrolment()).rejects.toMatchObject({ code: 'PASSWORD_CHANGE_REQUIRED' });
    await expect(api.session()).resolves.toMatchObject({ stage: 'password_change_required' });
  });

  it('validates the new password against the policy before sending it, and clears secrets after a failure', async () => {
    const { user } = await signInAsNewStarter();
    await user.type(screen.getByLabelText('Temporary password or recovery code'), MOCK_PASSWORD);
    await user.type(screen.getByLabelText('New password'), 'short');
    await user.type(screen.getByLabelText('Confirm new password'), 'different');
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));

    const summary = await screen.findByRole('alert');
    expect(within(summary).getByRole('link', { name: 'Use at least 12 characters' })).toHaveAttribute('href', '#first-password-new');
    expect(within(summary).getByRole('link', { name: 'The passwords do not match' })).toBeInTheDocument();
    expect(screen.getByLabelText('New password')).toHaveAttribute('aria-invalid', 'true');

    // A policy-valid password that contains the username is refused locally, as the server would.
    await user.clear(screen.getByLabelText('New password'));
    await user.type(screen.getByLabelText('New password'), 'new.starter-is-my-password');
    await user.clear(screen.getByLabelText('Confirm new password'));
    await user.type(screen.getByLabelText('Confirm new password'), 'new.starter-is-my-password');
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));
    expect(await screen.findByRole('link', { name: /Do not include your username/ })).toBeInTheDocument();

    // A wrong current password is rejected by the server; every secret field is emptied.
    await user.clear(screen.getByLabelText('Temporary password or recovery code'));
    await user.type(screen.getByLabelText('Temporary password or recovery code'), 'not-the-one-i-was-given');
    await user.clear(screen.getByLabelText('New password'));
    await user.type(screen.getByLabelText('New password'), NEW_PASSWORD);
    await user.clear(screen.getByLabelText('Confirm new password'));
    await user.type(screen.getByLabelText('Confirm new password'), NEW_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Save and continue' }));
    expect(await screen.findByText(/^The temporary password or recovery code is not correct\./)).toBeInTheDocument();
    for (const label of ['Temporary password or recovery code', 'New password', 'Confirm new password']) {
      expect(screen.getByLabelText(label)).toHaveValue('');
    }
    await waitFor(() => {
      expect(screen.getByLabelText('Temporary password or recovery code')).toHaveFocus();
    });
  });

  it('refuses a new password shaped like a recovery code before sending, and shows a server policy refusal on the new-password field', async () => {
    const { user, server } = await signInAsNewStarter();
    const next = screen.getByLabelText('New password');
    expect(next).toHaveAccessibleDescription(/do not use something shaped like a recovery code \(four groups of five letters and digits\)/);
    const submit = async (password: string) => {
      await user.type(screen.getByLabelText('Temporary password or recovery code'), MOCK_PASSWORD);
      await user.type(screen.getByLabelText('New password'), password);
      await user.type(screen.getByLabelText('Confirm new password'), password);
      await user.click(screen.getByRole('button', { name: 'Save and continue' }));
    };

    // Four groups of five letters and digits: refused here, as the server would (400), so nothing is sent.
    await submit('harbr-light-coppr-ketls');
    const local = await screen.findByRole('link', { name: /^Do not use four groups of five letters and digits: that is the form of a recovery code/ });
    expect(local).toHaveAttribute('href', '#first-password-new');
    expect(screen.getByText(/Password strength:/).closest('p')).toHaveTextContent('Looks like a recovery code');
    expect(server.db.audit.some((event) => event.action === 'auth.password.change_failed')).toBe(false);

    // A password only the server can refuse (its breached-password list): the policy's sentence goes on the field.
    for (const label of ['Temporary password or recovery code', 'New password', 'Confirm new password']) await user.clear(screen.getByLabelText(label));
    await submit('correct horse battery staple');
    const refused = await screen.findByRole('link', { name: 'The password is too common or appears in lists of breached passwords.' });
    expect(refused).toHaveAttribute('href', '#first-password-new');
    const field = screen.getByLabelText('New password');
    expect(field).toHaveAttribute('aria-invalid', 'true');
    expect(field).toHaveAccessibleDescription(/The password is too common or appears in lists of breached passwords\./);
    expect(screen.queryByText('The password was not changed')).not.toBeInTheDocument();
    for (const label of ['Temporary password or recovery code', 'New password', 'Confirm new password']) {
      expect(screen.getByLabelText(label)).toHaveValue('');
    }
    expect(server.db.users.find((u) => u.username === 'new.starter')?.password).toBe(MOCK_PASSWORD);
  });

  it('allows signing out from the password step', async () => {
    const { user } = await signInAsNewStarter();
    await user.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Sign in to PayCheck' })).toBeInTheDocument();
  });
});

describe('account page password change', () => {
  it('re-reads the session after the change so later unsafe requests carry the rotated CSRF token', async () => {
    const { user, server } = renderApp('/account', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Your account' });
    const before = server.csrfToken;
    const form = screen.getByRole('form', { name: 'Change password' });

    await user.type(within(form).getByLabelText('Current password'), MOCK_PASSWORD);
    await user.type(within(form).getByLabelText('New password'), NEW_PASSWORD);
    await user.type(within(form).getByLabelText('Confirm new password'), NEW_PASSWORD);
    await user.click(within(form).getByRole('button', { name: 'Change password' }));
    expect(await screen.findByText('Password changed. Any other sessions for your account have been signed out.')).toBeInTheDocument();
    expect(server.csrfToken).not.toBe(before);

    // A second change is another unsafe POST: it succeeds only if the console now sends the new token.
    await user.type(within(form).getByLabelText('Current password'), NEW_PASSWORD);
    await user.type(within(form).getByLabelText('New password'), 'quiet orchard under winter frost');
    await user.type(within(form).getByLabelText('Confirm new password'), 'quiet orchard under winter frost');
    await user.click(within(form).getByRole('button', { name: 'Change password' }));
    await waitFor(() => {
      expect(server.db.users.find((u) => u.username === 'clerk.amy')?.password).toBe('quiet orchard under winter frost');
    });
    expect(screen.queryByRole('heading', { name: 'Sign in to PayCheck' })).not.toBeInTheDocument();
  });
});

