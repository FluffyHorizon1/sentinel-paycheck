import { useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router';
import { isApiError } from '../../api/client';
import { homePathFor, safeReturnPath } from '../../app/access';
import { useSession } from '../../auth/session';
import { Alert, ErrorAlert } from '../../components/Feedback';
import { ErrorSummary, PasswordField, TextField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { describeWait } from '../../lib/format';
import { usePageTitle } from '../../lib/hooks';

// One message for an unknown user, a wrong password and a used-up or expired recovery code (all a plain 401):
// no account-enumeration oracle, and nothing that says which of them it was.
const BAD_CREDENTIALS =
  'The username or password is not correct. A one-time recovery code works for one sign-in only, until it expires: ' +
  'if yours was used already or has expired, ask your administrator for a new one.';

/**
 * The server answers 423 for unknown usernames too, so the wording must not confirm that the account exists.
 * The block applies to this browser (or, for a browser that has never completed a sign-in, the account) for
 * the Retry-After seconds, which double with every new block - so the wait comes from the response, never a
 * fixed figure.
 */
export function loginErrors(
  failure: unknown,
): Readonly<Record<'INVALID_CREDENTIALS' | 'UNAUTHENTICATED' | 'ACCOUNT_LOCKED' | 'SERVICE_BUSY', string>> {
  const wait = isApiError(failure) && failure.retryAfterSeconds !== null && failure.retryAfterSeconds > 0 ? failure.retryAfterSeconds : null;
  return {
    INVALID_CREDENTIALS: BAD_CREDENTIALS,
    UNAUTHENTICATED: BAD_CREDENTIALS,
    ACCOUNT_LOCKED:
      wait !== null
        ? `Sign-in is temporarily blocked after repeated failed attempts. Try again later - in ${describeWait(wait)} - or ask your administrator to lift the block.`
        : 'Sign-in is temporarily blocked after repeated failed attempts. Try again later, or ask your administrator to lift the block.',
    // 503: the server is checking as many passwords as it has memory for (during a flood of sign-ins a browser
    // that has not signed in here before waits first). The attempt was not checked and counts against nothing.
    SERVICE_BUSY: `PayCheck is busy with other sign-ins right now, so yours was not checked and does not count as a failed attempt. Try again shortly${
      wait !== null ? ` - in ${describeWait(wait)}` : ''
    }.`,
  };
}

function returnPathFrom(state: unknown): string | null {
  if (typeof state !== 'object' || state === null || !('from' in state)) return null;
  return safeReturnPath(state.from);
}

export function LoginPage() {
  usePageTitle('Sign in');
  const { ready, session, roles, login, notice } = useSession();
  const location = useLocation();
  const navigate = useNavigate();
  const passwordRef = useRef<HTMLInputElement>(null);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [errors, setErrors] = useState<{ username?: string; password?: string }>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  if (ready && session.stage === 'mfa_verified') {
    return <Navigate to={returnPathFrom(location.state) ?? homePathFor(roles)} replace />;
  }
  if (ready && session.stage === 'password_change_required') {
    return <Navigate to="/change-password" replace state={location.state as unknown} />;
  }
  if (ready && (session.stage === 'password_verified' || session.stage === 'mfa_enrolment')) {
    return <Navigate to="/mfa" replace state={location.state as unknown} />;
  }

  const onSubmit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const next: { username?: string; password?: string } = {};
    const trimmed = username.trim();
    if (trimmed.length < 3 || trimmed.length > 64) next.username = 'Enter your username (3 to 64 characters)';
    if (password === '') next.password = 'Enter your password';
    setErrors(next);
    setFailure(null);
    if (Object.keys(next).length > 0) return;
    setBusy(true);
    try {
      const info = await login(trimmed, password);
      setPassword('');
      const next = info.stage === 'password_change_required' ? '/change-password' : '/mfa';
      void navigate(next, { replace: true, state: location.state as unknown });
    } catch (error) {
      // Clear the rejected password so it does not linger in memory or the field.
      setPassword('');
      setFailure(error);
      passwordRef.current?.focus();
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.username) summary.push({ fieldId: 'login-username', message: errors.username });
  if (errors.password) summary.push({ fieldId: 'login-password', message: errors.password });

  return (
    <div className="auth-card">
      <h1 id="page-heading" tabIndex={-1} className="auth-card__title">
        Sign in to PayCheck
      </h1>
      <p className="auth-card__lede">Step 1 of 2: your username and password. You will then confirm with your authenticator app.</p>
      {notice ? (
        <Alert tone="info" live="status">
          {notice}
        </Alert>
      ) : null}
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="You could not be signed in" overrides={loginErrors(failure)} /> : null}
      <form className="form" noValidate onSubmit={(event) => void onSubmit(event)} aria-label="Sign in">
        <TextField
          id="login-username"
          label="Username"
          name="username"
          autoComplete="username"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          value={username}
          error={errors.username}
          onChange={(event) => {
            setUsername(event.target.value);
          }}
        />
        <PasswordField
          ref={passwordRef}
          id="login-password"
          label="Password"
          name="password"
          hint="If your administrator gave you a one-time recovery code, enter it here. Capitals do not matter, and the dashes between its four groups can be left out or typed as spaces."
          autoComplete="current-password"
          value={password}
          error={errors.password}
          onChange={(event) => {
            setPassword(event.target.value);
          }}
        />
        <button type="submit" className="button button--primary button--block" disabled={busy}>
          {busy ? 'Signing in…' : 'Continue'}
        </button>
      </form>
      <p className="auth-card__footnote">
        Password managers and pasting are supported. Repeated failed attempts block sign-in for a while, to stop password
        guessing.
      </p>
    </div>
  );
}
