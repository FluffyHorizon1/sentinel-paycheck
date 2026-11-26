/**
 * Sign-in stage `password_change_required`: the user signed in with an administrator-issued credential - the
 * temporary password of a new account (or a break-glass password reset) or the one-time recovery code of an
 * authenticator reset - and must choose their own password before going any further (ASVS 2.3.1). In this
 * stage the server accepts only GET /auth/session, POST /auth/logout and POST /auth/password, whose
 * `current_password` is that same credential (a recovery code is accepted again only from the session that
 * redeemed it).
 *
 * The stage comes at one of two points, decided by the server: an account that still has an authenticator
 * (a password reset) verifies its code first, so a holder of only the temporary password can never set the
 * account's password, and the change then completes sign-in; an account without one (a new user, or after an
 * authenticator reset) changes the password first and then enrols. The page follows the stage the server
 * reports. The session does not say which kind of credential was used, so the copy covers both.
 */
import { Navigate, useLocation, useNavigate } from 'react-router';
import { homePathFor, safeReturnPath } from '../../app/access';
import { useSession } from '../../auth/session';
import { SignInTimeLimit } from '../../auth/SignInTimeLimit';
import { Loading } from '../../components/Feedback';
import { usePageTitle } from '../../lib/hooks';
import { PasswordChangeForm } from '../account/PasswordChangeForm';

const FORCED_CHANGE_ERRORS: Readonly<Record<string, string>> = {
  INVALID_CREDENTIALS:
    'The temporary password or recovery code is not correct. Enter the one you signed in with just now, exactly as before.',
  // A lockout here ends every session of the account; a redeemed recovery code then opens nothing.
  ACCOUNT_LOCKED:
    'Too many incorrect attempts: the account is now temporarily locked and signed out everywhere. If you signed in with a ' +
    'one-time recovery code, it no longer works - ask your administrator for a new one.',
};

function returnPathFrom(state: unknown): string | null {
  if (typeof state !== 'object' || state === null || !('from' in state)) return null;
  return safeReturnPath(state.from);
}

export function ChangePasswordPage() {
  usePageTitle('Choose a new password');
  const { ready, session, roles, logout } = useSession();
  const location = useLocation();
  const navigate = useNavigate();

  // Navigation follows the stage the server reports, from one place: after a successful change the
  // session is re-read and this render sends the user on (router navigations are transitions, so a second,
  // imperative navigate() could race with this redirect and lose the return path).
  if (!ready) return <Loading label="Checking your session…" />;
  if (session.stage === 'anonymous') return <Navigate to="/login" replace state={location.state as unknown} />;
  if (session.stage === 'mfa_verified') return <Navigate to={returnPathFrom(location.state) ?? homePathFor(roles)} replace />;
  if (session.stage !== 'password_change_required') return <Navigate to="/mfa" replace state={location.state as unknown} />;

  return (
    <div className="auth-card auth-card--wide">
      <h1 id="page-heading" tabIndex={-1} className="auth-card__title">
        Choose a new password
      </h1>
      <p className="auth-card__lede">
        {session.user ? `${session.user.display_name}, you` : 'You'} signed in with a temporary password or a one-time recovery code
        from an administrator. Replace it with a password of your own before you continue, so that nobody else knows it. If you have no
        authenticator app set up, you will set one up next.
      </p>
      <p className="auth-card__lede">
        Finish this now: a recovery code cannot be used for another sign-in, so if you sign out first you will need a new one.
      </p>
      <SignInTimeLimit>
        <PasswordChangeForm
          idPrefix="first-password"
          labelledBy="page-heading"
          submitLabel="Save and continue"
          currentLabel="Temporary password or recovery code"
          currentHint="The one you signed in with just now. In a recovery code capitals do not matter, and the dashes between its groups can be left out or typed as spaces."
          errorOverrides={FORCED_CHANGE_ERRORS}
        />
      </SignInTimeLimit>
      <p className="auth-card__footnote">
        Not you?{' '}
        <button
          type="button"
          className="button-link"
          onClick={() => {
            void logout('user').then(() => navigate('/login', { replace: true }));
          }}
        >
          Sign out
        </button>
        .
      </p>
    </div>
  );
}
