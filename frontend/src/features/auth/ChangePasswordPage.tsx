/**
 * Sign-in stage `password_change_required`: an administrator set (or reset) this password, so the user
 * must choose their own before going any further (ASVS 2.3.1). In this stage the server accepts only
 * GET /auth/session, POST /auth/logout and POST /auth/password.
 *
 * The stage comes at one of two points, decided by the server: an account that already has an
 * authenticator (a password reset) verifies its code first, so a holder of only the temporary password can
 * never set the account's password, and the change then completes sign-in; an account without one (a new
 * user) changes the password first and then enrols. The page simply follows the stage the server reports.
 */
import { Navigate, useLocation, useNavigate } from 'react-router';
import { homePathFor, safeReturnPath } from '../../app/access';
import { useSession } from '../../auth/session';
import { SignInTimeLimit } from '../../auth/SignInTimeLimit';
import { Loading } from '../../components/Feedback';
import { usePageTitle } from '../../lib/hooks';
import { PasswordChangeForm } from '../account/PasswordChangeForm';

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
        {session.user ? `${session.user.display_name}, your` : 'Your'} password was set by an administrator. Choose your own before you
        continue, so that nobody else knows it. If you have not set up an authenticator app yet, you will do that next.
      </p>
      <SignInTimeLimit>
        <PasswordChangeForm
          idPrefix="first-password"
          labelledBy="page-heading"
          submitLabel="Save and continue"
          currentLabel="Password you were given"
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
