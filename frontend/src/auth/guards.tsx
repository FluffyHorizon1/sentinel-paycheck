import type { ReactNode } from 'react';
import { Link, Navigate, useLocation } from 'react-router';
import type { Role } from '../api/contracts';
import { homePathFor } from '../app/access';
import { Loading } from '../components/Feedback';
import { Icon } from '../components/Icon';
import { PageHeader } from '../components/Misc';
import { usePageTitle } from '../lib/hooks';
import { ROLE_LABELS } from '../lib/labels';
import { useSession } from './session';

/** Only fully authenticated (password + MFA) sessions may see the console. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { ready, session } = useSession();
  const location = useLocation();
  if (!ready) return <Loading label="Checking your session…" />;
  const from = `${location.pathname}${location.search}`;
  if (session.stage === 'anonymous') return <Navigate to="/login" replace state={{ from }} />;
  if (session.stage === 'password_change_required') return <Navigate to="/change-password" replace state={{ from }} />;
  if (session.stage !== 'mfa_verified') return <Navigate to="/mfa" replace state={{ from }} />;
  return children;
}

export function RequireRole({ roles, children }: { roles: readonly Role[]; children: ReactNode }) {
  const { hasAnyRole } = useSession();
  if (!hasAnyRole(roles)) return <Unauthorised roles={roles} />;
  return children;
}

/** Friendly explanation instead of a blank page or a raw 403. */
export function Unauthorised({ roles }: { roles: readonly Role[] }) {
  usePageTitle('No access');
  const { roles: mine } = useSession();
  const names = roles.map((role) => ROLE_LABELS[role]);
  return (
    <>
      <PageHeader title="You don't have access to this page" />
      <div className="panel">
        <p>
          <Icon name="lock" /> This page is available to:{' '}
          <strong>{names.join(', ')}</strong>.
        </p>
        <p>
          Your account has the {mine.size === 1 ? 'role' : 'roles'}{' '}
          <strong>{[...mine].map((role) => ROLE_LABELS[role]).join(', ') || 'none'}</strong>. Roles are separated on purpose
          (separation of duties), so some combinations are never granted. If you need access, ask your system administrator.
        </p>
        <p>
          <Link to={homePathFor(mine)}>Go to your start page</Link>
        </p>
      </div>
    </>
  );
}
