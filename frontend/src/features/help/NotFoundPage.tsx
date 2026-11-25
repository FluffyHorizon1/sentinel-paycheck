import { Link } from 'react-router';
import { homePathFor } from '../../app/access';
import { useSession } from '../../auth/session';
import { PageHeader } from '../../components/Misc';
import { usePageTitle } from '../../lib/hooks';

export function NotFoundPage() {
  usePageTitle('Page not found');
  const { roles } = useSession();
  return (
    <>
      <PageHeader title="Page not found" />
      <p>There is no page at this address.</p>
      <p>
        <Link to={homePathFor(roles)}>Go to your start page</Link> or <Link to="/help">get help</Link>.
      </p>
    </>
  );
}
