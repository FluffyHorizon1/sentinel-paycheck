/**
 * Security notices about the signed-in user's own account (`GET /api/auth/notices`): administrator resets,
 * recovery-code use, password changes, authenticator set-up, blocks, signing-key revocations, role changes,
 * unlocks - from the last 30 days, with the time of the previous completed sign-in so that what is new can
 * be marked.
 *
 * - {@link SignInNotices}: a panel at the top of the page right after a sign-in completed in this tab (not
 *   after a reload of an existing session), until it is dismissed. "Previous sign-in on ..." plus every
 *   change since then, each with its time and network. It is a labelled region (h2) before the page heading,
 *   like a notification banner; focus stays where navigation put it, and one polite announcement (after the
 *   page's own) says the panel is there. Dismissing moves focus to the page heading. Dismissal is in memory only.
 * - {@link SecurityEventsSection}: the whole list on the Account page, new ones marked in words.
 *
 * Nothing relies on colour: each notice has an icon and a sentence, and "new" is written out.
 */
import { useCallback, useEffect, useId, useRef } from 'react';
import { Link } from 'react-router';
import { api } from '../../api/endpoints';
import type { SecurityNoticesView, SecurityNoticeView } from '../../api/types';
import { useSession } from '../../auth/session';
import { useAnnounce } from '../../components/Announcer';
import { FlagBadge } from '../../components/Badges';
import { ErrorAlert, Loading } from '../../components/Feedback';
import { Icon } from '../../components/Icon';
import type { IconName } from '../../components/Icon';
import { Section, TableRegion } from '../../components/Misc';
import { formatDateTime, pluralise } from '../../lib/format';
import { useApi } from '../../lib/hooks';
import { lookup, securityNoticeText } from '../../lib/labels';

const NOTICE_ICONS: Readonly<Record<string, IconName>> = {
  'admin.mfa.reset': 'key',
  'admin.password.reset': 'key',
  'admin.user.unlocked': 'unlock',
  'admin.role.granted': 'users',
  'admin.role.revoked': 'users',
  'auth.recovery_code.redeemed': 'key',
  'auth.password.changed': 'lock',
  'auth.mfa.enrolled': 'shield',
  'auth.lockout': 'warning',
  'auth.signing_key.revoked': 'signature',
};

const ANNOUNCE_AFTER_MS = 1200;

function noticeIcon(action: string): IconName {
  return lookup(NOTICE_ICONS, action) ?? 'info';
}

/** Notices after the previous completed sign-in; all of them when there is none on record. */
export function newNotices(view: SecurityNoticesView): SecurityNoticeView[] {
  const previous = view.previous_sign_in_at === null ? null : Date.parse(view.previous_sign_in_at);
  if (previous === null || Number.isNaN(previous)) return view.notices;
  return view.notices.filter((notice) => Date.parse(notice.occurred_at) > previous);
}

function NoticeMeta({ notice }: { notice: SecurityNoticeView }) {
  return (
    <span className="security-notices__meta">
      <time dateTime={notice.occurred_at}>{formatDateTime(notice.occurred_at)}</time>
      {notice.client_net ? (
        <>
          {' '}
          · from network <span className="mono">{notice.client_net}</span>
        </>
      ) : null}
    </span>
  );
}

function previousSignInText(view: SecurityNoticesView): string {
  return view.previous_sign_in_at
    ? `Your previous sign-in was on ${formatDateTime(view.previous_sign_in_at)}.`
    : 'There is no earlier sign-in to your account on record.';
}

function summaryText(view: SecurityNoticesView, changes: number): string {
  const made = `${pluralise(changes, 'change was', 'changes were')} made to the security of your account:`;
  if (view.previous_sign_in_at) {
    return `${previousSignInText(view)} ${changes > 0 ? `Since then, ${made}` : 'Nothing about the security of your account has changed since then.'}`;
  }
  return changes > 0
    ? `${previousSignInText(view)} In the last 30 days, ${made}`
    : 'There is no earlier sign-in to your account on record, and nothing about the security of your account has changed in the last 30 days.';
}

function SignInNoticesPanel({ onDismiss }: { onDismiss: () => void }) {
  const load = useCallback((signal: AbortSignal) => api.securityNotices(signal), []);
  const notices = useApi(load);
  const announce = useAnnounce();
  const titleId = useId();
  const announced = useRef(false);
  const view = notices.data;
  const fresh = view ? newNotices(view) : [];

  useEffect(() => {
    if (!view || announced.current) return undefined;
    const count = newNotices(view).length;
    // The console has one polite live region, in which a later message replaces an earlier one; the page
    // that has just opened announces its own result ("12 invoices found.") as it loads, so this waits a
    // moment instead of racing it. (Marked as done only when it fires, so StrictMode's re-run still says it.)
    const timer = setTimeout(() => {
      announced.current = true;
      announce(
        count > 0
          ? `Security notices: ${pluralise(count, 'change')} to the security of your account since your previous sign-in. They are listed at the top of the page.`
          : 'Security notices: your previous sign-in is shown at the top of the page.',
      );
    }, ANNOUNCE_AFTER_MS);
    return () => {
      clearTimeout(timer);
    };
  }, [view, announce]);

  const dismiss = () => {
    onDismiss();
    // The focused button disappears with the panel: continue at the page heading, not on <body>.
    (document.getElementById('page-heading') ?? document.getElementById('main'))?.focus();
  };

  if (!view && !notices.error) return null;
  const changes = fresh.length > 0;
  return (
    <section className={`security-notices${changes ? ' security-notices--changes' : ''}`} aria-labelledby={titleId}>
      <div className="security-notices__header">
        <h2 id={titleId} className="security-notices__title">
          <Icon name={changes ? 'warning' : 'shield'} />
          <span>Security notices</span>
        </h2>
        <button type="button" className="button button--ghost" onClick={dismiss}>
          <Icon name="cross" />
          <span>
            Dismiss{' '}<span className="visually-hidden">security notices</span>
          </span>
        </button>
      </div>
      {view ? (
        <>
          <p className="security-notices__summary">{summaryText(view, fresh.length)}</p>
          {changes ? (
            <ul className="security-notices__list">
              {fresh.map((notice, index) => (
                // The list is a server snapshot that never reorders; seq is not on the wire.
                <li key={`${notice.occurred_at}-${notice.action}-${String(index)}`} className="security-notices__item">
                  <Icon name={noticeIcon(notice.action)} />
                  <span>
                    {securityNoticeText(notice.action)}
                    <NoticeMeta notice={notice} />
                  </span>
                </li>
              ))}
            </ul>
          ) : null}
          {changes ? (
            <p>
              <strong>If you do not recognise one of these, tell your PayCheck administrator or the security team straight away.</strong>
            </p>
          ) : null}
        </>
      ) : (
        <p className="security-notices__summary">
          Your security notices could not be loaded just now. You can see them later on your <Link to="/account">Account</Link> page.
        </p>
      )}
      {view ? (
        <p>
          <Link to="/account">See all security events for your account</Link> on your Account page.
        </p>
      ) : null}
    </section>
  );
}

/** Shown once per completed sign-in in this tab, until dismissed. */
export function SignInNotices() {
  const { signInCompleted, dismissSignInNotices } = useSession();
  if (!signInCompleted) return null;
  return <SignInNoticesPanel onDismiss={dismissSignInNotices} />;
}

export function SecurityEventsSection() {
  const load = useCallback((signal: AbortSignal) => api.securityNotices(signal), []);
  const notices = useApi(load);
  const view = notices.data;
  const fresh = new Set(view ? newNotices(view) : []);
  return (
    <Section title="Security events" id="account-security">
      <p className="field__hint">
        Changes to the security of your account in the last 30 days (at most 20), newest first - the same events an auditor sees. If you do
        not recognise one, tell your PayCheck administrator or the security team straight away.
      </p>
      {notices.error ? <ErrorAlert error={notices.error} title="Security events could not be loaded" onRetry={notices.reload} /> : null}
      {!view && notices.loading ? <Loading label="Loading security events…" /> : null}
      {view ? (
        <>
          <p>{previousSignInText(view)}</p>
          {view.notices.length === 0 ? (
            <p className="text-muted">No security events in the last 30 days.</p>
          ) : (
            <TableRegion label="Security events">
              <table className="table">
                <caption className="table__caption">Security events for your account, newest first</caption>
                <thead>
                  <tr>
                    <th scope="col">What happened</th>
                    <th scope="col">When</th>
                    <th scope="col">From network</th>
                  </tr>
                </thead>
                <tbody>
                  {view.notices.map((notice, index) => (
                    <tr key={`${notice.occurred_at}-${notice.action}-${String(index)}`}>
                      <td>
                        <span className="icon-text">
                          <Icon name={noticeIcon(notice.action)} />
                          <span>{securityNoticeText(notice.action)}</span>
                        </span>
                        {fresh.has(notice) ? (
                          <div className="flag-list">
                            <FlagBadge icon="flag" label="New since your previous sign-in" tone="warning" />
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <time dateTime={notice.occurred_at}>{formatDateTime(notice.occurred_at)}</time>
                      </td>
                      <td>{notice.client_net ? <span className="mono">{notice.client_net}</span> : 'Not recorded'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
          )}
        </>
      ) : null}
    </Section>
  );
}
