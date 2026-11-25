/**
 * Time limit for the sign-in steps after the password: password change, authenticator set-up and code
 * verification (WCAG 2.2.1 Timing Adjustable).
 *
 * The server gives a session that has not completed the second factor a fixed lifetime from login
 * (`Settings.session_pre_mfa_minutes`, 15 by default) that activity does not extend - an unfinished
 * sign-in must not linger. It cannot be extended, so the console instead:
 *  - states the deadline as a clock time from the start (a static time, not a ticking clock, so nothing
 *    auto-updates beside the form for most of the window - WCAG 2.2.2);
 *  - two minutes before (the criterion asks for at least 20 seconds) shows a warning with a visible
 *    countdown, announced when it appears and again at 60 and 20 seconds;
 *  - when the limit passes, replaces the step with an explanation and a "Start again" button, and moves
 *    focus there so keyboard and screen-reader users are not left on a vanished form.
 * The deadline is `SessionInfo.idle_expires_at` (already capped by the server at the pre-MFA limit) and
 * `absolute_expires_at`, converted to the local clock with the offset measured from the server's `Date`
 * header, so a wrong device clock cannot hide or stretch it.
 */
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { useAnnounce } from '../components/Announcer';
import { Alert } from '../components/Feedback';
import { Icon } from '../components/Icon';
import { describeDuration, formatCountdown, formatTime } from '../lib/format';
import { useSecondsUntil } from '../lib/hooks';
import { useSession } from './session';

export const SIGN_IN_WARNING_SECONDS = 120;
const ANNOUNCE_AT = new Set([60, 20]);

function earliest(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return Math.min(a, b);
}

function TimedOut() {
  const { logout } = useSession();
  const headingRef = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    headingRef.current?.focus();
  }, []);
  return (
    <section className="signin-timeout" aria-labelledby="signin-timeout-title">
      <h2 id="signin-timeout-title" className="signin-timeout__title" tabIndex={-1} ref={headingRef}>
        Signing in timed out
      </h2>
      <p>
        For your security, the steps after your password must be finished within a set time, and that time has run out. Nothing was
        saved or changed. Start again with your username and password.
      </p>
      <button
        type="button"
        className="button button--primary"
        onClick={() => {
          // Ending the session is enough: every sign-in page sends an anonymous session to /login,
          // keeping the page the user originally asked for.
          void logout('signin-timeout');
        }}
      >
        Start again
      </button>
    </section>
  );
}

/** Wraps a sign-in step: shows the deadline, warns before it, and replaces the step once it has passed. */
export function SignInTimeLimit({ children }: { children: ReactNode }) {
  const { session, idleDeadline, absoluteDeadline, logout } = useSession();
  const announce = useAnnounce();
  const active = session.stage !== 'anonymous' && session.stage !== 'mfa_verified';
  const deadline = active ? earliest(idleDeadline, absoluteDeadline) : null;
  // Sleeps until the warning window, then ticks: the page itself does not re-render while it waits.
  const remaining = useSecondsUntil(deadline, SIGN_IN_WARNING_SECONDS + 1);
  const whole = remaining === null ? null : Math.ceil(remaining);
  const warning = whole !== null && whole > 0 && whole <= SIGN_IN_WARNING_SECONDS;
  const lastAnnounced = useRef<number | null>(null);

  useEffect(() => {
    if (!warning) {
      lastAnnounced.current = null;
      return;
    }
    if (lastAnnounced.current === null || (ANNOUNCE_AT.has(whole) && lastAnnounced.current !== whole)) {
      lastAnnounced.current = whole;
      announce(`${describeDuration(whole)} left to finish signing in. After that you will need to start again.`, 'assertive');
    }
  }, [warning, whole, announce]);

  if (deadline === null || whole === null) return <>{children}</>;
  if (whole <= 0) return <TimedOut />;

  return (
    <>
      {warning ? (
        <Alert tone="warning" title="Less than 2 minutes left to finish signing in">
          <p className="countdown" aria-hidden="true">
            <Icon name="clock" />
            <span>
              Time left <strong className="countdown__value">{formatCountdown(whole)}</strong>
            </span>
          </p>
          <p className="visually-hidden">{describeDuration(whole)} left.</p>
          <p>
            For your security this time cannot be extended. If it runs out you will need to start again; nothing else is lost.{' '}
            <button
              type="button"
              className="button-link"
              onClick={() => {
                void logout('user');
              }}
            >
              Start again now
            </button>
          </p>
        </Alert>
      ) : (
        <p className="signin-limit">
          <Icon name="clock" />
          <span>
            For your security, finish signing in by <strong>{formatTime(deadline)}</strong>.
          </span>
        </p>
      )}
      {children}
    </>
  );
}
