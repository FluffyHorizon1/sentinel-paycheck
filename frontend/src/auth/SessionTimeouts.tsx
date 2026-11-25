/**
 * Idle and absolute session limits, mirrored from the server (WCAG 2.2.1 Timing Adjustable):
 *  - Two minutes before the 15-minute idle limit a dialog warns with a visible countdown and lets the
 *    user extend with one action (well over the 20 seconds the criterion requires).
 *  - The 8-hour absolute limit cannot be extended (a security control), so it is announced ten minutes
 *    ahead in a banner, giving time to save work.
 */
import { useEffect, useRef } from 'react';
import { useAnnounce } from '../components/Announcer';
import { Dialog } from '../components/Dialog';
import { Alert } from '../components/Feedback';
import { Icon } from '../components/Icon';
import { describeDuration, formatCountdown, formatTime } from '../lib/format';
import { useSecondsUntil } from '../lib/hooks';
import { ABSOLUTE_WARNING_SECONDS, IDLE_WARNING_SECONDS, useSession } from './session';

const ANNOUNCE_AT = new Set([60, 30, 10]);

export function SessionTimeouts() {
  const { session, idleDeadline, absoluteDeadline, refresh, logout } = useSession();
  const announce = useAnnounce();
  const active = session.stage === 'mfa_verified';
  const idleRemaining = useSecondsUntil(active ? idleDeadline : null, IDLE_WARNING_SECONDS + 1);
  const absoluteRemaining = useSecondsUntil(active ? absoluteDeadline : null, ABSOLUTE_WARNING_SECONDS + 1);
  const lastAnnounced = useRef<number | null>(null);

  useEffect(() => {
    if (idleRemaining !== null && idleRemaining <= 0) void logout('idle');
  }, [idleRemaining, logout]);

  useEffect(() => {
    if (absoluteRemaining !== null && absoluteRemaining <= 0) void logout('absolute');
  }, [absoluteRemaining, logout]);

  const warningIdle = idleRemaining !== null && idleRemaining > 0 && idleRemaining <= IDLE_WARNING_SECONDS;
  const whole = idleRemaining === null ? null : Math.ceil(idleRemaining);

  // Announce when the warning opens, then at a few milestones - a per-second live region is unusable.
  useEffect(() => {
    if (!warningIdle || whole === null) {
      lastAnnounced.current = null;
      return;
    }
    if (lastAnnounced.current === null || (ANNOUNCE_AT.has(whole) && lastAnnounced.current !== whole)) {
      lastAnnounced.current = whole;
      announce(`You will be signed out in ${describeDuration(whole)} unless you choose to stay signed in.`, 'assertive');
    }
  }, [warningIdle, whole, announce]);

  const absoluteSoon = absoluteRemaining !== null && absoluteRemaining > 0 && absoluteRemaining <= ABSOLUTE_WARNING_SECONDS;

  return (
    <>
      {absoluteSoon && absoluteDeadline !== null ? (
        <div className="session-banner">
          <Alert tone="warning" live="status" title="Your session will end soon">
            <p>
              For security, sessions last at most 8 hours. This one ends at {formatTime(absoluteDeadline)} and cannot be extended.
              Finish or save what you are doing; you will need to sign in again.
            </p>
          </Alert>
        </div>
      ) : null}
      {warningIdle && whole !== null ? (
        <Dialog
          title="Are you still there?"
          role="alertdialog"
          size="small"
          onClose={() => {
            void refresh();
          }}
          description="To protect payment data you will be signed out after 15 minutes without activity."
        >
          <p className="countdown" aria-hidden="true">
            <Icon name="clock" />
            <span>
              Signing out in <strong className="countdown__value">{formatCountdown(whole)}</strong>
            </span>
          </p>
          <p className="visually-hidden">Signing out in {describeDuration(whole)}.</p>
          <div className="button-row">
            <button
              type="button"
              className="button button--primary"
              onClick={() => {
                void refresh();
              }}
            >
              Stay signed in
            </button>
            <button
              type="button"
              className="button button--secondary"
              onClick={() => {
                void logout('user');
              }}
            >
              <Icon name="logout" />
              <span>Sign out now</span>
            </button>
          </div>
        </Dialog>
      ) : null}
    </>
  );
}
