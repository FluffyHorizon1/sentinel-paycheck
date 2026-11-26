/**
 * One-time display of the recovery code from `POST /api/admin/users/{id}/reset-mfa`, laid out for an
 * out-of-band hand-over: the administrator reads it out on a call to a number they already hold for the
 * person, or hands it over in person.
 *
 * Where the code lives: only in the props of this dialog and the state of the confirm dialog that opened
 * it (ConfirmUserAction), both of which unmount when it closes - the close handler also drops it first.
 * The page stores the user view only after {@link withoutRecoveryCode}; the code never goes into a URL,
 * router state, the page notice, the announcer or a log. Copying is on request only, and the copy
 * announcement does not contain the code. The dialog cannot be dismissed by Escape or a stray click: the
 * code is shown once, so closing it is an explicit button ("Done").
 */
import { useId, useState } from 'react';
import { serverInstantToLocal } from '../../api/client';
import type { AdminUserView } from '../../api/types';
import { useAnnounce } from '../../components/Announcer';
import { Dialog } from '../../components/Dialog';
import { Icon } from '../../components/Icon';
import { describeWait, formatDateTime } from '../../lib/format';

export interface IssuedRecoveryCode {
  code: string;
  expiresAt: string;
}

function remaining(expiresAt: string): string | null {
  const local = serverInstantToLocal(expiresAt);
  if (local === null) return null;
  const seconds = (local - Date.now()) / 1000;
  return seconds > 0 ? `in ${describeWait(seconds)}` : null;
}

export function RecoveryCodeDialog({ user, issued, onClose }: { user: AdminUserView; issued: IssuedRecoveryCode; onClose: () => void }) {
  const announce = useAnnounce();
  const labelId = useId();
  const [copy, setCopy] = useState<'idle' | 'copied' | 'failed'>('idle');
  const until = remaining(issued.expiresAt);

  const copyCode = async () => {
    try {
      await navigator.clipboard.writeText(issued.code);
      setCopy('copied');
      announce('Recovery code copied to the clipboard.');
    } catch {
      setCopy('failed');
      announce('The code could not be copied. Read it from the screen instead.', 'assertive');
    }
  };

  return (
    <Dialog
      title={`One-time recovery code for ${user.display_name}`}
      description="Shown only this once. Hand it over in person, or read it out on a call to a number you already have for them - never by e-mail or chat."
      onClose={onClose}
      dismissible={false}
    >
      <div className="secret secret--recovery" role="group" aria-labelledby={labelId}>
        <p className="secret__label" id={labelId}>
          Recovery code
        </p>
        <p className="secret__value secret__value--code mono" translate="no">
          {issued.code}
        </p>
        <div className="button-row">
          <button type="button" className="button button--secondary" onClick={() => void copyCode()}>
            <Icon name={copy === 'copied' ? 'check' : 'key'} />
            <span>{copy === 'copied' ? 'Copied' : 'Copy code'}</span>
          </button>
        </div>
        {copy === 'copied' ? (
          <p className="field__hint">
            The clipboard keeps the code until you copy something else: paste it only where you intend to, and copy something else over it
            once it has been handed over.
          </p>
        ) : null}
        {copy === 'failed' ? <p className="field__hint">The code could not be copied. Read it from the screen instead.</p> : null}
      </div>

      <p className="recovery__expiry">
        <Icon name="clock" />{' '}
        <span>
          <strong>
            Expires {formatDateTime(issued.expiresAt)}
            {until ? ` (${until})` : ''}
          </strong>{' '}
          and works for one sign-in only.
        </span>
      </p>

      <h3 className="dialog__subtitle">How to hand it over</h3>
      <ol className="recovery__steps">
        <li>Make sure you are talking to {user.display_name}: call them on a number from the staff directory, or meet them.</li>
        <li>
          Read the code out group by group, or hand it over. Capitals do not matter when they type it, and the dashes between the four groups
          can be left out or typed as spaces.
        </li>
        <li>
          They sign in with their username (<span className="mono">{user.username}</span>) and the code as the password, choose a new password,
          then set up a new authenticator app.
        </li>
      </ol>

      <h3 className="dialog__subtitle">What has changed for them</h3>
      <ul className="recovery__facts">
        <li>
          <Icon name="warning" /> <span>Their old password no longer works, and their authenticator has been removed.</span>
        </li>
        <li>
          <Icon name="logout" /> <span>They have been signed out everywhere, and their approval signing key was revoked.</span>
        </li>
        <li>
          <Icon name="info" />{' '}
          <span>
            If the code expires or is lost, or they sign out before choosing a new password, reset their authenticator again to issue a new
            code. PayCheck does not keep this code and it is not in the audit log: once you close this dialog it cannot be shown again.
          </span>
        </li>
      </ul>

      <div className="button-row">
        <button type="button" className="button button--primary" onClick={onClose}>
          Done - hide the code
        </button>
      </div>
    </Dialog>
  );
}
