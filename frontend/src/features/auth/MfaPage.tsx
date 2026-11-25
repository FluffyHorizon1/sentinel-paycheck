/**
 * Second sign-in step: verify a TOTP code, or enrol an authenticator on first sign-in.
 *
 * The enrolment QR code arrives as SVG markup from the server. It is displayed ONLY as
 * `<img src="data:image/svg+xml;base64,…">`: an SVG loaded as an image cannot run script, load
 * resources or touch the DOM, so even a tampered response cannot inject anything into the page.
 */
import { useCallback, useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router';
import { api } from '../../api/endpoints';
import type { MfaEnrolment } from '../../api/types';
import { homePathFor, safeReturnPath } from '../../app/access';
import { useSession } from '../../auth/session';
import { SignInTimeLimit } from '../../auth/SignInTimeLimit';
import { useAnnounce } from '../../components/Announcer';
import { ErrorAlert, Loading } from '../../components/Feedback';
import { ErrorSummary, TotpField } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { useApi, usePageTitle } from '../../lib/hooks';

const MAX_QR_BYTES = 256 * 1024;
const MFA_ERRORS: Readonly<Record<string, string>> = {
  INVALID_CREDENTIALS: 'That code was not accepted. Check the time on your device, wait for a new code and try again.',
};

/** UTF-8-safe base64 for the data: URL (btoa alone only handles Latin-1). */
function toBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Returns a data: URL only for something that is plausibly a bounded SVG document. */
export function qrImageSource(svg: string): string | null {
  const trimmed = svg.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_QR_BYTES) return null;
  if (!/^(<\?xml[^>]*>\s*)?<svg[\s>]/i.test(trimmed)) return null;
  return `data:image/svg+xml;base64,${toBase64(trimmed)}`;
}

function groupSecret(secret: string): string {
  return secret.replace(/\s+/g, '').replace(/(.{4})/g, '$1 ').trim();
}

function returnPathFrom(state: unknown): string | null {
  if (typeof state !== 'object' || state === null || !('from' in state)) return null;
  return safeReturnPath(state.from);
}

function CodeForm({ idPrefix, submitLabel, onSubmit }: { idPrefix: string; submitLabel: string; onSubmit: (code: string) => Promise<void> }) {
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | undefined>(undefined);
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    if (!/^\d{6}$/.test(code)) {
      setError('Enter the 6-digit code from your authenticator app');
      return;
    }
    setError(undefined);
    setBusy(true);
    try {
      await onSubmit(code);
    } catch (reason) {
      setFailure(reason);
      setCode('');
      inputRef.current?.focus();
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <ErrorSummary errors={error ? [{ fieldId: `${idPrefix}-code`, message: error }] : []} />
      {failure ? <ErrorAlert error={failure} title="Verification failed" overrides={MFA_ERRORS} /> : null}
      <form className="form" noValidate onSubmit={(event) => void submit(event)} aria-label={submitLabel}>
        <TotpField
          ref={inputRef}
          id={`${idPrefix}-code`}
          label="6-digit code"
          name="one-time-code"
          value={code}
          error={error}
          onValueChange={setCode}
        />
        <button type="submit" className="button button--primary button--block" disabled={busy}>
          {busy ? 'Checking…' : submitLabel}
        </button>
      </form>
    </>
  );
}

function Enrolment({ onConfirm }: { onConfirm: (code: string) => Promise<void> }) {
  const load = useCallback(() => api.mfaEnrolment(), []);
  const enrolment = useApi<MfaEnrolment>(load);
  const announce = useAnnounce();
  const [copied, setCopied] = useState(false);

  if (enrolment.loading && !enrolment.data) return <Loading label="Preparing your authenticator set-up…" />;
  if (enrolment.error || !enrolment.data) {
    return <ErrorAlert error={enrolment.error} title="Authenticator set-up could not start" onRetry={enrolment.reload} />;
  }
  const { qr_svg: qrSvg, secret_base32: secret, otpauth_uri: uri } = enrolment.data;
  const src = qrImageSource(qrSvg);
  const appLink = /^otpauth:\/\/totp\//i.test(uri) ? uri : null;

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(secret.replace(/\s+/g, ''));
      setCopied(true);
      announce('Set-up key copied to the clipboard.');
    } catch {
      announce('The key could not be copied. Select it and copy it manually.', 'assertive');
    }
  };

  return (
    <>
      <ol className="steps">
        <li>
          <h2 className="steps__title">Open an authenticator app</h2>
          <p>Use the app your organisation approved (for example Microsoft Authenticator, Google Authenticator or 1Password).</p>
        </li>
        <li>
          <h2 className="steps__title">Add PayCheck to the app</h2>
          {src ? (
            <img
              className="qr"
              src={src}
              width={208}
              height={208}
              alt="QR code that adds PayCheck to your authenticator app. If you cannot scan it, enter the set-up key shown next to it."
            />
          ) : (
            <p className="text-muted">The QR code is unavailable. Enter the set-up key instead.</p>
          )}
          <div className="secret">
            <p className="secret__label" id="mfa-secret-label">
              Set-up key (enter manually if you cannot scan)
            </p>
            <p className="secret__value mono" aria-labelledby="mfa-secret-label">
              {groupSecret(secret)}
            </p>
            <div className="button-row">
              <button type="button" className="button button--secondary" onClick={() => void copy()}>
                <Icon name={copied ? 'check' : 'key'} />
                <span>{copied ? 'Copied' : 'Copy key'}</span>
              </button>
              {appLink ? (
                <a className="button button--secondary" href={appLink}>
                  <Icon name="link" />
                  <span>Open in an authenticator on this device</span>
                </a>
              ) : null}
            </div>
            <p className="field__hint">Keep this key private. It is shown only during set-up.</p>
          </div>
        </li>
        <li>
          <h2 className="steps__title">Enter the code the app shows</h2>
          <CodeForm idPrefix="mfa-enrol" submitLabel="Confirm and continue" onSubmit={onConfirm} />
        </li>
      </ol>
    </>
  );
}

export function MfaPage() {
  usePageTitle('Two-step verification');
  const { ready, session, roles, verifyMfa, confirmEnrolment, logout } = useSession();
  const location = useLocation();
  const navigate = useNavigate();

  if (!ready) return <Loading label="Checking your session…" />;
  if (session.stage === 'anonymous') return <Navigate to="/login" replace state={location.state as unknown} />;
  if (session.stage === 'password_change_required') {
    return <Navigate to="/change-password" replace state={location.state as unknown} />;
  }
  // Once the server reports mfa_verified (after verify or enrolment) the router takes the user onward.
  if (session.stage === 'mfa_verified') {
    return <Navigate to={returnPathFrom(location.state) ?? homePathFor(roles)} replace />;
  }

  const enrolling = session.stage === 'mfa_enrolment';

  return (
    <div className="auth-card auth-card--wide">
      <h1 id="page-heading" tabIndex={-1} className="auth-card__title">
        {enrolling ? 'Set up two-step verification' : 'Two-step verification'}
      </h1>
      <p className="auth-card__lede">
        Step 2 of 2{session.user ? ` for ${session.user.display_name}` : ''}.{' '}
        {enrolling
          ? 'Your account needs an authenticator app before you can continue.'
          : 'Enter the 6-digit code from your authenticator app.'}
      </p>
      <SignInTimeLimit>
        {enrolling ? (
          <Enrolment
            onConfirm={async (code) => {
              await confirmEnrolment(code);
            }}
          />
        ) : (
          <CodeForm
            idPrefix="mfa-verify"
            submitLabel="Verify and sign in"
            onSubmit={async (code) => {
              await verifyMfa(code);
            }}
          />
        )}
      </SignInTimeLimit>
      <p className="auth-card__footnote">
        Not you, or lost your device?{' '}
        <button
          type="button"
          className="button-link"
          onClick={() => {
            void logout('user').then(() => navigate('/login', { replace: true }));
          }}
        >
          Sign in as someone else
        </button>
        . Your administrator can reset your authenticator.
      </p>
    </div>
  );
}
