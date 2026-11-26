/**
 * Password change, used both for the forced change of an administrator-issued credential - a temporary
 * password or a one-time recovery code (sign-in stage `password_change_required`) - and from the Account page. Paste and password managers work
 * (autocomplete="new-password", WCAG 3.3.8), each field can be shown, and an advisory strength meter
 * mirrors the server policy (ASVS 2.1.8). Secrets are cleared from state as soon as the request is sent.
 */
import { useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { isApiError } from '../../api/client';
import type { SessionInfo } from '../../api/types';
import { useSession } from '../../auth/session';
import { useAnnounce } from '../../components/Announcer';
import { ErrorAlert } from '../../components/Feedback';
import { ErrorSummary, PasswordField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { useFocusRequest } from '../../lib/hooks';
import { assessPassword, codePointLength, MIN_PASSWORD_LENGTH } from '../../lib/passwordStrength';

/**
 * A `400 VALIDATION_ERROR` from `POST /auth/password` is always the password policy speaking about the new
 * password (too common or breached - a list the browser never sees -, the form of a recovery code, ...): its
 * sentence is shown on that field, like the checks made here before sending.
 */
function policyRefusal(reason: unknown): string | null {
  return isApiError(reason) && reason.status === 400 && reason.code === 'VALIDATION_ERROR' && reason.message.trim() !== '' ? reason.message : null;
}

const PASSWORD_ERRORS: Readonly<Record<string, string>> = {
  INVALID_CREDENTIALS: 'The current password is not correct.',
  // A wrong current password counts towards the sign-in lockout; on lockout the server also ends every
  // session for the account, so the next request returns the user to the sign-in page.
  ACCOUNT_LOCKED: 'Too many incorrect passwords. The account is now temporarily locked and you will need to sign in again later.',
  STATE_CONFLICT: 'The password was changed in another session. Sign in again with the new password.',
};

/**
 * The live region holds only the level and advice, so it changes (and is announced) when the level
 * changes rather than on every keystroke; it is always in the DOM because a live region inserted
 * together with its text is not reliably announced. The bar is decorative: the words carry the meaning.
 */
function StrengthMeter({ password, context }: { password: string; context: readonly string[] }) {
  const result = password === '' ? null : assessPassword(password, context);
  return (
    <div className={`strength${result ? ` strength--${result.level}` : ''}`}>
      {result ? (
        <svg className="strength__bar" width="100%" height="8" aria-hidden="true" focusable="false">
          <rect className="strength__track" x="0" y="0" width="100%" height="8" rx="4" />
          {result.score > 0 ? <rect className="strength__fill" x="0" y="0" width={`${result.score * 25}%`} height="8" rx="4" /> : null}
        </svg>
      ) : null}
      <p className="strength__text" aria-live="polite">
        {result ? (
          <>
            <span className="visually-hidden">Password strength: </span>
            <strong>{result.label}.</strong> {result.advice}
          </>
        ) : null}
      </p>
      {result ? <p className="strength__count">{codePointLength(password)} characters</p> : null}
    </div>
  );
}

export function PasswordChangeForm({
  idPrefix,
  labelledBy,
  submitLabel,
  currentLabel = 'Current password',
  currentHint,
  errorOverrides,
  onAttempt,
  onChanged,
}: {
  idPrefix: string;
  /** Id of the heading that names the form. */
  labelledBy: string;
  submitLabel: string;
  currentLabel?: string;
  /** Hint under the current-credential field (e.g. how to type a recovery code). */
  currentHint?: string;
  /** Wording for error codes where the caller knows more than this form (merged over the defaults). */
  errorOverrides?: Readonly<Record<string, string>>;
  /** Called when a submission starts, so a caller can clear an earlier success message. */
  onAttempt?: () => void;
  /** Called with the re-read session after a successful change. */
  onChanged?: (info: SessionInfo) => void;
}) {
  const { changePassword, user } = useSession();
  const announce = useAnnounce();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [errors, setErrors] = useState<Partial<Record<'current' | 'next' | 'confirm', string>>>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const currentRef = useRef<HTMLInputElement>(null);
  // The fields are disabled while the request runs; focus returns to the first field once they are
  // enabled again, so keyboard and screen-reader users are not left on <body> after a failure.
  const focusCurrent = useFocusRequest(currentRef);
  const context = user ? [user.username, user.display_name] : [];

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    onAttempt?.();
    const problems: typeof errors = {};
    const strength = assessPassword(next, context);
    if (current === '') problems.current = `Enter the ${currentLabel.toLocaleLowerCase('en-GB')}`;
    if (next === '') problems.next = 'Enter a new password';
    else if (strength.level === 'too-short') problems.next = `Use at least ${MIN_PASSWORD_LENGTH} characters`;
    else if (!strength.acceptable) problems.next = strength.advice;
    else if (next.normalize('NFKC') === current.normalize('NFKC')) problems.next = 'The new password must be different from the current one';
    if (confirm !== next) problems.confirm = 'The passwords do not match';
    setErrors(problems);
    if (Object.keys(problems).length > 0) return;
    const pair = { current, next };
    // Secrets leave component state before the request, so a slow or failed call never leaves them in
    // memory longer than needed or visible behind an error.
    setCurrent('');
    setNext('');
    setConfirm('');
    setBusy(true);
    try {
      const info = await changePassword(pair.current, pair.next);
      announce('Password changed. Any other sessions for your account have been signed out.');
      onChanged?.(info);
    } catch (reason) {
      const refused = policyRefusal(reason);
      if (refused !== null) {
        // The error summary takes focus and links to the field, as for a problem found before sending.
        setErrors({ next: refused });
      } else {
        setFailure(reason);
        focusCurrent();
      }
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.current) summary.push({ fieldId: `${idPrefix}-current`, message: errors.current });
  if (errors.next) summary.push({ fieldId: `${idPrefix}-new`, message: errors.next });
  if (errors.confirm) summary.push({ fieldId: `${idPrefix}-confirm`, message: errors.confirm });

  return (
    <form noValidate className="form form--narrow" onSubmit={(event) => void submit(event)} aria-labelledby={labelledBy}>
      <ErrorSummary errors={summary} />
      {failure ? (
        <ErrorAlert error={failure} title="The password was not changed" overrides={errorOverrides ? { ...PASSWORD_ERRORS, ...errorOverrides } : PASSWORD_ERRORS} />
      ) : null}
      <PasswordField
        ref={currentRef}
        id={`${idPrefix}-current`}
        label={currentLabel}
        {...(currentHint === undefined ? {} : { hint: currentHint })}
        autoComplete="current-password"
        value={current}
        error={errors.current}
        disabled={busy}
        onChange={(event) => {
          setCurrent(event.target.value);
        }}
      />
      <PasswordField
        id={`${idPrefix}-new`}
        label="New password"
        hint={`At least ${MIN_PASSWORD_LENGTH} characters. Symbols and numbers are not required: three or four unrelated words work well. Do not include your name, your username or PayCheck, and do not use something shaped like a recovery code (four groups of five letters and digits). This password also protects your approval signing key.`}
        autoComplete="new-password"
        value={next}
        error={errors.next}
        disabled={busy}
        onChange={(event) => {
          setNext(event.target.value);
        }}
      />
      <StrengthMeter password={next} context={context} />
      <PasswordField
        id={`${idPrefix}-confirm`}
        label="Confirm new password"
        autoComplete="new-password"
        value={confirm}
        error={errors.confirm}
        disabled={busy}
        onChange={(event) => {
          setConfirm(event.target.value);
        }}
      />
      <button type="submit" className="button button--primary" disabled={busy}>
        {busy ? 'Changing…' : submitLabel}
      </button>
    </form>
  );
}
