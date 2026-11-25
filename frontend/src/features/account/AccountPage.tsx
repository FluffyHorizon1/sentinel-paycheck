import { useState } from 'react';
import type { SubmitEvent } from 'react';
import { api } from '../../api/endpoints';
import { usePreferences } from '../../app/preferences';
import { useSession } from '../../auth/session';
import { useAnnounce } from '../../components/Announcer';
import { Alert, ErrorAlert } from '../../components/Feedback';
import { Checkbox, ErrorSummary, PasswordField, RadioGroup } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { DefinitionList, PageHeader, Section } from '../../components/Misc';
import { usePageTitle } from '../../lib/hooks';
import { ROLE_LABELS } from '../../lib/labels';
import type { ThemeChoice } from '../../lib/preferences';

const PASSWORD_ERRORS: Readonly<Record<string, string>> = {
  INVALID_CREDENTIALS: 'Your current password is not correct.',
};

function PasswordChange() {
  const announce = useAnnounce();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [errors, setErrors] = useState<Partial<Record<'current' | 'next' | 'confirm', string>>>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    setDone(false);
    const problems: typeof errors = {};
    if (current === '') problems.current = 'Enter your current password';
    if (next === '') problems.next = 'Enter a new password';
    else if (next === current) problems.next = 'The new password must be different from the current one';
    if (confirm !== next) problems.confirm = 'The passwords do not match';
    setErrors(problems);
    if (Object.keys(problems).length > 0) return;
    const body = { current_password: current, new_password: next };
    setCurrent('');
    setNext('');
    setConfirm('');
    setBusy(true);
    try {
      await api.changePassword(body);
      setDone(true);
      announce('Password changed. Your other sessions have been signed out.');
    } catch (reason) {
      setFailure(reason);
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.current) summary.push({ fieldId: 'pw-current', message: errors.current });
  if (errors.next) summary.push({ fieldId: 'pw-new', message: errors.next });
  if (errors.confirm) summary.push({ fieldId: 'pw-confirm', message: errors.confirm });

  return (
    <form noValidate className="form form--narrow" onSubmit={(event) => void submit(event)} aria-labelledby="account-password-title">
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="Your password was not changed" overrides={PASSWORD_ERRORS} /> : null}
      {done ? <Alert tone="success" live="status" title="Password changed. Your other sessions have been signed out." /> : null}
      <PasswordField id="pw-current" label="Current password" autoComplete="current-password" value={current} error={errors.current} onChange={(e) => { setCurrent(e.target.value); }} />
      <PasswordField
        id="pw-new"
        label="New password"
        hint="Long is strong: three or four random words work well. Your password also protects your approval signing key."
        autoComplete="new-password"
        value={next}
        error={errors.next}
        onChange={(e) => {
          setNext(e.target.value);
        }}
      />
      <PasswordField id="pw-confirm" label="Confirm new password" autoComplete="new-password" value={confirm} error={errors.confirm} onChange={(e) => { setConfirm(e.target.value); }} />
      <button type="submit" className="button button--primary" disabled={busy}>
        {busy ? 'Changing…' : 'Change password'}
      </button>
    </form>
  );
}

export function AccountPage() {
  usePageTitle('Your account');
  const { user } = useSession();
  const { preferences, setTheme, setShortcuts } = usePreferences();
  return (
    <>
      <PageHeader title="Your account" />
      <Section title="Profile" id="account-profile">
        <DefinitionList
          items={[
            ['Name', user?.display_name ?? '–'],
            ['Username', <span key="u" className="mono">{user?.username ?? '–'}</span>],
            ['Roles', user?.roles.map((role) => ROLE_LABELS[role]).join(', ') ?? '–'],
          ]}
        />
      </Section>
      <Section title="Display and keyboard" id="account-preferences">
        <p className="field__hint">These settings are kept in this browser only. They contain no personal or payment data.</p>
        <RadioGroup<ThemeChoice>
          id="pref-theme"
          name="pref-theme"
          legend="Colour theme"
          value={preferences.theme}
          onChange={setTheme}
          options={[
            { value: 'system', label: 'Match my device', hint: 'Uses high contrast when your operating system asks for more contrast.' },
            { value: 'standard', label: 'Standard' },
            { value: 'high-contrast', label: 'High contrast', hint: 'Black text on white, heavier borders and focus outlines.' },
          ]}
        />
        <Checkbox
          id="pref-shortcuts"
          label="Single-key shortcuts in the approval queue"
          hint="J and K move between invoices and / jumps to search, only while focus is in the queue table. Turn this off if you use speech input or keys trigger by accident."
          checked={preferences.shortcuts}
          onChange={(event) => {
            setShortcuts(event.target.checked);
          }}
        />
      </Section>
      <Section title="Change password" id="account-password">
        <PasswordChange />
      </Section>
    </>
  );
}
