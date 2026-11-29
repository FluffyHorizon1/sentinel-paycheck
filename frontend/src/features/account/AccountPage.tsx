import { useState } from 'react';
import { usePreferences } from '../../app/preferences';
import { useSession } from '../../auth/session';
import { Alert } from '../../components/Feedback';
import { Checkbox, RadioGroup } from '../../components/Form';
import { DefinitionList, PageHeader, Section } from '../../components/Misc';
import { usePageTitle } from '../../lib/hooks';
import { ROLE_LABELS } from '../../lib/labels';
import type { ThemeChoice } from '../../lib/preferences';
import { PasswordChangeForm } from './PasswordChangeForm';
import { SecurityEventsSection } from './SecurityNotices';

function PasswordChange() {
  const [done, setDone] = useState(false);
  return (
    <>
      {/* Announced by the form through the shared live region; this copy stays visible. */}
      {done ? <Alert tone="success" title="Password changed. Any other sessions for your account have been signed out." /> : null}
      <PasswordChangeForm
        idPrefix="pw"
        labelledBy="account-password-title"
        submitLabel="Change password"
        onAttempt={() => {
          setDone(false);
        }}
        onChanged={() => {
          setDone(true);
        }}
      />
    </>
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
      <SecurityEventsSection />
      <Section title="Change password" id="account-password">
        <PasswordChange />
      </Section>
    </>
  );
}
