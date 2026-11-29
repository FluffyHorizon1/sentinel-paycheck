/**
 * User administration. Separation of duties is checked here for fast feedback (toxic role pairs, at
 * most two roles, no changing your own roles); the API and a database trigger enforce the same rules.
 *
 * Resetting an authenticator replaces the user's password with a one-time recovery code that the server
 * returns once: it is shown in RecoveryCodeDialog and nowhere else - the list stores the user view only
 * after withoutRecoveryCode(). `locked_until` covers every sign-in block of the account, including blocks
 * caused by failed sign-ins from anyone, so it is labelled as a sign-in block, not as the person's lockout.
 */
import { useCallback, useState } from 'react';
import type { SubmitEvent } from 'react';
import { isApiError } from '../../api/client';
import { ROLES, TOXIC_ROLE_PAIRS } from '../../api/contracts';
import type { Role } from '../../api/contracts';
import { api, withoutRecoveryCode } from '../../api/endpoints';
import type { AdminUserView } from '../../api/types';
import { useSession } from '../../auth/session';
import { useAnnounce } from '../../components/Announcer';
import { FlagBadge } from '../../components/Badges';
import { Dialog } from '../../components/Dialog';
import { Alert, ErrorAlert, Loading } from '../../components/Feedback';
import { Checkbox, ErrorSummary, PasswordField, TextField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { PageHeader, Section, TableRegion } from '../../components/Misc';
import { formatDateTime } from '../../lib/format';
import { useApi, usePageTitle } from '../../lib/hooks';
import { ROLE_DESCRIPTIONS, ROLE_LABELS } from '../../lib/labels';
import { hasRecoveryCodeForm, RECOVERY_CODE_FORM_ADVICE } from '../../lib/passwordStrength';
import { RecoveryCodeDialog } from './RecoveryCodeDialog';
import type { IssuedRecoveryCode } from './RecoveryCodeDialog';

export function roleProblem(roles: readonly Role[]): string | null {
  if (roles.length === 0) return 'Choose at least one role';
  if (roles.length > 2) return 'A user can hold at most two roles';
  for (const [a, b] of TOXIC_ROLE_PAIRS) {
    if (roles.includes(a) && roles.includes(b)) {
      return `${ROLE_LABELS[a]} and ${ROLE_LABELS[b]} cannot be combined (separation of duties)`;
    }
  }
  return null;
}

/**
 * 24 characters from a 56-symbol alphabet (~139 bits) using the CSPRNG; ambiguous glyphs removed. Not 20: a
 * password of exactly 20 letters and digits can have the form of a recovery code, which the server refuses
 * (review round 3) - about half of all 20-character results would have been turned down. The loop is a
 * guard for callers that ask for another length.
 */
export function generatePassword(length = 24): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  const buffer = new Uint8Array(1);
  for (;;) {
    const out: string[] = [];
    while (out.length < length) {
      crypto.getRandomValues(buffer);
      const byte = buffer[0] ?? 255;
      // Rejection sampling avoids modulo bias.
      if (byte < Math.floor(256 / alphabet.length) * alphabet.length) out.push(alphabet[byte % alphabet.length] ?? '');
    }
    const password = out.join('');
    if (!hasRecoveryCodeForm(password)) return password;
  }
}

/** A `400` whose sentence is the password policy's (they all begin "The password"): it belongs to that field. */
function passwordPolicyRefusal(reason: unknown): string | null {
  return isApiError(reason) && reason.status === 400 && reason.code === 'VALIDATION_ERROR' && /^The (?:new )?password\b/.test(reason.message)
    ? reason.message
    : null;
}

function RoleChoices({ idPrefix, value, onChange, error }: { idPrefix: string; value: readonly Role[]; onChange: (roles: Role[]) => void; error?: string | undefined }) {
  return (
    <fieldset className={`fieldset${error ? ' fieldset--error' : ''}`} aria-describedby={error ? `${idPrefix}-roles-error` : undefined}>
      <legend className="fieldset__legend">Roles</legend>
      <p className="field__hint">At most two. Administrators and auditors can never also hold a finance role.</p>
      {error ? (
        <p className="field__error" id={`${idPrefix}-roles-error`}>
          <Icon name="warning" />
          <span>
            <span className="visually-hidden">Error: </span>
            {error}
          </span>
        </p>
      ) : null}
      <div className="choices">
        {ROLES.map((role) => (
          <Checkbox
            key={role}
            id={`${idPrefix}-role-${role}`}
            label={ROLE_LABELS[role]}
            hint={ROLE_DESCRIPTIONS[role]}
            checked={value.includes(role)}
            onChange={(event) => {
              onChange(event.target.checked ? [...value, role] : value.filter((r) => r !== role));
            }}
          />
        ))}
      </div>
    </fieldset>
  );
}

function CreateUserForm({ onCreated }: { onCreated: (user: AdminUserView) => void }) {
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [roles, setRoles] = useState<Role[]>([]);
  const [errors, setErrors] = useState<Partial<Record<'username' | 'displayName' | 'password' | 'roles', string>>>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next: typeof errors = {};
    const name = username.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(name)) next.username = 'Use 3 to 64 lower-case letters, digits, dots, dashes or underscores';
    if (displayName.trim().length < 1 || displayName.trim().length > 200) next.displayName = 'Enter the person’s name';
    if (password.length < 12) next.password = 'Use at least 12 characters, or generate a password';
    else if (hasRecoveryCodeForm(password)) next.password = `${RECOVERY_CODE_FORM_ADVICE} Or generate a password.`;
    const problem = roleProblem(roles);
    if (problem) next.roles = problem;
    setErrors(next);
    if (Object.keys(next).length > 0) return;
    setBusy(true);
    try {
      const created = await api.createUser({ username: name, display_name: displayName.trim(), initial_password: password, roles });
      setPassword('');
      setUsername('');
      setDisplayName('');
      setRoles([]);
      onCreated(created);
    } catch (reason) {
      const refused = passwordPolicyRefusal(reason);
      // The policy's sentence (e.g. "too common", from the breached-password list) is shown on the field.
      if (refused !== null) setErrors({ password: refused });
      else setFailure(reason);
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.username) summary.push({ fieldId: 'new-user-username', message: errors.username });
  if (errors.displayName) summary.push({ fieldId: 'new-user-name', message: errors.displayName });
  if (errors.password) summary.push({ fieldId: 'new-user-password', message: errors.password });
  if (errors.roles) summary.push({ fieldId: `new-user-role-${ROLES[0]}`, message: errors.roles });

  return (
    <form noValidate className="form form--narrow" onSubmit={(event) => void submit(event)} aria-labelledby="admin-create-title">
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The user was not created" /> : null}
      <TextField id="new-user-username" label="Username" autoComplete="off" spellCheck={false} maxLength={64} value={username} error={errors.username} onChange={(e) => { setUsername(e.target.value); }} />
      <TextField id="new-user-name" label="Display name" autoComplete="off" maxLength={200} value={displayName} error={errors.displayName} onChange={(e) => { setDisplayName(e.target.value); }} />
      <PasswordField
        id="new-user-password"
        label="Initial password"
        hint="Give it to the person through a separate channel. At first sign-in they must replace it with a password of their own, then set up their authenticator. It stops working after a limited time (24 hours by default); after that, use Reset authenticator to issue a one-time recovery code instead."
        autoComplete="new-password"
        value={password}
        error={errors.password}
        onChange={(e) => {
          setPassword(e.target.value);
        }}
      />
      <button
        type="button"
        className="button button--ghost"
        onClick={() => {
          setPassword(generatePassword());
        }}
      >
        <Icon name="key" />
        <span>Generate a strong password</span>
      </button>
      <RoleChoices idPrefix="new-user" value={roles} onChange={setRoles} error={errors.roles} />
      <div className="button-row">
        <button type="submit" className="button button--primary" disabled={busy}>
          <Icon name="plus" />
          <span>{busy ? 'Creating…' : 'Create user'}</span>
        </button>
      </div>
    </form>
  );
}

function RolesDialog({ user, onDone, onClose }: { user: AdminUserView; onDone: (user: AdminUserView) => void; onClose: () => void }) {
  const [roles, setRoles] = useState<Role[]>(user.roles);
  const [error, setError] = useState<string | undefined>(undefined);
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const problem = roleProblem(roles);
    setError(problem ?? undefined);
    if (problem) return;
    setBusy(true);
    try {
      onDone(await api.changeRoles(user.id, { roles }));
    } catch (reason) {
      setFailure(reason);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={`Change roles for ${user.display_name}`} onClose={onClose} dismissible={!busy}>
      <ErrorSummary errors={error ? [{ fieldId: `edit-${user.id}-role-${ROLES[0]}`, message: error }] : []} />
      {failure ? <ErrorAlert error={failure} title="Roles were not changed" /> : null}
      <form noValidate className="form" onSubmit={(event) => void submit(event)}>
        <RoleChoices idPrefix={`edit-${user.id}`} value={roles} onChange={setRoles} error={error} />
        <div className="button-row">
          <button type="submit" className="button button--primary" disabled={busy}>
            {busy ? 'Saving…' : 'Save roles'}
          </button>
          <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </Dialog>
  );
}

type UserAction = 'deactivate' | 'reset-mfa' | 'unlock';

const ACTION_COPY: Readonly<Record<UserAction, { title: string; body: (user: AdminUserView) => string; button: string; done: (user: AdminUserView) => string }>> = {
  deactivate: {
    title: 'Deactivate',
    body: () => 'They are signed out everywhere and can no longer sign in. Their signatures and audit history are kept.',
    button: 'Deactivate user',
    done: (user) => `${user.display_name} deactivated.`,
  },
  'reset-mfa': {
    title: 'Reset the authenticator of',
    body: () =>
      'Their authenticator is removed and their password is replaced by a one-time recovery code, which you will see once, on the next ' +
      'screen, and must hand over in person or by phone. They are signed out everywhere and their old password stops working. Do this only ' +
      'after confirming their identity.',
    button: 'Reset and show the recovery code',
    done: (user) => `Authenticator reset for ${user.display_name}. The recovery code is no longer shown anywhere.`,
  },
  unlock: {
    title: 'Unlock',
    body: (user) =>
      `Lifts the block on signing in to this account now${user.locked_until ? `, instead of at ${formatDateTime(user.locked_until)}` : ''}. ` +
      'The block follows repeated failed attempts, which may have come from someone else trying their password: check with them first.',
    button: 'Lift the sign-in block',
    done: (user) => `Sign-in block lifted for ${user.display_name}.`,
  },
};

function ConfirmUserAction({
  user,
  action,
  onUpdated,
  onDone,
  onClose,
}: {
  user: AdminUserView;
  action: UserAction;
  /** The changed user view, before the dialog closes (never with a recovery code). */
  onUpdated: (user: AdminUserView) => void;
  onDone: (user: AdminUserView, message: string) => void;
  onClose: () => void;
}) {
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  // The one-time recovery code, held only while its dialog is open (see RecoveryCodeDialog).
  const [issued, setIssued] = useState<{ user: AdminUserView; code: IssuedRecoveryCode } | null>(null);
  const copy = ACTION_COPY[action];
  const run = async () => {
    setBusy(true);
    setFailure(null);
    try {
      if (action === 'reset-mfa') {
        const response = await api.resetMfa(user.id);
        const updated = withoutRecoveryCode(response);
        onUpdated(updated);
        setIssued({ user: updated, code: { code: response.recovery_code, expiresAt: response.recovery_code_expires_at } });
        return;
      }
      const updated = await (action === 'deactivate' ? api.deactivateUser : api.unlockUser)(user.id);
      onDone(updated, copy.done(updated));
    } catch (reason) {
      setFailure(reason);
    } finally {
      setBusy(false);
    }
  };
  if (issued) {
    return (
      <RecoveryCodeDialog
        user={issued.user}
        issued={issued.code}
        onClose={() => {
          const updated = issued.user;
          setIssued(null);
          onDone(updated, copy.done(updated));
        }}
      />
    );
  }
  return (
    <Dialog title={`${copy.title} ${user.display_name}?`} onClose={onClose} dismissible={!busy} size="small">
      <p>{copy.body(user)}</p>
      {failure ? <ErrorAlert error={failure} title="Nothing was changed" /> : null}
      <div className="button-row">
        <button type="button" className={action === 'unlock' ? 'button button--primary' : 'button button--danger'} disabled={busy} onClick={() => void run()}>
          {busy ? 'Working…' : copy.button}
        </button>
        <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
          Cancel
        </button>
      </div>
    </Dialog>
  );
}

export function AdminUsersPage() {
  usePageTitle('User administration');
  const { user: me } = useSession();
  const announce = useAnnounce();
  const load = useCallback((signal: AbortSignal) => api.adminUsers(signal), []);
  const users = useApi(load);
  const [editing, setEditing] = useState<AdminUserView | null>(null);
  const [confirming, setConfirming] = useState<{ user: AdminUserView; action: UserAction } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const update = (updated: AdminUserView) => {
    users.setData((users.data ?? []).map((u) => (u.id === updated.id ? updated : u)));
  };
  const replace = (updated: AdminUserView, message: string) => {
    update(updated);
    setNotice(message);
    announce(message);
  };

  return (
    <>
      <PageHeader title="User administration" lede="Accounts, roles and authenticators. Administrators cannot approve or pay invoices." />
      {notice ? <Alert tone="success" live="status" title={notice} /> : null}
      <Section title="Users" id="admin-users">
        {users.error ? <ErrorAlert error={users.error} title="Users could not be loaded" onRetry={users.reload} /> : null}
        {!users.data && users.loading ? <Loading /> : null}
        {users.data ? (
          <TableRegion label="Users">
            <table className="table">
              <caption className="table__caption">All users</caption>
              <thead>
                <tr>
                  <th scope="col">User</th>
                  <th scope="col">Roles</th>
                  <th scope="col">Status</th>
                  <th scope="col">Authenticator</th>
                  <th scope="col">Created</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.data.map((user) => {
                  const self = user.id === me?.id;
                  const locked = user.locked_until !== null && Date.parse(user.locked_until) > Date.now();
                  return (
                    <tr key={user.id} className={user.is_active ? undefined : 'row--muted'}>
                      <th scope="row">
                        {user.display_name}
                        {self ? ' (you)' : ''}
                        <span className="cell-sub mono">{user.username}</span>
                      </th>
                      <td>{user.roles.map((role) => ROLE_LABELS[role]).join(', ')}</td>
                      <td>
                        <div className="flag-list">
                          {user.is_active ? <FlagBadge icon="check" label="Active" tone="success" /> : <FlagBadge icon="minus" label="Deactivated" tone="neutral" />}
                          {locked && user.locked_until ? (
                            <FlagBadge icon="lock" label={`Sign-in blocked until ${formatDateTime(user.locked_until)}`} tone="warning" />
                          ) : null}
                        </div>
                        {locked ? <span className="cell-sub">After repeated failed attempts, perhaps by someone else</span> : null}
                      </td>
                      <td>{user.mfa_enrolled ? 'Set up' : <FlagBadge icon="warning" label="Not set up" tone="warning" />}</td>
                      <td>{formatDateTime(user.created_at)}</td>
                      <td>
                        <div className="button-row button-row--tight">
                          <button
                            type="button"
                            className="button button--ghost"
                            disabled={self || !user.is_active}
                            onClick={() => {
                              setEditing(user);
                            }}
                          >
                            Roles{' '}<span className="visually-hidden">for {user.display_name}</span>
                          </button>
                          <button
                            type="button"
                            className="button button--ghost"
                            disabled={!user.is_active || self}
                            onClick={() => {
                              setConfirming({ user, action: 'reset-mfa' });
                            }}
                          >
                            Reset authenticator{' '}<span className="visually-hidden">for {user.display_name}</span>
                          </button>
                          {locked ? (
                            <button
                              type="button"
                              className="button button--ghost"
                              onClick={() => {
                                setConfirming({ user, action: 'unlock' });
                              }}
                            >
                              Unlock sign-in{' '}<span className="visually-hidden">for {user.display_name}</span>
                            </button>
                          ) : null}
                          <button
                            type="button"
                            className="button button--ghost button--ghost-danger"
                            disabled={!user.is_active || self}
                            onClick={() => {
                              setConfirming({ user, action: 'deactivate' });
                            }}
                          >
                            Deactivate{' '}<span className="visually-hidden">{user.display_name}</span>
                          </button>
                        </div>
                        {self ? <span className="cell-sub">You cannot change your own account here.</span> : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </TableRegion>
        ) : null}
      </Section>
      <Section title="Create a user" id="admin-create">
        <CreateUserForm
          onCreated={(created) => {
            users.setData([...(users.data ?? []), created]);
            setNotice(`User ${created.username} created. They will set up their authenticator at first sign-in.`);
            announce('User created.');
          }}
        />
      </Section>
      {editing ? (
        <RolesDialog
          user={editing}
          onClose={() => {
            setEditing(null);
          }}
          onDone={(updated) => {
            setEditing(null);
            replace(updated, `Roles updated for ${updated.display_name}.`);
          }}
        />
      ) : null}
      {confirming ? (
        <ConfirmUserAction
          user={confirming.user}
          action={confirming.action}
          onClose={() => {
            setConfirming(null);
          }}
          onUpdated={update}
          onDone={(updated, message) => {
            setConfirming(null);
            replace(updated, message);
          }}
        />
      ) : null}
    </>
  );
}
