/**
 * A supplier's call-back numbers (security review round 2; two-person verification since round 3, R3-1).
 *
 * A number can be used for call-backs only once it is VERIFIED: `verifications_required` distinct finance
 * approvers (two by default), none of them the person who proposed it, each looked it up in an independent
 * source and signed a verification statement (`PAYCHECK-CONTACT-VERIFICATION-V1`, with step-up). Until the
 * last of them has signed, the number stays PENDING_VERIFICATION and the row says how far it is ("1 of 2
 * verifications recorded - another approver must verify independently") and who has verified it so far
 * (`verifiers`). The server re-verifies the attestations on every read (`signature_valid`). Clerks and
 * approvers may propose or retire a number; only approvers may verify one, never their own proposal and never
 * twice - for them the button stays in the tab order, `aria-disabled`, with the reason beside it, as for every
 * separation-of-duties refusal (the server answers 403 with its own message, shown as sent). Retiring a
 * supplier's last verified number is allowed but is a security event, and the dialog says so first. Numbers
 * are only ever shown masked here, and the free-text source notes and reasons are write-only (encrypted at
 * rest on the server).
 */
import { useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { api } from '../../api/endpoints';
import type { CallbackContactView, ContactStatus, SupplierDetail } from '../../api/types';
import { ContactStatusBadge, SignatureBadge } from '../../components/Badges';
import { Dialog } from '../../components/Dialog';
import { Alert, ErrorAlert } from '../../components/Feedback';
import { ErrorSummary, SelectField, TextArea, TextField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { DefinitionList, TableRegion } from '../../components/Misc';
import { EMPTY_STEP_UP, STEP_UP_ERRORS, StepUpFields, validateStepUp } from '../../components/StepUp';
import type { StepUpErrors, StepUpValues } from '../../components/StepUp';
import { errorCode, isConflict } from '../../lib/errors';
import { formatDateTime } from '../../lib/format';
import { useFocusRequest } from '../../lib/hooks';
import { CONTACT_SOURCE_LABELS, CONTACT_SOURCE_OPTIONS, lookup } from '../../lib/labels';
import {
  approversNeeded,
  contactVerifiers,
  DEFAULT_VERIFICATIONS_REQUIRED,
  isDialable,
  isVerifierOf,
  nameList,
  proposedByText,
  verificationProgress,
  verifiedByText,
} from '../invoice/callbackRules';
import { isContactSource, labelError, phoneError, retireReasonError, SOURCE_RULE, sourceError, sourceNoteError } from './contactInput';

export const CONTACT_CONFLICT_MESSAGE =
  'This call-back number was changed by someone else while you were working on it (for example, it was verified or retired). ' +
  'The latest supplier record has been loaded.';

const STATUS_ORDER: Readonly<Record<ContactStatus, number>> = { VERIFIED: 0, PENDING_VERIFICATION: 1, RETIRED: 2 };

/**
 * How many approver verifications a number proposed for this supplier will need: what its numbers on file
 * say (the server fixes the figure per number when it is proposed), or the default.
 */
export function expectedVerifications(supplier: { contacts: readonly Pick<CallbackContactView, 'verifications_required'>[] }): number {
  const stated = supplier.contacts.map((contact) => contact.verifications_required).filter((required) => required > 0);
  return stated.length > 0 ? Math.max(...stated) : DEFAULT_VERIFICATIONS_REQUIRED;
}

/** What this approver's signature will do for a pending number, from the view's count. */
function verifyOutcome(contact: CallbackContactView): string {
  const progress = verificationProgress(contact);
  if (!progress || progress.remaining <= 1) {
    return progress && progress.required > 1
      ? `Yours is the last of the ${String(progress.required)} verifications it needs: once you sign, colleagues can use it to confirm bank details by phone.`
      : 'Only then can colleagues use it to confirm bank details by phone.';
  }
  const after = progress.remaining - 1;
  return `It needs ${String(progress.required)} verifications by different approvers and has ${String(progress.recorded)}: after yours, ${
    after === 1 ? 'one more approver' : `${String(after)} more approvers`
  } must verify it independently before colleagues can use it to confirm bank details by phone.`;
}

/** "two finance approvers who did not add it have each found it in an independent source and verified it" */
function untilVerified(required: number): string {
  return required === 1
    ? 'a finance approver who did not add it has found it in an independent source and verified it'
    : `${approversNeeded(required)} who did not add it have each found it in an independent source and verified it`;
}

/** Collects field errors without `undefined` entries (so `Object.keys` counts only real problems). */
function errorsOf<K extends string>(entries: readonly (readonly [K, string | undefined])[]): Partial<Record<K, string>> {
  const out: Partial<Record<K, string>> = {};
  for (const [key, message] of entries) if (message) out[key] = message;
  return out;
}

function sourceLabel(contact: CallbackContactView): string {
  return lookup(CONTACT_SOURCE_LABELS, contact.source) ?? contact.source;
}

/** Select for `ContactSource`; the empty option forces a deliberate choice. */
export function ContactSourceField({ id, label, value, error, onChange, disabled }: {
  id: string;
  label: string;
  value: string;
  error: string | undefined;
  onChange: (value: string) => void;
  disabled?: boolean;
}) {
  return (
    <SelectField
      id={id}
      label={label}
      hint={SOURCE_RULE}
      value={value}
      error={error}
      disabled={disabled}
      required
      onChange={(event) => {
        onChange(event.target.value);
      }}
    >
      <option value="">Choose a source</option>
      {CONTACT_SOURCE_OPTIONS.map((source) => (
        <option key={source} value={source}>
          {CONTACT_SOURCE_LABELS[source]}
        </option>
      ))}
    </SelectField>
  );
}

function VerificationSignature({ contact }: { contact: CallbackContactView }) {
  if (contact.verified_at === null) {
    // While pending the server reports no validity (`signature_valid` is false): only how many have signed.
    const progress = verificationProgress(contact);
    const signed = progress && progress.recorded > 0 ? `${String(progress.recorded)} of ${String(progress.required)} signed` : 'Not signed yet';
    return (
      <span className="badge badge--neutral">
        <Icon name="circle" />
        <span>{contact.status === 'RETIRED' ? 'Never verified' : signed}</span>
      </span>
    );
  }
  return (
    <>
      <SignatureBadge valid={contact.signature_valid} />
      {contact.signature_valid ? null : (
        <span className="cell-sub cell-sub--danger">{contact.status === 'VERIFIED' ? 'Cannot be used for call-backs' : 'Does not verify'}</span>
      )}
    </>
  );
}

interface DialogHandlers {
  onDone: (updated: SupplierDetail) => void;
  onConflict: () => void;
  onClose: () => void;
}

function NumberSummary({ supplier, contact }: { supplier: SupplierDetail; contact: CallbackContactView }) {
  return (
    <div className="signing-summary">
      <DefinitionList
        items={[
          ['Supplier', supplier.legal_name],
          ['Who it reaches', contact.label],
          ['Number (masked)', <span key="phone" className="mono">{contact.phone_masked}</span>],
          ['Proposed', `${formatDateTime(contact.proposed_at)} ${proposedByText(contact)}`.trim()],
          ["Proposer's source", sourceLabel(contact)],
          ...(contact.status === 'PENDING_VERIFICATION' && verificationProgress(contact)
            ? ([['Verifications so far', verificationsSoFar(contact)]] as const)
            : []),
        ]}
      />
    </div>
  );
}

/** "1 of 2 - by Cara Singh", "0 of 2" */
function verificationsSoFar(contact: CallbackContactView): string {
  const progress = verificationProgress(contact);
  if (!progress) return '';
  const names = contactVerifiers(contact).map((person) => person.display_name);
  return `${String(progress.recorded)} of ${String(progress.required)}${names.length > 0 ? ` - by ${nameList(names)}` : ''}`;
}

function ProposeContactDialog({ supplier, onDone, onClose }: Omit<DialogHandlers, 'onConflict'> & { supplier: SupplierDetail }) {
  const [label, setLabel] = useState('');
  const [phone, setPhone] = useState('');
  const [source, setSource] = useState('');
  const [note, setNote] = useState('');
  const [errors, setErrors] = useState<Partial<Record<'label' | 'phone' | 'source' | 'note', string>>>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next = errorsOf([
      ['label', labelError(label)],
      ['phone', phoneError(phone)],
      ['source', sourceError(source)],
      ['note', sourceNoteError(note)],
    ] as const);
    setErrors(next);
    if (Object.keys(next).length > 0 || !isContactSource(source)) return;
    setBusy(true);
    try {
      onDone(await api.proposeContact(supplier.id, { label: label.trim(), phone: phone.trim(), source, source_note: note.trim() }));
    } catch (reason) {
      setFailure(reason);
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.label) summary.push({ fieldId: 'contact-label', message: errors.label });
  if (errors.phone) summary.push({ fieldId: 'contact-phone', message: errors.phone });
  if (errors.source) summary.push({ fieldId: 'contact-source', message: errors.source });
  if (errors.note) summary.push({ fieldId: 'contact-source-note', message: errors.note });

  return (
    <Dialog title="Add a call-back number" onClose={onClose} dismissible={!busy}>
      <Alert tone="warning" title="Where the number comes from matters">
        <p>
          Take it from a source you trust and looked up yourself - the signed contract, the supplier&apos;s official website, a public
          business directory, or earlier correspondence that was already verified. {SOURCE_RULE}
        </p>
      </Alert>
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The number was not added" /> : null}
      <form noValidate className="form" onSubmit={(event) => void submit(event)}>
        <TextField
          id="contact-label"
          label="Who it reaches"
          hint='For example "Accounts office" or "Finance director (direct line)".'
          maxLength={200}
          autoComplete="off"
          value={label}
          error={errors.label}
          onChange={(event) => {
            setLabel(event.target.value);
          }}
        />
        <TextField
          id="contact-phone"
          label="Phone number"
          type="tel"
          autoComplete="off"
          maxLength={32}
          value={phone}
          error={errors.phone}
          onChange={(event) => {
            setPhone(event.target.value);
          }}
        />
        <ContactSourceField id="contact-source" label="Where you found this number" value={source} error={errors.source} onChange={setSource} />
        <TextArea
          id="contact-source-note"
          label="Exactly where you found it"
          hint='For example "Signed contract dated 3 March 2025, page 4". Stored encrypted; it is never shown in the audit log.'
          rows={2}
          maxLength={500}
          value={note}
          error={errors.note}
          onChange={(event) => {
            setNote(event.target.value);
          }}
        />
        <p className="field__hint">
          <Icon name="clock" /> The number will be awaiting verification: nobody can use it for a call-back until{' '}
          {untilVerified(expectedVerifications(supplier))}.
        </p>
        <div className="button-row">
          <button type="submit" className="button button--primary" disabled={busy}>
            <Icon name="plus" />
            <span>{busy ? 'Adding…' : 'Add number'}</span>
          </button>
          <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/**
 * Verification is a signed attestation, so it needs step-up; the password and code are wiped from state
 * before the request is sent, as in every step-up dialog.
 */
function VerifyContactDialog({ supplier, contact, onDone, onConflict, onClose }: DialogHandlers & { supplier: SupplierDetail; contact: CallbackContactView }) {
  const [source, setSource] = useState('');
  const [note, setNote] = useState('');
  const [secrets, setSecrets] = useState<StepUpValues>(EMPTY_STEP_UP);
  const [errors, setErrors] = useState<StepUpErrors & Partial<Record<'source' | 'note', string>>>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);
  const focusPassword = useFocusRequest(passwordRef);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next = { ...errorsOf([['source', sourceError(source)], ['note', sourceNoteError(note)]] as const), ...validateStepUp(secrets) };
    setErrors(next);
    // Client-side problems send nothing, so the typed secrets are kept (no redundant re-entry, 3.3.7).
    if (Object.keys(next).length > 0 || !isContactSource(source)) return;
    const body = { source, source_note: note.trim(), password: secrets.password, totp_code: secrets.totp };
    // Clear the secrets now: they must not survive this attempt, whatever its outcome.
    setSecrets(EMPTY_STEP_UP);
    setBusy(true);
    try {
      onDone(await api.verifyContact(supplier.id, contact.id, body));
    } catch (reason) {
      if (isConflict(reason)) {
        onConflict();
        return;
      }
      setFailure(reason);
      focusPassword();
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.source) summary.push({ fieldId: 'verify-source', message: errors.source });
  if (errors.note) summary.push({ fieldId: 'verify-source-note', message: errors.note });
  if (errors.password) summary.push({ fieldId: 'verify-password', message: errors.password });
  if (errors.totp) summary.push({ fieldId: 'verify-totp', message: errors.totp });
  const refusedBySod = errorCode(failure) === 'SEPARATION_OF_DUTIES';

  return (
    <Dialog title="Verify a call-back number" onClose={onClose} dismissible={!busy} size="large">
      <NumberSummary supplier={supplier} contact={contact} />
      <Alert tone="warning" title="Find the number yourself before you verify it">
        <p>
          Look up this supplier&apos;s number in a source that is independent of the person who added it and of any invoice or e-mail,
          and verify it only if it is the same number. The masked number shows its first and last digits so that you can compare.
        </p>
      </Alert>
      <ErrorSummary errors={summary} />
      {failure ? (
        <ErrorAlert
          error={failure}
          title={refusedBySod ? 'A different approver must verify this number' : 'The number was not verified'}
          overrides={STEP_UP_ERRORS}
          serverMessageFor={['SEPARATION_OF_DUTIES']}
        >
          {refusedBySod ? <p>Nothing was signed.</p> : null}
        </ErrorAlert>
      ) : null}
      <form noValidate className="form" onSubmit={(event) => void submit(event)}>
        <ContactSourceField id="verify-source" label="Where you found this number" value={source} error={errors.source} onChange={setSource} disabled={busy} />
        <TextArea
          id="verify-source-note"
          label="Exactly where you found it"
          hint='For example "Supplier website, contact page, opened from my own bookmark". Stored encrypted; it is never shown in the audit log.'
          rows={2}
          maxLength={500}
          value={note}
          error={errors.note}
          disabled={busy}
          onChange={(event) => {
            setNote(event.target.value);
          }}
        />
        <div className="callout">
          <p className="callout__title">
            <Icon name="key" /> What verifying does
          </p>
          <p>
            Your personal signing key signs a statement that you found this number in the independent source you name. {verifyOutcome(contact)}
          </p>
        </div>
        <StepUpFields idPrefix="verify" values={secrets} onChange={setSecrets} errors={errors} passwordRef={passwordRef} disabled={busy} />
        <div className="button-row">
          <button type="submit" className="button button--primary" disabled={busy}>
            <Icon name="signature" />
            <span>{busy ? 'Signing…' : 'Sign and verify number'}</span>
          </button>
          <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </Dialog>
  );
}

function RetireContactDialog({ supplier, contact, onDone, onConflict, onClose }: DialogHandlers & { supplier: SupplierDetail; contact: CallbackContactView }) {
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | undefined>(undefined);
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const lastUsable = isDialable(contact) && supplier.contacts.filter(isDialable).length === 1;

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const problem = retireReasonError(reason);
    setError(problem);
    if (problem) return;
    setBusy(true);
    try {
      onDone(await api.retireContact(supplier.id, contact.id, { reason: reason.trim() }));
    } catch (failed) {
      if (isConflict(failed)) {
        onConflict();
        return;
      }
      setFailure(failed);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog title="Retire a call-back number" onClose={onClose} dismissible={!busy}>
      <p>
        <strong>{contact.label}</strong> <span className="mono">{contact.phone_masked}</span>
      </p>
      <Alert tone="warning" title="A retired number can no longer be dialled">
        <p>Call-backs already confirmed through it remain valid evidence.</p>
      </Alert>
      {lastUsable ? (
        <Alert tone="danger" title="This is the supplier's last verified call-back number">
          <p>
            Once it is retired, no call-back can be made for this supplier: its invoices that are held for a call-back cannot proceed until{' '}
            {approversNeeded(expectedVerifications(supplier))} have each verified a replacement number.
          </p>
          <p>Retiring it also raises a security alert for the security team, recorded in the audit log in your name.</p>
        </Alert>
      ) : null}
      <ErrorSummary errors={error ? [{ fieldId: 'retire-reason', message: error }] : []} />
      {failure ? <ErrorAlert error={failure} title="The number was not retired" /> : null}
      <form noValidate className="form" onSubmit={(event) => void submit(event)}>
        <TextArea
          id="retire-reason"
          label="Reason"
          hint="For example: the supplier closed this line. Stored encrypted; it is never shown in the audit log."
          rows={2}
          maxLength={500}
          value={reason}
          error={error}
          onChange={(event) => {
            setReason(event.target.value);
          }}
        />
        <div className="button-row">
          <button type="submit" className="button button--danger" disabled={busy}>
            <Icon name="minus" />
            <span>{busy ? 'Retiring…' : lastUsable ? 'Retire the last verified number' : 'Retire number'}</span>
          </button>
          <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </Dialog>
  );
}

type Modal = { kind: 'propose' } | { kind: 'verify' | 'retire'; contact: CallbackContactView };

export function CallbackNumbers({
  supplier,
  userId,
  canPropose,
  canVerify,
  canRetire,
  onUpdated,
  onConflict,
}: {
  supplier: SupplierDetail;
  userId: string | null;
  canPropose: boolean;
  canVerify: boolean;
  canRetire: boolean;
  /** `caution`: the change went through but needs attention (the last verified number was retired). */
  onUpdated: (updated: SupplierDetail, message: string, caution?: boolean) => void;
  onConflict: () => void;
}) {
  const [modal, setModal] = useState<Modal | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const focusHeading = useFocusRequest(headingRef);
  const contacts = [...supplier.contacts].sort((a, b) => (lookup(STATUS_ORDER, a.status) ?? 3) - (lookup(STATUS_ORDER, b.status) ?? 3));
  const usable = supplier.contacts.filter(isDialable);
  const pending = supplier.contacts.filter((contact) => contact.status === 'PENDING_VERIFICATION');

  const finish = (updated: SupplierDetail, message: string, moveFocus: boolean, caution = false) => {
    setModal(null);
    onUpdated(updated, message, caution);
    // The button that opened the dialog may be gone (a verified or retired row has no such action).
    if (moveFocus) focusHeading();
  };
  const conflict = () => {
    setModal(null);
    onConflict();
    focusHeading();
  };
  const close = () => {
    setModal(null);
  };

  return (
    <section className="section" aria-labelledby="supplier-contacts-title">
      <div className="section__header">
        <h2 className="section__title" id="supplier-contacts-title" ref={headingRef} tabIndex={-1}>
          Call-back numbers
        </h2>
        {canPropose ? (
          <div className="section__actions">
            <button
              type="button"
              className="button button--secondary"
              onClick={() => {
                setModal({ kind: 'propose' });
              }}
            >
              <Icon name="plus" />
              <span>Add call-back number</span>
            </button>
          </div>
        ) : null}
      </div>
      <p className="field__hint">
        Only a verified number may be used to confirm bank details by phone. A number becomes verified once{' '}
        {approversNeeded(expectedVerifications(supplier))} - none of whom added it - have each found the same number in an independent source
        and signed their verification. A retired number can no longer be dialled.
      </p>
      {usable.length === 0 ? (
        <Alert tone="warning" title="No verified call-back number">
          <p>
            No call-back can be made for this supplier&apos;s invoices until a number is verified
            {pending.length > 0 ? ` - ${pending.length === 1 ? 'one number is' : `${String(pending.length)} numbers are`} awaiting verification` : ''}.
          </p>
        </Alert>
      ) : null}
      {contacts.length === 0 ? (
        <p className="text-muted">No call-back numbers have been added.</p>
      ) : (
        <TableRegion label="Call-back numbers">
          <table className="table table--compact">
            <caption className="table__caption">Call-back numbers (masked), with who proposed and who verified each one</caption>
            <thead>
              <tr>
                <th scope="col">Who it reaches</th>
                <th scope="col">Number</th>
                <th scope="col">Status</th>
                <th scope="col">Source</th>
                <th scope="col">Proposed</th>
                <th scope="col">Verified</th>
                <th scope="col">Verification signature</th>
                <th scope="col">
                  <span className="visually-hidden">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {contacts.map((contact) => {
                const invalid = contact.status === 'VERIFIED' && contact.verified_at !== null && !contact.signature_valid;
                const ownProposal = userId !== null && contact.proposed_by?.id === userId;
                const pendingContact = contact.status === 'PENDING_VERIFICATION';
                // Separation of duties, from the view: neither the proposer nor anyone already in `verifiers`.
                const alreadyVerifier = pendingContact && isVerifierOf(contact, userId);
                const verifyBlocked = ownProposal || alreadyVerifier;
                const progress = pendingContact ? verificationProgress(contact) : null;
                const verifierNames = contactVerifiers(contact).map((person) => person.display_name);
                const offerVerify = pendingContact && canVerify;
                const offerRetire = contact.status !== 'RETIRED' && canRetire;
                const noteId = `contact-note-${contact.id}`;
                return (
                  <tr key={contact.id} className={contact.status === 'RETIRED' ? 'row--muted' : invalid ? 'row--invalid' : undefined}>
                    <th scope="row">{contact.label}</th>
                    <td className="mono">{contact.phone_masked}</td>
                    <td>
                      <ContactStatusBadge status={contact.status} />
                      {progress ? <span className="cell-sub">{progress.text}</span> : null}
                    </td>
                    <td>{sourceLabel(contact)}</td>
                    <td>
                      {formatDateTime(contact.proposed_at)}
                      {proposedByText(contact) ? <span className="cell-sub">{proposedByText(contact)}</span> : null}
                    </td>
                    <td>
                      {contact.verified_at ? (
                        <>
                          {formatDateTime(contact.verified_at)}
                          {verifiedByText(contact) ? <span className="cell-sub">{verifiedByText(contact)}</span> : null}
                        </>
                      ) : verifierNames.length > 0 ? (
                        <>
                          Not yet
                          <span className="cell-sub">
                            {contact.status === 'RETIRED' ? 'only' : 'so far'} by {nameList(verifierNames)}
                          </span>
                        </>
                      ) : (
                        <>
                          <span aria-hidden="true">–</span>
                          <span className="visually-hidden">Not verified</span>
                        </>
                      )}
                    </td>
                    <td>
                      <VerificationSignature contact={contact} />
                    </td>
                    <td>
                      {offerVerify || offerRetire ? (
                        <div className="button-row button-row--tight">
                          {offerVerify ? (
                            <button
                              type="button"
                              className="button button--primary"
                              aria-disabled={verifyBlocked ? true : undefined}
                              aria-describedby={verifyBlocked ? noteId : undefined}
                              onClick={() => {
                                if (!verifyBlocked) setModal({ kind: 'verify', contact });
                              }}
                            >
                              Verify number{' '}<span className="visually-hidden">for {contact.label}</span>
                            </button>
                          ) : null}
                          {offerRetire ? (
                            <button
                              type="button"
                              className="button button--secondary"
                              onClick={() => {
                                setModal({ kind: 'retire', contact });
                              }}
                            >
                              Retire{' '}<span className="visually-hidden">number for {contact.label}</span>
                            </button>
                          ) : null}
                        </div>
                      ) : null}
                      {offerVerify && ownProposal ? (
                        <span className="cell-sub" id={noteId}>
                          You proposed this number, so a different finance approver must verify it.
                        </span>
                      ) : null}
                      {offerVerify && !ownProposal && alreadyVerifier ? (
                        <span className="cell-sub" id={noteId}>
                          You have already verified this number, so another finance approver must verify it independently.
                        </span>
                      ) : null}
                      {pendingContact && !canVerify ? (
                        <span className="cell-sub">Only finance approvers who did not add it can verify it.</span>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </TableRegion>
      )}
      {modal?.kind === 'propose' ? (
        <ProposeContactDialog
          supplier={supplier}
          onClose={close}
          onDone={(updated) => {
            finish(updated, `Call-back number added. Nobody can use it until ${untilVerified(expectedVerifications(updated))}.`, false);
          }}
        />
      ) : null}
      {modal?.kind === 'verify' ? (
        <VerifyContactDialog
          supplier={supplier}
          contact={modal.contact}
          onClose={close}
          onConflict={conflict}
          onDone={(updated) => {
            const after = updated.contacts.find((contact) => contact.id === modal.contact.id);
            const progress = after?.status === 'PENDING_VERIFICATION' ? verificationProgress(after) : null;
            if (progress) {
              // Signed, but the number is not usable yet: its row stays, with a button that is now unavailable
              // to this approver (they are in `verifiers`) and keeps focus.
              finish(updated, `Your verification is signed: ${progress.text}. ${modal.contact.label} cannot be used for call-backs until then.`, false);
              return;
            }
            finish(updated, `Call-back number verified and signed: ${modal.contact.label} can now be used for call-backs.`, true);
          }}
        />
      ) : null}
      {modal?.kind === 'retire' ? (
        <RetireContactDialog
          supplier={supplier}
          contact={modal.contact}
          onClose={close}
          onConflict={conflict}
          onDone={(updated) => {
            const lastGone = isDialable(modal.contact) && !updated.contacts.some(isDialable);
            finish(
              updated,
              lastGone
                ? `Call-back number retired: ${modal.contact.label} can no longer be dialled. It was this supplier's last verified number, so a security alert was raised and no call-back can be made until a replacement is verified.`
                : `Call-back number retired: ${modal.contact.label} can no longer be dialled.`,
              true,
              lastGone,
            );
          }}
        />
      ) : null}
    </section>
  );
}
