/**
 * Out-of-band callback record.
 *
 * The control only works if the number dialled comes from the verified supplier ledger. The dialog
 * therefore lists ONLY `callback_contacts` (numbers on file); it never shows - and deliberately does not
 * read - any phone number or email address extracted from the invoice or the email.
 *
 * The numbers arrive masked. To dial, the user reveals them with purpose "callback" (audited and time
 * limited, like bank details); the full numbers are then taken from the reveal response, but shown only
 * for contacts that are already in the on-file list, so nothing else can ever be presented as "on file".
 */
import { useState } from 'react';
import type { SubmitEvent } from 'react';
import { CALLBACK_OUTCOMES } from '../../api/contracts';
import type { CallbackOutcome } from '../../api/contracts';
import { api } from '../../api/endpoints';
import type { CallbackChecklist, CallbackContactView, InvoiceDetail, RevealedContactView } from '../../api/types';
import { Dialog } from '../../components/Dialog';
import { Alert, ErrorAlert } from '../../components/Feedback';
import { Checkbox, ErrorSummary, RadioGroup, TextArea, TextField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { isConflict } from '../../lib/errors';
import { formatCountdown, formatDateTime, formatMoney } from '../../lib/format';
import { CALLBACK_OUTCOME_DESCRIPTIONS, CALLBACK_OUTCOME_LABELS, CHECKLIST_KEYS, CHECKLIST_LABELS } from '../../lib/labels';
import { callbackProgress } from './callbackRules';
import type { RevealController } from './useReveal';

const EMPTY_CHECKLIST: CallbackChecklist = {
  used_number_on_file: false,
  ignored_invoice_contact_details: false,
  confirmed_sort_code: false,
  confirmed_account_number: false,
  confirmed_account_name: false,
  confirmed_amount: false,
};

type Errors = Partial<Record<'contact' | 'outcome' | 'spokeTo' | 'checklist' | 'notes', string>>;

export interface MutationHandlers {
  onUpdated: (invoice: InvoiceDetail, message: string) => void;
  onConflict: () => void;
  onClose: () => void;
}

/** Full numbers by contact id, restricted to contacts that are on file for this invoice's supplier. */
export function dialableNumbers(onFile: readonly CallbackContactView[], revealed: readonly RevealedContactView[]): ReadonlyMap<string, string> {
  const allowed = new Set(onFile.map((contact) => contact.id));
  return new Map(revealed.filter((contact) => allowed.has(contact.id) && /^\+[1-9]\d{6,14}$/.test(contact.phone)).map((contact) => [contact.id, contact.phone]));
}

export function CallbackDialog({ invoice, reveal, onUpdated, onConflict, onClose }: { invoice: InvoiceDetail; reveal: RevealController } & MutationHandlers) {
  const contacts = invoice.callback_contacts;
  const revealedForCallback = reveal.revealed?.purpose === 'callback' ? reveal.revealed : null;
  const numbers = revealedForCallback ? dialableNumbers(contacts, revealedForCallback.response.callback_contacts) : null;
  const canReveal = invoice.allowed_actions.includes('reveal');
  const [revealFailure, setRevealFailure] = useState<unknown>(null);
  const [revealing, setRevealing] = useState(false);
  const [contactId, setContactId] = useState<string | null>(contacts.length === 1 ? (contacts[0]?.id ?? null) : null);
  const [outcome, setOutcome] = useState<CallbackOutcome | null>(null);
  const [spokeTo, setSpokeTo] = useState('');
  const [notes, setNotes] = useState('');
  const [checks, setChecks] = useState<CallbackChecklist>(EMPTY_CHECKLIST);
  const [errors, setErrors] = useState<Errors>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const invoicePrintsPhone = invoice.fields.some((field) => field.name === 'phone' && field.value);
  const progress = callbackProgress(invoice);
  const independent = progress && progress.required > 1 && !progress.complete ? progress : null;

  const validate = (): Errors => {
    const next: Errors = {};
    if (!contactId || !contacts.some((contact) => contact.id === contactId)) next.contact = 'Choose the number on file that you called';
    if (!outcome) next.outcome = 'Choose the outcome of the call';
    const name = spokeTo.trim();
    if (name.length < 1 || name.length > 200) next.spokeTo = 'Enter who you spoke to (or "No answer"), up to 200 characters';
    if (outcome === 'CONFIRMED' && !CHECKLIST_KEYS.every((key) => checks[key])) {
      next.checklist = 'A confirmed callback needs every checklist item ticked. If something was not confirmed, choose "No answer / not verified".';
    }
    if (notes.length > 2000) next.notes = 'Notes must be 2,000 characters or fewer';
    return next;
  };

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next = validate();
    setErrors(next);
    if (Object.keys(next).length > 0 || !contactId || !outcome) return;
    setBusy(true);
    try {
      const updated = await api.recordCallback(invoice.id, {
        contact_id: contactId,
        outcome,
        spoke_to: spokeTo.trim(),
        checklist: checks,
        notes: notes.trim() === '' ? null : notes.trim(),
        state_version: invoice.state_version,
      });
      const progress = outcome === 'CONFIRMED' ? callbackProgress(updated) : null;
      onUpdated(updated, `Callback recorded: ${CALLBACK_OUTCOME_LABELS[outcome]}.${progress && !progress.complete ? ` ${progress.text}` : ''}`);
    } catch (reason) {
      if (isConflict(reason)) onConflict();
      else setFailure(reason);
    } finally {
      setBusy(false);
    }
  };

  const showNumbers = async () => {
    setRevealFailure(null);
    setRevealing(true);
    try {
      await reveal.reveal('callback');
    } catch (reason) {
      setRevealFailure(reason);
    } finally {
      setRevealing(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.contact) summary.push({ fieldId: 'callback-contact', message: errors.contact });
  if (errors.outcome) summary.push({ fieldId: 'callback-outcome', message: errors.outcome });
  if (errors.spokeTo) summary.push({ fieldId: 'callback-spoke-to', message: errors.spokeTo });
  if (errors.checklist) summary.push({ fieldId: 'callback-check-used_number_on_file', message: errors.checklist });
  if (errors.notes) summary.push({ fieldId: 'callback-notes', message: errors.notes });

  return (
    <Dialog title="Record a supplier callback" onClose={onClose} dismissible={!busy} size="large">
      <Alert tone="danger" title="Only call a number on file">
        <p>
          Use one of the numbers below, taken from the verified supplier record. <strong>Never</strong> use a phone number, email
          address or any other contact details printed on the invoice or in the email - even if they look genuine. Fraudsters
          change these so that your verification call reaches them.
        </p>
        {invoicePrintsPhone ? (
          <p>
            <Icon name="phone" /> This invoice prints its own phone number. It is deliberately not shown here. Do not call it.
          </p>
        ) : null}
      </Alert>
      {independent ? (
        <p className="callout">
          <Icon name="user" /> This is independent call-back {Math.min(independent.confirmed + 1, independent.required)} of {independent.required}.{' '}
          It counts only if you did not upload this invoice and have not already confirmed a call-back for it.
        </p>
      ) : null}
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The callback could not be recorded" /> : null}
      {contacts.length === 0 ? (
        <Alert tone="warning" title="No callback number is on file for this supplier">
          <p>
            This invoice cannot be verified by phone until a verified number is added to the supplier record by someone who
            obtained it independently.
          </p>
        </Alert>
      ) : (
        <form noValidate className="form" onSubmit={(event) => void submit(event)}>
          {revealFailure ? <ErrorAlert error={revealFailure} title="The numbers could not be shown" /> : null}
          {numbers ? (
            <p className="callback-numbers__status">
              <Icon name="clock" /> Full numbers are shown for {formatCountdown(reveal.remaining ?? 0)} more, then masked again.{' '}
              <button type="button" className="button-link" onClick={reveal.mask}>
                Mask now
              </button>
            </p>
          ) : canReveal ? (
            <div className="reveal-cta">
              <p>The numbers are masked. Show them in full when you are ready to dial: the access is recorded in the audit log.</p>
              <button type="button" className="button button--secondary" disabled={revealing} onClick={() => void showNumbers()}>
                <Icon name="eye" />
                <span>{revealing ? 'Showing…' : 'Show the full numbers to dial'}</span>
              </button>
            </div>
          ) : null}
          <RadioGroup<string>
            id="callback-contact"
            name="callback-contact"
            legend="Number on file that you called"
            options={contacts.map((contact) => ({
              value: contact.id,
              label: (
                <span>
                  {contact.label} – <span className="mono">{numbers?.get(contact.id) ?? contact.phone_masked}</span>
                </span>
              ),
              hint: `Verified ${formatDateTime(contact.verified_at)}`,
            }))}
            value={contactId}
            onChange={setContactId}
            error={errors.contact}
          />
          <div className="callout">
            <p className="callout__title">On the call</p>
            <p>
              Ask the supplier to <strong>tell you</strong> their sort code, account number and account name, and confirm the amount
              of {formatMoney(invoice.amount_pence, invoice.currency)} for invoice {invoice.invoice_number ?? '(no number)'}. Do not
              read the details out first.
            </p>
          </div>
          <fieldset className={`fieldset${errors.checklist ? ' fieldset--error' : ''}`} aria-describedby={errors.checklist ? 'callback-checklist-error' : undefined}>
            <legend className="fieldset__legend">Checklist</legend>
            {errors.checklist ? (
              <p className="field__error" id="callback-checklist-error">
                <Icon name="warning" />
                <span>
                  <span className="visually-hidden">Error: </span>
                  {errors.checklist}
                </span>
              </p>
            ) : null}
            <div className="choices">
              {CHECKLIST_KEYS.map((key) => (
                <Checkbox
                  key={key}
                  id={`callback-check-${key}`}
                  label={CHECKLIST_LABELS[key]}
                  checked={checks[key]}
                  onChange={(event) => {
                    setChecks({ ...checks, [key]: event.target.checked });
                  }}
                />
              ))}
            </div>
          </fieldset>
          <RadioGroup<CallbackOutcome>
            id="callback-outcome"
            name="callback-outcome"
            legend="Outcome"
            options={CALLBACK_OUTCOMES.map((value) => ({
              value,
              label: CALLBACK_OUTCOME_LABELS[value],
              hint: CALLBACK_OUTCOME_DESCRIPTIONS[value],
            }))}
            value={outcome}
            onChange={setOutcome}
            error={errors.outcome}
          />
          {outcome === 'DENIED' ? (
            <Alert tone="danger" live="status" title="This will reject the invoice and raise a security incident" />
          ) : null}
          <TextField
            id="callback-spoke-to"
            label="Person you spoke to"
            hint='Name and role, for example "Jo Bloggs, accounts". If nobody answered, write "No answer".'
            autoComplete="off"
            maxLength={200}
            value={spokeTo}
            error={errors.spokeTo}
            onChange={(event) => {
              setSpokeTo(event.target.value);
            }}
          />
          <TextArea
            id="callback-notes"
            label="Notes"
            optional
            rows={3}
            maxLength={2000}
            hint="Do not write bank details here."
            value={notes}
            error={errors.notes}
            onChange={(event) => {
              setNotes(event.target.value);
            }}
          />
          <div className="button-row">
            <button type="submit" className="button button--primary" disabled={busy}>
              <Icon name="phone" />
              <span>{busy ? 'Recording…' : 'Record callback'}</span>
            </button>
            <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
              Cancel
            </button>
          </div>
        </form>
      )}
    </Dialog>
  );
}
