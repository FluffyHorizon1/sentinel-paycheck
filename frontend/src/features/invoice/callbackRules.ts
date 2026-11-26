/**
 * Independent call-backs (`InvoiceDetail.callbacks_required` / `callbacks_confirmed`).
 *
 * A payee change, or the first payment to a mandate that has never been paid, needs two CONFIRMED
 * call-backs by two different people, neither of them the uploader, and the stage-2 checker may be neither
 * confirmer - so such a payment involves at least four distinct people, and one insider can neither
 * "verify" fraudulent details alone nor verify and release the same payment. (A confirmer may give the
 * stage-1 signature: with the checker rule that adds no protection.)
 *
 * Security review round 2: every call-back is a signed attestation by the person who made it, and only
 * call-backs whose signature verifies are counted. Only a VERIFIED number whose verification attestations
 * verify may be dialled. Round 3 (R3-1): a number is VERIFIED only once `verifications_required` distinct
 * finance approvers, none of them its proposer, have each signed a verification (`verifiers`). A CONFIRMED
 * outcome is refused (403 SEPARATION_OF_DUTIES) for the uploader, the supplier's creator, the proposer and
 * every verifier of the number dialled, the proposer of the payee mandate and anyone who already confirmed
 * this payee. InvoiceDetail shows the uploader, the earlier confirmations and who proposed and verified each
 * number, so those cases are explained up front; the supplier's creator and
 * the payee mandate's proposer are not in InvoiceDetail or SupplierDetail, so for them the console shows
 * the server's own refusal. The server enforces all of this; these rules only explain it and grey out
 * actions that would be refused.
 */
import type { CallbackContactView, CallbackView, InvoiceDetail } from '../../api/types';

export type CallbackBlock = 'uploader' | 'already-confirmed' | 'unverified-confirmation';
/** Why a CONFIRMED call-back to one particular number would be refused for this user (other outcomes are allowed). */
export type ContactBlock = 'number-proposer' | 'number-verifier';
/** paycheck.policy.actions.stage2_blocker reasons the console can see in InvoiceDetail. */
export type Stage2Block = 'same_approver' | 'uploader' | 'callback_verifier';

export const CALLBACK_BLOCK_MESSAGES: Readonly<Record<CallbackBlock, string>> = {
  uploader: 'You uploaded this invoice, so a colleague must make the call-back.',
  'already-confirmed': 'You have already confirmed a call-back for this invoice. A different colleague must make the next call.',
  'unverified-confirmation':
    'A confirmed call-back is recorded in your name, but its signature does not verify, so it is not counted (see the callback history). ' +
    'A different colleague must make the next call; report the record to the security team.',
};

export const CONTACT_BLOCK_MESSAGES: Readonly<Record<ContactBlock, string>> = {
  'number-proposer': 'You added this number to the supplier record, so you cannot confirm a call-back made to it.',
  'number-verifier': 'You verified this number, so you cannot confirm a call-back made to it.',
};

/** Who may not confirm, in plain words (the server checks each rule). */
export const CONFIRMER_RULES =
  "A confirmation counts only if you did not upload this invoice, create this supplier's record, add or verify the number you call, " +
  "or propose the payee's bank details, and have not already confirmed this payee.";

/** The server's own wording (paycheck.policy.approvals.SOD_MESSAGES). */
export const STAGE2_BLOCK_MESSAGES: Readonly<Record<Stage2Block, string>> = {
  same_approver: 'You gave the stage-1 approval; a different approver must give the stage-2 approval.',
  uploader: 'You uploaded this invoice; a different approver must give the stage-2 approval.',
  callback_verifier: 'You confirmed a call-back for this invoice; a different approver must give the stage-2 approval.',
};

/**
 * `CallbackView.key_fingerprint` when there is no certified key to name (paycheck/api/schemas.py): a record
 * made before call-backs were signed, or signed with a key that was never certified.
 */
export const UNSIGNED_FINGERPRINT = 'unsigned';
export const UNCERTIFIED_FINGERPRINT = 'uncertified';

/** Why a live call-back is not counted, in a few words: never signed, or its signature does not verify. */
export function notCountedReason(callback: Pick<CallbackView, 'key_fingerprint'>): string {
  return callback.key_fingerprint === UNSIGNED_FINGERPRINT ? 'it was never signed' : 'its signature does not verify';
}

/** "by Amy Clerk", or "by the ledger import" for an imported number (`proposed_by` is then null). */
export function proposedByText(contact: Pick<CallbackContactView, 'proposed_by' | 'source'>): string {
  if (contact.proposed_by) return `by ${contact.proposed_by.display_name}`;
  return contact.source === 'HISTORICAL_IMPORT' ? 'by the ledger import' : '';
}

/** "Ben Approver", "Ben Approver and Cara Singh", "A, B and C". */
export function nameList(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? '';
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1] ?? ''}`;
}

/**
 * Everyone whose signed verification the number carries, oldest first, each once: `verifiers`, plus
 * `verified_by` should a view ever name a completing verifier that the list lacks.
 */
export function contactVerifiers(contact: Pick<CallbackContactView, 'verifiers' | 'verified_by'>): { id: string; display_name: string }[] {
  const seen = new Set<string>();
  const out: { id: string; display_name: string }[] = [];
  for (const person of [...contact.verifiers, ...(contact.verified_by ? [contact.verified_by] : [])]) {
    if (seen.has(person.id)) continue;
    seen.add(person.id);
    out.push({ id: person.id, display_name: person.display_name });
  }
  return out;
}

/**
 * "by Rita Reset and Cara Singh" - every verifier - or "by the ledger import" for an imported number
 * (attested by the import key: no verifiers, `verified_by` null). Empty while nobody has verified it.
 */
export function verifiedByText(contact: Pick<CallbackContactView, 'verifiers' | 'verified_by' | 'verified_at' | 'source'>): string {
  const names = contactVerifiers(contact).map((person) => person.display_name);
  if (names.length > 0) return `by ${nameList(names)}`;
  return contact.verified_at !== null && contact.source === 'HISTORICAL_IMPORT' ? 'by the ledger import' : '';
}

/** `Settings.callback_number_verifiers_required`: what a number needs when no view says otherwise. */
export const DEFAULT_VERIFICATIONS_REQUIRED = 2;

const SMALL_NUMBERS = ['no', 'one', 'two', 'three', 'four', 'five'];

/** "two finance approvers", "one finance approver", "6 finance approvers". */
export function approversNeeded(count: number): string {
  const n = Math.max(1, Math.floor(count));
  return `${SMALL_NUMBERS[n] ?? String(n)} finance ${n === 1 ? 'approver' : 'approvers'}`;
}

export interface VerificationProgress {
  recorded: number;
  required: number;
  remaining: number;
  /** "1 of 2 verifications recorded - another approver must verify independently" */
  text: string;
}

/**
 * Where a number that is not yet VERIFIED stands, from the view (`verifiers`, `verifications_required`); null
 * for a number that needs none (a historical import).
 */
export function verificationProgress(contact: Pick<CallbackContactView, 'verifiers' | 'verifications_required'>): VerificationProgress | null {
  const required = Math.max(0, Math.floor(contact.verifications_required));
  if (required === 0) return null;
  const recorded = Math.min(required, contactVerifiers({ verifiers: contact.verifiers, verified_by: null }).length);
  const remaining = required - recorded;
  const counted = `${String(recorded)} of ${String(required)} ${required === 1 ? 'verification' : 'verifications'} recorded`;
  let next: string;
  if (remaining === 0) next = '';
  else if (recorded === 0) {
    next = required === 1 ? ' - a finance approver who did not add it must verify it' : ` - ${approversNeeded(required)} who did not add it must each verify it independently`;
  } else if (remaining === 1) next = ' - another approver must verify independently';
  else next = ` - ${String(remaining)} more approvers must verify independently`;
  return { recorded, required, remaining, text: `${counted}${next}` };
}

/** A number that may be dialled: VERIFIED, and its independent verification attestation verifies. */
export function isDialable(contact: CallbackContactView): boolean {
  return contact.status === 'VERIFIED' && contact.signature_valid;
}

export function dialableContacts(contacts: readonly CallbackContactView[]): CallbackContactView[] {
  return contacts.filter(isDialable);
}

/** Whether `userId` has signed a verification of this number (anyone in `verifiers`, or `verified_by`). */
export function isVerifierOf(contact: Pick<CallbackContactView, 'verifiers' | 'verified_by'>, userId: string | null | undefined): boolean {
  return Boolean(userId) && contactVerifiers(contact).some((person) => person.id === userId);
}

/** Why `userId` may not CONFIRM a call-back made to `contact`, or null: its proposer and every one of its verifiers. */
export function contactBlocker(contact: CallbackContactView, userId: string | null | undefined): ContactBlock | null {
  if (!userId) return null;
  if (contact.proposed_by?.id === userId) return 'number-proposer';
  if (isVerifierOf(contact, userId)) return 'number-verifier';
  return null;
}

/**
 * Live CONFIRMED call-backs (an amount or payee change invalidates earlier ones), whatever their signature:
 * separation of duties looks at every confirmation recorded in someone's name.
 */
export function confirmedCallbacks(invoice: Pick<InvoiceDetail, 'callbacks'>): CallbackView[] {
  return invoice.callbacks.filter((callback) => callback.outcome === 'CONFIRMED' && !callback.invalidated);
}

/** Live CONFIRMED call-backs whose signature verifies - the only ones that can count. */
export function verifiedConfirmations(invoice: Pick<InvoiceDetail, 'callbacks'>): CallbackView[] {
  return confirmedCallbacks(invoice).filter((callback) => callback.signature_valid);
}

/** Live call-backs (any outcome) whose signature does not verify: never counted, and a sign of tampering. */
export function unverifiedCallbacks(invoice: Pick<InvoiceDetail, 'callbacks'>): CallbackView[] {
  return invoice.callbacks.filter((callback) => !callback.invalidated && !callback.signature_valid);
}

function confirmedBy(invoice: Pick<InvoiceDetail, 'callbacks'>, userId: string): CallbackView[] {
  return confirmedCallbacks(invoice).filter((callback) => callback.performed_by.id === userId);
}

/** Why `userId` should not record a call-back on this invoice at all, or null. */
export function callbackBlocker(invoice: InvoiceDetail, userId: string | null | undefined): CallbackBlock | null {
  if (!userId) return null;
  if (invoice.callbacks_required > 0 && invoice.uploaded_by?.id === userId) return 'uploader';
  const mine = confirmedBy(invoice, userId);
  if (mine.length > 0) return mine.some((callback) => callback.signature_valid) ? 'already-confirmed' : 'unverified-confirmation';
  return null;
}

/**
 * Why `userId` may not give the stage-2 (checker) signature on an invoice awaiting it, in the server's order,
 * or null. The server also blocks whoever corrected the payee, supplier or amount; corrections are not part
 * of InvoiceDetail, so that case is not explained here (the action is simply not offered).
 */
export function stage2Blocker(invoice: InvoiceDetail, userId: string | null | undefined): Stage2Block | null {
  if (!userId || invoice.state !== 'STAGE1_APPROVED') return null;
  const stage1 = invoice.approvals.find((approval) => approval.stage === 1 && approval.decision === 'APPROVE' && !approval.invalidated);
  if (stage1?.approver.id === userId) return 'same_approver';
  if (invoice.uploaded_by?.id === userId) return 'uploader';
  if (confirmedBy(invoice, userId).length > 0) return 'callback_verifier';
  return null;
}

export interface CallbackProgressSummary {
  required: number;
  confirmed: number;
  complete: boolean;
  /** One sentence, e.g. "1 of 2 independent call-backs confirmed – a different colleague must make the second call." */
  text: string;
}

export function callbackProgress(invoice: Pick<InvoiceDetail, 'callbacks_required' | 'callbacks_confirmed'>): CallbackProgressSummary | null {
  const required = Math.max(0, Math.floor(invoice.callbacks_required));
  if (required === 0) return null;
  const confirmed = Math.min(required, Math.max(0, Math.floor(invoice.callbacks_confirmed)));
  const complete = confirmed >= required;
  if (required === 1) {
    return {
      required,
      confirmed,
      complete,
      text: complete ? 'The call-back is confirmed.' : 'A call-back to a verified number on file is needed before anyone can sign.',
    };
  }
  const counted = `${confirmed} of ${required} independent call-backs confirmed`;
  let next: string;
  if (complete) next = '.';
  else if (confirmed === 0) next = ' – each must be made by a different colleague, and not by the person who uploaded the invoice.';
  else if (required - confirmed === 1) next = ` – a different colleague must make the ${required === 2 ? 'second' : 'last'} call.`;
  else next = ` – ${required - confirmed} more are needed, each by a different colleague.`;
  return { required, confirmed, complete, text: `${counted}${next}` };
}
