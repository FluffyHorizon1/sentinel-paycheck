/**
 * Independent call-backs (`InvoiceDetail.callbacks_required` / `callbacks_confirmed`).
 *
 * A payee change, or the first payment to a mandate that has never been paid, needs two CONFIRMED
 * call-backs by two different people, neither of them the uploader, and the stage-2 checker may be neither
 * confirmer - so such a payment involves at least four distinct people, and one insider can neither
 * "verify" fraudulent details alone nor verify and release the same payment. (A confirmer may give the
 * stage-1 signature: with the checker rule that adds no protection.) The server enforces all of this; the
 * console reads the same rules so that it can explain them and grey out actions that would be refused.
 */
import type { CallbackView, InvoiceDetail } from '../../api/types';

export type CallbackBlock = 'uploader' | 'already-confirmed';
/** paycheck.policy.actions.stage2_blocker reasons the console can see in InvoiceDetail. */
export type Stage2Block = 'same_approver' | 'uploader' | 'callback_verifier';

export const CALLBACK_BLOCK_MESSAGES: Readonly<Record<CallbackBlock, string>> = {
  uploader: 'You uploaded this invoice, so a colleague must make the call-back.',
  'already-confirmed': 'You have already confirmed a call-back for this invoice. A different colleague must make the next call.',
};

/** The server's own wording (paycheck.policy.approvals.SOD_MESSAGES). */
export const STAGE2_BLOCK_MESSAGES: Readonly<Record<Stage2Block, string>> = {
  same_approver: 'You gave the stage-1 approval; a different approver must give the stage-2 approval.',
  uploader: 'You uploaded this invoice; a different approver must give the stage-2 approval.',
  callback_verifier: 'You confirmed a call-back for this invoice; a different approver must give the stage-2 approval.',
};

/** Live CONFIRMED call-backs (an amount or payee change invalidates earlier ones). */
export function confirmedCallbacks(invoice: Pick<InvoiceDetail, 'callbacks'>): CallbackView[] {
  return invoice.callbacks.filter((callback) => callback.outcome === 'CONFIRMED' && !callback.invalidated);
}

function confirmedBy(invoice: Pick<InvoiceDetail, 'callbacks'>, userId: string): boolean {
  return confirmedCallbacks(invoice).some((callback) => callback.performed_by.id === userId);
}

/** Why `userId` should not record a call-back on this invoice, or null. */
export function callbackBlocker(invoice: InvoiceDetail, userId: string | null | undefined): CallbackBlock | null {
  if (!userId) return null;
  if (invoice.callbacks_required > 0 && invoice.uploaded_by?.id === userId) return 'uploader';
  if (confirmedBy(invoice, userId)) return 'already-confirmed';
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
  if (confirmedBy(invoice, userId)) return 'callback_verifier';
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
      text: complete ? 'The call-back is confirmed.' : 'A call-back to a number on file is needed before anyone can sign.',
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
