/**
 * Invoice detail. Actions are offered only when the server lists them in `allowed_actions` (the server
 * still enforces each one). Every state-changing request carries `state_version`; a 409 STATE_CONFLICT
 * closes the dialog, reloads the invoice and explains what happened, so nobody signs a stale view.
 */
import { useCallback, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { isUuid } from '../../api/client';
import { api } from '../../api/endpoints';
import type { AllowedAction, InvoiceDetail } from '../../api/types';
import { ACCESS } from '../../app/access';
import { useSession } from '../../auth/session';
import { useAnnounce } from '../../components/Announcer';
import { BandBadge, FlagBadge, StateBadge } from '../../components/Badges';
import { Dialog } from '../../components/Dialog';
import { Alert, ErrorAlert, Loading } from '../../components/Feedback';
import type { Tone } from '../../components/Feedback';
import { Icon } from '../../components/Icon';
import { PageHeader } from '../../components/Misc';
import { Tabs } from '../../components/Tabs';
import { CONFLICT_MESSAGE, errorCode, isConflict } from '../../lib/errors';
import { formatDateTime, formatMoney } from '../../lib/format';
import { useApi, usePageTitle } from '../../lib/hooks';
import { ACTION_LABELS, STATE_DESCRIPTIONS, VISUAL_MISMATCH_FLAGS } from '../../lib/labels';
import { AuditEventsTable } from '../audit/AuditEventsTable';
import { ApprovalDialog } from './ApprovalDialog';
import { CallbackDialog } from './CallbackDialog';
import type { MutationHandlers } from './CallbackDialog';
import { EmailTab } from './EmailTab';
import { ForensicsTab } from './ForensicsTab';
import { MandateDiff } from './MandateDiff';
import { OverviewTab } from './OverviewTab';
import { RejectDialog } from './RejectDialog';
import { RevealBanner, RevealDialog } from './RevealControls';
import { CallbackProgress } from './CallbackProgress';
import {
  approversNeeded,
  CALLBACK_BLOCK_MESSAGES,
  callbackBlocker,
  DEFAULT_VERIFICATIONS_REQUIRED,
  dialableContacts,
  STAGE2_BLOCK_MESSAGES,
  stage2Blocker,
  verificationProgress,
} from './callbackRules';
import { mergeRevealedFields, useReveal } from './useReveal';
import { contradictsPage } from './VisualCheck';

const TAB_KEYS = ['overview', 'mandate', 'email', 'forensics', 'audit'] as const;
type TabKey = (typeof TAB_KEYS)[number];
type ModalKey = 'callback' | 'approve' | 'reject' | 'reveal' | 'reanalyse';

function parseTab(value: string | null): TabKey {
  return TAB_KEYS.find((key) => key === value) ?? 'overview';
}

interface Notice {
  tone: Tone;
  title: string;
  body?: string;
}

function InvoiceAudit({ id }: { id: string }) {
  const load = useCallback((signal: AbortSignal) => api.invoiceAudit(id, signal), [id]);
  const events = useApi(load);
  if (events.error) return <ErrorAlert error={events.error} title="The audit trail could not be loaded" onRetry={events.reload} />;
  if (!events.data) return <Loading label="Loading the audit trail…" />;
  if (events.data.length === 0) return <p className="text-muted">No audit events are recorded for this invoice yet.</p>;
  return <AuditEventsTable events={events.data} caption="Tamper-evident, hash-linked events for this invoice" showObject={false} />;
}

function ReanalyseDialog({ invoice, onUpdated, onConflict, onClose }: { invoice: InvoiceDetail } & MutationHandlers) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(null);
  const run = async () => {
    setBusy(true);
    setFailure(null);
    try {
      onUpdated(await api.reanalyse(invoice.id, invoice.state_version), 'Analysis re-run.');
    } catch (reason) {
      if (isConflict(reason)) onConflict();
      else setFailure(reason);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title="Re-run the document analysis?" onClose={onClose} dismissible={!busy} size="small">
      <p>The stored file is analysed again in the sandbox. Use this after a temporary failure such as a timeout.</p>
      {failure ? <ErrorAlert error={failure} title="Analysis did not run" /> : null}
      <div className="button-row">
        <button type="button" className="button button--primary" disabled={busy} onClick={() => void run()}>
          <Icon name="refresh" />
          <span>{busy ? 'Analysing…' : 'Re-run analysis'}</span>
        </button>
        <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
          Cancel
        </button>
      </div>
    </Dialog>
  );
}

/** Nobody can make the call-back until the supplier has a verified number: say so and point to the record. */
function NoVerifiedNumberNote({ invoice }: { invoice: InvoiceDetail }) {
  const awaiting = invoice.callback_contacts.filter((contact) => contact.status === 'PENDING_VERIFICATION');
  const pending = awaiting.length;
  // What the pending numbers say they need, else the default (two approvers since review round 3).
  const required = Math.max(DEFAULT_VERIFICATIONS_REQUIRED, ...awaiting.map((contact) => contact.verifications_required));
  const only = awaiting.length === 1 ? awaiting[0] : undefined;
  const progress = only ? verificationProgress(only) : null;
  return (
    <div className="action-note action-note--warning" id="action-note-callback">
      <Icon name="warning" />
      <span>
        No verified call-back number is on file{invoice.supplier ? ` for ${invoice.supplier.legal_name}` : ''}, so no callback can be
        recorded yet. A number from an independent source must first be verified by {approversNeeded(required)} who did not add it.
        {pending > 0
          ? ` ${pending === 1 ? `One number is awaiting verification${progress ? ` (${String(progress.recorded)} of ${String(progress.required)} recorded)` : ''}.` : `${String(pending)} numbers are awaiting verification.`}`
          : ''}{' '}
        {invoice.supplier ? <Link to={`/suppliers/${invoice.supplier.id}`}>Open the call-back numbers of {invoice.supplier.legal_name}</Link> : null}
      </span>
    </div>
  );
}

/**
 * The server's `allowed_actions` decide which actions work. Where separation of duties stops this user
 * (call-back by the uploader or by someone who already confirmed; the stage-2 signature by the stage-1
 * maker, the uploader or a call-back confirmer) the action stays visible but `aria-disabled`, with the
 * reason beside it, so the user learns why and who must act instead - also when the server left the action
 * out for that reason; the server enforces the same rules. A call-back is likewise unavailable, with a link
 * to the supplier record, while the supplier has no verified number.
 */
function ActionBar({
  invoice,
  userId,
  isApprover,
  mayRecordCallbacks,
  onAction,
}: {
  invoice: InvoiceDetail;
  userId: string | null;
  isApprover: boolean;
  mayRecordCallbacks: boolean;
  onAction: (modal: ModalKey) => void;
}) {
  const allowed = new Set<AllowedAction>(invoice.allowed_actions);
  const signsStage2 = allowed.has('approve_stage2');
  const signLabel = signsStage2 ? ACTION_LABELS.approve_stage2 : ACTION_LABELS.approve_stage1;
  const offersCallback = allowed.has('record_callback');
  // Never stricter than the server: an offered action stays available (the dialog explains what a confirmation
  // needs); one the server left out for separation of duties is shown greyed out with the reason.
  const callbackBlock = !offersCallback && mayRecordCallbacks && invoice.state === 'HELD' ? callbackBlocker(invoice, userId) : null;
  const noVerifiedNumber = offersCallback && !callbackBlock && dialableContacts(invoice.callback_contacts).length === 0;
  const callbackUnavailable = callbackBlock !== null || noVerifiedNumber;
  const signBlock = isApprover && !signsStage2 ? stage2Blocker(invoice, userId) : null;
  if (allowed.size === 0 && !signBlock && !callbackBlock) {
    return <p className="text-muted action-bar__none">No actions are available to you at this stage.</p>;
  }
  return (
    <>
      <div className="action-bar" role="group" aria-label="Invoice actions">
        {offersCallback || callbackBlock ? (
          <button
            type="button"
            className="button button--primary"
            aria-disabled={callbackUnavailable ? true : undefined}
            aria-describedby={callbackUnavailable ? 'action-note-callback' : undefined}
            onClick={() => {
              if (!callbackUnavailable) onAction('callback');
            }}
          >
            <Icon name="phone" />
            <span>{ACTION_LABELS.record_callback}</span>
          </button>
        ) : null}
        {allowed.has('approve_stage1') || signsStage2 ? (
          <button
            type="button"
            className="button button--primary"
            onClick={() => {
              onAction('approve');
            }}
          >
            <Icon name="signature" />
            <span>{signLabel}</span>
          </button>
        ) : signBlock ? (
          <button type="button" className="button button--primary" aria-disabled="true" aria-describedby="action-note-sign">
            <Icon name="signature" />
            <span>{ACTION_LABELS.approve_stage2}</span>
          </button>
        ) : null}
      {allowed.has('reveal') ? (
        <button
          type="button"
          className="button button--secondary"
          onClick={() => {
            onAction('reveal');
          }}
        >
          <Icon name="eye" />
          <span>Reveal for verification</span>
        </button>
      ) : null}
      {allowed.has('correct_fields') ? (
        <Link className="button button--secondary" to={`/invoices/${invoice.id}/review`}>
          <Icon name="file" />
          <span>{ACTION_LABELS.correct_fields}</span>
        </Link>
      ) : null}
      {allowed.has('reanalyse') ? (
        <button
          type="button"
          className="button button--secondary"
          onClick={() => {
            onAction('reanalyse');
          }}
        >
          <Icon name="refresh" />
          <span>{ACTION_LABELS.reanalyse}</span>
        </button>
      ) : null}
      {allowed.has('reject') ? (
        <button
          type="button"
          className="button button--danger-outline"
          onClick={() => {
            onAction('reject');
          }}
        >
          <Icon name="cross" />
          <span>{ACTION_LABELS.reject}</span>
        </button>
      ) : null}
      </div>
      {callbackBlock ? (
        <p className="action-note" id="action-note-callback">
          <Icon name="info" /> <span>{CALLBACK_BLOCK_MESSAGES[callbackBlock]}</span>
        </p>
      ) : noVerifiedNumber ? (
        <NoVerifiedNumberNote invoice={invoice} />
      ) : null}
      {signBlock ? (
        <p className="action-note" id="action-note-sign">
          <Icon name="info" /> <span>{STAGE2_BLOCK_MESSAGES[signBlock]}</span>
        </p>
      ) : null}
    </>
  );
}

export function InvoicePage() {
  const { id = '' } = useParams();
  const [params, setParams] = useSearchParams();
  const tab = parseTab(params.get('tab'));
  const announce = useAnnounce();
  const load = useCallback((signal: AbortSignal) => api.getInvoice(id, signal), [id]);
  const state = useApi(load);
  const reveal = useReveal(id);
  const { user, hasAnyRole } = useSession();
  const [modal, setModal] = useState<ModalKey | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const invoice = state.data;
  usePageTitle(invoice ? `Invoice ${invoice.invoice_number ?? '(no number)'}` : 'Invoice');

  const handlers: MutationHandlers = {
    onUpdated: (updated, message) => {
      state.setData(updated);
      setModal(null);
      setNotice({ tone: 'success', title: message });
      announce(message);
    },
    onConflict: () => {
      setModal(null);
      state.reload();
      setNotice({ tone: 'warning', title: 'This invoice changed while you were working on it', body: CONFLICT_MESSAGE });
      announce(CONFLICT_MESSAGE, 'assertive');
    },
    onClose: () => {
      setModal(null);
    },
  };

  if (!isUuid(id) || errorCode(state.error) === 'NOT_FOUND') {
    return (
      <>
        <PageHeader title="Invoice not found" />
        <p>This invoice does not exist, or you do not have access to it.</p>
        <p>
          <Link to="/queue">Back to the approval queue</Link>
        </p>
      </>
    );
  }

  if (!invoice) {
    return (
      <>
        <PageHeader title="Invoice" />
        {state.error ? <ErrorAlert error={state.error} title="The invoice could not be loaded" onRetry={state.reload} /> : <Loading label="Loading the invoice…" />}
      </>
    );
  }

  const fields = mergeRevealedFields(invoice.fields, reveal.revealed);
  const diff = reveal.revealed ? reveal.revealed.response.mandate_diff : invoice.mandate_diff;
  // The email's authentication is ignored for a document that was not one of its attachments.
  const documentNotInEmail =
    invoice.email.findings.includes('DOCUMENT_NOT_IN_EMAIL') || (invoice.risk?.reasons.some((r) => r.code === 'DOCUMENT_NOT_IN_EMAIL') ?? false);
  const emailBadge = documentNotInEmail
    ? 'Ignored'
    : invoice.email.lookalike
      ? 'Lookalike'
      : invoice.email.present
        ? invoice.email.findings.length > 0
          ? String(invoice.email.findings.length)
          : undefined
        : 'None';
  const pageContradicted = fields.some(contradictsPage);
  const documentBadge =
    invoice.document &&
    (invoice.document.active_content || invoice.document.incremental_updates > 0 || pageContradicted || invoice.document.risk_flags.some((flag) => VISUAL_MISMATCH_FLAGS.has(flag)))
      ? 'Check'
      : undefined;

  return (
    <>
      <PageHeader
        eyebrow={invoice.supplier ? <Link to={`/suppliers/${invoice.supplier.id}`}>{invoice.supplier.legal_name}</Link> : 'Supplier not matched'}
        title={`Invoice ${invoice.invoice_number ?? '(no number)'}`}
        lede={
          <div className="invoice-summary">
            <span className="invoice-summary__amount">{formatMoney(invoice.amount_pence, invoice.currency)}</span>
            <StateBadge state={invoice.state} />
            <BandBadge band={invoice.risk_band} score={invoice.risk_score} />
            {invoice.hold_required ? <FlagBadge icon="pause" label="Payment hold" tone="danger" /> : null}
            {invoice.bank_details_changed ? <FlagBadge icon="flag" label="Bank details changed" tone="danger" /> : null}
            {pageContradicted ? <FlagBadge icon="octagon" label="Page differs from PDF text" tone="danger" /> : null}
          </div>
        }
      />
      <p className="state-explainer">
        {STATE_DESCRIPTIONS[invoice.state]} Submitted {formatDateTime(invoice.submitted_at)}
        {invoice.uploaded_by ? ` by ${invoice.uploaded_by.display_name}` : ''}.
      </p>
      {notice ? (
        <Alert tone={notice.tone} live={notice.tone === 'warning' ? 'alert' : 'status'} title={notice.title}>
          {notice.body ? <p>{notice.body}</p> : null}
        </Alert>
      ) : null}
      {state.error && !isConflict(state.error) ? <ErrorAlert error={state.error} title="The latest version could not be loaded" onRetry={state.reload} /> : null}

      <CallbackProgress invoice={invoice} />

      <ActionBar
        invoice={invoice}
        userId={user?.id ?? null}
        isApprover={hasAnyRole(['FINANCE_APPROVER'])}
        mayRecordCallbacks={hasAnyRole(ACCESS.callbackRecord)}
        onAction={(key) => {
          setNotice(null);
          if (key === 'reveal') setParams({ tab: 'mandate' }, { replace: true });
          setModal(key);
        }}
      />

      <Tabs<TabKey>
        label="Invoice evidence"
        selected={tab}
        onSelect={(key) => {
          setParams(key === 'overview' ? {} : { tab: key }, { replace: true });
        }}
        tabs={[
          { key: 'overview', label: 'Overview' },
          { key: 'mandate', label: 'Bank mandate', ...(invoice.mandate_diff.changed ? { badge: 'Changed' } : {}) },
          { key: 'email', label: 'Email authentication', ...(emailBadge ? { badge: emailBadge } : {}) },
          { key: 'forensics', label: 'Document forensics', ...(documentBadge ? { badge: documentBadge } : {}) },
          { key: 'audit', label: 'Audit trail' },
        ]}
      >
        {tab === 'overview' ? <OverviewTab invoice={invoice} fields={fields} /> : null}
        {tab === 'mandate' ? (
          <>
            <RevealBanner controller={reveal} />
            {!reveal.revealed && invoice.allowed_actions.includes('reveal') ? (
              <div className="reveal-cta">
                <p>Details are masked. Reveal them only when you need to compare or read them during a callback.</p>
                <button
                  type="button"
                  className="button button--secondary"
                  onClick={() => {
                    setModal('reveal');
                  }}
                >
                  <Icon name="eye" />
                  <span>Reveal for verification</span>
                </button>
              </div>
            ) : null}
            <MandateDiff diff={diff} revealed={reveal.revealed !== null} />
          </>
        ) : null}
        {tab === 'email' ? <EmailTab email={invoice.email} documentNotInEmail={documentNotInEmail} /> : null}
        {tab === 'forensics' ? <ForensicsTab document={invoice.document} /> : null}
        {tab === 'audit' ? <InvoiceAudit id={invoice.id} /> : null}
      </Tabs>

      {modal === 'callback' ? <CallbackDialog invoice={invoice} reveal={reveal} {...handlers} /> : null}
      {modal === 'approve' ? <ApprovalDialog invoice={invoice} {...handlers} /> : null}
      {modal === 'reject' ? <RejectDialog invoice={invoice} {...handlers} /> : null}
      {modal === 'reanalyse' ? <ReanalyseDialog invoice={invoice} {...handlers} /> : null}
      {modal === 'reveal' ? (
        <RevealDialog
          controller={reveal}
          onClose={() => {
            setModal(null);
          }}
        />
      ) : null}
    </>
  );
}
