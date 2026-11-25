/**
 * Maker/checker sign-off.
 *
 * Signing needs step-up re-authentication: the password unwraps the approver's Ed25519 signing key on
 * the server and a fresh TOTP proves presence. The password and code are copied into the request and
 * wiped from component state BEFORE the request is sent, so they are gone from the DOM whether the
 * request then succeeds or fails. A successful signature shows the signing key's fingerprint so the
 * approver can recognise their own key in the audit trail.
 */
import { useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { APPROVAL_DECISIONS, reasonDescription, reasonTitle } from '../../api/contracts';
import type { ApprovalDecision, ReasonCode } from '../../api/contracts';
import { api } from '../../api/endpoints';
import type { ApprovalStage, ApprovalView, InvoiceDetail } from '../../api/types';
import { useSession } from '../../auth/session';
import { BandBadge, SignatureBadge } from '../../components/Badges';
import { Dialog } from '../../components/Dialog';
import { Alert, ErrorAlert } from '../../components/Feedback';
import { Checkbox, ErrorSummary, RadioGroup, TextArea } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { DefinitionList, Hash } from '../../components/Misc';
import { EMPTY_STEP_UP, STEP_UP_ERRORS, StepUpFields, validateStepUp } from '../../components/StepUp';
import type { StepUpErrors, StepUpValues } from '../../components/StepUp';
import { isConflict } from '../../lib/errors';
import { formatDateTime, formatMoney } from '../../lib/format';
import { useFocusRequest } from '../../lib/hooks';
import { DECISION_LABELS } from '../../lib/labels';
import type { MutationHandlers } from './CallbackDialog';

type Errors = StepUpErrors & Partial<Record<'stage' | 'decision' | 'acks' | 'comment', string>>;

export function stagesAllowed(invoice: InvoiceDetail): ApprovalStage[] {
  const stages: ApprovalStage[] = [];
  if (invoice.allowed_actions.includes('approve_stage1')) stages.push(1);
  if (invoice.allowed_actions.includes('approve_stage2')) stages.push(2);
  return stages;
}

function payeeSummary(invoice: InvoiceDetail): string {
  const incoming = invoice.mandate_diff.incoming;
  if (!incoming) return 'Not extracted';
  const parts = [incoming.account_name, incoming.sort_code, incoming.account_number].filter(Boolean);
  return parts.length > 0 ? parts.join(' · ') : incoming.iban ?? 'Not extracted';
}

export function ApprovalDialog({ invoice, onUpdated, onConflict, onClose }: { invoice: InvoiceDetail } & MutationHandlers) {
  const { user } = useSession();
  const stages = stagesAllowed(invoice);
  const [stage, setStage] = useState<ApprovalStage | null>(stages.length === 1 ? (stages[0] ?? null) : null);
  const [decision, setDecision] = useState<ApprovalDecision | null>(null);
  const [acks, setAcks] = useState<ReadonlySet<ReasonCode>>(new Set());
  const [comment, setComment] = useState('');
  const [secrets, setSecrets] = useState<StepUpValues>(EMPTY_STEP_UP);
  const [errors, setErrors] = useState<Errors>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [signed, setSigned] = useState<{ approval: ApprovalView | null; invoice: InvoiceDetail } | null>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const focusPassword = useFocusRequest(passwordRef);

  const required = stage === 2 ? invoice.required_acknowledgements : [];

  const validate = (): Errors => {
    const next: Errors = { ...validateStepUp(secrets) };
    if (stage === null) next.stage = 'Choose which stage you are signing';
    if (decision === null) next.decision = 'Choose whether to approve or reject';
    if (decision === 'APPROVE' && required.some((code) => !acks.has(code))) {
      next.acks = 'Tick every risk you acknowledge before approving';
    }
    if (decision === 'REJECT' && comment.trim().length < 3) next.comment = 'Explain why you are rejecting this invoice';
    if (comment.length > 2000) next.comment = 'The comment must be 2,000 characters or fewer';
    return next;
  };

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next = validate();
    setErrors(next);
    // Client-side problems send nothing, so the typed secrets are kept (no redundant re-entry, 3.3.7).
    if (Object.keys(next).length > 0 || stage === null || decision === null) return;
    const body = {
      stage,
      decision,
      password: secrets.password,
      totp_code: secrets.totp,
      acknowledged_reasons: decision === 'APPROVE' ? required.filter((code) => acks.has(code)) : [],
      comment: comment.trim() === '' ? null : comment.trim(),
      state_version: invoice.state_version,
    };
    // Clear the secrets now: they must not survive this attempt, whatever its outcome.
    setSecrets(EMPTY_STEP_UP);
    setBusy(true);
    try {
      const updated = await api.approve(invoice.id, body);
      const mine = updated.approvals
        .filter((approval) => approval.stage === stage && approval.approver.id === user?.id && !approval.invalidated)
        .sort((a, b) => b.signed_at.localeCompare(a.signed_at))[0];
      setSigned({ approval: mine ?? null, invoice: updated });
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

  if (signed) {
    const approval = signed.approval;
    return (
      <Dialog
        key="signed"
        title={decision === 'REJECT' ? 'Rejection signed' : 'Approval signed'}
        onClose={() => {
          onUpdated(signed.invoice, `Stage ${stage ?? ''} ${decision === 'REJECT' ? 'rejection' : 'approval'} signed.`);
        }}
        size="medium"
      >
        <Alert tone="success" live="status" title={`Your stage ${stage ?? ''} ${decision === 'REJECT' ? 'rejection' : 'approval'} has been signed and recorded.`}>
          {approval ? (
            <DefinitionList
              items={[
                ['Signing key fingerprint', <Hash key="fp" value={approval.key_fingerprint} keep={64} />],
                ['Signed at', formatDateTime(approval.signed_at)],
                ['Signature check', <SignatureBadge key="sig" valid={approval.signature_valid} />],
              ]}
            />
          ) : (
            <p>The signature was recorded. Its details are listed in the sign-off history.</p>
          )}
          <p className="field__hint">Check that this fingerprint matches the one shown on your Account page.</p>
        </Alert>
        <div className="button-row">
          <button
            type="button"
            className="button button--primary"
            onClick={() => {
              onUpdated(signed.invoice, `Stage ${stage ?? ''} signature recorded.`);
            }}
          >
            Done
          </button>
        </div>
      </Dialog>
    );
  }

  const summary: FormErrorItem[] = [];
  if (errors.stage) summary.push({ fieldId: 'approval-stage', message: errors.stage });
  if (errors.decision) summary.push({ fieldId: 'approval-decision', message: errors.decision });
  if (errors.acks) summary.push({ fieldId: `approval-ack-${required[0] ?? ''}`, message: errors.acks });
  if (errors.comment) summary.push({ fieldId: 'approval-comment', message: errors.comment });
  if (errors.password) summary.push({ fieldId: 'approval-password', message: errors.password });
  if (errors.totp) summary.push({ fieldId: 'approval-totp', message: errors.totp });

  return (
    <Dialog title="Sign this invoice" onClose={onClose} dismissible={!busy} size="large">
      <div className="signing-summary">
        <DefinitionList
          items={[
            ['Invoice', invoice.invoice_number ?? 'No invoice number'],
            ['Supplier', invoice.supplier?.legal_name ?? 'Not matched'],
            ['Amount', formatMoney(invoice.amount_pence, invoice.currency)],
            ['Payee (masked)', <span key="payee" className="mono">{payeeSummary(invoice)}</span>],
            ['Risk', <BandBadge key="band" band={invoice.risk_band} score={invoice.risk_score} />],
          ]}
        />
      </div>
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The signature was not created" overrides={STEP_UP_ERRORS} /> : null}
      <form noValidate className="form" onSubmit={(event) => void submit(event)}>
        {stages.length > 1 ? (
          <RadioGroup<'1' | '2'>
            id="approval-stage"
            name="approval-stage"
            legend="Stage"
            options={stages.map((s) => ({ value: s === 1 ? '1' : '2', label: s === 1 ? 'Stage 1 – maker' : 'Stage 2 – checker' }))}
            value={stage === null ? null : stage === 1 ? '1' : '2'}
            onChange={(value) => {
              setStage(value === '1' ? 1 : 2);
            }}
            error={errors.stage}
          />
        ) : (
          <p className="stage-line" id="approval-stage">
            <Icon name="signature" /> You are signing <strong>stage {stage ?? '?'}</strong>
            {stage === 1 ? ' (maker)' : stage === 2 ? ' (checker)' : ''}.
          </p>
        )}
        <RadioGroup<ApprovalDecision>
          id="approval-decision"
          name="approval-decision"
          legend="Decision"
          options={APPROVAL_DECISIONS.map((value) => ({
            value,
            label: DECISION_LABELS[value],
            hint: value === 'APPROVE' ? 'Release the invoice to the next stage.' : 'Stop this invoice. No payment will be made.',
          }))}
          value={decision}
          onChange={setDecision}
          error={errors.decision}
        />
        {required.length > 0 ? (
          <fieldset className={`fieldset${errors.acks ? ' fieldset--error' : ''}`} aria-describedby={errors.acks ? 'approval-acks-error' : 'approval-acks-hint'}>
            <legend className="fieldset__legend">Risks you must acknowledge to approve</legend>
            <p className="field__hint" id="approval-acks-hint">
              The risk engine requires the checker to explicitly acknowledge each of these.
            </p>
            {errors.acks ? (
              <p className="field__error" id="approval-acks-error">
                <Icon name="warning" />
                <span>
                  <span className="visually-hidden">Error: </span>
                  {errors.acks}
                </span>
              </p>
            ) : null}
            <div className="choices">
              {required.map((code) => (
                <Checkbox
                  key={code}
                  id={`approval-ack-${code}`}
                  label={`I acknowledge: ${reasonTitle(code)}`}
                  hint={reasonDescription(code)}
                  checked={acks.has(code)}
                  onChange={(event) => {
                    const next = new Set(acks);
                    if (event.target.checked) next.add(code);
                    else next.delete(code);
                    setAcks(next);
                  }}
                />
              ))}
            </div>
          </fieldset>
        ) : null}
        <TextArea
          id="approval-comment"
          label="Comment"
          optional={decision !== 'REJECT'}
          rows={2}
          maxLength={2000}
          value={comment}
          error={errors.comment}
          onChange={(event) => {
            setComment(event.target.value);
          }}
        />
        <div className="callout">
          <p className="callout__title">
            <Icon name="key" /> What signing does
          </p>
          <p>
            Your personal Ed25519 signing key, unlocked on the server by your password, signs a canonical statement of this
            invoice: supplier, amount, payee bank details, the stage, your decision, the risks you acknowledged and the signed
            call-backs it relies on. The signature is re-verified every time the invoice is read and again before payment, so any
            later change to these terms invalidates it.
            {stage === 2 ? ' If the payee is a newly proposed bank mandate, the same signature also activates it.' : ''}
          </p>
        </div>
        <StepUpFields idPrefix="approval" values={secrets} onChange={setSecrets} errors={errors} passwordRef={passwordRef} disabled={busy} />
        <div className="button-row">
          <button type="submit" className="button button--primary" disabled={busy}>
            <Icon name="signature" />
            <span>{busy ? 'Signing…' : 'Sign'}</span>
          </button>
          <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </Dialog>
  );
}
