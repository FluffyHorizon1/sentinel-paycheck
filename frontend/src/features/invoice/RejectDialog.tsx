import { useState } from 'react';
import type { SubmitEvent } from 'react';
import { api } from '../../api/endpoints';
import type { InvoiceDetail } from '../../api/types';
import { Dialog } from '../../components/Dialog';
import { ErrorAlert } from '../../components/Feedback';
import { ErrorSummary, TextArea } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { isConflict } from '../../lib/errors';
import type { MutationHandlers } from './CallbackDialog';

export function RejectDialog({ invoice, onUpdated, onConflict, onClose }: { invoice: InvoiceDetail } & MutationHandlers) {
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | undefined>(undefined);
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const text = reason.trim();
    if (text.length < 3 || text.length > 500) {
      setError('Explain why the invoice is being rejected (3 to 500 characters)');
      return;
    }
    setError(undefined);
    setBusy(true);
    try {
      onUpdated(await api.reject(invoice.id, { reason: text, state_version: invoice.state_version }), 'Invoice rejected.');
    } catch (reasonError) {
      if (isConflict(reasonError)) onConflict();
      else setFailure(reasonError);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog title="Reject this invoice" onClose={onClose} dismissible={!busy} description="Rejection is final: the invoice can never be paid.">
      <ErrorSummary errors={error ? [{ fieldId: 'reject-reason', message: error }] : []} />
      {failure ? <ErrorAlert error={failure} title="The invoice was not rejected" /> : null}
      <form noValidate className="form" onSubmit={(event) => void submit(event)}>
        <TextArea
          id="reject-reason"
          label="Reason"
          hint="Recorded in the audit trail. Do not include bank details."
          rows={3}
          maxLength={500}
          value={reason}
          error={error}
          onChange={(event) => {
            setReason(event.target.value);
          }}
        />
        <div className="button-row">
          <button type="submit" className="button button--danger" disabled={busy}>
            <Icon name="cross" />
            <span>{busy ? 'Rejecting…' : 'Reject invoice'}</span>
          </button>
          <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </Dialog>
  );
}
