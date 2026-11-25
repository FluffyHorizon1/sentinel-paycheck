/**
 * Payment batches. Creating a batch needs step-up re-authentication; the server re-verifies every
 * approval signature, the signed call-backs those approvals committed to and the payee mandate's signed
 * activation before writing the formula-injection-safe CSV and signing it - one failure refuses the whole
 * batch. Downloads go through the API client (credentials, error handling) and a short-lived object URL.
 */
import { useCallback, useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { Link } from 'react-router';
import { api, saveDownloadedFile } from '../../api/endpoints';
import type { ExportView, InvoiceSummary } from '../../api/types';
import { ACCESS } from '../../app/access';
import { useSession } from '../../auth/session';
import { useAnnounce } from '../../components/Announcer';
import { BandBadge, SignatureBadge } from '../../components/Badges';
import { Alert, EmptyState, ErrorAlert, Loading } from '../../components/Feedback';
import { Checkbox, ErrorSummary, TextField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { DefinitionList, Hash, PageHeader, Section, TableRegion } from '../../components/Misc';
import { EMPTY_STEP_UP, STEP_UP_ERRORS, StepUpFields, validateStepUp } from '../../components/StepUp';
import type { StepUpErrors, StepUpValues } from '../../components/StepUp';
import { formatDate, formatDateTime, formatMoney, nextBusinessDay, pluralise, todayIso } from '../../lib/format';
import { useApi, useFocusRequest, usePageTitle } from '../../lib/hooks';

/** `POST /api/exports`: any signature that fails re-verification refuses the whole batch (500 INTEGRITY_FAILURE). */
const BATCH_ERRORS: Readonly<Record<string, string>> = {
  ...STEP_UP_ERRORS,
  INTEGRITY_FAILURE:
    "A signature on one of the selected invoices did not verify - an approval, a call-back it relied on, or the payee mandate's " +
    'activation - so the whole batch was refused and nothing was exported. This has been logged as a security event: contact the security team.',
};

function CreateBatch({ onCreated }: { onCreated: (batch: ExportView) => void }) {
  const load = useCallback((signal: AbortSignal) => api.listInvoices({ state: 'AUTHORISED', page_size: 100, sort: 'submitted' }, signal), []);
  const authorised = useApi(load);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [paymentDate, setPaymentDate] = useState(() => nextBusinessDay(todayIso()));
  const [secrets, setSecrets] = useState<StepUpValues>(EMPTY_STEP_UP);
  const [errors, setErrors] = useState<StepUpErrors & { selection?: string; date?: string }>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);
  const focusPassword = useFocusRequest(passwordRef);

  if (authorised.error) return <ErrorAlert error={authorised.error} title="Authorised invoices could not be loaded" onRetry={authorised.reload} />;
  if (!authorised.data) return <Loading label="Loading authorised invoices…" />;
  const items: InvoiceSummary[] = authorised.data.items;
  if (items.length === 0) {
    return (
      <EmptyState title="No invoices are authorised for payment">
        <p>Invoices appear here after both maker and checker have signed them.</p>
      </EmptyState>
    );
  }
  const chosen = items.filter((item) => selected.has(item.id));
  const total = chosen.reduce((sum, item) => sum + (item.amount_pence ?? 0), 0);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next: StepUpErrors & { selection?: string; date?: string } = { ...validateStepUp(secrets) };
    if (chosen.length === 0) next.selection = 'Select at least one invoice';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(paymentDate) || paymentDate < todayIso()) next.date = 'Choose a payment date from today onwards';
    setErrors(next);
    if (Object.keys(next).length > 0) return;
    const body = { invoice_ids: chosen.map((item) => item.id), payment_date: paymentDate, password: secrets.password, totp_code: secrets.totp };
    setSecrets(EMPTY_STEP_UP);
    setBusy(true);
    try {
      const batch = await api.createExport(body);
      setSelected(new Set());
      authorised.reload();
      onCreated(batch);
    } catch (reason) {
      setFailure(reason);
      focusPassword();
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.selection) summary.push({ fieldId: `batch-item-${items[0]?.id ?? ''}`, message: errors.selection });
  if (errors.date) summary.push({ fieldId: 'batch-date', message: errors.date });
  if (errors.password) summary.push({ fieldId: 'batch-password', message: errors.password });
  if (errors.totp) summary.push({ fieldId: 'batch-totp', message: errors.totp });
  const allSelected = chosen.length === items.length;

  return (
    <form noValidate className="form" onSubmit={(event) => void submit(event)} aria-labelledby="create-batch-title">
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The payment batch was not created" overrides={BATCH_ERRORS} /> : null}
      <fieldset className={`fieldset${errors.selection ? ' fieldset--error' : ''}`}>
        <legend className="fieldset__legend">Invoices to pay</legend>
        {errors.selection ? (
          <p className="field__error">
            <Icon name="warning" />
            <span>
              <span className="visually-hidden">Error: </span>
              {errors.selection}
            </span>
          </p>
        ) : null}
        <Checkbox
          id="batch-all"
          label={allSelected ? 'Deselect all' : `Select all ${pluralise(items.length, 'authorised invoice')}`}
          checked={allSelected}
          onChange={(event) => {
            setSelected(event.target.checked ? new Set(items.map((item) => item.id)) : new Set());
          }}
        />
        <TableRegion label="Authorised invoices">
          <table className="table table--compact">
            <caption className="table__caption">Authorised invoices (signed by maker and checker)</caption>
            <thead>
              <tr>
                <th scope="col">
                  <span className="visually-hidden">Include</span>
                </th>
                <th scope="col">Invoice</th>
                <th scope="col">Supplier</th>
                <th scope="col">Risk</th>
                <th scope="col" className="numeric">
                  Amount
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id}>
                  <td>
                    <input
                      id={`batch-item-${item.id}`}
                      type="checkbox"
                      className="choice__input"
                      checked={selected.has(item.id)}
                      aria-label={`Include invoice ${item.invoice_number ?? item.id.slice(0, 8)}`}
                      onChange={(event) => {
                        const next = new Set(selected);
                        if (event.target.checked) next.add(item.id);
                        else next.delete(item.id);
                        setSelected(next);
                      }}
                    />
                  </td>
                  <th scope="row">
                    <Link to={`/invoices/${item.id}`}>{item.invoice_number ?? 'No number'}</Link>
                  </th>
                  <td>{item.supplier?.legal_name ?? '–'}</td>
                  <td>
                    <BandBadge band={item.risk_band} score={item.risk_score} />
                  </td>
                  <td className="numeric">{formatMoney(item.amount_pence, item.currency)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableRegion>
        <p className="batch-total" aria-live="polite">
          Selected: {pluralise(chosen.length, 'invoice')}, total <strong>{formatMoney(total)}</strong>
        </p>
      </fieldset>
      <TextField
        id="batch-date"
        type="date"
        label="Payment date"
        min={todayIso()}
        value={paymentDate}
        error={errors.date}
        onChange={(event) => {
          setPaymentDate(event.target.value);
        }}
      />
      <StepUpFields idPrefix="batch" values={secrets} onChange={setSecrets} errors={errors} passwordRef={passwordRef} disabled={busy} />
      <p className="field__hint">
        Before writing the file, the server re-verifies every approval signature and each payee mandate, then signs the batch with
        your key.
      </p>
      <div className="button-row">
        <button type="submit" className="button button--primary" disabled={busy}>
          <Icon name="batch" />
          <span>{busy ? 'Creating and signing…' : 'Create signed payment batch'}</span>
        </button>
      </div>
    </form>
  );
}

export function PaymentsPage() {
  usePageTitle('Payment batches');
  const { hasAnyRole } = useSession();
  const announce = useAnnounce();
  const load = useCallback((signal: AbortSignal) => api.listExports(signal), []);
  const batches = useApi(load);
  const [created, setCreated] = useState<ExportView | null>(null);
  const [downloadError, setDownloadError] = useState<unknown>(null);
  const canCreate = hasAnyRole(ACCESS.paymentCreate);
  const canDownload = hasAnyRole(ACCESS.paymentDownload);

  const download = async (batch: ExportView, what: 'file' | 'signature') => {
    setDownloadError(null);
    try {
      if (what === 'file') {
        saveDownloadedFile(await api.downloadExportFile(batch.id));
      } else {
        const signature = await api.exportSignature(batch.id);
        saveDownloadedFile({
          blob: new Blob([JSON.stringify(signature, null, 2)], { type: 'application/json' }),
          filename: `payment-batch-${batch.id}-signature.json`,
        });
      }
      announce(what === 'file' ? 'Payment file downloaded.' : 'Signature downloaded.');
    } catch (error) {
      setDownloadError(error);
    }
  };

  return (
    <>
      <PageHeader title="Payment batches" lede="Signed payment files for authorised invoices. Every batch records who created it and is signed with their key." />
      {created ? (
        <Alert tone="success" live="status" title="Payment batch created and signed">
          <DefinitionList
            items={[
              ['Invoices', String(created.item_count)],
              ['Total', formatMoney(created.total_pence)],
              ['Payment date', formatDate(created.payment_date)],
              ['File SHA-256', <Hash key="h" value={created.file_sha256} keep={16} />],
              ['Signing key', <Hash key="k" value={created.key_fingerprint} keep={16} />],
            ]}
          />
        </Alert>
      ) : null}
      {downloadError ? <ErrorAlert error={downloadError} title="The download failed" /> : null}
      <Section title="Batches" id="batches">
        {batches.error ? <ErrorAlert error={batches.error} title="Payment batches could not be loaded" onRetry={batches.reload} /> : null}
        {!batches.data && batches.loading ? <Loading label="Loading payment batches…" /> : null}
        {batches.data?.length === 0 ? <EmptyState title="No payment batches yet" /> : null}
        {batches.data && batches.data.length > 0 ? (
          <TableRegion label="Payment batches">
            <table className="table">
              <caption className="table__caption">Payment batches, newest first</caption>
              <thead>
                <tr>
                  <th scope="col">Created</th>
                  <th scope="col">By</th>
                  <th scope="col">Payment date</th>
                  <th scope="col" className="numeric">
                    Invoices
                  </th>
                  <th scope="col" className="numeric">
                    Total
                  </th>
                  <th scope="col">Signature</th>
                  <th scope="col">File SHA-256 / key</th>
                  <th scope="col">Downloads</th>
                </tr>
              </thead>
              <tbody>
                {[...batches.data]
                  .sort((a, b) => b.created_at.localeCompare(a.created_at))
                  .map((batch) => (
                    <tr key={batch.id}>
                      <th scope="row">{formatDateTime(batch.created_at)}</th>
                      <td>{batch.created_by.display_name}</td>
                      <td>{formatDate(batch.payment_date)}</td>
                      <td className="numeric">{batch.item_count}</td>
                      <td className="numeric">{formatMoney(batch.total_pence)}</td>
                      <td>
                        <SignatureBadge valid={batch.signature_valid} />
                      </td>
                      <td>
                        <Hash value={batch.file_sha256} keep={8} />
                        <br />
                        <Hash value={batch.key_fingerprint} keep={8} />
                      </td>
                      <td>
                        <div className="button-row button-row--tight">
                          {canDownload ? (
                            <button
                              type="button"
                              className="button button--secondary"
                              disabled={!batch.signature_valid}
                              onClick={() => void download(batch, 'file')}
                            >
                              <Icon name="download" />
                              <span>
                                CSV{' '}<span className="visually-hidden">for the batch created {formatDateTime(batch.created_at)}</span>
                              </span>
                            </button>
                          ) : null}
                          <button type="button" className="button button--ghost" onClick={() => void download(batch, 'signature')}>
                            <Icon name="key" />
                            <span>
                              Signature{' '}<span className="visually-hidden">for the batch created {formatDateTime(batch.created_at)}</span>
                            </span>
                          </button>
                        </div>
                        {!batch.signature_valid ? <p className="field__error">Do not use: the signature failed verification.</p> : null}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </TableRegion>
        ) : null}
      </Section>
      {canCreate ? (
        <Section title="Create a payment batch" id="create-batch">
          <CreateBatch
            onCreated={(batch) => {
              setCreated(batch);
              batches.reload();
              announce(`Payment batch created with ${pluralise(batch.item_count, 'invoice')}.`);
            }}
          />
        </Section>
      ) : null}
    </>
  );
}
