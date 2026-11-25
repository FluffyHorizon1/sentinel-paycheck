/**
 * Supplier record: masked verified mandate, callback numbers on file, mandate history, and the
 * dual-control mandate workflow (one person proposes, a different finance approver activates with
 * step-up re-authentication - DB-8 in the schema enforces the same rule).
 */
import { useCallback, useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { Link, useParams } from 'react-router';
import { isUuid } from '../../api/client';
import { api } from '../../api/endpoints';
import type { MandateHistoryEntry, SupplierDetail } from '../../api/types';
import { ACCESS } from '../../app/access';
import { useSession } from '../../auth/session';
import { useAnnounce } from '../../components/Announcer';
import { FlagBadge } from '../../components/Badges';
import { Dialog } from '../../components/Dialog';
import { Alert, ErrorAlert, Loading } from '../../components/Feedback';
import { ErrorSummary, TextArea, TextField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { DefinitionList, PageHeader, Section, TableRegion } from '../../components/Misc';
import { EMPTY_STEP_UP, StepUpFields, validateStepUp } from '../../components/StepUp';
import type { StepUpErrors, StepUpValues } from '../../components/StepUp';
import { errorCode } from '../../lib/errors';
import { formatDateTime, formatInteger } from '../../lib/format';
import { useApi, useFocusRequest, usePageTitle } from '../../lib/hooks';
import { MANDATE_SOURCE_LABELS, MANDATE_STATUS_LABELS, SUPPLIER_STATUS_LABELS } from '../../lib/labels';
import { checkBankInput } from './bankInput';
import type { BankInput } from './bankInput';

function text(entry: MandateHistoryEntry, key: string): string | null {
  const value = entry[key];
  return typeof value === 'string' ? value : typeof value === 'number' ? String(value) : null;
}

function ActivateDialog({ supplier, mandateId, version, onDone, onClose }: {
  supplier: SupplierDetail;
  mandateId: string;
  version: string | null;
  onDone: (updated: SupplierDetail) => void;
  onClose: () => void;
}) {
  const [secrets, setSecrets] = useState<StepUpValues>(EMPTY_STEP_UP);
  const [errors, setErrors] = useState<StepUpErrors>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);
  const focusPassword = useFocusRequest(passwordRef);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next = validateStepUp(secrets);
    setErrors(next);
    if (Object.keys(next).length > 0) return;
    const body = { password: secrets.password, totp_code: secrets.totp };
    setSecrets(EMPTY_STEP_UP);
    setBusy(true);
    try {
      onDone(await api.activateMandate(supplier.id, mandateId, body));
    } catch (reason) {
      setFailure(reason);
      focusPassword();
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.password) summary.push({ fieldId: 'activate-password', message: errors.password });
  if (errors.totp) summary.push({ fieldId: 'activate-totp', message: errors.totp });

  return (
    <Dialog title={`Activate mandate${version ? ` version ${version}` : ''}`} onClose={onClose} dismissible={!busy}>
      <Alert tone="warning" title="Activation changes where this supplier is paid">
        <p>
          Once active, invoices paying to these details are no longer flagged as a bank-detail change. Activate only if the change
          was confirmed by phone on a number already on file. You cannot activate a mandate you proposed yourself.
        </p>
      </Alert>
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The mandate was not activated" /> : null}
      <form noValidate className="form" onSubmit={(event) => void submit(event)}>
        <StepUpFields idPrefix="activate" values={secrets} onChange={setSecrets} errors={errors} passwordRef={passwordRef} disabled={busy} />
        <div className="button-row">
          <button type="submit" className="button button--primary" disabled={busy}>
            <Icon name="shield-check" />
            <span>{busy ? 'Activating…' : 'Activate mandate'}</span>
          </button>
          <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </Dialog>
  );
}

const EMPTY_BANK: BankInput = { sortCode: '', accountNumber: '', iban: '', accountName: '' };

function ProposeMandateForm({ supplier, onDone, onCancel }: { supplier: SupplierDetail; onDone: (updated: SupplierDetail) => void; onCancel: () => void }) {
  const [bank, setBank] = useState<BankInput>(EMPTY_BANK);
  const [evidence, setEvidence] = useState('');
  const [errors, setErrors] = useState<Partial<Record<keyof BankInput | 'evidence', string>>>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const checked = checkBankInput(bank);
    const next: Partial<Record<keyof BankInput | 'evidence', string>> = { ...checked.errors };
    const why = evidence.trim();
    if (why.length < 10 || why.length > 1000) next.evidence = 'Describe how the details were verified (10 to 1,000 characters)';
    setErrors(next);
    if (Object.keys(next).length > 0) return;
    setBusy(true);
    try {
      onDone(await api.proposeMandate(supplier.id, { ...checked.value, evidence: why }));
    } catch (reason) {
      setFailure(reason);
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.sortCode) summary.push({ fieldId: 'mandate-sort', message: errors.sortCode });
  if (errors.accountNumber) summary.push({ fieldId: 'mandate-account', message: errors.accountNumber });
  if (errors.iban) summary.push({ fieldId: 'mandate-iban', message: errors.iban });
  if (errors.accountName) summary.push({ fieldId: 'mandate-name', message: errors.accountName });
  if (errors.evidence) summary.push({ fieldId: 'mandate-evidence', message: errors.evidence });

  return (
    <form noValidate className="form panel" onSubmit={(event) => void submit(event)} aria-labelledby="propose-title">
      <h3 id="propose-title" className="panel__title">
        Propose new bank details
      </h3>
      <p className="field__hint">
        The proposal stays inactive until a different finance approver activates it. Bank details are encrypted at rest and never
        shown in full after saving.
      </p>
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The proposal was not saved" /> : null}
      <div className="form-grid">
        <TextField
          id="mandate-sort"
          label="Sort code"
          optional
          inputMode="numeric"
          autoComplete="off"
          value={bank.sortCode}
          error={errors.sortCode}
          onChange={(event) => {
            setBank({ ...bank, sortCode: event.target.value });
          }}
        />
        <TextField
          id="mandate-account"
          label="Account number"
          optional
          inputMode="numeric"
          autoComplete="off"
          value={bank.accountNumber}
          error={errors.accountNumber}
          onChange={(event) => {
            setBank({ ...bank, accountNumber: event.target.value });
          }}
        />
      </div>
      <TextField
        id="mandate-iban"
        label="IBAN"
        optional
        hint="For non-UK accounts, or in addition to the sort code and account number."
        autoComplete="off"
        spellCheck={false}
        value={bank.iban}
        error={errors.iban}
        onChange={(event) => {
          setBank({ ...bank, iban: event.target.value });
        }}
      />
      <TextField
        id="mandate-name"
        label="Account name"
        autoComplete="off"
        maxLength={200}
        value={bank.accountName}
        error={errors.accountName}
        onChange={(event) => {
          setBank({ ...bank, accountName: event.target.value });
        }}
      />
      <TextArea
        id="mandate-evidence"
        label="How were these details verified?"
        hint='For example: "Phoned the accounts office on the number on file (verified 2024) and spoke to Jo Bloggs, who read the details to me."'
        rows={3}
        maxLength={1000}
        value={evidence}
        error={errors.evidence}
        onChange={(event) => {
          setEvidence(event.target.value);
        }}
      />
      <div className="button-row">
        <button type="submit" className="button button--primary" disabled={busy}>
          {busy ? 'Saving…' : 'Save proposal'}
        </button>
        <button type="button" className="button button--secondary" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
      </div>
    </form>
  );
}

export function SupplierDetailPage() {
  const { id = '' } = useParams();
  const { hasAnyRole, user } = useSession();
  const announce = useAnnounce();
  const load = useCallback((signal: AbortSignal) => api.getSupplier(id, signal), [id]);
  const state = useApi(load);
  const [proposing, setProposing] = useState(false);
  const [activating, setActivating] = useState<{ id: string; version: string | null } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const supplier = state.data;
  usePageTitle(supplier ? supplier.legal_name : 'Supplier');

  if (!isUuid(id) || errorCode(state.error) === 'NOT_FOUND') {
    return (
      <>
        <PageHeader title="Supplier not found" />
        <p>
          <Link to="/suppliers">Back to suppliers</Link>
        </p>
      </>
    );
  }
  if (!supplier) {
    return (
      <>
        <PageHeader title="Supplier" />
        {state.error ? <ErrorAlert error={state.error} title="The supplier could not be loaded" onRetry={state.reload} /> : <Loading />}
      </>
    );
  }

  const canPropose = hasAnyRole(ACCESS.mandatePropose);
  const canActivate = hasAnyRole(ACCESS.mandateActivate);
  const mandate = supplier.active_mandate;

  return (
    <>
      <PageHeader
        eyebrow={<Link to="/suppliers">Suppliers</Link>}
        title={supplier.legal_name}
        lede={
          <p>
            {supplier.trading_name ? `Trading as ${supplier.trading_name} · ` : ''}
            {SUPPLIER_STATUS_LABELS[supplier.status]} · {formatInteger(supplier.invoice_count)} invoices
          </p>
        }
      />
      {notice ? <Alert tone="success" live="status" title={notice} /> : null}
      <div className="grid-2">
        <Section title="Verified bank mandate" id="supplier-mandate">
          {mandate ? (
            <DefinitionList
              items={[
                ['Account name', mandate.account_name ?? '–'],
                ['Sort code', <span key="sc" className="mono">{mandate.sort_code ?? '–'}</span>],
                ['Account number', <span key="an" className="mono">{mandate.account_number ?? '–'}</span>],
                ['IBAN', <span key="ib" className="mono">{mandate.iban ?? '–'}</span>],
                ['Active since', formatDateTime(supplier.active_mandate_since)],
              ]}
            />
          ) : (
            <Alert tone="warning" title="No verified mandate on file" />
          )}
          <p className="field__hint">
            <Icon name="lock" /> Masked. Full details can be revealed only on an invoice, for a recorded purpose.
          </p>
        </Section>
        <Section title="Callback numbers on file" id="supplier-contacts">
          <p className="field__hint">The only numbers that may be used to verify bank-detail changes.</p>
          {supplier.contacts.length === 0 ? (
            <Alert tone="warning" title="No callback number on file" />
          ) : (
            <ul className="contact-list">
              {supplier.contacts.map((contact) => (
                <li key={contact.id}>
                  <Icon name="phone" />
                  <span>
                    <strong>{contact.label}</strong> <span className="mono">{contact.phone_masked}</span>
                    <span className="cell-sub">Verified {formatDateTime(contact.verified_at)}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>
      <Section title="Details" id="supplier-details">
        <DefinitionList
          items={[
            ['Email domains', <span key="d" className="mono">{supplier.domains.join(', ') || '–'}</span>],
            ['VAT number', <span key="v" className="mono">{supplier.vat_number ?? '–'}</span>],
          ]}
        />
      </Section>
      <Section
        title="Mandate history"
        id="supplier-history"
        actions={
          canPropose && !proposing ? (
            <button
              type="button"
              className="button button--secondary"
              onClick={() => {
                setProposing(true);
              }}
            >
              <Icon name="plus" />
              <span>Propose new bank details</span>
            </button>
          ) : undefined
        }
      >
        {proposing ? (
          <ProposeMandateForm
            supplier={supplier}
            onCancel={() => {
              setProposing(false);
            }}
            onDone={(updated) => {
              state.setData(updated);
              setProposing(false);
              setNotice('Proposal saved. A different finance approver must now activate it.');
              announce('Mandate proposal saved.');
            }}
          />
        ) : null}
        {supplier.mandate_history.length === 0 ? (
          <p className="text-muted">No mandate history.</p>
        ) : (
          <TableRegion label="Mandate history">
            <table className="table table--compact">
              <caption className="table__caption">Mandate versions (no bank details are shown here)</caption>
              <thead>
                <tr>
                  <th scope="col">Version</th>
                  <th scope="col">Status</th>
                  <th scope="col">Source</th>
                  <th scope="col">Proposed</th>
                  <th scope="col">Activated</th>
                  <th scope="col">
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {supplier.mandate_history.map((entry, index) => {
                  const status = text(entry, 'status') ?? '';
                  const mandateId = text(entry, 'id');
                  const proposedById = text(entry, 'proposed_by_id');
                  const ownProposal = proposedById !== null && proposedById === user?.id;
                  const version = text(entry, 'version');
                  return (
                    <tr key={mandateId ?? `v${version ?? index}`}>
                      <td>{version ?? '–'}</td>
                      <td>
                        {status === 'PROPOSED' ? (
                          <FlagBadge icon="clock" label={MANDATE_STATUS_LABELS[status] ?? status} tone="warning" />
                        ) : status === 'ACTIVE' ? (
                          <FlagBadge icon="shield-check" label="Active" tone="success" />
                        ) : (
                          (MANDATE_STATUS_LABELS[status] ?? status) || '–'
                        )}
                      </td>
                      <td>{MANDATE_SOURCE_LABELS[text(entry, 'source') ?? ''] ?? text(entry, 'source') ?? '–'}</td>
                      <td>
                        {formatDateTime(text(entry, 'proposed_at'))}
                        {text(entry, 'proposed_by') ? <span className="cell-sub">by {text(entry, 'proposed_by')}</span> : null}
                      </td>
                      <td>
                        {text(entry, 'activated_at') ? formatDateTime(text(entry, 'activated_at')) : '–'}
                        {text(entry, 'activated_by') ? <span className="cell-sub">by {text(entry, 'activated_by')}</span> : null}
                        {text(entry, 'superseded_at') ? <span className="cell-sub">superseded {formatDateTime(text(entry, 'superseded_at'))}</span> : null}
                      </td>
                      <td>
                        {status === 'PROPOSED' && canActivate && mandateId && isUuid(mandateId) ? (
                          ownProposal ? (
                            <span className="text-muted">You proposed this – another approver must activate it</span>
                          ) : (
                            <button
                              type="button"
                              className="button button--primary"
                              onClick={() => {
                                setActivating({ id: mandateId, version });
                              }}
                            >
                              Activate{' '}<span className="visually-hidden">mandate version {version ?? ''}</span>
                            </button>
                          )
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </TableRegion>
        )}
      </Section>
      {activating ? (
        <ActivateDialog
          supplier={supplier}
          mandateId={activating.id}
          version={activating.version}
          onClose={() => {
            setActivating(null);
          }}
          onDone={(updated) => {
            state.setData(updated);
            setActivating(null);
            setNotice('Mandate activated. Future invoices to these details will match the ledger.');
            announce('Mandate activated.');
          }}
        />
      ) : null}
    </>
  );
}
