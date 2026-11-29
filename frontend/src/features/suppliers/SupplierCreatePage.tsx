/**
 * New supplier. The first call-back number is stored PENDING_VERIFICATION with the creator's stated source:
 * no call-back can use it until finance approvers who did not add it (two by default) have each verified it independently.
 */
import { useState } from 'react';
import type { SubmitEvent } from 'react';
import { Link, useNavigate } from 'react-router';
import { api } from '../../api/endpoints';
import { Alert, ErrorAlert } from '../../components/Feedback';
import { Checkbox, ErrorSummary, TextArea, TextField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { PageHeader } from '../../components/Misc';
import { usePageTitle } from '../../lib/hooks';
import { ContactSourceField } from './CallbackNumbers';
import { isContactSource, labelError, phoneError, sourceError, sourceNoteError } from './contactInput';
import type { SupplierLocationState } from './SupplierDetailPage';

interface Draft {
  legalName: string;
  tradingName: string;
  companyNumber: string;
  vatNumber: string;
  soleTrader: boolean;
  domains: string;
  callbackLabel: string;
  callbackPhone: string;
  callbackSource: string;
  callbackSourceNote: string;
}

type Errors = Partial<Record<keyof Draft, string>>;

const EMPTY: Draft = {
  legalName: '',
  tradingName: '',
  companyNumber: '',
  vatNumber: '',
  soleTrader: false,
  domains: '',
  callbackLabel: '',
  callbackPhone: '',
  callbackSource: '',
  callbackSourceNote: '',
};

const DOMAIN = /^(?=.{3,253}$)(?!-)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$/;

export function parseDomains(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map((d) => d.trim().toLowerCase().replace(/\.$/, '')).filter(Boolean))];
}

export function validateSupplier(draft: Draft): Errors {
  const errors: Errors = {};
  if (draft.legalName.trim().length < 1 || draft.legalName.trim().length > 200) errors.legalName = 'Enter the legal name (up to 200 characters)';
  if (draft.tradingName.trim().length > 200) errors.tradingName = 'The trading name must be 200 characters or fewer';
  if (draft.companyNumber.trim() && !/^[A-Z0-9]{8}$/.test(draft.companyNumber.trim().toUpperCase())) {
    errors.companyNumber = 'A Companies House number has 8 characters, like 08123456 or SC123456';
  }
  if (draft.vatNumber.trim().length > 20) errors.vatNumber = 'The VAT number must be 20 characters or fewer';
  const domains = parseDomains(draft.domains);
  if (domains.length > 10) errors.domains = 'Enter at most 10 domains';
  else if (domains.some((d) => !DOMAIN.test(d))) errors.domains = 'Enter domains like acme-supplies.co.uk (no @ or https://)';
  const label = labelError(draft.callbackLabel);
  if (label) errors.callbackLabel = label;
  const phone = phoneError(draft.callbackPhone);
  if (phone) errors.callbackPhone = phone;
  const source = sourceError(draft.callbackSource);
  if (source) errors.callbackSource = source;
  const note = sourceNoteError(draft.callbackSourceNote);
  if (note) errors.callbackSourceNote = note;
  return errors;
}

const FIELD_IDS: Readonly<Record<keyof Draft, string>> = {
  legalName: 'supplier-legal-name',
  tradingName: 'supplier-trading-name',
  companyNumber: 'supplier-company-number',
  vatNumber: 'supplier-vat',
  soleTrader: 'supplier-sole-trader',
  domains: 'supplier-domains',
  callbackLabel: 'supplier-callback-label',
  callbackPhone: 'supplier-callback-phone',
  callbackSource: 'supplier-callback-source',
  callbackSourceNote: 'supplier-callback-source-note',
};

export function SupplierCreatePage() {
  usePageTitle('Add supplier');
  const navigate = useNavigate();
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [errors, setErrors] = useState<Errors>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => {
    setDraft((current) => ({ ...current, [key]: value }));
  };

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next = validateSupplier(draft);
    setErrors(next);
    const source = draft.callbackSource;
    if (Object.keys(next).length > 0 || !isContactSource(source)) return;
    setBusy(true);
    try {
      const created = await api.createSupplier({
        legal_name: draft.legalName.trim(),
        trading_name: draft.tradingName.trim() || null,
        companies_house_number: draft.companyNumber.trim().toUpperCase() || null,
        vat_number: draft.vatNumber.replace(/\s/g, '').toUpperCase() || null,
        is_sole_trader: draft.soleTrader,
        domains: parseDomains(draft.domains),
        callback_label: draft.callbackLabel.trim(),
        callback_phone: draft.callbackPhone.trim(),
        callback_source: source,
        callback_source_note: draft.callbackSourceNote.trim(),
      });
      const state: SupplierLocationState = { supplierCreated: true };
      void navigate(`/suppliers/${created.id}`, { state });
    } catch (reason) {
      setFailure(reason);
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = (Object.keys(errors) as (keyof Draft)[]).flatMap((key) => {
    const message = errors[key];
    return message ? [{ fieldId: FIELD_IDS[key], message }] : [];
  });

  return (
    <>
      <PageHeader eyebrow={<Link to="/suppliers">Suppliers</Link>} title="Add a supplier" />
      <Alert tone="warning" title="Where the callback number comes from matters">
        <p>
          Take the callback number from an independent, trusted source - the signed contract, earlier correspondence you initiated,
          or the supplier&apos;s official website checked separately. Never take it from an invoice, an email signature, or a
          message asking you to update details.
        </p>
      </Alert>
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The supplier was not created" /> : null}
      <form noValidate className="form form--narrow" onSubmit={(event) => void submit(event)}>
        <TextField id={FIELD_IDS.legalName} label="Legal name" autoComplete="organization" maxLength={200} value={draft.legalName} error={errors.legalName} onChange={(e) => { set('legalName', e.target.value); }} />
        <TextField id={FIELD_IDS.tradingName} label="Trading name" optional maxLength={200} value={draft.tradingName} error={errors.tradingName} onChange={(e) => { set('tradingName', e.target.value); }} />
        <div className="form-grid">
          <TextField id={FIELD_IDS.companyNumber} label="Companies House number" optional maxLength={8} spellCheck={false} value={draft.companyNumber} error={errors.companyNumber} onChange={(e) => { set('companyNumber', e.target.value); }} />
          <TextField id={FIELD_IDS.vatNumber} label="VAT number" optional maxLength={20} spellCheck={false} value={draft.vatNumber} error={errors.vatNumber} onChange={(e) => { set('vatNumber', e.target.value); }} />
        </div>
        <Checkbox id={FIELD_IDS.soleTrader} label="This supplier is a sole trader" hint="Their bank and contact details are personal data." checked={draft.soleTrader} onChange={(e) => { set('soleTrader', e.target.checked); }} />
        <TextArea id={FIELD_IDS.domains} label="Email domains" optional hint="The domains this supplier really sends email from, one per line. Used to spot lookalike domains." rows={3} value={draft.domains} error={errors.domains} onChange={(e) => { set('domains', e.target.value); }} />
        <fieldset className="fieldset" aria-describedby="supplier-callback-pending">
          <legend className="fieldset__legend">Callback number on file</legend>
          <p className="field__hint" id="supplier-callback-pending">
            <Icon name="clock" /> This number will be awaiting verification. Before any call-back can use it, finance approvers who did
            not add it - two of them, by default - must each find the same number in an independent source and verify it.
          </p>
          <TextField id={FIELD_IDS.callbackLabel} label="Who it reaches" maxLength={200} value={draft.callbackLabel} error={errors.callbackLabel} onChange={(e) => { set('callbackLabel', e.target.value); }} />
          <TextField id={FIELD_IDS.callbackPhone} label="Phone number" type="tel" autoComplete="off" maxLength={32} value={draft.callbackPhone} error={errors.callbackPhone} onChange={(e) => { set('callbackPhone', e.target.value); }} />
          <ContactSourceField id={FIELD_IDS.callbackSource} label="Where you found this number" value={draft.callbackSource} error={errors.callbackSource} onChange={(value) => { set('callbackSource', value); }} />
          <TextArea
            id={FIELD_IDS.callbackSourceNote}
            label="Exactly where you found it"
            hint='For example "Signed contract dated 3 March 2025, page 4". Stored encrypted; it is never shown in the audit log.'
            rows={2}
            maxLength={500}
            value={draft.callbackSourceNote}
            error={errors.callbackSourceNote}
            onChange={(e) => { set('callbackSourceNote', e.target.value); }}
          />
        </fieldset>
        <div className="button-row">
          <button type="submit" className="button button--primary" disabled={busy}>
            {busy ? 'Saving…' : 'Create supplier'}
          </button>
          <Link to="/suppliers" className="button button--secondary">
            Cancel
          </Link>
        </div>
      </form>
    </>
  );
}
