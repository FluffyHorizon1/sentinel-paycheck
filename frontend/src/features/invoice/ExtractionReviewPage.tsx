/**
 * Split-screen extraction review.
 *
 * Left: the sandbox-rendered page image (`/api/invoices/{id}/pages/{n}` - the raw PDF never reaches the
 * browser) with an SVG overlay marking where each field was read. The sandbox blacks out the regions of
 * bank and contact details (the fields encrypted at rest) that it *located* in that image; the unredacted
 * variant (`?view=revealed`) is requested only while an audited reveal is counting down, and dropped the
 * moment it ends. The overlay also covers those regions while nothing is revealed - defence in depth should
 * a redacted image ever arrive unredacted. Masking can only cover what was located (review finding N4: a
 * pasted image of a bank-details box once went unread), so the console never calls the preview "fully
 * redacted": it says what was masked and points to the audited reveal for the original.
 * Right: extracted values with confidence meters; low-confidence fields and easily-confused characters
 * are marked with an icon and text as well as colour. Clerks can correct a field, giving a reason.
 */
import { useCallback, useState } from 'react';
import type { SubmitEvent } from 'react';
import { Link, useLocation, useParams } from 'react-router';
import { isUuid } from '../../api/client';
import { ENCRYPTED_FIELDS } from '../../api/contracts';
import type { FieldName } from '../../api/contracts';
import { api } from '../../api/endpoints';
import type { ExtractedFieldView, InvoiceDetail } from '../../api/types';
import { useAnnounce } from '../../components/Announcer';
import { BandBadge, FlagBadge } from '../../components/Badges';
import { Alert, ErrorAlert, Loading } from '../../components/Feedback';
import { ErrorSummary, TextArea, TextField } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { PageHeader } from '../../components/Misc';
import { markConfusables } from '../../lib/confusables';
import { CONFLICT_MESSAGE, errorCode, isConflict } from '../../lib/errors';
import { formatPercent } from '../../lib/format';
import { useApi, usePageTitle } from '../../lib/hooks';
import { FIELD_LABELS, FIELD_SOURCE_LABELS } from '../../lib/labels';
import { displayFieldValue, FIELD_HINTS, inputTypeFor, normaliseCorrection } from './fieldValues';
import { RevealBanner, RevealDialog } from './RevealControls';
import { mergeRevealedFields, useReveal } from './useReveal';
import { contradictsPage, needsEyesOn, visualCheckDescription, VisualCheckAlerts, VisualCheckBadge } from './VisualCheck';

type Box = readonly [number, number, number, number];

function boxOf(field: ExtractedFieldView): Box | null {
  const b = field.bbox;
  if (b?.length !== 4 || !b.every((v) => Number.isFinite(v))) return null;
  const [x0 = 0, y0 = 0, x1 = 0, y1 = 0] = b.map((v) => Math.min(1, Math.max(0, v)));
  return x1 > x0 && y1 > y0 ? [x0, y0, x1, y1] : null;
}

function PageViewer({
  invoice,
  fields,
  page,
  selected,
  revealUntil,
}: {
  invoice: InvoiceDetail;
  fields: readonly ExtractedFieldView[];
  page: number;
  selected: FieldName | null;
  /** Deadline of the running reveal (epoch ms), or null when nothing is revealed. */
  revealUntil: number | null;
}) {
  // The reveal (by its deadline) whose unredacted image the server refused, e.g. because its window
  // closed a moment before ours: fall back to the redacted image instead of showing an error.
  const [refusedReveal, setRefusedReveal] = useState<number | null>(null);
  const [failedSrc, setFailedSrc] = useState<string | null>(null);
  const revealed = revealUntil !== null && refusedReveal !== revealUntil;
  const src = api.pageImageUrl(invoice.id, page, revealed ? 'revealed' : 'redacted');
  const onPage = fields.filter((field) => (field.page ?? 0) === page && boxOf(field) !== null);
  const count = invoice.document?.page_count ?? 1;
  return (
    <figure className="page-viewer">
      <div className="page-viewer__canvas">
        {failedSrc === src ? (
          <p className="page-viewer__error">The page preview could not be loaded.</p>
        ) : (
          <img
            className="page-viewer__image"
            src={src}
            alt={
              revealed
                ? `Unredacted preview of page ${page + 1} of ${count} of invoice ${invoice.invoice_number ?? ''}, as rendered by the analysis sandbox, with bank and contact details visible. The extracted values are listed beside it.`
                : `Redacted preview of page ${page + 1} of ${count} of invoice ${invoice.invoice_number ?? ''}, as rendered by the analysis sandbox: the bank and contact details that the sandbox located are blacked out. The extracted values are listed beside it.`
            }
            onError={() => {
              if (revealed) setRefusedReveal(revealUntil);
              else setFailedSrc(src);
            }}
          />
        )}
        <svg className="page-viewer__overlay" viewBox="0 0 1000 1000" preserveAspectRatio="none" aria-hidden="true" focusable="false">
          {onPage.map((field) => {
            const box = boxOf(field);
            if (!box) return null;
            const [x0, y0, x1, y1] = box;
            // Same set the server blacks out (paycheck.ingest.redaction.REDACTED_FIELDS = ENCRYPTED_FIELDS).
            const confidential = ENCRYPTED_FIELDS.has(field.name);
            const classes = [
              'bbox',
              field.low_confidence ? 'bbox--low' : '',
              contradictsPage(field) ? 'bbox--mismatch' : '',
              selected === field.name ? 'bbox--selected' : '',
            ].join(' ');
            return (
              <g key={field.name}>
                {confidential && !revealed ? (
                  <rect className="redaction" x={x0 * 1000} y={y0 * 1000} width={(x1 - x0) * 1000} height={(y1 - y0) * 1000} />
                ) : null}
                <rect className={classes} x={x0 * 1000} y={y0 * 1000} width={(x1 - x0) * 1000} height={(y1 - y0) * 1000} vectorEffect="non-scaling-stroke" />
              </g>
            );
          })}
        </svg>
      </div>
      <figcaption className="page-viewer__caption">
        <p>
          <Icon name={revealed ? 'eye' : 'lock'} />{' '}
          {revealed ? (
            <>
              <strong>Unredacted preview:</strong> bank and contact details are visible until the reveal period ends.
            </>
          ) : (
            <>
              <strong>Redacted preview:</strong> bank and contact details that the analysis sandbox located on the page are blacked
              out. Masking covers only what was located, so do not treat the page as fully redacted; review the original only through
              an audited reveal.
            </>
          )}
        </p>
        <p>
          <Icon name="info" /> Outlined boxes show where each value was read; dashed outlines mark low confidence and heavy broken
          outlines mark values where the page and the PDF text disagree.
        </p>
      </figcaption>
    </figure>
  );
}

function ConfidenceMeter({ value, low }: { value: number; low: boolean }) {
  const pct = Math.round(Math.max(0, Math.min(1, value)) * 100);
  return (
    <div className="confidence">
      <span className="confidence__label">
        Confidence {pct}%{low ? ' – low' : ''}
      </span>
      <svg className="confidence__bar" height="8" width="100%" aria-hidden="true" focusable="false">
        <rect className="confidence__track" x="0" y="0" width="100%" height="8" rx="4" />
        <rect className={low ? 'confidence__fill confidence__fill--low' : 'confidence__fill'} x="0" y="0" width={`${pct}%`} height="8" rx="4" />
      </svg>
    </div>
  );
}

function FieldValue({ field, currency }: { field: ExtractedFieldView; currency: string }) {
  const text = displayFieldValue(field, currency);
  if (!field.low_confidence || field.value === null) return <span className="mono">{text}</span>;
  const marked = markConfusables(text);
  const suspects = marked.some((segment) => segment.suspect);
  return (
    <span className="mono">
      {marked.map((segment, index) =>
        segment.suspect ? (
          <mark key={index} className="confusable">
            {segment.text}
          </mark>
        ) : (
          <span key={index}>{segment.text}</span>
        ),
      )}
      {suspects ? (
          <>
            {' '}
            <span className="visually-hidden">(highlighted characters are easily misread - check them on the page)</span>
          </>
        ) : null}
    </span>
  );
}

function CorrectionForm({
  invoice,
  field,
  onDone,
  onConflict,
  onCancel,
}: {
  invoice: InvoiceDetail;
  field: ExtractedFieldView;
  onDone: (updated: InvoiceDetail) => void;
  onConflict: () => void;
  onCancel: () => void;
}) {
  const [value, setValue] = useState('');
  const [reason, setReason] = useState('');
  const [errors, setErrors] = useState<{ value?: string; reason?: string }>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const base = `correct-${field.name}`;

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const normalised = normaliseCorrection(field.name, value);
    const next: { value?: string; reason?: string } = {};
    if (!normalised.ok) next.value = normalised.error;
    const why = reason.trim();
    if (why.length < 3 || why.length > 500) next.reason = 'Give a reason for the correction (3 to 500 characters)';
    setErrors(next);
    if (!normalised.ok || Object.keys(next).length > 0) return;
    setBusy(true);
    try {
      onDone(await api.correctField(invoice.id, field.name, { value: normalised.value, reason: why, state_version: invoice.state_version }));
    } catch (error) {
      if (isConflict(error)) onConflict();
      else setFailure(error);
    } finally {
      setBusy(false);
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.value) summary.push({ fieldId: `${base}-value`, message: errors.value });
  if (errors.reason) summary.push({ fieldId: `${base}-reason`, message: errors.reason });

  return (
    <form noValidate className="form correction" onSubmit={(event) => void submit(event)} aria-label={`Correct ${FIELD_LABELS[field.name]}`}>
      <Alert tone="warning" title="Correcting a field re-runs the risk analysis">
        <p>Existing approvals and callbacks are invalidated, and the correction is recorded in the audit trail with your reason.</p>
      </Alert>
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The correction was not saved" /> : null}
      <TextField
        id={`${base}-value`}
        label={`Correct ${FIELD_LABELS[field.name].toLowerCase()}`}
        hint={FIELD_HINTS[field.name]}
        type={inputTypeFor(field.name)}
        autoComplete="off"
        spellCheck={false}
        value={value}
        error={errors.value}
        onChange={(event) => {
          setValue(event.target.value);
        }}
      />
      <TextArea
        id={`${base}-reason`}
        label="Reason for the correction"
        hint="For example: OCR read 5 as S; checked against the page image."
        rows={2}
        maxLength={500}
        value={reason}
        error={errors.reason}
        onChange={(event) => {
          setReason(event.target.value);
        }}
      />
      <div className="button-row">
        <button type="submit" className="button button--primary" disabled={busy}>
          {busy ? 'Saving…' : 'Save correction'}
        </button>
        <button type="button" className="button button--secondary" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
      </div>
    </form>
  );
}

interface UploadState {
  uploaded?: boolean;
  duplicateOf?: string[];
}

function uploadStateFrom(state: unknown): UploadState {
  if (typeof state !== 'object' || state === null) return {};
  const record = state as Record<string, unknown>;
  const duplicates = Array.isArray(record['duplicateOf']) ? (record['duplicateOf'] as unknown[]).filter((v): v is string => typeof v === 'string' && isUuid(v)) : [];
  return { uploaded: record['uploaded'] === true, duplicateOf: duplicates };
}

export function ExtractionReviewPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const upload = uploadStateFrom(location.state);
  const announce = useAnnounce();
  const load = useCallback((signal: AbortSignal) => api.getInvoice(id, signal), [id]);
  const state = useApi(load);
  const reveal = useReveal(id);
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<FieldName | null>(null);
  const [correcting, setCorrecting] = useState<FieldName | null>(null);
  const [revealOpen, setRevealOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const invoice = state.data;
  usePageTitle(invoice ? `Review extraction – ${invoice.invoice_number ?? 'invoice'}` : 'Review extraction');

  if (!isUuid(id) || errorCode(state.error) === 'NOT_FOUND') {
    return (
      <>
        <PageHeader title="Invoice not found" />
        <p>
          <Link to="/queue">Back to the approval queue</Link>
        </p>
      </>
    );
  }
  if (!invoice) {
    return (
      <>
        <PageHeader title="Review extraction" />
        {state.error ? <ErrorAlert error={state.error} title="The invoice could not be loaded" onRetry={state.reload} /> : <Loading />}
      </>
    );
  }

  const fields = mergeRevealedFields(invoice.fields, reveal.revealed);
  const pageCount = Math.max(1, invoice.document?.page_count ?? 1);
  const canCorrect = invoice.allowed_actions.includes('correct_fields');
  const lowCount = fields.filter((field) => field.low_confidence || contradictsPage(field) || needsEyesOn(field)).length;

  const select = (field: ExtractedFieldView) => {
    setSelected(field.name);
    if (field.page !== null && field.page !== page && field.page < pageCount) setPage(field.page);
  };

  return (
    <>
      <PageHeader
        eyebrow={<Link to={`/invoices/${invoice.id}`}>Invoice {invoice.invoice_number ?? '(no number)'}</Link>}
        title="Review the extracted fields"
        lede={
          <p>
            Compare each value with the page image. {lowCount > 0 ? `${lowCount} ${lowCount === 1 ? 'field needs' : 'fields need'} a careful check.` : 'All fields were read with good confidence.'}{' '}
            <BandBadge band={invoice.risk_band} score={invoice.risk_score} />
          </p>
        }
        actions={
          <Link className="button button--secondary" to={`/invoices/${invoice.id}`}>
            <span>Continue to the invoice</span>
            <Icon name="chevron-right" />
          </Link>
        }
      />
      {upload.uploaded ? (
        <Alert tone="success" live="status" title="Upload complete – the document was analysed in the sandbox" />
      ) : null}
      {upload.duplicateOf && upload.duplicateOf.length > 0 ? (
        <Alert tone="warning" title="This looks like a duplicate">
          <p>Invoices with the same details already exist:</p>
          <ul>
            {upload.duplicateOf.map((dup) => (
              <li key={dup}>
                <Link to={`/invoices/${dup}`}>Invoice {dup.slice(0, 8)}</Link>
              </li>
            ))}
          </ul>
        </Alert>
      ) : null}
      {notice ? <Alert tone="warning" live="alert" title={notice} /> : null}
      <VisualCheckAlerts fields={fields} />
      <RevealBanner controller={reveal} />
      {!reveal.revealed && invoice.allowed_actions.includes('reveal') ? (
        <div className="reveal-cta">
          <p>Bank and contact details are masked in the list, and those the sandbox located are blacked out on the page image.</p>
          <button
            type="button"
            className="button button--secondary"
            onClick={() => {
              setRevealOpen(true);
            }}
          >
            <Icon name="eye" />
            <span>Reveal for verification</span>
          </button>
        </div>
      ) : null}

      <div className="review">
        <section className="review__page" aria-labelledby="review-page-title">
          <div className="section__header">
            <h2 id="review-page-title" className="section__title">
              Page image
            </h2>
            {pageCount > 1 ? (
              <div className="button-row" role="group" aria-label="Choose page">
                {Array.from({ length: pageCount }, (_, index) => (
                  <button
                    key={index}
                    type="button"
                    className="button button--secondary"
                    aria-pressed={page === index}
                    onClick={() => {
                      setPage(index);
                    }}
                  >
                    Page {index + 1}
                  </button>
                ))}
              </div>
            ) : null}
          </div>
          <PageViewer invoice={invoice} fields={fields} page={page} selected={selected} revealUntil={reveal.revealed?.deadline ?? null} />
        </section>

        <section className="review__fields" aria-labelledby="review-fields-title">
          <h2 id="review-fields-title" className="section__title">
            Extracted values
          </h2>
          <ul className="field-list">
            {fields.map((field) => {
              const box = boxOf(field);
              return (
                <li
                  key={field.name}
                  className={`field-card${field.low_confidence ? ' field-card--low' : ''}${contradictsPage(field) ? ' field-card--mismatch' : ''}${selected === field.name ? ' field-card--selected' : ''}`}
                >
                  <div className="field-card__head">
                    <h3 className="field-card__title">{FIELD_LABELS[field.name]}</h3>
                    {field.low_confidence ? <FlagBadge icon="warning" label="Low confidence – check by eye" tone="warning" /> : null}
                    {field.validation === 'invalid' ? <FlagBadge icon="cross" label="Failed validation" tone="danger" /> : null}
                    {field.source === 'operator' ? <FlagBadge icon="user" label="Corrected" tone="info" /> : null}
                    <VisualCheckBadge check={field.visual_check} />
                  </div>
                  <p className="field-card__value">
                    <FieldValue field={field} currency={invoice.currency} />
                  </p>
                  {contradictsPage(field) || needsEyesOn(field) ? (
                    <p className="field-card__visual">{visualCheckDescription(field.visual_check)}</p>
                  ) : null}
                  <ConfidenceMeter value={field.confidence} low={field.low_confidence} />
                  <p className="field-card__meta">
                    {FIELD_SOURCE_LABELS[field.source]}
                    {field.page !== null ? ` · page ${field.page + 1}` : ''}
                    {field.name === 'phone' ? ' · never use this number for callbacks' : ''}
                  </p>
                  <div className="button-row">
                    {box ? (
                      <button
                        type="button"
                        className="button button--ghost"
                        aria-pressed={selected === field.name}
                        onClick={() => {
                          select(field);
                        }}
                        onFocus={() => {
                          select(field);
                        }}
                      >
                        <Icon name="search" />
                        <span>
                          Show on page<span className="visually-hidden">: {FIELD_LABELS[field.name]}</span>
                        </span>
                      </button>
                    ) : null}
                    {canCorrect && correcting !== field.name ? (
                      <button
                        type="button"
                        className="button button--ghost"
                        onClick={() => {
                          setCorrecting(field.name);
                        }}
                      >
                        <Icon name="file" />
                        <span>
                          Correct{' '}<span className="visually-hidden">{FIELD_LABELS[field.name]}</span>
                        </span>
                      </button>
                    ) : null}
                  </div>
                  {correcting === field.name ? (
                    <CorrectionForm
                      invoice={invoice}
                      field={field}
                      onCancel={() => {
                        setCorrecting(null);
                      }}
                      onConflict={() => {
                        setCorrecting(null);
                        state.reload();
                        setNotice(CONFLICT_MESSAGE);
                        announce(CONFLICT_MESSAGE, 'assertive');
                      }}
                      onDone={(updated) => {
                        state.setData(updated);
                        setCorrecting(null);
                        setNotice(null);
                        announce(
                          `${FIELD_LABELS[field.name]} corrected. The invoice was re-scored: ${updated.risk_band ?? 'not scored'} ${updated.risk_score ?? ''}.`,
                        );
                      }}
                    />
                  ) : null}
                </li>
              );
            })}
          </ul>
          <p className="text-muted">
            Average extraction confidence: {formatPercent(fields.reduce((t, f) => t + f.confidence, 0) / Math.max(1, fields.length))}.
          </p>
        </section>
      </div>
      {revealOpen ? (
        <RevealDialog
          controller={reveal}
          onClose={() => {
            setRevealOpen(false);
          }}
        />
      ) : null}
    </>
  );
}
