import { reasonTitle, SEVERITY_RANK } from '../../api/contracts';
import type { ExtractedFieldView, InvoiceDetail, ReasonView } from '../../api/types';
import { BandBadge, FlagBadge, SeverityBadge, SignatureBadge } from '../../components/Badges';
import { ContributionChart } from '../../components/charts/ContributionChart';
import { ScoreGauge } from '../../components/charts/ScoreGauge';
import { Alert } from '../../components/Feedback';
import { DefinitionList, Hash, Section, TableRegion } from '../../components/Misc';
import { formatDateTime, formatPercent } from '../../lib/format';
import { CALLBACK_OUTCOME_LABELS, DECISION_LABELS, FIELD_LABELS, SCORER_LABELS } from '../../lib/labels';
import { displayFieldValue } from './fieldValues';

const SOURCE_LABELS: Readonly<Record<ReasonView['source'], string>> = {
  rule: 'Rule',
  model: 'Model',
  anomaly: 'Anomaly detector',
};

function ReasonList({ reasons }: { reasons: readonly ReasonView[] }) {
  if (reasons.length === 0) return <p className="text-muted">No risk indicators were found.</p>;
  const sorted = [...reasons].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || Math.abs(b.contribution) - Math.abs(a.contribution));
  return (
    <ul className="reason-list">
      {sorted.map((reason) => (
        <li key={reason.code} className={`reason reason--${reason.severity}`}>
          <div className="reason__head">
            <SeverityBadge severity={reason.severity} />
            <h3 className="reason__title">{reason.title || reasonTitle(reason.code)}</h3>
          </div>
          {reason.detail ? <p className="reason__detail">{reason.detail}</p> : null}
          <p className="reason__meta">
            {SOURCE_LABELS[reason.source]} · <code>{reason.code}</code>
          </p>
        </li>
      ))}
    </ul>
  );
}

function FieldsTable({ fields }: { fields: readonly ExtractedFieldView[] }) {
  return (
    <TableRegion label="Extracted fields">
      <table className="table table--compact">
        <caption className="table__caption">Fields extracted from the document</caption>
        <thead>
          <tr>
            <th scope="col">Field</th>
            <th scope="col">Value</th>
            <th scope="col">Confidence</th>
            <th scope="col">Check</th>
          </tr>
        </thead>
        <tbody>
          {fields.map((field) => (
            <tr key={field.name}>
              <th scope="row">{FIELD_LABELS[field.name]}</th>
              <td className="mono">{displayFieldValue(field)}</td>
              <td>
                {formatPercent(field.confidence)}
                {field.low_confidence ? (
                  <>
                    {' '}
                    <FlagBadge icon="warning" label="Low" tone="warning" />
                  </>
                ) : null}
              </td>
              <td>{field.validation === 'valid' ? 'Valid' : field.validation === 'invalid' ? 'Invalid' : 'Not checked'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableRegion>
  );
}

export function OverviewTab({ invoice, fields }: { invoice: InvoiceDetail; fields: readonly ExtractedFieldView[] }) {
  const risk = invoice.risk;
  return (
    <div className="overview">
      {risk ? (
        <div className="overview__risk">
          <div className="overview__gauge">
            <ScoreGauge score={risk.score} band={risk.band} />
            <BandBadge band={risk.band} score={risk.score} size="large" />
          </div>
          <DefinitionList
            items={[
              ['Payment hold', risk.hold_required ? <FlagBadge icon="pause" label="Hold until callback verified" tone="danger" /> : 'No hold required'],
              ['Model probability', risk.ml_probability === null ? 'Not available (rules only)' : formatPercent(risk.ml_probability, 1)],
              ['Anomaly score', risk.anomaly_score === null ? 'Not available' : `${risk.anomaly_score.toFixed(3)}${risk.anomaly_flag ? ' – flagged as an outlier' : ''}`],
              ['Rule floor', `${risk.rule_floor} (the lowest score the rules allow)`],
              ['Scored by', `${SCORER_LABELS[risk.scorer]}${risk.model_id ? ` · model ${risk.model_id}` : ''}`],
              ['Assessed', formatDateTime(risk.assessed_at)],
            ]}
          />
        </div>
      ) : (
        <Alert tone="warning" title="This invoice has not been scored">
          <p>Risk analysis has not completed. Do not approve it until analysis succeeds.</p>
        </Alert>
      )}

      <Section title="Why this score" id="overview-reasons">
        <ReasonList reasons={risk?.reasons ?? []} />
      </Section>

      {risk && risk.contributions.length > 0 ? (
        <Section title="What drove the model" id="overview-contrib">
          <ContributionChart contributions={risk.contributions} title="Largest feature contributions for this invoice" />
        </Section>
      ) : null}

      <Section title="Sign-off history" id="overview-approvals">
        {invoice.approvals.length === 0 ? (
          <p className="text-muted">No one has signed this invoice yet.</p>
        ) : (
          <TableRegion label="Approvals">
            <table className="table table--compact">
              <caption className="table__caption">Digitally signed approvals (Ed25519), re-verified on every read</caption>
              <thead>
                <tr>
                  <th scope="col">Stage</th>
                  <th scope="col">Decision</th>
                  <th scope="col">Signed by</th>
                  <th scope="col">When</th>
                  <th scope="col">Signature</th>
                  <th scope="col">Key fingerprint</th>
                  <th scope="col">Acknowledged</th>
                </tr>
              </thead>
              <tbody>
                {invoice.approvals.map((approval) => (
                  <tr key={approval.id} className={approval.invalidated ? 'row--muted' : undefined}>
                    <td>Stage {approval.stage}</td>
                    <td>{DECISION_LABELS[approval.decision]}</td>
                    <td>{approval.approver.display_name}</td>
                    <td>{formatDateTime(approval.signed_at)}</td>
                    <td>
                      <SignatureBadge valid={approval.signature_valid} invalidated={approval.invalidated} />
                    </td>
                    <td>
                      <Hash value={approval.key_fingerprint} keep={12} />
                    </td>
                    <td>{approval.acknowledged.length === 0 ? 'None required' : approval.acknowledged.map(reasonTitle).join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableRegion>
        )}
      </Section>

      <Section title="Callback history" id="overview-callbacks">
        {invoice.callbacks.length === 0 ? (
          <p className="text-muted">No callbacks have been recorded.</p>
        ) : (
          <ul className="history-list">
            {invoice.callbacks.map((callback) => (
              <li key={callback.id} className={callback.invalidated ? 'history-list__item row--muted' : 'history-list__item'}>
                <p>
                  <strong>{CALLBACK_OUTCOME_LABELS[callback.outcome]}</strong> by {callback.performed_by.display_name},{' '}
                  {formatDateTime(callback.performed_at)}, to {callback.contact.label} ({callback.contact.phone_masked})
                  {callback.invalidated ? ' – invalidated by a later change' : ''}
                </p>
                <p className="text-muted">
                  Checklist: {Object.values(callback.checks).filter(Boolean).length} of {Object.keys(callback.checks).length} confirmed
                </p>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Extracted fields" id="overview-fields">
        <FieldsTable fields={fields} />
      </Section>

      {invoice.document ? (
        <p className="text-muted">
          Document fingerprint (SHA-256): <Hash value={invoice.document.sha256} keep={16} />
        </p>
      ) : null}
    </div>
  );
}
