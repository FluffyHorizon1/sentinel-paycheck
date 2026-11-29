import { reasonTitle, SEVERITY_RANK } from '../../api/contracts';
import type { CallbackView, ExtractedFieldView, InvoiceDetail, ReasonView, RiskView } from '../../api/types';
import { BandBadge, FlagBadge, SeverityBadge, SignatureBadge } from '../../components/Badges';
import { ContributionChart } from '../../components/charts/ContributionChart';
import { ScoreGauge } from '../../components/charts/ScoreGauge';
import { Alert } from '../../components/Feedback';
import { DefinitionList, Hash, Section, TableRegion } from '../../components/Misc';
import { formatDateTime, formatPercent } from '../../lib/format';
import { CALLBACK_OUTCOME_LABELS, DECISION_LABELS, FIELD_LABELS, SCORER_LABELS } from '../../lib/labels';
import { notCountedReason, UNCERTIFIED_FINGERPRINT, UNSIGNED_FINGERPRINT, unverifiedCallbacks } from './callbackRules';
import { displayFieldValue } from './fieldValues';
import { VisualCheckAlerts, VisualCheckBadge } from './VisualCheck';

const SOURCE_LABELS: Readonly<Record<ReasonView['source'], string>> = {
  rule: 'Rule',
  model: 'Model',
  anomaly: 'Anomaly detector',
};

/**
 * "Model score 72 / hold threshold 55": the hold decision is `any rule hold OR ml_score >= threshold`,
 * with the threshold the model was validated at, so an approver (and an auditor) can see exactly why the
 * model did or did not hold the payment on its own.
 */
function ModelScore({ risk }: { risk: RiskView }) {
  if (risk.ml_score === null) return <>Not available (rules only)</>;
  const threshold = risk.hold_threshold_applied;
  const verdict =
    threshold === null ? null : risk.ml_score >= threshold ? 'at or above the threshold, so the model alone requires a hold' : 'below the hold threshold';
  return (
    <span className="model-score">
      <span className="model-score__figures">
        Model score <strong>{risk.ml_score}</strong>
        {threshold === null ? null : (
          <>
            {' '}/ hold threshold <strong>{threshold}</strong>
          </>
        )}
      </span>
      {verdict ? <span className="model-score__verdict"> – {verdict}</span> : null}
      {risk.ml_probability === null ? null : <span className="text-muted"> (calibrated probability {formatPercent(risk.ml_probability, 1)})</span>}
    </span>
  );
}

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
            <th scope="col">Page check</th>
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
              <td>
                {field.visual_check === 'not-applicable' ? (
                  <span className="text-muted">
                    <span aria-hidden="true">–</span>
                    <span className="visually-hidden">Not cross-checked</span>
                  </span>
                ) : (
                  <VisualCheckBadge check={field.visual_check} />
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableRegion>
  );
}

function CallbackSignature({ callback }: { callback: CallbackView }) {
  if (!callback.invalidated && !callback.signature_valid && callback.key_fingerprint === UNSIGNED_FINGERPRINT) {
    return <FlagBadge icon="octagon" label="Not signed" tone="danger" />;
  }
  return <SignatureBadge valid={callback.signature_valid} invalidated={callback.invalidated} />;
}

function CallbackKey({ fingerprint }: { fingerprint: string }) {
  if (fingerprint === UNSIGNED_FINGERPRINT) return <span className="text-muted">None</span>;
  if (fingerprint === UNCERTIFIED_FINGERPRINT) return <span className="text-muted">Key not certified</span>;
  return <Hash value={fingerprint} keep={12} />;
}

/**
 * Every call-back is the performer's signed statement, re-verified by the server on every read. A record
 * whose signature does not verify (or that was never signed) is never counted; it is marked as such and
 * explained, because it can mean the record was changed after it was signed.
 */
function CallbackHistory({ invoice }: { invoice: InvoiceDetail }) {
  if (invoice.callbacks.length === 0) return <p className="text-muted">No callbacks have been recorded.</p>;
  const unverified = unverifiedCallbacks(invoice);
  return (
    <>
      {unverified.length > 0 ? (
        <Alert tone="danger" title={unverified.length === 1 ? 'A callback signature does not verify' : `${String(unverified.length)} callback signatures do not verify`}>
          <ul>
            {unverified.map((callback) => (
              <li key={callback.id}>
                Not counted: {CALLBACK_OUTCOME_LABELS[callback.outcome]} recorded for {callback.performed_by.display_name},{' '}
                {formatDateTime(callback.performed_at)} - {notCountedReason(callback)}.
              </li>
            ))}
          </ul>
          <p>
            Only a callback whose signature and signed statement verify counts towards the call-backs this invoice needs; any other
            record cannot support an approval or a payment. A record whose signature does not verify may have been changed after it was
            signed: report it to the security team.
          </p>
        </Alert>
      ) : null}
      <TableRegion label="Callbacks">
        <table className="table table--compact">
          <caption className="table__caption">Signed callback records (Ed25519), re-verified on every read</caption>
          <thead>
            <tr>
              <th scope="col">Outcome</th>
              <th scope="col">Made by</th>
              <th scope="col">When</th>
              <th scope="col">Number called</th>
              <th scope="col">Checklist</th>
              <th scope="col">Signature</th>
              <th scope="col">Key fingerprint</th>
            </tr>
          </thead>
          <tbody>
            {invoice.callbacks.map((callback) => {
              const notCounted = !callback.invalidated && !callback.signature_valid;
              const checks = Object.values(callback.checks);
              return (
                <tr key={callback.id} className={callback.invalidated ? 'row--muted' : notCounted ? 'row--invalid' : undefined}>
                  <td>{CALLBACK_OUTCOME_LABELS[callback.outcome]}</td>
                  <td>{callback.performed_by.display_name}</td>
                  <td>{formatDateTime(callback.performed_at)}</td>
                  <td>
                    {callback.contact.label} <span className="mono">({callback.contact.phone_masked})</span>
                  </td>
                  <td>
                    {checks.filter(Boolean).length} of {checks.length} confirmed
                  </td>
                  <td>
                    <CallbackSignature callback={callback} />
                    {notCounted ? <span className="cell-sub cell-sub--danger">Not counted</span> : null}
                    {callback.invalidated ? <span className="cell-sub">Invalidated by a later change</span> : null}
                  </td>
                  <td>
                    <CallbackKey fingerprint={callback.key_fingerprint} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </TableRegion>
    </>
  );
}

export function OverviewTab({ invoice, fields }: { invoice: InvoiceDetail; fields: readonly ExtractedFieldView[] }) {
  const risk = invoice.risk;
  return (
    <div className="overview">
      {/* First, because it changes how everything else on the page must be read. */}
      <VisualCheckAlerts fields={fields} />
      {risk ? (
        <div className="overview__risk">
          <div className="overview__gauge">
            <ScoreGauge score={risk.score} band={risk.band} />
            <BandBadge band={risk.band} score={risk.score} size="large" />
          </div>
          <DefinitionList
            items={[
              ['Payment hold', risk.hold_required ? <FlagBadge icon="pause" label="Hold until callback verified" tone="danger" /> : 'No hold required'],
              ['Model', <ModelScore key="model" risk={risk} />],
              ['Anomaly score', risk.anomaly_score === null ? 'Not available' : `${risk.anomaly_score.toFixed(3)}${risk.anomaly_flag ? ' – flagged as an outlier' : ''}`],
              ['Rule floor', `${risk.rule_floor} (the lowest score the rules allow)`],
              ['How the score is set', 'The highest of the rule floor, the model score and the anomaly floor - a low model score never lowers a rule.'],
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
        <CallbackHistory invoice={invoice} />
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
