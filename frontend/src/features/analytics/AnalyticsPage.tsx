import { useCallback, useMemo, useState } from 'react';
import { Link } from 'react-router';
import { INVOICE_STATES, RISK_BANDS } from '../../api/contracts';
import { isApiError } from '../../api/client';
import { api } from '../../api/endpoints';
import { featureLabel } from '../../api/features';
import type { ClusterExplorerView } from '../../api/types';
import { ACCESS } from '../../app/access';
import { useSession } from '../../auth/session';
import { BandBadge } from '../../components/Badges';
import { BarList } from '../../components/charts/BarList';
import { ClusterScatter, ShapeSwatch } from '../../components/charts/ClusterScatter';
import { ContributionChart } from '../../components/charts/ContributionChart';
import { Alert, ErrorAlert, Loading } from '../../components/Feedback';
import { SelectField } from '../../components/Form';
import { DefinitionList, PageHeader, Section, TableRegion } from '../../components/Misc';
import { formatDateTime, formatInteger, formatMoney } from '../../lib/format';
import { useApi, usePageTitle } from '../../lib/hooks';
import { BAND_LABELS, SCORER_LABELS, STATE_LABELS } from '../../lib/labels';

const BAND_TONES: Readonly<Record<string, string>> = {
  LOW: 'bar-mark--good',
  MEDIUM: 'bar-mark--warning',
  HIGH: 'bar-mark--serious',
  CRITICAL: 'bar-mark--critical',
};

function Summary() {
  const load = useCallback((signal: AbortSignal) => api.analyticsSummary(signal), []);
  const summary = useApi(load);
  if (summary.error) return <ErrorAlert error={summary.error} title="The summary could not be loaded" onRetry={summary.reload} />;
  if (!summary.data) return <Loading />;
  const data = summary.data;
  return (
    <>
      <ul className="stat-tiles">
        <li className="stat-tile stat-tile--static">
          <span className="stat-tile__label">Value on hold</span>
          <span className="stat-tile__value">{formatMoney(data.held_value_pence)}</span>
        </li>
        <li className="stat-tile stat-tile--static">
          <span className="stat-tile__label">Invoices, last 30 days</span>
          <span className="stat-tile__value">{formatInteger(data.invoices_last_30d)}</span>
        </li>
        <li className="stat-tile stat-tile--static">
          <span className="stat-tile__label">Hold threshold</span>
          <span className="stat-tile__value">{data.hold_threshold}</span>
          <span className="stat-tile__hint">Scores from this value are held</span>
        </li>
        <li className="stat-tile stat-tile--static">
          <span className="stat-tile__label">Model in use</span>
          <span className="stat-tile__value stat-tile__value--small mono">{data.model_id ?? 'Rules only'}</span>
        </li>
      </ul>
      <div className="grid-2">
        <BarList
          title="Invoices by state"
          data={INVOICE_STATES.map((state) => ({ key: state, label: STATE_LABELS[state], value: data.counts_by_state[state] ?? 0 }))}
        />
        <BarList
          title="Invoices by risk band"
          data={RISK_BANDS.map((band) => ({
            key: band,
            label: <BandBadge band={band} />,
            value: data.counts_by_band[band] ?? 0,
            tone: BAND_TONES[band] ?? 'bar-mark--series',
          }))}
        />
      </div>
    </>
  );
}

function InvoiceContributions() {
  const loadList = useCallback((signal: AbortSignal) => api.listInvoices({ sort: 'risk', page_size: 20 }, signal), []);
  const list = useApi(loadList);
  const [chosen, setChosen] = useState<string>('');
  const firstId = list.data?.items.find((item) => item.risk_score !== null)?.id ?? '';
  const id = chosen || firstId;
  const loadInvoice = useCallback((signal: AbortSignal) => (id ? api.getInvoice(id, signal) : Promise.resolve(null)), [id]);
  const invoice = useApi(loadInvoice);

  if (list.error) return <ErrorAlert error={list.error} title="Invoices could not be loaded" onRetry={list.reload} />;
  if (!list.data) return <Loading />;
  const scored = list.data.items.filter((item) => item.risk_score !== null);
  if (scored.length === 0) return <p className="text-muted">No scored invoices yet.</p>;
  return (
    <>
      <SelectField
        id="contrib-invoice"
        label="Invoice"
        value={id}
        onChange={(event) => {
          setChosen(event.target.value);
        }}
      >
        {scored.map((item) => (
          <option key={item.id} value={item.id}>
            {item.invoice_number ?? item.id.slice(0, 8)} – {item.supplier?.legal_name ?? 'unmatched'} – {item.risk_band ? BAND_LABELS[item.risk_band] : ''} {item.risk_score ?? ''}
          </option>
        ))}
      </SelectField>
      {invoice.error ? <ErrorAlert error={invoice.error} title="The invoice could not be loaded" onRetry={invoice.reload} /> : null}
      {invoice.data?.risk ? (
        <div className={invoice.loading ? 'is-refreshing' : undefined}>
          <ContributionChart
            contributions={invoice.data.risk.contributions}
            title={`Feature contributions for invoice ${invoice.data.invoice_number ?? ''} (score ${invoice.data.risk.score})`}
          />
          <p>
            <Link to={`/invoices/${invoice.data.id}`}>Open this invoice</Link>
          </p>
        </div>
      ) : invoice.loading ? (
        <Loading />
      ) : null}
    </>
  );
}

function ModelCard() {
  const load = useCallback((signal: AbortSignal) => api.modelCard(signal), []);
  const card = useApi(load);
  if (card.error) return <ErrorAlert error={card.error} title="The model card could not be loaded" onRetry={card.reload} />;
  if (!card.data) return <Loading />;
  const data = card.data;
  const importances = [...data.feature_importances].sort((a, b) => b.importance - a.importance).slice(0, 15);
  return (
    <>
      <DefinitionList
        items={[
          ['Model', <span key="m" className="mono">{data.model_id ?? 'None loaded'}</span>],
          ['Kind', data.kind ?? '–'],
          ['Trained', formatDateTime(data.created_at)],
          ['Scorer', SCORER_LABELS[data.scorer]],
          ['Hold threshold', String(data.hold_threshold)],
        ]}
      />
      <div className="grid-2">
        <TableRegion label="Evaluation metrics">
          <table className="table table--compact">
            <caption className="table__caption">Held-out test metrics</caption>
            <thead>
              <tr>
                <th scope="col">Metric</th>
                <th scope="col" className="numeric">
                  Value
                </th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(data.metrics).map(([name, value]) => (
                <tr key={name}>
                  <th scope="row">{featureLabel(name)}</th>
                  <td className="numeric mono">{value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableRegion>
        <TableRegion label="Training provenance">
          <table className="table table--compact">
            <caption className="table__caption">Training provenance</caption>
            <thead>
              <tr>
                <th scope="col">Item</th>
                <th scope="col">Value</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(data.training).map(([name, value]) => (
                <tr key={name}>
                  <th scope="row">{featureLabel(name)}</th>
                  <td className="mono break">{value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableRegion>
      </div>
      <BarList
        title="Most important features (global)"
        data={importances.map((item) => ({
          key: item.feature,
          label: (
            <span>
              {featureLabel(item.feature)} <span className="cell-sub">{item.group}</span>
            </span>
          ),
          value: item.importance,
          display: item.importance.toFixed(3),
        }))}
      />
    </>
  );
}

function ClusterLegend({ view, highlight, onHighlight }: { view: ClusterExplorerView; highlight: number | null; onHighlight: (cluster: number | null) => void }) {
  const clusters = useMemo(() => {
    const counts = new Map<number, number>();
    for (const point of view.points) counts.set(point.cluster, (counts.get(point.cluster) ?? 0) + 1);
    return [...counts.entries()].sort((a, b) => a[0] - b[0]);
  }, [view.points]);
  const anomalies = view.points.filter((point) => point.anomaly).length;
  return (
    <div className="legend" role="group" aria-label="Clusters: choose one to highlight it">
      {clusters.map(([cluster, count]) => (
        <button
          key={cluster}
          type="button"
          className="legend__item button button--ghost"
          aria-pressed={highlight === cluster}
          onClick={() => {
            onHighlight(highlight === cluster ? null : cluster);
          }}
        >
          <ShapeSwatch cluster={cluster} />
          <span>
            Cluster {cluster} <span className="cell-sub">{formatInteger(count)} invoices</span>
          </span>
        </button>
      ))}
      <span className="legend__item legend__item--static">
        <ShapeSwatch cluster={0} anomaly />
        <span>
          Anomaly (red, ringed) <span className="cell-sub">{formatInteger(anomalies)} invoices</span>
        </span>
      </span>
    </div>
  );
}

function ClusterExplorer() {
  const load = useCallback((signal: AbortSignal) => api.clusters(signal), []);
  const view = useApi(load);
  const [highlight, setHighlight] = useState<number | null>(null);
  if (isApiError(view.error) && view.error.code === 'FEATURE_UNAVAILABLE') {
    // 503 from a server without the optional clustering dependency: not a fault, and retrying will not help.
    return (
      <Alert tone="info" title="The cluster explorer is not available on this server">
        <p>Clustering needs an optional component that this installation does not include. The rest of the analytics page is unaffected.</p>
      </Alert>
    );
  }
  if (view.error) return <ErrorAlert error={view.error} title="The cluster explorer could not be loaded" onRetry={view.reload} />;
  if (!view.data) return <Loading />;
  const data = view.data;
  const sortedForTable = [...data.points].sort((a, b) => Number(b.anomaly) - Number(a.anomaly) || a.cluster - b.cluster);
  return (
    <>
      <p className="text-muted">Method: {data.method}</p>
      <ClusterLegend view={data} highlight={highlight} onHighlight={setHighlight} />
      <ClusterScatter points={data.points} explainedVariance={data.explained_variance} highlight={highlight} />
      <p className="field__hint">
        Tab to the plot, then use the arrow keys to move between invoices and Enter to open one. The same data is in the table below.
      </p>
      <details className="details">
        <summary>Show the plotted data as a table ({formatInteger(data.points.length)} invoices)</summary>
        <TableRegion label="Cluster data">
          <table className="table table--compact">
            <caption className="table__caption">Invoices by cluster, anomalies first</caption>
            <thead>
              <tr>
                <th scope="col">Invoice</th>
                <th scope="col">Cluster</th>
                <th scope="col">Anomaly</th>
                <th scope="col">Risk band</th>
                <th scope="col" className="numeric">
                  Component 1
                </th>
                <th scope="col" className="numeric">
                  Component 2
                </th>
              </tr>
            </thead>
            <tbody>
              {sortedForTable.map((point) => (
                <tr key={point.invoice_id}>
                  <th scope="row">
                    <Link to={`/invoices/${point.invoice_id}`} className="mono">
                      {point.invoice_id.slice(0, 8)}
                    </Link>
                  </th>
                  <td>{point.cluster}</td>
                  <td>{point.anomaly ? 'Yes' : 'No'}</td>
                  <td>{point.band ? BAND_LABELS[point.band] : 'Not scored'}</td>
                  <td className="numeric">{point.x.toFixed(3)}</td>
                  <td className="numeric">{point.y.toFixed(3)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableRegion>
      </details>
    </>
  );
}

export function AnalyticsPage() {
  usePageTitle('Fraud analytics');
  const { hasAnyRole } = useSession();
  const modelAccess = hasAnyRole(ACCESS.analyticsModel);
  return (
    <>
      <PageHeader title="Fraud analytics" lede="How invoices are scored, what drives each score, and where unusual invoices sit." />
      <Section title="Summary" id="analytics-summary">
        <Summary />
      </Section>
      <Section title="Why an invoice scored as it did" id="analytics-contrib">
        <InvoiceContributions />
      </Section>
      {modelAccess ? (
        <>
          <Section title="Model card" id="analytics-model">
            <ModelCard />
          </Section>
          <Section title="Cluster explorer" id="analytics-clusters">
            <ClusterExplorer />
          </Section>
        </>
      ) : (
        <p className="text-muted">The model card and cluster explorer are available to finance approvers and security auditors.</p>
      )}
    </>
  );
}
