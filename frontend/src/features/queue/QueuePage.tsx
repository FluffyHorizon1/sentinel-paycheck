/**
 * Approval queue / dashboard.
 *
 * Filters live in the URL (shareable, survive reload, back/forward work - and nobody re-enters them,
 * WCAG 3.3.7). The table is navigable with Tab as usual; while focus is inside it, arrow keys and the
 * optional single-key shortcuts j/k move between invoices. Single-key shortcuts are scoped to the table
 * and can be switched off on the Account page (WCAG 2.1.4).
 */
import { useCallback, useMemo, useRef, useState } from 'react';
import type { SubmitEvent, KeyboardEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { INVOICE_STATES, reasonTitle, RISK_BANDS } from '../../api/contracts';
import type { InvoiceState, RiskBand } from '../../api/contracts';
import { api } from '../../api/endpoints';
import type { InvoiceQuery } from '../../api/endpoints';
import type { InvoiceSummary } from '../../api/types';
import { usePreferences } from '../../app/preferences';
import { useSession } from '../../auth/session';
import { useAnnounce } from '../../components/Announcer';
import { BandBadge, FlagBadge, StateBadge } from '../../components/Badges';
import { EmptyState, ErrorAlert, Loading } from '../../components/Feedback';
import { SelectField, TextField } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { PageHeader, TableRegion } from '../../components/Misc';
import { Pagination } from '../../components/Pagination';
import { formatDate, formatDateTime, formatMoney, pluralise } from '../../lib/format';
import { useApi, usePageTitle } from '../../lib/hooks';
import { BAND_LABELS, STATE_LABELS } from '../../lib/labels';

const PAGE_SIZE = 25;
const STATE_SET: ReadonlySet<string> = new Set(INVOICE_STATES);
const BAND_SET: ReadonlySet<string> = new Set(RISK_BANDS);

interface Filters {
  state: InvoiceState | '';
  band: RiskBand | '';
  held: '' | 'true' | 'false';
  q: string;
  sort: 'risk' | 'submitted';
  page: number;
}

export function parseFilters(params: URLSearchParams): Filters {
  const state = params.get('state') ?? '';
  const band = params.get('band') ?? '';
  const held = params.get('held') ?? '';
  const page = Number.parseInt(params.get('page') ?? '1', 10);
  return {
    state: STATE_SET.has(state) ? (state as InvoiceState) : '',
    band: BAND_SET.has(band) ? (band as RiskBand) : '',
    held: held === 'true' || held === 'false' ? held : '',
    q: (params.get('q') ?? '').slice(0, 100),
    sort: params.get('sort') === 'submitted' ? 'submitted' : 'risk',
    page: Number.isFinite(page) && page > 0 ? Math.min(page, 10_000) : 1,
  };
}

function toQuery(filters: Filters): InvoiceQuery {
  return {
    state: filters.state === '' ? undefined : filters.state,
    band: filters.band === '' ? undefined : filters.band,
    held: filters.held === '' ? undefined : filters.held === 'true',
    q: filters.q.trim() === '' ? undefined : filters.q.trim(),
    sort: filters.sort,
    page: filters.page,
    page_size: PAGE_SIZE,
  };
}

function toParams(filters: Filters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.state) params.set('state', filters.state);
  if (filters.band) params.set('band', filters.band);
  if (filters.held) params.set('held', filters.held);
  if (filters.q.trim()) params.set('q', filters.q.trim());
  if (filters.sort !== 'risk') params.set('sort', filters.sort);
  if (filters.page > 1) params.set('page', String(filters.page));
  return params;
}

const SUMMARY_TILES: readonly { state: InvoiceState; hint: string }[] = [
  { state: 'HELD', hint: 'Need an out-of-band callback' },
  { state: 'READY', hint: 'Awaiting maker sign-off' },
  { state: 'VERIFIED', hint: 'Callback confirmed, awaiting maker' },
  { state: 'STAGE1_APPROVED', hint: 'Awaiting checker sign-off' },
  { state: 'AUTHORISED', hint: 'Ready for a payment batch' },
];

function CountsSummary({ onPick }: { onPick: (state: InvoiceState) => void }) {
  const load = useCallback((signal: AbortSignal) => api.analyticsSummary(signal), []);
  const summary = useApi(load);
  if (summary.error) return null; // The queue itself still works; the summary is a convenience.
  const counts = summary.data?.counts_by_state ?? {};
  return (
    <section aria-labelledby="queue-summary-title" className="summary">
      <h2 id="queue-summary-title" className="visually-hidden">
        Work summary
      </h2>
      <ul className="stat-tiles">
        {SUMMARY_TILES.map((tile) => (
          <li key={tile.state} className="stat-tile">
            <button
              type="button"
              className="stat-tile__button"
              onClick={() => {
                onPick(tile.state);
              }}
            >
              <span className="stat-tile__label">{STATE_LABELS[tile.state]}</span>
              <span className="stat-tile__value">{summary.data ? (counts[tile.state] ?? 0) : '…'}</span>
              <span className="stat-tile__hint">{tile.hint}</span>
              <span className="visually-hidden">. Show these invoices.</span>
            </button>
          </li>
        ))}
        <li className="stat-tile stat-tile--static">
          <span className="stat-tile__label">Value on hold</span>
          <span className="stat-tile__value">{summary.data ? formatMoney(summary.data.held_value_pence) : '…'}</span>
          <span className="stat-tile__hint">{summary.data ? `${summary.data.invoices_last_30d} invoices in the last 30 days` : ' '}</span>
        </li>
      </ul>
    </section>
  );
}

function FilterForm({ filters, onApply }: { filters: Filters; onApply: (filters: Filters) => void }) {
  const [draft, setDraft] = useState(filters);
  const [synced, setSynced] = useState(filters);
  // Keep the form in step with URL changes made elsewhere (tiles, back button).
  if (synced !== filters) {
    setSynced(filters);
    setDraft(filters);
  }
  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    onApply({ ...draft, page: 1 });
  };
  return (
    <form role="search" aria-label="Filter invoices" className="filters" onSubmit={submit}>
      <TextField
        id="queue-q"
        type="search"
        label="Invoice number or supplier"
        optional
        value={draft.q}
        maxLength={100}
        onChange={(event) => {
          setDraft({ ...draft, q: event.target.value });
        }}
      />
      <SelectField
        id="queue-state"
        label="State"
        value={draft.state}
        onChange={(event) => {
          setDraft({ ...draft, state: event.target.value as Filters['state'] });
        }}
      >
        <option value="">All states</option>
        {INVOICE_STATES.map((state) => (
          <option key={state} value={state}>
            {STATE_LABELS[state]}
          </option>
        ))}
      </SelectField>
      <SelectField
        id="queue-band"
        label="Risk band"
        value={draft.band}
        onChange={(event) => {
          setDraft({ ...draft, band: event.target.value as Filters['band'] });
        }}
      >
        <option value="">All bands</option>
        {RISK_BANDS.map((band) => (
          <option key={band} value={band}>
            {BAND_LABELS[band]}
          </option>
        ))}
      </SelectField>
      <SelectField
        id="queue-held"
        label="Payment hold"
        value={draft.held}
        onChange={(event) => {
          setDraft({ ...draft, held: event.target.value as Filters['held'] });
        }}
      >
        <option value="">Held or not held</option>
        <option value="true">Held only</option>
        <option value="false">Not held</option>
      </SelectField>
      <SelectField
        id="queue-sort"
        label="Sort by"
        value={draft.sort}
        onChange={(event) => {
          setDraft({ ...draft, sort: event.target.value === 'submitted' ? 'submitted' : 'risk' });
        }}
      >
        <option value="risk">Highest risk first</option>
        <option value="submitted">Most recently submitted</option>
      </SelectField>
      <div className="filters__actions">
        <button type="submit" className="button button--primary">
          <Icon name="search" />
          <span>Apply filters</span>
        </button>
        <button
          type="button"
          className="button button--secondary"
          onClick={() => {
            onApply({ state: '', band: '', held: '', q: '', sort: 'risk', page: 1 });
          }}
        >
          Clear
        </button>
      </div>
    </form>
  );
}

function InvoiceRow({ invoice }: { invoice: InvoiceSummary }) {
  const label = invoice.invoice_number ?? `No invoice number (submitted ${formatDateTime(invoice.submitted_at)})`;
  return (
    <tr>
      <td>
        <BandBadge band={invoice.risk_band} score={invoice.risk_score} />
      </td>
      <th scope="row">
        <Link to={`/invoices/${invoice.id}`} className="table-link" data-queue-link="">
          {label}
        </Link>
        {invoice.invoice_date ? <span className="cell-sub">Dated {formatDate(invoice.invoice_date)}</span> : null}
      </th>
      <td>{invoice.supplier?.legal_name ?? <span className="text-muted">Not matched to a supplier</span>}</td>
      <td className="numeric">{formatMoney(invoice.amount_pence, invoice.currency)}</td>
      <td>
        <StateBadge state={invoice.state} />
      </td>
      <td>
        <div className="flag-list">
          {invoice.hold_required ? <FlagBadge icon="pause" label="Hold" tone="danger" /> : null}
          {invoice.bank_details_changed ? <FlagBadge icon="flag" label="Bank details changed" tone="danger" /> : null}
          {!invoice.hold_required && !invoice.bank_details_changed ? <span className="text-muted">None</span> : null}
        </div>
      </td>
      <td>
        <time dateTime={invoice.submitted_at}>{formatDateTime(invoice.submitted_at)}</time>
      </td>
      <td>
        {invoice.top_reasons.length === 0 ? (
          <span className="text-muted">None</span>
        ) : (
          <ul className="reason-chips">
            {invoice.top_reasons.slice(0, 3).map((code) => (
              <li key={code}>{reasonTitle(code)}</li>
            ))}
          </ul>
        )}
      </td>
    </tr>
  );
}

export function QueuePage() {
  usePageTitle('Approval queue');
  const [params, setParams] = useSearchParams();
  const key = params.toString();
  const filters = useMemo(() => parseFilters(new URLSearchParams(key)), [key]);
  const { preferences } = usePreferences();
  const { hasAnyRole } = useSession();
  const announce = useAnnounce();
  const tableRef = useRef<HTMLDivElement>(null);

  const load = useCallback(
    (signal: AbortSignal) =>
      api.listInvoices(toQuery(parseFilters(new URLSearchParams(key))), signal).then((page) => {
        announce(`${pluralise(page.total, 'invoice')} found.`);
        return page;
      }),
    [key, announce],
  );
  const result = useApi(load);

  const apply = (next: Filters) => {
    setParams(toParams(next));
  };

  const onTableKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    const links = Array.from(tableRef.current?.querySelectorAll<HTMLAnchorElement>('[data-queue-link]') ?? []);
    if (links.length === 0) return;
    const current = links.findIndex((link) => link === document.activeElement);
    const singleKeys = preferences.shortcuts;
    let target: number | null = null;
    if (event.key === 'ArrowDown' || (singleKeys && event.key === 'j')) target = current < 0 ? 0 : Math.min(links.length - 1, current + 1);
    else if (event.key === 'ArrowUp' || (singleKeys && event.key === 'k')) target = current < 0 ? 0 : Math.max(0, current - 1);
    else if (event.key === 'Home' && current >= 0) target = 0;
    else if (event.key === 'End' && current >= 0) target = links.length - 1;
    else if (singleKeys && event.key === '/') {
      event.preventDefault();
      document.getElementById('queue-q')?.focus();
      return;
    }
    if (target !== null) {
      event.preventDefault();
      links[target]?.focus();
    }
  };

  const page = result.data;

  return (
    <>
      <PageHeader
        title="Approval queue"
        lede="Held and pending invoices, highest risk first. Open an invoice to review its evidence, call the supplier or sign."
        actions={
          hasAnyRole(['FINANCE_CLERK']) ? (
            <Link to="/upload" className="button button--primary">
              <Icon name="upload" />
              <span>Upload invoice</span>
            </Link>
          ) : undefined
        }
      />
      <CountsSummary
        onPick={(state) => {
          apply({ ...filters, state, page: 1 });
        }}
      />
      <FilterForm filters={filters} onApply={apply} />
      <p className="shortcut-hint" id="queue-shortcuts">
        <Icon name="info" />
        <span>
          In the table, use the arrow keys{preferences.shortcuts ? ', or J and K,' : ''} to move between invoices
          {preferences.shortcuts ? ' and / to search' : ''}. <Link to="/help#shortcuts">Keyboard shortcuts</Link> can be turned off on
          your <Link to="/account">Account</Link> page.
        </span>
      </p>
      {result.error ? <ErrorAlert error={result.error} title="The queue could not be loaded" onRetry={result.reload} /> : null}
      {!page && result.loading ? <Loading label="Loading invoices…" /> : null}
      {page ? (
        <div className={result.loading ? 'is-refreshing' : undefined}>
          {page.items.length === 0 ? (
            <EmptyState title="No invoices match these filters">
              <p>Try clearing the filters or searching for a different invoice number or supplier.</p>
            </EmptyState>
          ) : (
            // The keydown handler only implements optional shortcuts; every row is reachable by Tab.
            // eslint-disable-next-line jsx-a11y/no-static-element-interactions
            <div ref={tableRef} onKeyDown={onTableKeyDown}>
              <TableRegion label="Invoices">
                <table className="table table--queue" aria-describedby="queue-shortcuts">
                  <caption className="table__caption">
                    Invoices, {filters.sort === 'risk' ? 'highest risk first' : 'most recently submitted first'}
                    {filters.state ? ` · ${STATE_LABELS[filters.state]}` : ''}
                    {filters.band ? ` · ${BAND_LABELS[filters.band]} risk` : ''}
                    {filters.held === 'true' ? ' · held only' : filters.held === 'false' ? ' · not held' : ''}
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Risk</th>
                      <th scope="col">Invoice</th>
                      <th scope="col">Supplier</th>
                      <th scope="col" className="numeric">
                        Amount
                      </th>
                      <th scope="col">State</th>
                      <th scope="col">Flags</th>
                      <th scope="col">Submitted</th>
                      <th scope="col">Top reasons</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((invoice) => (
                      <InvoiceRow key={invoice.id} invoice={invoice} />
                    ))}
                  </tbody>
                </table>
              </TableRegion>
            </div>
          )}
          <Pagination
            label="Invoice pages"
            page={page.page}
            pageSize={page.page_size}
            total={page.total}
            onPage={(next) => {
              apply({ ...filters, page: next });
            }}
          />
        </div>
      ) : null}
    </>
  );
}
