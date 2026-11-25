import { useCallback, useState } from 'react';
import type { SubmitEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { api } from '../../api/endpoints';
import type { BankDetailsView } from '../../api/types';
import { ACCESS } from '../../app/access';
import { useSession } from '../../auth/session';
import { EmptyState, ErrorAlert, Loading } from '../../components/Feedback';
import { TextField } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { PageHeader, TableRegion } from '../../components/Misc';
import { Pagination } from '../../components/Pagination';
import { formatDate, formatInteger } from '../../lib/format';
import { useApi, usePageTitle } from '../../lib/hooks';
import { SUPPLIER_STATUS_LABELS } from '../../lib/labels';

const PAGE_SIZE = 25;

export function maskedMandateText(mandate: BankDetailsView | null): string {
  if (!mandate) return 'No verified mandate';
  const domestic = [mandate.sort_code, mandate.account_number].filter(Boolean).join(' ');
  if (domestic !== '') return domestic;
  return mandate.iban ?? 'No verified mandate';
}

export function SuppliersPage() {
  usePageTitle('Suppliers');
  const { hasAnyRole } = useSession();
  const [params, setParams] = useSearchParams();
  const q = (params.get('q') ?? '').slice(0, 100);
  const parsedPage = Number.parseInt(params.get('page') ?? '1', 10);
  const page = Number.isFinite(parsedPage) && parsedPage > 0 ? parsedPage : 1;
  const [draft, setDraft] = useState(q);
  const load = useCallback((signal: AbortSignal) => api.listSuppliers({ q: q || undefined, page, page_size: PAGE_SIZE }, signal), [q, page]);
  const result = useApi(load);

  const search = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const next = new URLSearchParams();
    if (draft.trim()) next.set('q', draft.trim());
    setParams(next);
  };

  return (
    <>
      <PageHeader
        title="Suppliers"
        lede="The supplier ledger: verified bank mandates and the callback numbers that may be used to verify changes."
        actions={
          hasAnyRole(ACCESS.supplierCreate) ? (
            <Link to="/suppliers/new" className="button button--primary">
              <Icon name="plus" />
              <span>Add supplier</span>
            </Link>
          ) : undefined
        }
      />
      <form role="search" aria-label="Search suppliers" className="filters filters--compact" onSubmit={search}>
        <TextField
          id="suppliers-q"
          type="search"
          label="Supplier name, domain or VAT number"
          optional
          value={draft}
          maxLength={100}
          onChange={(event) => {
            setDraft(event.target.value);
          }}
        />
        <div className="filters__actions">
          <button type="submit" className="button button--primary">
            <Icon name="search" />
            <span>Search</span>
          </button>
        </div>
      </form>
      {result.error ? <ErrorAlert error={result.error} title="Suppliers could not be loaded" onRetry={result.reload} /> : null}
      {!result.data && result.loading ? <Loading label="Loading suppliers…" /> : null}
      {result.data ? (
        result.data.items.length === 0 ? (
          <EmptyState title="No suppliers found" />
        ) : (
          <>
            <TableRegion label="Suppliers">
              <table className="table">
                <caption className="table__caption">Suppliers{q ? ` matching “${q}”` : ''}</caption>
                <thead>
                  <tr>
                    <th scope="col">Supplier</th>
                    <th scope="col">Email domains</th>
                    <th scope="col">VAT number</th>
                    <th scope="col">Status</th>
                    <th scope="col">Verified mandate (masked)</th>
                    <th scope="col">Since</th>
                    <th scope="col" className="numeric">
                      Invoices
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {result.data.items.map((supplier) => (
                    <tr key={supplier.id}>
                      <th scope="row">
                        <Link to={`/suppliers/${supplier.id}`} className="table-link">
                          {supplier.legal_name}
                        </Link>
                        {supplier.trading_name ? <span className="cell-sub">Trading as {supplier.trading_name}</span> : null}
                      </th>
                      <td className="mono">{supplier.domains.join(', ') || '–'}</td>
                      <td className="mono">{supplier.vat_number ?? '–'}</td>
                      <td>{SUPPLIER_STATUS_LABELS[supplier.status]}</td>
                      <td className="mono">{maskedMandateText(supplier.active_mandate)}</td>
                      <td>{supplier.active_mandate_since ? formatDate(supplier.active_mandate_since.slice(0, 10)) : '–'}</td>
                      <td className="numeric">{formatInteger(supplier.invoice_count)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
            <Pagination
              label="Supplier pages"
              page={result.data.page}
              pageSize={result.data.page_size}
              total={result.data.total}
              onPage={(next) => {
                const nextParams = new URLSearchParams(params);
                nextParams.set('page', String(next));
                setParams(nextParams);
              }}
            />
          </>
        )
      ) : null}
    </>
  );
}
