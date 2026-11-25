import { formatInteger } from '../lib/format';
import { Icon } from './Icon';

export function Pagination({
  page,
  pageSize,
  total,
  onPage,
  label,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (page: number) => void;
  label: string;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const first = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const last = Math.min(total, page * pageSize);
  return (
    <nav className="pagination" aria-label={label}>
      <p className="pagination__summary">
        Showing {formatInteger(first)}–{formatInteger(last)} of {formatInteger(total)}
      </p>
      <div className="pagination__controls">
        <button
          type="button"
          className="button button--secondary"
          disabled={page <= 1}
          onClick={() => {
            onPage(page - 1);
          }}
        >
          <Icon name="chevron-left" />
          <span>Previous{' '}<span className="visually-hidden">page</span></span>
        </button>
        <span className="pagination__page">
          Page {formatInteger(page)} of {formatInteger(pages)}
        </span>
        <button
          type="button"
          className="button button--secondary"
          disabled={page >= pages}
          onClick={() => {
            onPage(page + 1);
          }}
        >
          <span>Next{' '}<span className="visually-hidden">page</span></span>
          <Icon name="chevron-right" />
        </button>
      </div>
    </nav>
  );
}
