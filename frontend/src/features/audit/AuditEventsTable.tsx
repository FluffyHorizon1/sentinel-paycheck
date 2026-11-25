import type { AuditEventView } from '../../api/types';
import { Hash, TableRegion } from '../../components/Misc';
import { formatDateTime } from '../../lib/format';
import { auditActionLabel } from '../../lib/labels';

/** Audit `details` are PII-free by contract, but they are still untrusted: rendered as bounded text. */
export function detailText(value: unknown): string {
  if (value === null || value === undefined) return '–';
  if (typeof value === 'string') return value.slice(0, 200);
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value).slice(0, 200);
  } catch {
    return '[unprintable]';
  }
}

function Details({ details }: { details: Record<string, unknown> }) {
  const entries = Object.entries(details).slice(0, 20);
  if (entries.length === 0) return <span className="text-muted">–</span>;
  return (
    <dl className="kv">
      {entries.map(([key, value]) => (
        <div key={key} className="kv__row">
          <dt>{key}</dt>
          <dd>{detailText(value)}</dd>
        </div>
      ))}
    </dl>
  );
}

export function AuditEventsTable({ events, caption, showObject = true }: { events: readonly AuditEventView[]; caption: string; showObject?: boolean }) {
  return (
    <TableRegion label="Audit events">
      <table className="table table--compact table--audit">
        <caption className="table__caption">{caption}</caption>
        <thead>
          <tr>
            <th scope="col" className="numeric">
              Seq
            </th>
            <th scope="col">When</th>
            <th scope="col">Who</th>
            <th scope="col">Action</th>
            {showObject ? <th scope="col">Object</th> : null}
            <th scope="col">Details</th>
            <th scope="col">Hash link</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.seq}>
              <td className="numeric">{event.seq}</td>
              <td>
                <time dateTime={event.occurred_at}>{formatDateTime(event.occurred_at)}</time>
              </td>
              <td>{event.actor?.display_name ?? <span className="text-muted">System</span>}</td>
              <td>
                <span className="audit-action">{auditActionLabel(event.action)}</span>
                <code className="cell-sub">{event.action}</code>
              </td>
              {showObject ? (
                <td>
                  {event.object_type ? <span>{event.object_type}</span> : <span className="text-muted">–</span>}
                  {event.object_id ? <code className="cell-sub">{event.object_id.slice(0, 13)}</code> : null}
                </td>
              ) : null}
              <td>
                <Details details={event.details} />
              </td>
              <td>
                <span className="cell-sub">this</span> <Hash value={event.hash} keep={8} />
                <br />
                <span className="cell-sub">prev</span> <Hash value={event.prev_hash} keep={8} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableRegion>
  );
}
