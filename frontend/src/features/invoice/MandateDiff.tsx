/**
 * Side-by-side ledger vs incoming bank details with a character-level diff.
 *
 * A change is never shown by colour alone (WCAG 1.4.1): removed characters are struck through inside
 * <del> with a "−" marker, added characters are underlined inside <ins> with a "+" marker, a legend
 * explains both, and each row states "Changed"/"Matches" in words.
 *
 * Screen readers get the plain value plus a positional summary ("characters 1, 3 and 5–8 differ")
 * instead of the fragmented visual diff, which would otherwise read a bank number as a stream of
 * "removed … added …" interruptions - useless when reading details back during a callback.
 */
import type { DiffSegment, MandateDiffView, MandateFieldDiff } from '../../api/types';
import { Alert } from '../../components/Feedback';
import { Icon } from '../../components/Icon';
import { TableRegion } from '../../components/Misc';
import { changedCharacterCount, differingPositions } from '../../lib/diff';
import { formatDateTime } from '../../lib/format';
import { MANDATE_FIELD_LABELS } from '../../lib/labels';

function fallbackSegments(field: MandateFieldDiff): DiffSegment[] {
  if (field.segments.length > 0) return field.segments;
  const ledger = field.ledger ?? '';
  const incoming = field.incoming ?? '';
  if (field.equal) return [{ op: 'equal', ledger, incoming }];
  return [{ op: 'replace', ledger, incoming }];
}

function LedgerSide({ field }: { field: MandateFieldDiff }) {
  if (field.ledger === null) return <span className="text-muted">Not on file</span>;
  return (
    <span className="diff-value mono">
      <span className="visually-hidden">{field.ledger}</span>
      <span aria-hidden="true">
      {fallbackSegments(field).map((segment, index) => {
        const key = `${index}-${segment.op}`;
        if (segment.op === 'equal') return <span key={key}>{segment.ledger}</span>;
        if (segment.op === 'insert') {
          return (
            <span key={key} className="diff-gap">
              ‸
            </span>
          );
        }
        return (
          <del key={key} className="diff-del">
            <span className="diff-marker">−</span>
            {segment.ledger}
          </del>
        );
      })}
      </span>
    </span>
  );
}

function IncomingSide({ field }: { field: MandateFieldDiff }) {
  if (field.incoming === null) return <span className="text-muted">Not on the invoice</span>;
  return (
    <span className="diff-value mono">
      <span className="visually-hidden">{field.incoming}</span>
      <span aria-hidden="true">
      {fallbackSegments(field).map((segment, index) => {
        const key = `${index}-${segment.op}`;
        if (segment.op === 'equal') return <span key={key}>{segment.incoming}</span>;
        if (segment.op === 'delete') {
          return (
            <span key={key} className="diff-gap">
              ‸
            </span>
          );
        }
        return (
          <ins key={key} className="diff-ins">
            <span className="diff-marker">+</span>
            {segment.incoming}
          </ins>
        );
      })}
      </span>
    </span>
  );
}

function Outcome({ field }: { field: MandateFieldDiff }) {
  if (field.equal) {
    return (
      <span className="badge badge--success">
        <Icon name="check" />
        <span>Matches</span>
      </span>
    );
  }
  if (field.ledger === null || field.incoming === null) {
    return (
      <span className="badge badge--warning">
        <Icon name="warning" />
        <span>{field.ledger === null ? 'Not on file' : 'Missing on invoice'}</span>
      </span>
    );
  }
  const segments = fallbackSegments(field);
  const changed = changedCharacterCount(segments);
  const length = Math.max(Array.from(field.ledger).length, Array.from(field.incoming).length);
  let detail = '';
  if (changed === 0) detail = ' – the difference is in the masked characters; reveal to compare';
  else if (field.field !== 'account_name') detail = ` – ${changed} of ${length} characters differ`;
  const positions = field.field === 'account_name' ? null : differingPositions(field.ledger, field.incoming);
  return (
    <span className="badge badge--danger">
      <Icon name="flag" />
      <span>
        Changed{detail}
        {positions ? (
          <>
            {' '}
            <span className="visually-hidden">(characters {positions})</span>
          </>
        ) : null}
      </span>
    </span>
  );
}

export function MandateDiff({ diff, revealed }: { diff: MandateDiffView; revealed: boolean }) {
  const hasLedger = diff.ledger !== null;
  return (
    <div className="mandate-diff">
      {!hasLedger ? (
        <Alert tone="warning" title="No verified mandate on file">
          <p>
            This supplier has no verified bank mandate, so there is nothing to compare against. Treat the details on the invoice
            as unverified until the supplier has been phoned on a number on file.
          </p>
        </Alert>
      ) : diff.changed ? (
        <Alert tone="danger" title="The bank details on this invoice differ from the verified mandate">
          <p>
            Changed bank details are the hallmark of mandate fraud. Do not pay until the change has been confirmed by phone on a
            number already on file - never on a number from the invoice or email.
          </p>
        </Alert>
      ) : (
        <Alert tone="success" title="The bank details match the verified mandate on file" />
      )}

      <div className="diff-legend" aria-label="How to read the comparison" role="group">
        <span className="diff-legend__item">
          <del className="diff-del">
            <span className="diff-marker" aria-hidden="true">
              −
            </span>
            12
          </del>
          <span>Struck through: on the ledger only</span>
        </span>
        <span className="diff-legend__item">
          <ins className="diff-ins">
            <span className="diff-marker" aria-hidden="true">
              +
            </span>
            34
          </ins>
          <span>Underlined: on the invoice only</span>
        </span>
        <span className="diff-legend__item">
          <Icon name={revealed ? 'eye' : 'lock'} />
          <span>{revealed ? 'Showing full details (time-limited)' : 'Masked: only the last digits are shown'}</span>
        </span>
      </div>

      <TableRegion label="Bank details comparison">
        <table className="table table--diff">
          <caption className="table__caption">
            Ledger mandate {diff.ledger_mandate_since ? `(active since ${formatDateTime(diff.ledger_mandate_since)})` : ''} compared with
            the details extracted from this invoice
          </caption>
          <thead>
            <tr>
              <th scope="col">Field</th>
              <th scope="col">On the ledger (verified)</th>
              <th scope="col">On this invoice</th>
              <th scope="col">Result</th>
            </tr>
          </thead>
          <tbody>
            {diff.fields.map((field) => (
              <tr key={field.field} className={field.equal ? undefined : 'row--changed'}>
                <th scope="row">{MANDATE_FIELD_LABELS[field.field]}</th>
                <td>
                  <LedgerSide field={field} />
                </td>
                <td>
                  <IncomingSide field={field} />
                </td>
                <td>
                  <Outcome field={field} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableRegion>
    </div>
  );
}
