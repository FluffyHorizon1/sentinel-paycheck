/**
 * Progress of the independent call-backs an invoice needs before sign-off, e.g. "1 of 2 independent
 * call-backs confirmed – a different colleague must make the second call". Each step says who confirmed
 * it, because those people (and the uploader) cannot make the next call.
 */
import type { CallbackView, InvoiceDetail } from '../../api/types';
import { Icon } from '../../components/Icon';
import { formatDateTime } from '../../lib/format';
import { callbackProgress, confirmedCallbacks } from './callbackRules';

/** The confirmations that count: the first by each person, never the uploader's. */
function countedConfirmations(invoice: InvoiceDetail): CallbackView[] {
  const seen = new Set<string>();
  return confirmedCallbacks(invoice).filter((callback) => {
    const person = callback.performed_by.id;
    if (person === invoice.uploaded_by?.id || seen.has(person)) return false;
    seen.add(person);
    return true;
  });
}

export function CallbackProgress({ invoice }: { invoice: InvoiceDetail }) {
  const progress = callbackProgress(invoice);
  if (!progress) return null;
  const counted = countedConfirmations(invoice);
  return (
    <section className={`callback-progress${progress.complete ? ' callback-progress--complete' : ''}`} aria-labelledby="callback-progress-title">
      <h2 id="callback-progress-title" className="callback-progress__title">
        {progress.required > 1 ? 'Independent call-backs' : 'Call-back'}
      </h2>
      <p className="callback-progress__status">{progress.text}</p>
      <ol className="callback-progress__steps">
        {Array.from({ length: progress.required }, (_, index) => {
          // The server's count is authoritative; names are shown where the records line up with it.
          const done = index < progress.confirmed;
          const record = done ? counted[index] : undefined;
          return (
            <li key={index} className={`callback-progress__step${done ? ' callback-progress__step--done' : ''}`}>
              <Icon name={done ? 'check' : 'circle'} />
              <span>
                Call-back {index + 1}:{' '}
                {done
                  ? record
                    ? `confirmed by ${record.performed_by.display_name}, ${formatDateTime(record.performed_at)}`
                    : 'confirmed'
                  : 'not yet made'}
              </span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
