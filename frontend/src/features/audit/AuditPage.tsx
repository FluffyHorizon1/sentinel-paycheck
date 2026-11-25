/**
 * Security audit: chain verification, signed checkpoints and the event browser.
 *
 * Verification has three outcomes (paycheck/audit/verify.py): `intact`; `known_anomalies` - forged or altered
 * events exist in the chain but every one was recorded (and alerted on) by an authentic version-2 checkpoint, so
 * nothing is new, which is shown in amber and never as an all-clear; `integrity_problem` - structural damage to
 * the hash chain or any anomaly no checkpoint recorded. Each problem is classed (structural / authenticity) and
 * says which checkpoint recorded it; each checkpoint shows its format, the segment it re-verified and the
 * anomaly runs it signed, which are trusted only when its own signature verifies.
 */
import { useCallback, useMemo, useState } from 'react';
import type { SubmitEvent } from 'react';
import { useSearchParams } from 'react-router';
import { api } from '../../api/endpoints';
import type { AuditQuery } from '../../api/endpoints';
import type { ChainProblemCategory, ChainVerificationStatus, ChainVerificationView, CheckpointView } from '../../api/types';
import { useAnnounce } from '../../components/Announcer';
import { FlagBadge, SignatureBadge } from '../../components/Badges';
import { Alert, EmptyState, ErrorAlert, Loading } from '../../components/Feedback';
import { SelectField, TextField } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { DefinitionList, Hash, PageHeader, Section, TableRegion } from '../../components/Misc';
import { Pagination } from '../../components/Pagination';
import { formatDateTime, formatInteger, pluralise } from '../../lib/format';
import { useApi, usePageTitle } from '../../lib/hooks';
import {
  AUDIT_ACTION_LABELS,
  CHAIN_PROBLEM_CATEGORY_DESCRIPTIONS,
  CHAIN_PROBLEM_CATEGORY_LABELS,
  CHAIN_PROBLEM_LABELS,
  CHECKPOINT_ANOMALY_LABELS,
  lookup,
} from '../../lib/labels';
import { AuditEventsTable } from './AuditEventsTable';

const PAGE_SIZE = 50;
const OBJECT_TYPES = ['invoice', 'supplier', 'mandate', 'export', 'user', 'session', 'audit'];
const FILTER_KEYS = ['action', 'object_type', 'object_id', 'actor', 'since', 'until'] as const;
type FilterKey = (typeof FILTER_KEYS)[number];

/** `datetime-local` values have no zone; interpret them in the browser's zone and send ISO 8601 UTC. */
export function localToIso(value: string): string | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

const STATUSES: ReadonlySet<string> = new Set<ChainVerificationStatus>(['intact', 'known_anomalies', 'integrity_problem']);

/** The server's verdict; a value this console does not know yet is read conservatively from `ok`. */
export function chainStatus(result: Pick<ChainVerificationView, 'status' | 'ok'>): ChainVerificationStatus {
  if (STATUSES.has(result.status)) return result.status;
  return result.ok ? 'intact' : 'integrity_problem';
}

/** Caption of the problems table; the server lists at most 100 per class, structural problems first. */
export function problemsCaption(listed: number, total: number): string {
  return listed < total
    ? `Problems found: the first ${formatInteger(listed)} of ${formatInteger(total)}, structural problems first`
    : 'Problems found';
}

function StatusBadge({ status }: { status: ChainVerificationStatus }) {
  switch (status) {
    case 'intact':
      return <FlagBadge icon="shield-check" label="Intact" tone="success" />;
    case 'known_anomalies':
      return <FlagBadge icon="warning" label="Known anomalies" tone="warning" />;
    case 'integrity_problem':
      return <FlagBadge icon="octagon" label="Integrity problem" tone="danger" />;
  }
}

function CategoryBadge({ category }: { category: ChainProblemCategory }) {
  const label = lookup(CHAIN_PROBLEM_CATEGORY_LABELS, category);
  if (label === undefined) return <>{category}</>;
  return category === 'structural' ? <FlagBadge icon="octagon" label={label} tone="danger" /> : <FlagBadge icon="warning" label={label} tone="warning" />;
}

function ChainStatusAlert({ result }: { result: ChainVerificationView }) {
  const authenticity = Math.max(0, result.problems_total - result.structural_total);
  // Structural problems are never recorded by a checkpoint, so the rest of the unrecorded ones are new anomalies.
  const newAnomalies = Math.max(0, result.unrecorded_total - result.structural_total);
  const status = chainStatus(result);
  switch (status) {
    case 'intact':
      return (
        <Alert tone="success" title="The audit chain is intact">
          <p>Every event&apos;s hash, link and authentication code, and every checkpoint signature, verified.</p>
        </Alert>
      );
    case 'known_anomalies':
      return (
        <Alert tone="warning" title="Known anomalies: the chain contains forged or altered events">
          <p>
            The chain&apos;s structure is intact, but it contains forged or altered events ({formatInteger(authenticity)} in total): a
            signed checkpoint recorded each of them, and raised a security alert, when it was found, so none is new - but none of them
            can be trusted.
          </p>
        </Alert>
      );
    case 'integrity_problem':
      return (
        <Alert tone="danger" title="Integrity problem: treat this as a security incident">
          {result.structural_total > 0 ? (
            <p>
              {pluralise(result.structural_total, 'structural problem')}: the hash chain itself was altered. PayCheck refuses to sign
              new checkpoints until the chain is restored from a backup.
            </p>
          ) : null}
          {newAnomalies > 0 ? (
            <p>
              {pluralise(newAnomalies, 'anomaly', 'anomalies')} not recorded by any signed checkpoint yet - new since the last
              checkpoint, so investigate {newAnomalies === 1 ? 'it' : 'them'} first.
            </p>
          ) : null}
          {result.problems.some((problem) => problem.kind === 'mac_invalid') ? (
            <p>
              At least one event was not written by PayCheck: someone with direct database access inserted or rewrote it, so the
              chain&apos;s hashes alone cannot be trusted for those events.
            </p>
          ) : null}
        </Alert>
      );
  }
}

function ChainPanel() {
  const announce = useAnnounce();
  const [result, setResult] = useState<ChainVerificationView | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const verify = async () => {
    setBusy(true);
    setFailure(null);
    try {
      const view = await api.verifyChain();
      setResult(view);
      const status = chainStatus(view);
      if (status === 'intact') announce(`Audit chain intact: ${view.events_checked} events checked.`);
      else if (status === 'known_anomalies') {
        announce(`Audit chain verified with known anomalies: ${pluralise(view.problems_total, 'forged or altered event')}, already recorded by signed checkpoints.`);
      } else {
        announce(`Audit chain integrity problem: ${pluralise(view.problems_total, 'problem')} found, ${formatInteger(view.unrecorded_total)} not recorded by any checkpoint.`, 'assertive');
      }
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  };

  const authenticity = result ? Math.max(0, result.problems_total - result.structural_total) : 0;

  return (
    <div className="panel">
      <p>
        Recomputes every event hash, checks each link to the previous event, checks each event&apos;s authentication code (proof
        that PayCheck itself wrote it) and verifies the signed checkpoints. The database also rejects any update or deletion of
        audit events.
      </p>
      <button type="button" className="button button--primary" disabled={busy} onClick={() => void verify()}>
        <Icon name="shield-check" />
        <span>{busy ? 'Verifying the whole chain…' : 'Verify the chain now'}</span>
      </button>
      {failure ? <ErrorAlert error={failure} title="Verification could not run" /> : null}
      {result ? (
        <div className="chain-result">
          <ChainStatusAlert result={result} />
          <DefinitionList
            items={[
              ['Result', <StatusBadge key="s" status={chainStatus(result)} />],
              ['Problems found', formatInteger(result.problems_total)],
              ['Structural (hash chain altered)', formatInteger(result.structural_total)],
              ['Authenticity (not written by PayCheck)', formatInteger(authenticity)],
              ['Not recorded by any checkpoint', formatInteger(result.unrecorded_total)],
              ['Events checked', formatInteger(result.events_checked)],
              ['Head', <span key="h">#{result.head_seq} <Hash value={result.head_hash} keep={12} /></span>],
              ['Checkpoints checked', formatInteger(result.checkpoints_checked)],
              ['Last checkpoint', result.last_checkpoint_seq === null ? 'None' : `#${result.last_checkpoint_seq}`],
              ['Verified at', formatDateTime(result.verified_at)],
            ]}
          />
          {result.problems.length > 0 ? (
            <>
              <p className="chain-classes__title">What the problem classes mean</p>
              <DefinitionList
                className="chain-classes"
                items={(['structural', 'authenticity'] as const).map((category) => [
                  CHAIN_PROBLEM_CATEGORY_LABELS[category],
                  CHAIN_PROBLEM_CATEGORY_DESCRIPTIONS[category],
                ])}
              />
              <TableRegion label="Chain problems">
                <table className="table table--compact">
                  <caption className="table__caption">{problemsCaption(result.problems.length, result.problems_total)}</caption>
                  <thead>
                    <tr>
                      <th scope="col">Event</th>
                      <th scope="col">Problem</th>
                      <th scope="col">Class</th>
                      <th scope="col">Recorded</th>
                      <th scope="col">Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.problems.map((problem, index) => (
                      <tr key={`${problem.kind}-${problem.seq ?? 'none'}-${index}`}>
                        <td>{problem.seq === null ? '–' : `#${problem.seq}`}</td>
                        <td>
                          <Icon name="octagon" /> {lookup(CHAIN_PROBLEM_LABELS, problem.kind) ?? problem.kind}
                        </td>
                        <td>
                          <CategoryBadge category={problem.category} />
                        </td>
                        <td>{problem.recorded_by === null ? 'Not recorded by any checkpoint' : `Recorded by checkpoint #${problem.recorded_by}`}</td>
                        <td>{problem.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableRegion>
            </>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function CheckpointSegment({ checkpoint }: { checkpoint: CheckpointView }) {
  if (!checkpoint.signature_valid) return <span className="text-muted">Not trusted: the signature does not verify</span>;
  if (checkpoint.version < 2 || checkpoint.since === null) return <span className="text-muted">Not recorded by version 1</span>;
  if (checkpoint.since >= checkpoint.seq) return <>No new events</>;
  return (
    <>
      #{checkpoint.since + 1}–#{checkpoint.seq}
    </>
  );
}

/** The anomaly runs a checkpoint signed: present only when its own signature verifies. */
function CheckpointAnomalies({ checkpoint }: { checkpoint: CheckpointView }) {
  if (!checkpoint.signature_valid) {
    return <span className="text-muted">Not shown: anomalies are listed only when the checkpoint&apos;s own signature verifies</span>;
  }
  if (checkpoint.version < 2) return <span className="text-muted">Not recorded by version 1</span>;
  if (checkpoint.anomalies.length === 0) return <>None found</>;
  return (
    <ul className="cell-list">
      {checkpoint.anomalies.map((anomaly) => (
        <li key={`${anomaly.first_seq}-${anomaly.last_seq}-${anomaly.kind}`}>
          <Icon name="warning" />{' '}
          <span>
            {anomaly.first_seq === anomaly.last_seq ? `Event #${anomaly.first_seq}` : `Events #${anomaly.first_seq}–#${anomaly.last_seq}`}:{' '}
            {lookup(CHECKPOINT_ANOMALY_LABELS, anomaly.kind) ?? anomaly.kind}
          </span>
        </li>
      ))}
    </ul>
  );
}

function Checkpoints() {
  const announce = useAnnounce();
  const load = useCallback((signal: AbortSignal) => api.checkpoints(signal), []);
  const list = useApi(load);
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const create = async () => {
    setBusy(true);
    setFailure(null);
    try {
      const checkpoint = await api.createCheckpoint();
      list.setData([checkpoint, ...(list.data ?? [])]);
      const recorded = checkpoint.anomalies.length;
      announce(`Checkpoint signed at event ${checkpoint.seq}.${recorded > 0 ? ` It recorded ${pluralise(recorded, 'run')} of forged or altered events.` : ''}`);
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="panel">
      <p>
        A checkpoint signs the current head of the chain, so later truncation or rewriting can be detected. A version 2 checkpoint
        also re-verifies the events since the previous one and signs a record of any forged or altered events it found; that record
        is shown only when the checkpoint&apos;s own signature verifies.
      </p>
      <button type="button" className="button button--secondary" disabled={busy} onClick={() => void create()}>
        <Icon name="signature" />
        <span>{busy ? 'Signing…' : 'Sign a checkpoint now'}</span>
      </button>
      {failure ? <ErrorAlert error={failure} title="The checkpoint was not created" /> : null}
      {list.error ? <ErrorAlert error={list.error} title="Checkpoints could not be loaded" onRetry={list.reload} /> : null}
      {!list.data && list.loading ? <Loading /> : null}
      {list.data?.length === 0 ? <p className="text-muted">No checkpoints yet.</p> : null}
      {list.data && list.data.length > 0 ? (
        <TableRegion label="Checkpoints">
          <table className="table table--compact">
            <caption className="table__caption">Signed checkpoints, newest first</caption>
            <thead>
              <tr>
                <th scope="col">Event</th>
                <th scope="col">Created</th>
                <th scope="col">Version</th>
                <th scope="col">Re-verified events</th>
                <th scope="col">Recorded anomalies</th>
                <th scope="col">Head hash</th>
                <th scope="col">Signing key</th>
                <th scope="col">Signature</th>
              </tr>
            </thead>
            <tbody>
              {[...list.data]
                .sort((a, b) => b.seq - a.seq)
                .map((checkpoint, index) => (
                  // A forged row may share an authentic checkpoint's seq, so the seq alone is not a key.
                  <tr key={`${checkpoint.seq}-${index}`} className={checkpoint.signature_valid ? undefined : 'row--invalid'}>
                    <th scope="row">#{checkpoint.seq}</th>
                    <td>{formatDateTime(checkpoint.created_at)}</td>
                    <td>{checkpoint.version < 2 ? `${checkpoint.version} (legacy)` : checkpoint.version}</td>
                    <td>
                      <CheckpointSegment checkpoint={checkpoint} />
                    </td>
                    <td>
                      <CheckpointAnomalies checkpoint={checkpoint} />
                    </td>
                    <td>
                      <Hash value={checkpoint.head_hash} keep={10} />
                    </td>
                    <td>
                      <Hash value={checkpoint.key_fingerprint} keep={10} />
                    </td>
                    <td>
                      <SignatureBadge valid={checkpoint.signature_valid} />
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </TableRegion>
      ) : null}
    </div>
  );
}

function EventBrowser() {
  const [params, setParams] = useSearchParams();
  const key = params.toString();
  const filters = useMemo(() => {
    const p = new URLSearchParams(key);
    const values = Object.fromEntries(FILTER_KEYS.map((k) => [k, (p.get(k) ?? '').slice(0, 200)])) as Record<FilterKey, string>;
    const page = Math.max(1, Number.parseInt(p.get('page') ?? '1', 10) || 1);
    return { values, page };
  }, [key]);
  const [draft, setDraft] = useState<Record<FilterKey, string>>(filters.values);

  const load = useCallback(
    (signal: AbortSignal) => {
      const query: AuditQuery = {
        action: filters.values.action || undefined,
        object_type: filters.values.object_type || undefined,
        object_id: filters.values.object_id || undefined,
        actor: filters.values.actor || undefined,
        since: localToIso(filters.values.since),
        until: localToIso(filters.values.until),
        page: filters.page,
        page_size: PAGE_SIZE,
      };
      return api.auditEvents(query, signal);
    },
    [filters],
  );
  const events = useApi(load);

  const apply = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const next = new URLSearchParams();
    for (const k of FILTER_KEYS) if (draft[k].trim()) next.set(k, draft[k].trim());
    setParams(next);
  };

  const field = (k: FilterKey) => ({
    value: draft[k],
    onChange: (e: { target: { value: string } }) => {
      setDraft({ ...draft, [k]: e.target.value });
    },
  });

  return (
    <>
      <form role="search" aria-label="Filter audit events" className="filters" onSubmit={apply}>
        <TextField id="audit-action" label="Action" optional list="audit-actions" spellCheck={false} {...field('action')} />
        <datalist id="audit-actions">
          {Object.keys(AUDIT_ACTION_LABELS).map((action) => (
            <option key={action} value={action}>
              {AUDIT_ACTION_LABELS[action]}
            </option>
          ))}
        </datalist>
        <SelectField id="audit-object-type" label="Object type" {...field('object_type')}>
          <option value="">Any</option>
          {OBJECT_TYPES.map((type) => (
            <option key={type} value={type}>
              {type}
            </option>
          ))}
        </SelectField>
        <TextField id="audit-object-id" label="Object ID" optional spellCheck={false} {...field('object_id')} />
        <TextField id="audit-actor" label="Actor (user ID)" optional spellCheck={false} {...field('actor')} />
        <TextField id="audit-since" type="datetime-local" label="From" optional {...field('since')} />
        <TextField id="audit-until" type="datetime-local" label="Until" optional {...field('until')} />
        <div className="filters__actions">
          <button type="submit" className="button button--primary">
            <Icon name="search" />
            <span>Apply filters</span>
          </button>
          <button
            type="button"
            className="button button--secondary"
            onClick={() => {
              setDraft({ action: '', object_type: '', object_id: '', actor: '', since: '', until: '' });
              setParams(new URLSearchParams());
            }}
          >
            Clear
          </button>
        </div>
      </form>
      {events.error ? <ErrorAlert error={events.error} title="Audit events could not be loaded" onRetry={events.reload} /> : null}
      {!events.data && events.loading ? <Loading label="Loading audit events…" /> : null}
      {events.data ? (
        events.data.items.length === 0 ? (
          <EmptyState title="No events match these filters" />
        ) : (
          <div className={events.loading ? 'is-refreshing' : undefined}>
            <AuditEventsTable events={events.data.items} caption="Audit events, newest first" />
            <Pagination
              label="Audit event pages"
              page={events.data.page}
              pageSize={events.data.page_size}
              total={events.data.total}
              onPage={(page) => {
                const next = new URLSearchParams(key);
                next.set('page', String(page));
                setParams(next);
              }}
            />
          </div>
        )
      ) : null}
    </>
  );
}

export function AuditPage() {
  usePageTitle('Security audit');
  return (
    <>
      <PageHeader
        title="Security audit"
        lede="The tamper-evident audit log: every sign-in, reveal, callback, signature and payment batch, hash-linked and checkpointed."
      />
      <Section title="Chain verification" id="audit-verify">
        <ChainPanel />
      </Section>
      <Section title="Checkpoints" id="audit-checkpoints">
        <Checkpoints />
      </Section>
      <Section title="Event browser" id="audit-events">
        <EventBrowser />
      </Section>
    </>
  );
}
