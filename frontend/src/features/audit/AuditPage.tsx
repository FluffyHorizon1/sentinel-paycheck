import { useCallback, useMemo, useState } from 'react';
import type { SubmitEvent } from 'react';
import { useSearchParams } from 'react-router';
import { api } from '../../api/endpoints';
import type { AuditQuery } from '../../api/endpoints';
import type { ChainVerificationView } from '../../api/types';
import { useAnnounce } from '../../components/Announcer';
import { SignatureBadge } from '../../components/Badges';
import { Alert, EmptyState, ErrorAlert, Loading } from '../../components/Feedback';
import { SelectField, TextField } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { DefinitionList, Hash, PageHeader, Section, TableRegion } from '../../components/Misc';
import { Pagination } from '../../components/Pagination';
import { formatDateTime, formatInteger, pluralise } from '../../lib/format';
import { useApi, usePageTitle } from '../../lib/hooks';
import { AUDIT_ACTION_LABELS, CHAIN_PROBLEM_LABELS, lookup } from '../../lib/labels';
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
      announce(view.ok ? `Audit chain intact: ${view.events_checked} events checked.` : `Audit chain verification found ${pluralise(view.problems.length, 'problem')}.`, view.ok ? 'polite' : 'assertive');
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  };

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
          {result.ok ? (
            <Alert tone="success" title="The audit chain is intact" />
          ) : (
            <Alert tone="danger" title={`Integrity problems found: ${result.problems.length}`}>
              <p>Treat this as a security incident. Do not create a new checkpoint until it has been investigated.</p>
              {result.problems.some((problem) => problem.kind === 'mac_invalid') ? (
                <p>
                  At least one event was not written by PayCheck: someone with direct database access inserted or rewrote it, so the
                  chain&apos;s hashes alone cannot be trusted for those events.
                </p>
              ) : null}
            </Alert>
          )}
          <DefinitionList
            items={[
              ['Events checked', formatInteger(result.events_checked)],
              ['Head', <span key="h">#{result.head_seq} <Hash value={result.head_hash} keep={12} /></span>],
              ['Checkpoints checked', formatInteger(result.checkpoints_checked)],
              ['Last checkpoint', result.last_checkpoint_seq === null ? 'None' : `#${result.last_checkpoint_seq}`],
              ['Verified at', formatDateTime(result.verified_at)],
            ]}
          />
          {result.problems.length > 0 ? (
            <TableRegion label="Chain problems">
              <table className="table table--compact">
                <caption className="table__caption">Problems found</caption>
                <thead>
                  <tr>
                    <th scope="col">Event</th>
                    <th scope="col">Problem</th>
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
                      <td>{problem.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
          ) : null}
        </div>
      ) : null}
    </div>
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
      announce(`Checkpoint signed at event ${checkpoint.seq}.`);
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="panel">
      <p>A checkpoint signs the current head of the chain, so later truncation or rewriting can be detected.</p>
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
                <th scope="col">Head hash</th>
                <th scope="col">Signing key</th>
                <th scope="col">Signature</th>
              </tr>
            </thead>
            <tbody>
              {[...list.data]
                .sort((a, b) => b.seq - a.seq)
                .map((checkpoint) => (
                  <tr key={checkpoint.seq}>
                    <th scope="row">#{checkpoint.seq}</th>
                    <td>{formatDateTime(checkpoint.created_at)}</td>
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
      <div className="grid-2">
        <Section title="Chain verification" id="audit-verify">
          <ChainPanel />
        </Section>
        <Section title="Checkpoints" id="audit-checkpoints">
          <Checkpoints />
        </Section>
      </div>
      <Section title="Event browser" id="audit-events">
        <EventBrowser />
      </Section>
    </>
  );
}
