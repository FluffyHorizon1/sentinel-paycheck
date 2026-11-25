import { useCallback, useEffect, useRef, useState } from 'react';
import type { RefObject } from 'react';
import { isAbortError } from '../api/client';

export interface ApiState<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  /** Re-run the loader (keeps the previous data on screen while it reloads). */
  reload: () => void;
  /** Replace the data with a server response from a mutation (e.g. the InvoiceDetail a POST returns). */
  setData: (data: T) => void;
}

/**
 * Load data with cancellation. `loader` must be memoised with useCallback; a new loader identity means
 * new inputs, so the previous request is aborted and its late response can never overwrite newer data.
 */
export function useApi<T>(loader: (signal: AbortSignal) => Promise<T>): ApiState<T> {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    loader(controller.signal).then(
      (value) => {
        if (controller.signal.aborted) return;
        setData(value);
        setLoading(false);
      },
      (reason: unknown) => {
        if (controller.signal.aborted || isAbortError(reason)) return;
        setError(reason);
        setLoading(false);
      },
    );
    return () => {
      controller.abort();
    };
  }, [loader, nonce]);

  const reload = useCallback(() => {
    setNonce((value) => value + 1);
  }, []);
  const replace = useCallback((value: T) => {
    setData(value);
    setError(null);
  }, []);

  return { data, error, loading, reload, setData: replace };
}

/** Sets the document title ("Queue – PayCheck"), satisfying WCAG 2.4.2 on every route. */
export function usePageTitle(title: string): void {
  useEffect(() => {
    document.title = `${title} – PayCheck`;
  }, [title]);
}

const MAX_TIMEOUT_MS = 2_147_483_647;

/**
 * Seconds remaining until `deadline` (epoch ms); null when there is no deadline.
 *
 * Always derived from the wall clock, never from counting ticks, so throttled background timers or a
 * sleeping laptop can only make the next evaluation late - never extend a deadline. Ticks every 250 ms
 * once within `tickWithinSeconds` of the deadline and sleeps until then otherwise; it also re-evaluates
 * whenever the tab becomes visible again.
 */
export function useSecondsUntil(deadline: number | null, tickWithinSeconds = Number.POSITIVE_INFINITY): number | null {
  const [clock, setClock] = useState(() => ({ deadline, now: Date.now() }));
  let now = clock.now;
  // A new deadline must never be measured against a clock reading taken before it existed
  // (that would briefly show more time than was granted).
  if (clock.deadline !== deadline) {
    now = Date.now();
    setClock({ deadline, now });
  }
  useEffect(() => {
    if (deadline === null) return undefined;
    let timer: number | undefined;
    const evaluate = () => {
      clearTimeout(timer);
      const current = Date.now();
      setClock({ deadline, now: current });
      const remaining = deadline - current;
      if (remaining <= 0) return;
      const windowMs = tickWithinSeconds * 1000;
      const sleep = remaining > windowMs ? remaining - windowMs : Math.min(250, remaining);
      timer = setTimeout(evaluate, Math.min(Math.max(sleep, 1), MAX_TIMEOUT_MS));
    };
    evaluate();
    const onVisibility = () => {
      if (document.visibilityState === 'visible') evaluate();
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [deadline, tickWithinSeconds]);
  if (deadline === null) return null;
  return Math.max(0, (deadline - now) / 1000);
}

/** Keeps the latest value of a callback in a ref (for timers and event listeners). */
export function useLatest<T>(value: T): { readonly current: T } {
  const ref = useRef(value);
  useEffect(() => {
    ref.current = value;
  }, [value]);
  return ref;
}

/**
 * Request focus for an element after the next commit. Needed when the target is disabled while a
 * request is in flight: focusing it in the same tick as re-enabling it would silently fail and leave
 * keyboard users stranded on <body>.
 */
export function useFocusRequest<T extends HTMLElement>(ref: RefObject<T | null>): () => void {
  const [ticket, setTicket] = useState(0);
  useEffect(() => {
    if (ticket > 0) ref.current?.focus();
  }, [ticket, ref]);
  return useCallback(() => {
    setTicket((value) => value + 1);
  }, []);
}
