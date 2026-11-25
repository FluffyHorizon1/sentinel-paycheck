/**
 * Character-level diff (LCS) producing the same segment shape as the API's `DiffSegment`.
 * Used to highlight how a lookalike domain differs from the genuine one, and by the dev mock to build
 * mandate diffs. Inputs are bounded so a hostile string cannot make the O(n*m) table explode.
 */
import type { DiffSegment } from '../api/types';

const MAX_DIFF_LENGTH = 256;

type Op = 'equal' | 'delete' | 'insert';

export function diffChars(ledger: string, incoming: string): DiffSegment[] {
  const a = Array.from(ledger.slice(0, MAX_DIFF_LENGTH));
  const b = Array.from(incoming.slice(0, MAX_DIFF_LENGTH));
  const n = a.length;
  const m = b.length;
  // lcs[i][j] = LCS length of a[i..] and b[j..]
  const lcs: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i -= 1) {
    const row = lcs[i] ?? [];
    const below = lcs[i + 1] ?? [];
    for (let j = m - 1; j >= 0; j -= 1) {
      row[j] = a[i] === b[j] ? (below[j + 1] ?? 0) + 1 : Math.max(below[j] ?? 0, row[j + 1] ?? 0);
    }
  }
  const steps: { op: Op; ch: string }[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      steps.push({ op: 'equal', ch: a[i] ?? '' });
      i += 1;
      j += 1;
    } else if ((lcs[i + 1]?.[j] ?? 0) >= (lcs[i]?.[j + 1] ?? 0)) {
      steps.push({ op: 'delete', ch: a[i] ?? '' });
      i += 1;
    } else {
      steps.push({ op: 'insert', ch: b[j] ?? '' });
      j += 1;
    }
  }
  while (i < n) steps.push({ op: 'delete', ch: a[i++] ?? '' });
  while (j < m) steps.push({ op: 'insert', ch: b[j++] ?? '' });

  // Coalesce runs; an adjacent delete+insert run becomes a single "replace" segment.
  const segments: DiffSegment[] = [];
  let k = 0;
  while (k < steps.length) {
    const step = steps[k];
    if (!step) break;
    if (step.op === 'equal') {
      let text = '';
      while (steps[k]?.op === 'equal') text += steps[k++]?.ch ?? '';
      segments.push({ op: 'equal', ledger: text, incoming: text });
      continue;
    }
    let removed = '';
    let added = '';
    while (steps[k] && steps[k]?.op !== 'equal') {
      const current = steps[k++];
      if (current?.op === 'delete') removed += current.ch;
      else if (current?.op === 'insert') added += current.ch;
    }
    if (removed && added) segments.push({ op: 'replace', ledger: removed, incoming: added });
    else if (removed) segments.push({ op: 'delete', ledger: removed, incoming: '' });
    else segments.push({ op: 'insert', ledger: '', incoming: added });
  }
  return segments;
}

/**
 * Characters that differ, for plain-language summaries ("4 of 8 characters differ"). Bank identifiers
 * are fixed-length, so equal-length values are compared position by position (what a person checks);
 * otherwise the count is the length not covered by the diff's unchanged segments.
 */
export function changedCharacterCount(segments: readonly DiffSegment[]): number {
  const ledger = Array.from(segments.map((s) => s.ledger).join(''));
  const incoming = Array.from(segments.map((s) => s.incoming).join(''));
  if (ledger.length === incoming.length) {
    return ledger.reduce((count, ch, index) => count + (ch === incoming[index] ? 0 : 1), 0);
  }
  const unchanged = segments.filter((s) => s.op === 'equal').reduce((total, s) => total + Array.from(s.ledger).length, 0);
  return Math.max(ledger.length, incoming.length) - unchanged;
}

/** 1-based positions that differ between two equal-length values, e.g. "1, 3 and 5–8"; null otherwise. */
export function differingPositions(ledger: string, incoming: string): string | null {
  const a = Array.from(ledger);
  const b = Array.from(incoming);
  if (a.length !== b.length) return null;
  const positions = a.flatMap((ch, index) => (ch === b[index] ? [] : [index + 1]));
  if (positions.length === 0) return null;
  const ranges: string[] = [];
  let start = positions[0] ?? 0;
  let previous = start;
  for (const position of [...positions.slice(1), Number.NaN]) {
    if (position === previous + 1) {
      previous = position;
      continue;
    }
    ranges.push(start === previous ? String(start) : `${start}\u2013${previous}`);
    start = position;
    previous = position;
  }
  return ranges.length === 1 ? (ranges[0] ?? '') : `${ranges.slice(0, -1).join(', ')} and ${ranges[ranges.length - 1] ?? ''}`;
}

/**
 * Position-aligned segments for equal-length values (sort codes, account numbers, IBANs): runs of
 * matching and differing positions. Unlike an LCS diff it never pairs up digits that merely happen to
 * be equal somewhere else, which for fixed-length identifiers would suggest a shift that did not occur.
 */
export function alignedSegments(ledger: string, incoming: string): DiffSegment[] {
  const a = Array.from(ledger);
  const b = Array.from(incoming);
  if (a.length !== b.length) return diffChars(ledger, incoming);
  const segments: DiffSegment[] = [];
  for (let i = 0; i < a.length; i += 1) {
    const same = a[i] === b[i];
    const last = segments[segments.length - 1];
    if (last && (last.op === 'equal') === same) {
      last.ledger += a[i] ?? '';
      last.incoming += b[i] ?? '';
    } else {
      segments.push({ op: same ? 'equal' : 'replace', ledger: a[i] ?? '', incoming: b[i] ?? '' });
    }
  }
  return segments;
}
