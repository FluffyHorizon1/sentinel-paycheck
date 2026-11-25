/**
 * Horizontal bar list: label | bar | value, built from HTML text plus a thin SVG bar per row so labels
 * wrap and reflow at 320 px (WCAG 1.4.10). Bars are <= 24 px thick with a 4 px rounded data end and a
 * square baseline; every value is printed, so the chart doubles as its own table.
 */
import { useId } from 'react';
import type { ReactNode } from 'react';

export interface BarDatum {
  key: string;
  label: ReactNode;
  value: number;
  /** CSS modifier for the mark colour; defaults to the single-series colour. */
  tone?: string;
  /** Visible value text (defaults to the number). */
  display?: string;
}

export function BarList({ data, title, max }: { data: readonly BarDatum[]; title: string; max?: number }) {
  const top = max ?? Math.max(0, ...data.map((d) => d.value));
  const titleId = useId();
  return (
    // Named explicitly: not every accessibility API derives a figure's name from its <figcaption>.
    <figure className="bar-list" aria-labelledby={titleId}>
      <figcaption className="bar-list__title" id={titleId}>
        {title}
      </figcaption>
      <ul className="bar-list__rows">
        {data.map((datum) => {
          const pct = top > 0 ? Math.max(0, Math.min(100, (datum.value / top) * 100)) : 0;
          return (
            <li key={datum.key} className="bar-list__row">
              <span className="bar-list__label">{datum.label}</span>
              <svg className="bar-list__bar" height="14" width="100%" aria-hidden="true" focusable="false">
                <rect className="bar-list__track" x="0" y="0" width="100%" height="14" rx="4" />
                {pct > 0 ? (
                  <>
                    <rect className={`bar-mark ${datum.tone ?? 'bar-mark--series'}`} x="0" y="0" width={`${pct}%`} height="14" rx="4" />
                    {/* Square off the baseline end: the rounding belongs to the data end only. */}
                    <rect className={`bar-mark ${datum.tone ?? 'bar-mark--series'}`} x="0" y="0" width={`${Math.min(pct, 2)}%`} height="14" />
                  </>
                ) : null}
              </svg>
              <span className="bar-list__value">{datum.display ?? String(datum.value)}</span>
            </li>
          );
        })}
      </ul>
    </figure>
  );
}
