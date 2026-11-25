/**
 * Per-invoice feature contributions (Saabas decomposition) as diverging bars around zero.
 *
 * Diverging encoding: red = pushes the score up (towards fraud), blue = pushes it down, grey midpoint
 * line at zero. Direction is also spelled out with a "+"/"−" signed value and the words "raises risk" /
 * "lowers risk", so the chart reads correctly without colour (WCAG 1.4.1) and in forced-colours mode.
 */
import { useId } from 'react';
import type { FeatureContributionView } from '../../api/types';
import { featureInfo, featureLabel } from '../../api/features';
import { formatSigned } from '../../lib/format';

function formatValue(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(3);
}

export function ContributionChart({ contributions, title }: { contributions: readonly FeatureContributionView[]; title: string }) {
  const rows = [...contributions].sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution)).slice(0, 12);
  const max = Math.max(1e-9, ...rows.map((row) => Math.abs(row.contribution)));
  const titleId = useId();
  if (rows.length === 0) {
    return <p className="text-muted">No model contributions are available (the invoice was scored by rules only).</p>;
  }
  return (
    <figure className="contrib" aria-labelledby={titleId}>
      <figcaption className="contrib__title" id={titleId}>
        {title}
      </figcaption>
      <p className="contrib__legend" aria-hidden="true">
        <span className="contrib__key contrib__key--down">Lowers risk</span>
        <span className="contrib__key contrib__key--up">Raises risk</span>
      </p>
      <ul className="contrib__rows">
        {rows.map((row) => {
          const width = (Math.abs(row.contribution) / max) * 50;
          const up = row.contribution > 0;
          const info = featureInfo(row.feature);
          return (
            <li key={row.feature} className="contrib__row">
              <span className="contrib__label">
                <span className="contrib__name">{featureLabel(row.feature)}</span>
                <span className="contrib__detail">
                  value {formatValue(row.value)}
                  {info ? ` · ${info.description}` : ''}
                </span>
              </span>
              <svg className="contrib__bar" height="14" width="100%" aria-hidden="true" focusable="false">
                <line className="contrib__axis" x1="50%" x2="50%" y1="0" y2="14" />
                {width > 0 ? (
                  <>
                    <rect
                      className={up ? 'bar-mark bar-mark--up' : 'bar-mark bar-mark--down'}
                      x={up ? '50%' : `${50 - width}%`}
                      y="1"
                      width={`${width}%`}
                      height="12"
                      rx="4"
                    />
                    <rect
                      className={up ? 'bar-mark bar-mark--up' : 'bar-mark bar-mark--down'}
                      x={up ? '50%' : `${50 - Math.min(width, 1.5)}%`}
                      y="1"
                      width={`${Math.min(width, 1.5)}%`}
                      height="12"
                    />
                  </>
                ) : null}
              </svg>
              <span className="contrib__value">
                {formatSigned(row.contribution, 3)}
                <span className="contrib__direction">{up ? ' raises risk' : row.contribution < 0 ? ' lowers risk' : ' no effect'}</span>
              </span>
            </li>
          );
        })}
      </ul>
    </figure>
  );
}
