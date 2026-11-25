/**
 * Risk score gauge (0-100) - a meter, per the data-viz method: the band segments form the track and
 * the filled arc carries severity; the number and band name are always printed as text, so the gauge
 * is never read from colour or angle alone. Exposed to assistive tech as a single labelled image.
 */
import { BAND_RANGES, RISK_BANDS } from '../../api/contracts';
import type { RiskBand } from '../../api/contracts';
import { BAND_LABELS } from '../../lib/labels';

const CX = 100;
const CY = 100;
const R = 78;

function point(score: number): [number, number] {
  const theta = Math.PI * (1 - score / 100);
  return [CX + R * Math.cos(theta), CY - R * Math.sin(theta)];
}

function arc(from: number, to: number): string {
  const [x0, y0] = point(from);
  const [x1, y1] = point(to);
  return `M ${x0.toFixed(2)} ${y0.toFixed(2)} A ${R} ${R} 0 0 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
}

export function ScoreGauge({ score, band, threshold }: { score: number; band: RiskBand; threshold?: number | null }) {
  const clamped = Math.min(100, Math.max(0, score));
  const [nx, ny] = point(clamped);
  const label = `Risk score ${clamped} out of 100, ${BAND_LABELS[band]} band${
    threshold !== undefined && threshold !== null ? `. Payments are held from ${threshold}` : ''
  }.`;
  return (
    <svg className="gauge" viewBox="0 0 200 118" role="img" aria-label={label} focusable="false">
      {RISK_BANDS.map((b) => {
        const [lo, hi] = BAND_RANGES[b];
        // Small angular gaps between segments: the surface does the separating, not a stroke.
        return <path key={b} d={arc(lo + (lo === 0 ? 0 : 0.8), Math.min(100, hi + 1) - (hi === 100 ? 0 : 0.8))} className={`gauge__track gauge__track--${b.toLowerCase()}`} />;
      })}
      {clamped > 0 ? <path d={arc(0, clamped)} className={`gauge__value gauge__value--${band.toLowerCase()}`} /> : null}
      {threshold !== undefined && threshold !== null ? (
        <line
          className="gauge__threshold"
          x1={point(threshold)[0]}
          y1={point(threshold)[1]}
          x2={CX + (R - 22) * Math.cos(Math.PI * (1 - threshold / 100))}
          y2={CY - (R - 22) * Math.sin(Math.PI * (1 - threshold / 100))}
        />
      ) : null}
      <circle className="gauge__marker" cx={nx} cy={ny} r="7" />
      <text className="gauge__score" x={CX} y={CY - 12} textAnchor="middle" aria-hidden="true">
        {clamped}
      </text>
      <text className="gauge__caption" x={CX} y={CY + 12} textAnchor="middle" aria-hidden="true">
        {BAND_LABELS[band]} · out of 100
      </text>
    </svg>
  );
}
