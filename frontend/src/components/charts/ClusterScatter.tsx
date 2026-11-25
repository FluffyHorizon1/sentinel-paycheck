/**
 * Cluster explorer scatter (PCA projection, k-means clusters, Isolation-Forest anomalies).
 *
 * Encoding (validated with the data-viz palette checker): cluster identity is carried by marker SHAPE
 * plus the legend - five hues cannot all be told apart in a scatter under colour-vision deficiency - and
 * colour carries a single binary status, normal (blue) vs anomaly (red, with a ring), which passes the
 * all-pairs CVD and contrast checks.
 *
 * Keyboard: the plot is one tab stop (roving tabindex). Arrow keys move between points in x order,
 * Home/End jump to the ends, Enter opens the invoice, Escape hides the tooltip. Each point is an SVG
 * link with a full accessible name, so the tooltip is supplementary; the same data is in a table below.
 */
import { useMemo, useState } from 'react';
import type { KeyboardEvent } from 'react';
import { useNavigate } from 'react-router';
import type { ClusterPoint } from '../../api/types';
import { formatPercent } from '../../lib/format';
import { BAND_LABELS } from '../../lib/labels';

const WIDTH = 640;
const HEIGHT = 400;
const PAD = { left: 56, right: 20, top: 16, bottom: 52 };
const SHAPES = ['circle', 'square', 'triangle', 'diamond', 'cross', 'triangle-down', 'pentagon', 'star'] as const;
type Shape = (typeof SHAPES)[number];

export function shapeFor(cluster: number): Shape {
  return SHAPES[((cluster % SHAPES.length) + SHAPES.length) % SHAPES.length] ?? 'circle';
}

export function symbolPath(shape: Shape, cx: number, cy: number, size = 5): string {
  const s = size;
  switch (shape) {
    case 'circle':
      return `M ${cx - s} ${cy} a ${s} ${s} 0 1 0 ${2 * s} 0 a ${s} ${s} 0 1 0 ${-2 * s} 0`;
    case 'square':
      return `M ${cx - s * 0.9} ${cy - s * 0.9} h ${s * 1.8} v ${s * 1.8} h ${-s * 1.8} z`;
    case 'triangle':
      return `M ${cx} ${cy - s * 1.15} L ${cx + s * 1.1} ${cy + s * 0.85} L ${cx - s * 1.1} ${cy + s * 0.85} z`;
    case 'triangle-down':
      return `M ${cx} ${cy + s * 1.15} L ${cx + s * 1.1} ${cy - s * 0.85} L ${cx - s * 1.1} ${cy - s * 0.85} z`;
    case 'diamond':
      return `M ${cx} ${cy - s * 1.25} L ${cx + s * 1.1} ${cy} L ${cx} ${cy + s * 1.25} L ${cx - s * 1.1} ${cy} z`;
    case 'cross': {
      const t = s * 0.42;
      return `M ${cx - t} ${cy - s} h ${2 * t} v ${s - t} h ${s - t} v ${2 * t} h ${-(s - t)} v ${s - t} h ${-2 * t} v ${-(s - t)} h ${-(s - t)} v ${-2 * t} h ${s - t} z`;
    }
    case 'pentagon': {
      const pts = Array.from({ length: 5 }, (_, i) => {
        const a = -Math.PI / 2 + (i * 2 * Math.PI) / 5;
        return `${(cx + s * 1.1 * Math.cos(a)).toFixed(2)} ${(cy + s * 1.1 * Math.sin(a)).toFixed(2)}`;
      });
      return `M ${pts.join(' L ')} z`;
    }
    case 'star': {
      const pts = Array.from({ length: 10 }, (_, i) => {
        const a = -Math.PI / 2 + (i * Math.PI) / 5;
        const r = i % 2 === 0 ? s * 1.25 : s * 0.55;
        return `${(cx + r * Math.cos(a)).toFixed(2)} ${(cy + r * Math.sin(a)).toFixed(2)}`;
      });
      return `M ${pts.join(' L ')} z`;
    }
    default:
      return '';
  }
}

function niceTicks(min: number, max: number, count = 5): number[] {
  const span = max - min || 1;
  const step = 10 ** Math.floor(Math.log10(span / count));
  const err = (count * step) / span;
  const nice = step * (err <= 0.15 ? 10 : err <= 0.35 ? 5 : err <= 0.75 ? 2 : 1);
  const ticks: number[] = [];
  for (let v = Math.ceil(min / nice) * nice; v <= max + 1e-9; v += nice) ticks.push(Number(v.toFixed(6)));
  return ticks;
}

export function describePoint(point: ClusterPoint): string {
  const band = point.band ? `${BAND_LABELS[point.band]} risk` : 'not scored';
  return `Invoice ${point.invoice_id.slice(0, 8)}, cluster ${point.cluster}, ${point.anomaly ? 'anomaly' : 'not an anomaly'}, ${band}, component 1 ${point.x.toFixed(2)}, component 2 ${point.y.toFixed(2)}`;
}

export interface ClusterScatterProps {
  points: readonly ClusterPoint[];
  explainedVariance: readonly number[];
  highlight: number | null;
}

export function ClusterScatter({ points, explainedVariance, highlight }: ClusterScatterProps) {
  const navigate = useNavigate();
  const ordered = useMemo(() => [...points].sort((a, b) => a.x - b.x || a.y - b.y), [points]);
  const [active, setActive] = useState(0);
  const [tooltip, setTooltip] = useState<number | null>(null);

  const scales = useMemo(() => {
    const xs = ordered.map((p) => p.x);
    const ys = ordered.map((p) => p.y);
    const pad = (lo: number, hi: number): [number, number] => {
      const span = hi - lo || 1;
      return [lo - span * 0.06, hi + span * 0.06];
    };
    const [x0, x1] = pad(Math.min(...xs, 0), Math.max(...xs, 0));
    const [y0, y1] = pad(Math.min(...ys, 0), Math.max(...ys, 0));
    const sx = (v: number) => PAD.left + ((v - x0) / (x1 - x0)) * (WIDTH - PAD.left - PAD.right);
    const sy = (v: number) => HEIGHT - PAD.bottom - ((v - y0) / (y1 - y0)) * (HEIGHT - PAD.top - PAD.bottom);
    return { sx, sy, xTicks: niceTicks(x0, x1), yTicks: niceTicks(y0, y1) };
  }, [ordered]);

  if (ordered.length === 0) return <p className="text-muted">No points to plot yet.</p>;

  const focusPoint = (index: number) => {
    const next = Math.max(0, Math.min(ordered.length - 1, index));
    setActive(next);
    setTooltip(next);
    document.getElementById(`cluster-point-${next}`)?.focus();
  };

  // JSX types `a` as an HTML anchor even inside <svg> (React creates it in the SVG namespace).
  const onKeyDown = (event: KeyboardEvent) => {
    switch (event.key) {
      case 'ArrowRight':
      case 'ArrowDown':
        event.preventDefault();
        focusPoint(active + 1);
        break;
      case 'ArrowLeft':
      case 'ArrowUp':
        event.preventDefault();
        focusPoint(active - 1);
        break;
      case 'Home':
        event.preventDefault();
        focusPoint(0);
        break;
      case 'End':
        event.preventDefault();
        focusPoint(ordered.length - 1);
        break;
      case 'Escape':
        setTooltip(null);
        break;
      default:
        break;
    }
  };

  const tipPoint = tooltip === null ? null : ordered[tooltip];
  const pc1 = explainedVariance[0];
  const pc2 = explainedVariance[1];

  return (
    <div className="scatter-region">
      <svg className="scatter" viewBox={`0 0 ${WIDTH} ${HEIGHT}`} role="group" aria-label="Invoices plotted by their first two principal components">
        <g className="scatter__grid" aria-hidden="true">
          {scales.xTicks.map((t) => (
            <line key={`gx${t}`} x1={scales.sx(t)} x2={scales.sx(t)} y1={PAD.top} y2={HEIGHT - PAD.bottom} />
          ))}
          {scales.yTicks.map((t) => (
            <line key={`gy${t}`} x1={PAD.left} x2={WIDTH - PAD.right} y1={scales.sy(t)} y2={scales.sy(t)} />
          ))}
        </g>
        <g className="scatter__axis" aria-hidden="true">
          <line x1={PAD.left} x2={WIDTH - PAD.right} y1={HEIGHT - PAD.bottom} y2={HEIGHT - PAD.bottom} />
          <line x1={PAD.left} x2={PAD.left} y1={PAD.top} y2={HEIGHT - PAD.bottom} />
          {scales.xTicks.map((t) => (
            <text key={`tx${t}`} x={scales.sx(t)} y={HEIGHT - PAD.bottom + 18} textAnchor="middle">
              {t}
            </text>
          ))}
          {scales.yTicks.map((t) => (
            <text key={`ty${t}`} x={PAD.left - 8} y={scales.sy(t) + 4} textAnchor="end">
              {t}
            </text>
          ))}
          <text className="scatter__axis-title" x={(PAD.left + WIDTH - PAD.right) / 2} y={HEIGHT - 10} textAnchor="middle">
            Component 1{pc1 !== undefined ? ` (${formatPercent(pc1)} of variance)` : ''}
          </text>
          <text
            className="scatter__axis-title"
            x={14}
            y={(PAD.top + HEIGHT - PAD.bottom) / 2}
            textAnchor="middle"
            transform={`rotate(-90 14 ${(PAD.top + HEIGHT - PAD.bottom) / 2})`}
          >
            Component 2{pc2 !== undefined ? ` (${formatPercent(pc2)})` : ''}
          </text>
        </g>
        {/* Roving tabindex: one tab stop for all points, arrow keys move between them. */}
        <g className="scatter__points" role="group" aria-label={`${ordered.length} invoices; use the arrow keys to move between them`}>
          {ordered.map((point, index) => {
            const cx = scales.sx(point.x);
            const cy = scales.sy(point.y);
            const dimmed = highlight !== null && point.cluster !== highlight;
            const classes = [
              'scatter__point',
              point.anomaly ? 'scatter__point--anomaly' : 'scatter__point--normal',
              dimmed ? 'scatter__point--dimmed' : '',
              tooltip === index ? 'scatter__point--active' : '',
            ].join(' ');
            return (
              <a
                key={point.invoice_id}
                id={`cluster-point-${index}`}
                href={`/invoices/${point.invoice_id}`}
                className={classes}
                tabIndex={index === active ? 0 : -1}
                aria-label={describePoint(point)}
                onKeyDown={onKeyDown}
                onFocus={() => {
                  setActive(index);
                  setTooltip(index);
                }}
                onMouseEnter={() => {
                  setTooltip(index);
                }}
                onClick={(event) => {
                  event.preventDefault();
                  void navigate(`/invoices/${point.invoice_id}`);
                }}
              >
                {/* Transparent 24 px hit area: the mark itself is only ~10 px (WCAG 2.5.8 spacing). */}
                <circle className="scatter__hit" cx={cx} cy={cy} r="12" />
                {point.anomaly ? <circle className="scatter__ring" cx={cx} cy={cy} r="9" /> : null}
                <path className="scatter__mark" d={symbolPath(shapeFor(point.cluster), cx, cy)} />
              </a>
            );
          })}
        </g>
        {tipPoint ? (
          <g
            className="scatter__tooltip"
            aria-hidden="true"
            transform={`translate(${Math.min(scales.sx(tipPoint.x) + 14, WIDTH - 212)} ${Math.max(scales.sy(tipPoint.y) - 64, 4)})`}
          >
            <rect width="200" height="58" rx="6" />
            <text x="10" y="20" className="scatter__tooltip-strong">
              {tipPoint.anomaly ? 'Anomaly · ' : ''}Cluster {tipPoint.cluster}
            </text>
            <text x="10" y="36">
              {tipPoint.band ? `${BAND_LABELS[tipPoint.band]} risk` : 'Not scored'} · {tipPoint.x.toFixed(2)}, {tipPoint.y.toFixed(2)}
            </text>
            <text x="10" y="51">
              Invoice {tipPoint.invoice_id.slice(0, 8)} · Enter to open
            </text>
          </g>
        ) : null}
      </svg>
    </div>
  );
}

/** Legend swatch drawn with the same symbol as the plot. */
export function ShapeSwatch({ cluster, anomaly = false }: { cluster: number; anomaly?: boolean }) {
  return (
    <svg className="swatch" width="22" height="22" viewBox="0 0 22 22" aria-hidden="true" focusable="false">
      {anomaly ? <circle className="scatter__ring" cx="11" cy="11" r="9" /> : null}
      <path className={anomaly ? 'scatter__mark scatter__mark--anomaly' : 'scatter__mark'} d={symbolPath(shapeFor(cluster), 11, 11)} />
    </svg>
  );
}
