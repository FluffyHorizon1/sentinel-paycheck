/**
 * Status badges. Every badge combines a distinct icon shape, visible text and colour, so meaning never
 * depends on colour alone (WCAG 1.4.1) and survives forced-colours mode and greyscale printing.
 */
import type { AuthResult, InvoiceState, RiskBand, Severity } from '../api/contracts';
import type { ContactStatus } from '../api/types';
import { AUTH_RESULT_LABELS, BAND_LABELS, CONTACT_STATUS_LABELS, lookup, SEVERITY_LABELS, STATE_LABELS } from '../lib/labels';
import { Icon } from './Icon';
import type { IconName } from './Icon';

const BAND_ICONS: Readonly<Record<RiskBand, IconName>> = {
  LOW: 'shield-check',
  MEDIUM: 'triangle',
  HIGH: 'warning',
  CRITICAL: 'octagon',
};

export function BandBadge({ band, score, size = 'normal' }: { band: RiskBand | null; score?: number | null; size?: 'normal' | 'large' }) {
  if (band === null || lookup(BAND_LABELS, band) === undefined) {
    return (
      <span className="badge badge--neutral">
        <Icon name="circle" />
        <span>{band ?? 'Not scored'}</span>
      </span>
    );
  }
  return (
    <span className={`badge badge--band-${band.toLowerCase()}${size === 'large' ? ' badge--large' : ''}`}>
      <Icon name={BAND_ICONS[band]} />
      <span>
        {BAND_LABELS[band]}
        {score !== undefined && score !== null ? (
          <>
            {' '}
            <span className="badge__score">{score}</span>
            {' '}<span className="visually-hidden">out of 100</span>
          </>
        ) : null}
      </span>
    </span>
  );
}

const STATE_ICONS: Readonly<Record<InvoiceState, IconName>> = {
  RECEIVED: 'clock',
  ANALYSIS_FAILED: 'warning',
  READY: 'circle-dot',
  HELD: 'pause',
  VERIFIED: 'phone',
  STAGE1_APPROVED: 'signature',
  AUTHORISED: 'shield-check',
  BATCHED: 'batch',
  REJECTED: 'cross',
};

const STATE_TONE: Readonly<Record<InvoiceState, string>> = {
  RECEIVED: 'neutral',
  ANALYSIS_FAILED: 'warning',
  READY: 'info',
  HELD: 'danger',
  VERIFIED: 'info',
  STAGE1_APPROVED: 'info',
  AUTHORISED: 'success',
  BATCHED: 'neutral',
  REJECTED: 'neutral',
};

export function StateBadge({ state }: { state: InvoiceState }) {
  return (
    <span className={`badge badge--${lookup(STATE_TONE, state) ?? 'neutral'}`}>
      <Icon name={lookup(STATE_ICONS, state) ?? 'circle'} />
      <span>{lookup(STATE_LABELS, state) ?? state}</span>
    </span>
  );
}

export const SEVERITY_ICONS: Readonly<Record<Severity, IconName>> = {
  info: 'info',
  low: 'circle-dot',
  medium: 'triangle',
  high: 'warning',
  critical: 'octagon',
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const known = lookup(SEVERITY_LABELS, severity);
  return (
    <span className={known ? `badge badge--severity-${severity}` : 'badge badge--neutral'}>
      <Icon name={lookup(SEVERITY_ICONS, severity) ?? 'info'} />
      <span>{known ?? severity}</span>
    </span>
  );
}

/** SPF / DKIM / DMARC result: pass (tick), fail (cross), anything else (neutral circle). */
export function AuthResultBadge({ result }: { result: AuthResult | null }) {
  if (result === null) {
    return (
      <span className="badge badge--neutral">
        <Icon name="circle" />
        <span>Not evaluated</span>
      </span>
    );
  }
  const tone = result === 'pass' ? 'success' : result === 'fail' || result === 'permerror' ? 'danger' : result === 'softfail' ? 'warning' : 'neutral';
  const icon: IconName = result === 'pass' ? 'check' : tone === 'danger' ? 'cross' : tone === 'warning' ? 'warning' : 'circle';
  return (
    <span className={`badge badge--${tone}`}>
      <Icon name={icon} />
      <span>{lookup(AUTH_RESULT_LABELS, result) ?? result}</span>
    </span>
  );
}

export function SignatureBadge({ valid, invalidated = false }: { valid: boolean; invalidated?: boolean }) {
  if (invalidated) {
    return (
      <span className="badge badge--neutral">
        <Icon name="minus" />
        <span>Invalidated</span>
      </span>
    );
  }
  return valid ? (
    <span className="badge badge--success">
      <Icon name="shield-check" />
      <span>Signature valid</span>
    </span>
  ) : (
    <span className="badge badge--danger">
      <Icon name="octagon" />
      <span>Signature INVALID</span>
    </span>
  );
}

const CONTACT_STATUS_STYLE: Readonly<Record<ContactStatus, readonly [IconName, string]>> = {
  PENDING_VERIFICATION: ['clock', 'warning'],
  VERIFIED: ['shield-check', 'success'],
  RETIRED: ['minus', 'neutral'],
};

/** Status of a supplier call-back number; unknown values are shown verbatim. */
export function ContactStatusBadge({ status }: { status: ContactStatus }) {
  const [icon, tone] = lookup(CONTACT_STATUS_STYLE, status) ?? ['circle', 'neutral'];
  return (
    <span className={`badge badge--${tone}`}>
      <Icon name={icon} />
      <span>{lookup(CONTACT_STATUS_LABELS, status) ?? status}</span>
    </span>
  );
}

export function FlagBadge({ icon, label, tone }: { icon: IconName; label: string; tone: 'danger' | 'warning' | 'info' | 'neutral' | 'success' }) {
  return (
    <span className={`badge badge--${tone}`}>
      <Icon name={icon} />
      <span>{label}</span>
    </span>
  );
}
