/**
 * Display formatting. Times are shown in Europe/London - the zone the risk engine uses for its
 * business-hours rules - so "outside business hours" and the timestamps on screen agree.
 */
export const DISPLAY_TIME_ZONE = 'Europe/London';

const dateTimeFormat = new Intl.DateTimeFormat('en-GB', {
  dateStyle: 'medium',
  timeStyle: 'short',
  timeZone: DISPLAY_TIME_ZONE,
});
const dateFormat = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeZone: 'UTC' });
const timeFormat = new Intl.DateTimeFormat('en-GB', { timeStyle: 'short', timeZone: DISPLAY_TIME_ZONE });
const integerFormat = new Intl.NumberFormat('en-GB', { maximumFractionDigits: 0 });

const moneyFormats = new Map<string, Intl.NumberFormat>();

function moneyFormat(currency: string): Intl.NumberFormat | null {
  const code = currency.toUpperCase();
  if (!/^[A-Z]{3}$/.test(code)) return null;
  let format = moneyFormats.get(code);
  if (!format) {
    try {
      format = new Intl.NumberFormat('en-GB', { style: 'currency', currency: code });
    } catch {
      return null;
    }
    moneyFormats.set(code, format);
  }
  return format;
}

/** Integer minor units -> "£12,480.00". Unknown currencies fall back to "XYZ 12480.00". */
export function formatMoney(pence: number | null | undefined, currency = 'GBP'): string {
  if (pence === null || pence === undefined || !Number.isFinite(pence)) return 'Not extracted';
  const format = moneyFormat(currency);
  const major = pence / 100;
  return format ? format.format(major) : `${currency} ${major.toFixed(2)}`;
}

function parseInstant(iso: string): Date | null {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return 'Not recorded';
  const date = parseInstant(iso);
  return date ? dateTimeFormat.format(date) : 'Invalid date';
}

export function formatTime(iso: string | number | null | undefined): string {
  if (iso === null || iso === undefined) return '';
  const date = typeof iso === 'number' ? new Date(iso) : parseInstant(iso);
  return date ? timeFormat.format(date) : '';
}

/** ISO calendar date (no zone) -> "25 Nov 2026", without the off-by-one a local-midnight parse causes. */
export function formatDate(isoDate: string | null | undefined): string {
  if (!isoDate) return 'Not extracted';
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate);
  if (!match) return formatDateTime(isoDate);
  const [, y, m, d] = match;
  return dateFormat.format(new Date(Date.UTC(Number(y), Number(m) - 1, Number(d))));
}

export function formatInteger(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value) ? '–' : integerFormat.format(value);
}

export function formatPercent(fraction: number | null | undefined, digits = 0): string {
  if (fraction === null || fraction === undefined || !Number.isFinite(fraction)) return '–';
  return `${(fraction * 100).toFixed(digits)}%`;
}

export function formatSigned(value: number, digits = 2): string {
  const text = Math.abs(value).toFixed(digits);
  if (Number(text) === 0) return text;
  return value > 0 ? `+${text}` : `−${text}`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '–';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/** 125 -> "2:05". */
export function formatCountdown(totalSeconds: number): string {
  const seconds = Math.max(0, Math.ceil(totalSeconds));
  const minutes = Math.floor(seconds / 60);
  return `${minutes}:${String(seconds % 60).padStart(2, '0')}`;
}

/** Spoken form for live regions: "1 minute 5 seconds". */
export function describeDuration(totalSeconds: number): string {
  const seconds = Math.max(0, Math.ceil(totalSeconds));
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  const parts: string[] = [];
  if (minutes > 0) parts.push(`${minutes} ${minutes === 1 ? 'minute' : 'minutes'}`);
  if (rest > 0 || minutes === 0) parts.push(`${rest} ${rest === 1 ? 'second' : 'seconds'}`);
  return parts.join(' ');
}

/**
 * How long to wait, for messages built from Retry-After: "30 seconds", "about 15 minutes", "about 2 hours".
 * Seconds and minutes are rounded up, so a user who waits as long as it says is not refused again for the
 * same block; hours (from 90 minutes) are rounded to the nearest, as the wording says "about".
 */
export function describeWait(totalSeconds: number): string {
  const seconds = Math.max(1, Math.ceil(totalSeconds));
  if (seconds < 60) return `${seconds} ${seconds === 1 ? 'second' : 'seconds'}`;
  const minutes = Math.ceil(seconds / 60);
  if (minutes < 90) return `about ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}`;
  return `about ${Math.round(seconds / 3600)} hours`;
}

/** "3f2a9c1d…7b10" - long hashes are shortened for display; the full value stays available. */
export function shortHash(hash: string, keep = 10): string {
  return hash.length <= keep * 2 + 1 ? hash : `${hash.slice(0, keep)}…${hash.slice(-4)}`;
}

export function pluralise(count: number, singular: string, plural = `${singular}s`): string {
  return `${formatInteger(count)} ${count === 1 ? singular : plural}`;
}

/** Today's date as ISO `YYYY-MM-DD` in the display zone. */
export function todayIso(now = new Date()): string {
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: DISPLAY_TIME_ZONE, year: 'numeric', month: '2-digit', day: '2-digit' })
    .formatToParts(now);
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? '';
  return `${get('year')}-${get('month')}-${get('day')}`;
}

/** Next weekday (Mon-Fri) after `fromIso`, as ISO date. */
export function nextBusinessDay(fromIso: string): string {
  const [y, m, d] = fromIso.split('-').map(Number);
  const date = new Date(Date.UTC(y ?? 1970, (m ?? 1) - 1, d ?? 1));
  do {
    date.setUTCDate(date.getUTCDate() + 1);
  } while (date.getUTCDay() === 0 || date.getUTCDay() === 6);
  return date.toISOString().slice(0, 10);
}
