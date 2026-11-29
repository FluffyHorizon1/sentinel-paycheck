/** Alerts, loading and empty states. Async status uses live regions so it is announced (WCAG 4.1.3). */
import type { ReactNode } from 'react';
import { errorMessage, errorReference } from '../lib/errors';
import { Icon } from './Icon';
import type { IconName } from './Icon';

export type Tone = 'info' | 'success' | 'warning' | 'danger';

const TONE_ICONS: Readonly<Record<Tone, IconName>> = {
  info: 'info',
  success: 'check',
  warning: 'warning',
  danger: 'octagon',
};

export interface AlertProps {
  tone: Tone;
  title?: ReactNode;
  children?: ReactNode;
  /** `alert` interrupts (errors, security warnings); `status` waits politely; `none` is static content. */
  live?: 'alert' | 'status' | 'none';
  className?: string;
  actions?: ReactNode;
}

export function Alert({ tone, title, children, live = 'none', className, actions }: AlertProps) {
  const role = live === 'none' ? undefined : live;
  return (
    <div className={`alert alert--${tone}${className ? ` ${className}` : ''}`} role={role}>
      <Icon name={TONE_ICONS[tone]} className="alert__icon" />
      <div className="alert__content">
        {title ? <p className="alert__title">{title}</p> : null}
        {children ? <div className="alert__body">{children}</div> : null}
        {actions ? <div className="alert__actions">{actions}</div> : null}
      </div>
    </div>
  );
}

export function ErrorAlert({ error, title = 'Something went wrong', onRetry, overrides, serverMessageFor, children }: {
  error: unknown;
  title?: string;
  onRetry?: () => void;
  overrides?: Readonly<Record<string, string>>;
  /** Error codes whose (specific, PII-free) server message is shown instead of the generic one. */
  serverMessageFor?: readonly string[];
  /** Extra guidance shown under the message. */
  children?: ReactNode;
}) {
  const reference = errorReference(error);
  return (
    <Alert
      tone="danger"
      live="alert"
      title={title}
      actions={
        onRetry ? (
          <button type="button" className="button button--secondary" onClick={onRetry}>
            <Icon name="refresh" />
            <span>Try again</span>
          </button>
        ) : undefined
      }
    >
      <p>{errorMessage(error, overrides, serverMessageFor)}</p>
      {children}
      {reference ? <p className="text-muted">Reference: <code>{reference}</code></p> : null}
    </Alert>
  );
}

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="loading" role="status">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty-state">
      <p className="empty-state__title">{title}</p>
      {children ? <div className="empty-state__body">{children}</div> : null}
    </div>
  );
}
