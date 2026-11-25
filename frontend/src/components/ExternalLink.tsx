/**
 * The only component allowed (by ESLint) to open a new browsing context. `noopener` stops the opened
 * page reaching `window.opener` (reverse tabnabbing); `noreferrer` keeps console URLs, which contain
 * invoice ids, out of third-party logs.
 */
import type { ReactNode } from 'react';
import { Icon } from './Icon';

export function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  const safe = /^https:\/\//i.test(href) ? href : undefined;
  if (!safe) return <span>{children}</span>;
  return (
    <a href={safe} target="_blank" rel="noopener noreferrer" className="link-external">
      {children}
      <Icon name="external" />
      {' '}<span className="visually-hidden">(opens in a new tab)</span>
    </a>
  );
}
