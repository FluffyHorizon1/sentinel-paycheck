/** Small presentational helpers shared across views. */
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { shortHash } from '../lib/format';

/** Horizontal scroll container for wide tables: focusable and named so keyboard users can scroll it. */
export function TableRegion({ label, children }: { label: string; children: ReactNode }) {
  return (
    // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- scrollable regions must be keyboard reachable (axe scrollable-region-focusable)
    <div className="table-region" role="region" aria-label={`${label} table`} tabIndex={0}>
      {children}
    </div>
  );
}

/** A long hash or fingerprint: shortened on screen, complete for assistive tech and copy/paste. */
export function Hash({ value, keep = 10 }: { value: string; keep?: number }) {
  const short = shortHash(value, keep);
  if (short === value) return <code className="mono">{value}</code>;
  return (
    <code className="mono hash">
      <span aria-hidden="true">{short}</span>
      <span className="visually-hidden">{value}</span>
    </code>
  );
}

export function DefinitionList({ items, className }: { items: readonly (readonly [ReactNode, ReactNode])[]; className?: string }) {
  return (
    <dl className={`definition-list${className ? ` ${className}` : ''}`}>
      {items.map(([term, detail], index) => (
        // Index keys are stable here: the list is static per render and never reordered.
        <div className="definition-list__row" key={index}>
          <dt>{term}</dt>
          <dd>{detail}</dd>
        </div>
      ))}
    </dl>
  );
}

export function PageHeader({ title, lede, actions, eyebrow }: { title: string; lede?: ReactNode; actions?: ReactNode; eyebrow?: ReactNode }) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  // After client-side navigation focus moves to <main>; when a lazily loaded page arrives a moment
  // later, its heading takes over so the screen reader starts at the new page's title.
  useEffect(() => {
    if (document.activeElement?.id === 'main') headingRef.current?.focus();
  }, []);
  return (
    <div className="page-header">
      <div className="page-header__text">
        {eyebrow ? <p className="page-header__eyebrow">{eyebrow}</p> : null}
        <h1 id="page-heading" ref={headingRef} tabIndex={-1} className="page-header__title">
          {title}
        </h1>
        {lede ? <div className="page-header__lede">{lede}</div> : null}
      </div>
      {actions ? <div className="page-header__actions">{actions}</div> : null}
    </div>
  );
}

export function Section({ title, children, actions, id, level = 2 }: { title: string; children: ReactNode; actions?: ReactNode; id?: string; level?: 2 | 3 }) {
  const Heading = level === 2 ? 'h2' : 'h3';
  return (
    <section className="section" aria-labelledby={id ? `${id}-title` : undefined}>
      <div className="section__header">
        <Heading className="section__title" id={id ? `${id}-title` : undefined}>
          {title}
        </Heading>
        {actions ? <div className="section__actions">{actions}</div> : null}
      </div>
      {children}
    </section>
  );
}
