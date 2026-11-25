/**
 * WAI-ARIA tabs pattern: one tab stop for the tab list, arrow keys / Home / End move between tabs
 * (roving tabindex, automatic activation), and each panel is labelled by its tab.
 */
import { useId, useRef } from 'react';
import type { KeyboardEvent, ReactNode } from 'react';

export interface TabDefinition<K extends string> {
  key: K;
  label: string;
  /** Short visible annotation, e.g. a count or "Changed". */
  badge?: ReactNode;
}

export interface TabsProps<K extends string> {
  label: string;
  tabs: readonly TabDefinition<K>[];
  selected: K;
  onSelect: (key: K) => void;
  children: ReactNode;
}

export function Tabs<K extends string>({ label, tabs, selected, onSelect, children }: TabsProps<K>) {
  const baseId = useId();
  const refs = useRef(new Map<K, HTMLButtonElement>());

  const focusTab = (index: number) => {
    const tab = tabs[(index + tabs.length) % tabs.length];
    if (!tab) return;
    onSelect(tab.key);
    refs.current.get(tab.key)?.focus();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    const index = tabs.findIndex((tab) => tab.key === selected);
    switch (event.key) {
      case 'ArrowRight':
        event.preventDefault();
        focusTab(index + 1);
        break;
      case 'ArrowLeft':
        event.preventDefault();
        focusTab(index - 1);
        break;
      case 'Home':
        event.preventDefault();
        focusTab(0);
        break;
      case 'End':
        event.preventDefault();
        focusTab(tabs.length - 1);
        break;
      default:
        break;
    }
  };

  return (
    <div className="tabs">
      <div role="tablist" aria-label={label} className="tabs__list">
        {tabs.map((tab) => {
          const isSelected = tab.key === selected;
          return (
            <button
              key={tab.key}
              ref={(node) => {
                if (node) refs.current.set(tab.key, node);
                else refs.current.delete(tab.key);
              }}
              type="button"
              role="tab"
              id={`${baseId}-tab-${tab.key}`}
              aria-selected={isSelected}
              // Only the selected panel is in the DOM, so only its tab may reference it.
              aria-controls={isSelected ? `${baseId}-panel-${tab.key}` : undefined}
              tabIndex={isSelected ? 0 : -1}
              className={isSelected ? 'tabs__tab tabs__tab--selected' : 'tabs__tab'}
              onKeyDown={onKeyDown}
              onClick={() => {
                onSelect(tab.key);
              }}
            >
              <span>{tab.label}</span>
              {tab.badge !== undefined ? <span className="tabs__badge">{tab.badge}</span> : null}
            </button>
          );
        })}
      </div>
      {/* APG: a tab panel is focusable when its first content may not be (so Tab reaches the panel). */}
      <div
        role="tabpanel"
        id={`${baseId}-panel-${selected}`}
        aria-labelledby={`${baseId}-tab-${selected}`}
        // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
        tabIndex={0}
        className="tabs__panel"
      >
        {children}
      </div>
    </div>
  );
}
