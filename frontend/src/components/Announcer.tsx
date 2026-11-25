/**
 * Application-wide live regions (WCAG 4.1.3 Status Messages). Async results - "Upload 50% complete",
 * "Callback recorded", "Re-masked" - are announced without moving focus. The regions exist from first
 * render (screen readers ignore regions inserted at the same time as their text).
 */
import { createContext, useCallback, useContext, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';

type Politeness = 'polite' | 'assertive';

interface AnnouncerValue {
  announce: (message: string, politeness?: Politeness) => void;
}

const AnnouncerContext = createContext<AnnouncerValue>({ announce: () => undefined });

export function AnnouncerProvider({ children }: { children: ReactNode }) {
  const [polite, setPolite] = useState('');
  const [assertive, setAssertive] = useState('');
  const timers = useRef<number[]>([]);

  const announce = useCallback((message: string, politeness: Politeness = 'polite') => {
    const set = politeness === 'assertive' ? setAssertive : setPolite;
    // Clear first so that repeating an identical message is still announced.
    set('');
    const timer = setTimeout(() => {
      set(message);
    }, 50);
    timers.current.push(timer);
    if (timers.current.length > 20) timers.current.shift();
  }, []);

  const value = useMemo(() => ({ announce }), [announce]);

  return (
    <AnnouncerContext.Provider value={value}>
      {children}
      <div className="visually-hidden" aria-live="polite" aria-atomic="true" data-testid="announcer-polite">
        {polite}
      </div>
      <div className="visually-hidden" aria-live="assertive" aria-atomic="true" data-testid="announcer-assertive">
        {assertive}
      </div>
    </AnnouncerContext.Provider>
  );
}

export function useAnnounce(): AnnouncerValue['announce'] {
  return useContext(AnnouncerContext).announce;
}
