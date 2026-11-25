import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { applyTheme, loadPreferences, resolveTheme, savePreferences } from '../lib/preferences';
import type { Preferences, ResolvedTheme, ThemeChoice } from '../lib/preferences';

interface PreferencesValue {
  preferences: Preferences;
  resolvedTheme: ResolvedTheme;
  setTheme: (theme: ThemeChoice) => void;
  setShortcuts: (enabled: boolean) => void;
}

const PreferencesContext = createContext<PreferencesValue | null>(null);

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [preferences, setPreferences] = useState<Preferences>(loadPreferences);
  const [systemMore, setSystemMore] = useState(() =>
    typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-contrast: more)').matches : false,
  );

  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return undefined;
    const query = window.matchMedia('(prefers-contrast: more)');
    const onChange = (event: MediaQueryListEvent) => {
      setSystemMore(event.matches);
    };
    query.addEventListener('change', onChange);
    return () => {
      query.removeEventListener('change', onChange);
    };
  }, []);

  const resolvedTheme = resolveTheme(preferences.theme, systemMore);

  useEffect(() => {
    applyTheme(resolvedTheme);
  }, [resolvedTheme]);

  const update = useCallback((patch: Partial<Preferences>) => {
    setPreferences((current) => {
      const next = { ...current, ...patch };
      savePreferences(next);
      return next;
    });
  }, []);

  const value = useMemo<PreferencesValue>(
    () => ({
      preferences,
      resolvedTheme,
      setTheme: (theme) => {
        update({ theme });
      },
      setShortcuts: (shortcuts) => {
        update({ shortcuts });
      },
    }),
    [preferences, resolvedTheme, update],
  );

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): PreferencesValue {
  const value = useContext(PreferencesContext);
  if (!value) throw new Error('usePreferences must be used inside <PreferencesProvider>');
  return value;
}
