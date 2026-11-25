/**
 * UI preferences - the ONLY module permitted (by ESLint) to touch web storage.
 *
 * Why storage at all: a user who needs the high-contrast theme, or who has turned single-key shortcuts
 * off (WCAG 2.1.4), must not have to redo that on every page load. Why it is safe: the stored value is
 * rebuilt from two enumerated fields on both write and read, so no token, bank detail or other personal
 * data can ever be written here, and a tampered value just falls back to the defaults.
 */
export const THEME_CHOICES = ['system', 'standard', 'high-contrast'] as const;
export type ThemeChoice = (typeof THEME_CHOICES)[number];
export type ResolvedTheme = 'standard' | 'high-contrast';

export interface Preferences {
  /** `system` follows `prefers-contrast: more`. */
  theme: ThemeChoice;
  /** Single-character shortcuts in the approval queue (j/k). */
  shortcuts: boolean;
}

export const DEFAULT_PREFERENCES: Readonly<Preferences> = { theme: 'system', shortcuts: true };

const STORAGE_KEY = 'paycheck.ui-preferences.v1';

function sanitise(value: unknown): Preferences {
  if (typeof value !== 'object' || value === null) return { ...DEFAULT_PREFERENCES };
  const record = value as Record<string, unknown>;
  const theme = THEME_CHOICES.find((choice) => choice === record['theme']) ?? DEFAULT_PREFERENCES.theme;
  const shortcuts = typeof record['shortcuts'] === 'boolean' ? record['shortcuts'] : DEFAULT_PREFERENCES.shortcuts;
  return { theme, shortcuts };
}

function storage(): Storage | null {
  try {
    return typeof window === 'undefined' ? null : window.localStorage;
  } catch {
    return null; // Storage disabled by policy: preferences simply do not persist.
  }
}

/** The last preferences read or written, so they can be put back after a Clear-Site-Data wipe. */
let current: Preferences | null = null;

export function loadPreferences(): Preferences {
  const raw = storage()?.getItem(STORAGE_KEY);
  let loaded: Preferences = { ...DEFAULT_PREFERENCES };
  if (raw && raw.length <= 200) {
    try {
      loaded = sanitise(JSON.parse(raw));
    } catch {
      loaded = { ...DEFAULT_PREFERENCES };
    }
  }
  current = loaded;
  return loaded;
}

export function savePreferences(preferences: Preferences): void {
  const clean = sanitise(preferences);
  current = clean;
  try {
    storage()?.setItem(STORAGE_KEY, JSON.stringify({ theme: clean.theme, shortcuts: clean.shortcuts }));
  } catch {
    // Quota or policy errors are non-fatal: the in-memory preference still applies.
  }
}

/** Re-write the in-memory preferences (only if the user ever chose any) after storage was cleared. */
export function restorePreferences(): void {
  if (current && (current.theme !== DEFAULT_PREFERENCES.theme || current.shortcuts !== DEFAULT_PREFERENCES.shortcuts)) {
    savePreferences(current);
  }
}

export function prefersMoreContrast(): boolean {
  return typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia('(prefers-contrast: more)').matches
    : false;
}

export function resolveTheme(choice: ThemeChoice, systemPrefersMore = prefersMoreContrast()): ResolvedTheme {
  if (choice === 'system') return systemPrefersMore ? 'high-contrast' : 'standard';
  return choice;
}

export function applyTheme(theme: ResolvedTheme): void {
  document.documentElement.dataset['theme'] = theme;
}
