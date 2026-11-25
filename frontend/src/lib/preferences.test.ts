import { describe, expect, it } from 'vitest';
import { DEFAULT_PREFERENCES, loadPreferences, resolveTheme, restorePreferences, savePreferences } from './preferences';

const KEY = 'paycheck.ui-preferences.v1';

describe('UI preferences (the only data allowed in web storage)', () => {
  it('stores only the two enumerated fields, whatever it is given', () => {
    savePreferences({ theme: 'high-contrast', shortcuts: false, token: 'secret', iban: 'GB29NWBK60161331926819' } as never);
    expect(window.localStorage.getItem(KEY)).toBe('{"theme":"high-contrast","shortcuts":false}');
    expect(Object.keys(window.localStorage)).toEqual([KEY]);
  });

  it('falls back to defaults for tampered or oversized values', () => {
    window.localStorage.setItem(KEY, '{"theme":"<script>","shortcuts":"yes"}');
    expect(loadPreferences()).toEqual(DEFAULT_PREFERENCES);
    window.localStorage.setItem(KEY, 'x'.repeat(500));
    expect(loadPreferences()).toEqual(DEFAULT_PREFERENCES);
    window.localStorage.setItem(KEY, 'not json');
    expect(loadPreferences()).toEqual(DEFAULT_PREFERENCES);
  });

  it('follows prefers-contrast when set to match the device', () => {
    expect(resolveTheme('system', true)).toBe('high-contrast');
    expect(resolveTheme('system', false)).toBe('standard');
    expect(resolveTheme('standard', true)).toBe('standard');
  });

  it('puts a chosen theme back after sign-out wipes storage (Clear-Site-Data: "storage")', () => {
    savePreferences({ theme: 'high-contrast', shortcuts: true });
    window.localStorage.clear(); // what the logout response does to this origin's storage
    restorePreferences();
    expect(loadPreferences()).toEqual({ theme: 'high-contrast', shortcuts: true });
  });

  it('writes nothing back for a user who never changed the defaults', () => {
    savePreferences({ ...DEFAULT_PREFERENCES });
    window.localStorage.clear();
    restorePreferences();
    expect(window.localStorage.length).toBe(0);
  });
});

