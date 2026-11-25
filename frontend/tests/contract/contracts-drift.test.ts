/**
 * Contract drift: the TypeScript enumerations, reason catalogue, separation-of-duties pairs and feature
 * catalogue must equal paycheck/contracts.py. Skipped (not failed) only when the console is checked
 * out without the Python package, e.g. in a front-end-only build context.
 */
import { describe, expect, it } from 'vitest';
import * as C from '../../src/api/contracts';
import { FEATURE_SPECS } from '../../src/api/features';
import { parseClasses, readPython } from './python-source';

const source = readPython('paycheck/contracts.py');

describe.skipIf(source === null)('paycheck/contracts.py ↔ src/api/contracts.ts', () => {
  const py = source ?? '';
  const classes = parseClasses(py);
  const values = (name: string) => [...(classes.get(name)?.members.values() ?? [])];

  it.each([
    ['AuthResult', C.AUTH_RESULTS],
    ['DmarcPolicy', C.DMARC_POLICIES],
    ['Role', C.ROLES],
    ['InvoiceState', C.INVOICE_STATES],
    ['RiskBand', C.RISK_BANDS],
    ['CallbackOutcome', C.CALLBACK_OUTCOMES],
    ['ApprovalDecision', C.APPROVAL_DECISIONS],
    ['FieldName', C.FIELD_NAMES],
    ['Severity', C.SEVERITIES],
    ['ReasonCode', C.REASON_CODES],
  ] as const)('%s has the same values in the same order', (name, mirror) => {
    const python = values(name);
    expect(python.length, `${name} not found in contracts.py`).toBeGreaterThan(0);
    expect([...mirror]).toEqual(python);
  });

  it('REASON_CATALOG titles, severities and descriptions match exactly', () => {
    const entries = [...py.matchAll(/_r\(RC\.(\w+), "((?:[^"\\]|\\.)*)", S\.(\w+), "((?:[^"\\]|\\.)*)"\)/g)];
    expect(entries.length).toBe(C.REASON_CODES.length);
    for (const [, code = '', title = '', severity = '', description = ''] of entries) {
      expect(C.isReasonCode(code), code).toBe(true);
      const info = C.REASON_CATALOG[code as C.ReasonCode];
      expect(info.title, code).toBe(title);
      expect(info.severity, code).toBe(severity.toLowerCase());
      expect(info.description, code).toBe(description.replace(/\\"/g, '"'));
    }
  });

  it('toxic role pairs match', () => {
    const pairs = [...py.matchAll(/frozenset\(\{Role\.(\w+), Role\.(\w+)\}\)/g)].map((m) => [m[1], m[2]].sort().join('+'));
    expect(pairs.sort()).toEqual(C.TOXIC_ROLE_PAIRS.map((pair) => [...pair].sort().join('+')).sort());
  });

  it('correctable and terminal states match', () => {
    const set = (name: string) =>
      [...(new RegExp(`${name}: frozenset\\[InvoiceState\\] = frozenset\\(\\s*\\{([^}]*)\\}`).exec(py)?.[1] ?? '').matchAll(/InvoiceState\.(\w+)/g)].map((m) => m[1]).sort();
    expect(set('CORRECTABLE_STATES')).toEqual([...C.CORRECTABLE_STATES].sort());
    expect(set('TERMINAL_STATES')).toEqual([...C.TERMINAL_STATES].sort());
  });

  it('band thresholds match band_for_score', () => {
    const thresholds = [...py.matchAll(/if score >= (\d+):\s*\n\s*return RiskBand\.(\w+)/g)].map((m) => [m[2], Number(m[1])]);
    expect(Object.fromEntries(thresholds)).toEqual({ CRITICAL: C.BAND_RANGES.CRITICAL[0], HIGH: C.BAND_RANGES.HIGH[0], MEDIUM: C.BAND_RANGES.MEDIUM[0] });
    expect(C.bandForScore(84)).toBe('HIGH');
    expect(C.bandForScore(85)).toBe('CRITICAL');
    expect(() => C.bandForScore(101)).toThrow(RangeError);
  });

  it('feature catalogue matches FEATURE_SPECS (names, order, groups, descriptions)', () => {
    const specs = [...py.matchAll(/_f\("([a-z0-9_]+)", "(\w+)", "((?:[^"\\]|\\.)*)", (?:True|False), /g)].map((m) => ({
      name: m[1],
      group: m[2],
      description: (m[3] ?? '').replace(/\\"/g, '"'),
    }));
    expect(specs.length).toBeGreaterThan(40);
    expect(FEATURE_SPECS.map((f) => ({ ...f }))).toEqual(specs);
  });
});
