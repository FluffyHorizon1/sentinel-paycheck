/**
 * Contract drift: every request/response model in paycheck/api/schemas.py and paycheck/api/schemas_auth.py
 * (authentication round 2 keeps its wire models apart) must appear in src/api/schemaManifest.ts with exactly
 * the same fields (inherited ones included, also across the two modules), and the inline `Literal[...]`
 * unions the console depends on must match. Because the manifest is compiler-checked against the
 * TypeScript interfaces, this closes the loop Python ↔ manifest ↔ TypeScript types.
 */
import { describe, expect, it } from 'vitest';
import { ALLOWED_ACTIONS, CONTACT_SOURCES, CONTACT_STATUSES, REVEAL_PURPOSES } from '../../src/api/types';
import { SCHEMA_FIELDS, SCHEMA_LITERALS } from '../../src/api/schemaManifest';
import { allFields, literalValues, parseClasses, readPython, topLevelLiteral } from './python-source';

const source = readPython('paycheck/api/schemas.py');
const authSource = readPython('paycheck/api/schemas_auth.py');
const ROOTS = new Set(['Request', 'Response']);

describe.skipIf(source === null)('paycheck/api/schemas.py + schemas_auth.py ↔ src/api/types.ts', () => {
  const py = source ?? '';
  const core = parseClasses(py);
  const auth = parseClasses(authSource ?? '');
  // One namespace: schemas_auth.py imports its bases (AdminUserView, Response) from schemas.py.
  const classes = new Map([...core, ...auth]);
  const models = [...classes.keys()].filter((name) => !ROOTS.has(name));

  it('parses both schema modules', () => {
    expect(models.length).toBeGreaterThan(40);
    expect(authSource, 'paycheck/api/schemas_auth.py not found').not.toBeNull();
    expect([...auth.keys()].sort()).toEqual(['AdminRecoveryView', 'SecurityNoticeView', 'SecurityNoticesView']);
  });

  it('no model is defined in both modules', () => {
    expect([...auth.keys()].filter((name) => core.has(name))).toEqual([]);
  });

  it('mirrors every Python model, and nothing that is not one', () => {
    expect(Object.keys(SCHEMA_FIELDS).sort()).toEqual([...models].sort());
  });

  it.each(models)('%s has identical fields', (name) => {
    expect([...(SCHEMA_FIELDS[name] ?? [])].sort()).toEqual(allFields(classes, name).sort());
  });

  it('the recovery view extends the admin user view', () => {
    expect(auth.get('AdminRecoveryView')?.bases).toEqual(['AdminUserView']);
    expect(allFields(classes, 'AdminRecoveryView')).toEqual(expect.arrayContaining([...(SCHEMA_FIELDS.AdminUserView ?? [])]));
  });

  it.each(Object.entries(SCHEMA_LITERALS))('Literal %s matches', (key, mirror) => {
    const [cls, field] = key.split('.');
    const python = field ? literalValues(classes.get(cls ?? '')?.fields.get(field) ?? '') : topLevelLiteral(py, cls ?? '');
    expect(python, `${key} not found in schemas.py`).not.toBeNull();
    expect([...mirror]).toEqual(python);
  });

  it('runtime constants agree with the manifest', () => {
    expect([...ALLOWED_ACTIONS]).toEqual(SCHEMA_LITERALS.AllowedAction);
    expect([...REVEAL_PURPOSES]).toEqual(SCHEMA_LITERALS['RevealRequest.purpose']);
    expect([...CONTACT_SOURCES]).toEqual(SCHEMA_LITERALS.ContactSource);
    expect([...CONTACT_STATUSES]).toEqual(SCHEMA_LITERALS['CallbackContactView.status']);
  });

  it('the reveal window default is the one the UI expects', () => {
    expect(classes.get('RevealResponse')?.fields.get('expires_in_seconds')).toBe('int = 120  # UI re-masks after this');
  });

  it('optional notice fields are nullable on the wire, as the types say', () => {
    expect(classes.get('SecurityNoticeView')?.fields.get('client_net')).toMatch(/^str \| None = None\b/);
    expect(classes.get('SecurityNoticesView')?.fields.get('previous_sign_in_at')).toMatch(/^datetime \| None = None\b/);
  });
});
