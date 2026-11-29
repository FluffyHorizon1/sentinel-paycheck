/**
 * Label drift: values the server can emit as open strings (document risk flags, audit actions) must each
 * have a plain-English label, so reviewers never have to interpret internal identifiers. Unknown values
 * still render verbatim at run time; these tests make sure that is the exception, not the norm.
 */
import { describe, expect, it } from 'vitest';
import { AUDIT_ACTION_LABELS, DOCUMENT_FLAG_LABELS, SECURITY_NOTICE_TEXT, VISUAL_MISMATCH_FLAGS } from '../../src/lib/labels';
import { pythonFiles, readPython } from './python-source';

const contracts = readPython('paycheck/contracts.py');
const notifications = readPython('paycheck/auth/notifications.py');

function quoted(text: string): string[] {
  return [...text.matchAll(/"([^"]+)"/g)].map((m) => m[1] ?? '');
}

describe.skipIf(contracts === null)('server vocabularies ↔ src/lib/labels.ts', () => {
  const py = contracts ?? '';

  it('every DOCUMENT_RISK_FLAGS value has a label, and no label is stale', () => {
    const block = /^DOCUMENT_RISK_FLAGS[^=]*= frozenset\(\s*\[([^\]]*)\]/m.exec(py)?.[1];
    expect(block, 'DOCUMENT_RISK_FLAGS not found in contracts.py').toBeDefined();
    expect(Object.keys(DOCUMENT_FLAG_LABELS).sort()).toEqual(quoted(block ?? '').sort());
  });

  it('VISUAL_MISMATCH_FLAGS match', () => {
    const block = /^VISUAL_MISMATCH_FLAGS[^=]*= frozenset\(\{([^}]*)\}\)/m.exec(py)?.[1];
    expect(block, 'VISUAL_MISMATCH_FLAGS not found in contracts.py').toBeDefined();
    expect([...VISUAL_MISMATCH_FLAGS].sort()).toEqual(quoted(block ?? '').sort());
  });

  it('every audit action the server appends has a label', () => {
    // Both call styles: audit.append(conn, action="x.y", ...) and events.add("x.y", ...) (possibly wrapped).
    const pattern = /\baction="([a-z_]+(?:\.[a-z_]+)+)"|\b(?:events\.add|\.append)\(\s*"([a-z_]+(?:\.[a-z_]+)+)"/g;
    const actions = new Set(
      pythonFiles().flatMap((file) => [...(readPython(file) ?? '').matchAll(pattern)].map((m) => m[1] ?? m[2] ?? '')),
    );
    expect(actions.size, 'no audit actions found under paycheck/').toBeGreaterThan(10);
    expect([...actions].filter((action) => !(action in AUDIT_ACTION_LABELS)).sort()).toEqual([]);
  });
});

describe.skipIf(notifications === null)('security notices ↔ src/lib/labels.ts', () => {
  it('every NOTICE_ACTIONS entry has a sentence for the account holder, and no sentence is stale', () => {
    const block = /^NOTICE_ACTIONS[^=]*= \(([^)]*)\)/m.exec(notifications ?? '')?.[1];
    expect(block, 'NOTICE_ACTIONS not found in paycheck/auth/notifications.py').toBeDefined();
    const actions = quoted(block ?? '');
    expect(actions.length).toBeGreaterThan(5);
    expect(Object.keys(SECURITY_NOTICE_TEXT).sort()).toEqual([...actions].sort());
    // Each is also an audit action with a label (the Account page links notices to the audit vocabulary).
    expect(actions.filter((action) => !(action in AUDIT_ACTION_LABELS))).toEqual([]);
  });
});
