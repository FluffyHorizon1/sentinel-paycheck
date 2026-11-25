/**
 * Minimal, dependency-free readers for the two Python modules the console mirrors. They understand
 * exactly the conventions used in paycheck/contracts.py and paycheck/api/schemas.py (one field per
 * line, 4-space indentation, double-quoted string literals) and fail loudly on anything else.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

export function readPython(relative: string): string | null {
  const path = join(REPO_ROOT, relative);
  return existsSync(path) ? readFileSync(path, 'utf8') : null;
}

/** Repository-relative paths of every .py file under `directory` (relative to the repository root). */
export function pythonFiles(directory = 'paycheck'): string[] {
  const root = join(REPO_ROOT, directory);
  if (!existsSync(root)) return [];
  const walk = (path: string): string[] =>
    readdirSync(path, { withFileTypes: true }).flatMap((entry) => {
      const child = join(path, entry.name);
      if (entry.isDirectory()) return entry.name === '__pycache__' ? [] : walk(child);
      return entry.name.endsWith('.py') ? [relative(REPO_ROOT, child)] : [];
    });
  return walk(root);
}

export interface PyClass {
  name: string;
  bases: string[];
  /** Field name -> annotation text (rest of the line after the colon). */
  fields: Map<string, string>;
  /** Member name -> string value, for StrEnum classes. */
  members: Map<string, string>;
}

/** Bracket depth of an annotation (string literals in it never contain brackets in these modules). */
function openBrackets(text: string): number {
  let depth = 0;
  for (const ch of text) {
    if (ch === '[' || ch === '(') depth += 1;
    else if (ch === ']' || ch === ')') depth -= 1;
  }
  return depth;
}

export function parseClasses(source: string): Map<string, PyClass> {
  const classes = new Map<string, PyClass>();
  let current: PyClass | null = null;
  const lines = source.split('\n');
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? '';
    const header = /^class (\w+)\(([^)]*)\):/.exec(line);
    if (header) {
      current = { name: header[1] ?? '', bases: (header[2] ?? '').split(',').map((b) => b.trim()).filter(Boolean), fields: new Map(), members: new Map() };
      classes.set(current.name, current);
      continue;
    }
    if (!current) continue;
    if (/^\S/.test(line)) {
      current = null; // dedent: class body ended
      continue;
    }
    const member = /^ {4}([A-Z][A-Z0-9_]*) = "([^"]*)"/.exec(line);
    if (member) {
      current.members.set(member[1] ?? '', member[2] ?? '');
      continue;
    }
    const field = /^ {4}([a-z_][a-z0-9_]*): (.+)$/.exec(line);
    if (field && field[1] !== 'model_config') {
      // An annotation may wrap over several lines (e.g. a long Literal[...]): join until the brackets close.
      let annotation = field[2] ?? '';
      while (openBrackets(annotation) > 0 && index + 1 < lines.length) {
        index += 1;
        annotation += ` ${(lines[index] ?? '').trim()}`;
      }
      current.fields.set(field[1] ?? '', annotation);
    }
  }
  return classes;
}

/** All fields including inherited ones (bases that are themselves parsed classes). */
export function allFields(classes: Map<string, PyClass>, name: string): string[] {
  const cls = classes.get(name);
  if (!cls) return [];
  const inherited = cls.bases.flatMap((base) => allFields(classes, base.replace(/\[.*$/, '')));
  return [...new Set([...inherited, ...cls.fields.keys()])];
}

export function literalValues(text: string): string[] {
  const inner = /Literal\[([^\]]*)\]/.exec(text)?.[1] ?? '';
  return [...inner.matchAll(/"([^"]*)"/g)].map((m) => m[1] ?? '');
}

/** Top-level `Name = Literal[ ... ]` assignments (possibly spanning lines). */
export function topLevelLiteral(source: string, name: string): string[] | null {
  const match = new RegExp(`^${name} = (Literal\\[[\\s\\S]*?\\])`, 'm').exec(source);
  return match?.[1] ? literalValues(match[1].replace(/\s+/g, ' ')) : null;
}
