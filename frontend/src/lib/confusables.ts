/**
 * Characters that OCR and human readers commonly confuse. Low-confidence fields mark these so the
 * reviewer checks them against the page image, and non-ASCII characters in domains are spelled out by
 * code point, because a Cyrillic "а" is visually identical to a Latin "a".
 */

const OCR_CONFUSABLE = new Set(['0', 'O', 'o', 'D', 'Q', '1', 'l', 'I', 'i', '|', '7', '5', 'S', 's', '8', 'B', '2', 'Z', 'z', '6', 'G', 'b', '9', 'g', 'q', 'u', 'v', 'n', 'm', 'r']);

/** Multi-character sequences that render like a single glyph (rn -> m, vv -> w, cl -> d). */
const SEQUENCES = ['rn', 'vv', 'cl', 'nn'];

export interface MarkedSegment {
  text: string;
  suspect: boolean;
}

/** Split a value into runs, marking characters/sequences worth a second look. */
export function markConfusables(value: string): MarkedSegment[] {
  const chars = Array.from(value);
  const result: MarkedSegment[] = [];
  const push = (text: string, suspect: boolean) => {
    const last = result[result.length - 1];
    if (last?.suspect === suspect) last.text += text;
    else result.push({ text, suspect });
  };
  for (let i = 0; i < chars.length; i += 1) {
    const pair = `${chars[i] ?? ''}${chars[i + 1] ?? ''}`;
    if (SEQUENCES.includes(pair)) {
      push(pair, true);
      i += 1;
      continue;
    }
    const ch = chars[i] ?? '';
    push(ch, ch !== '*' && (OCR_CONFUSABLE.has(ch) || (ch.codePointAt(0) ?? 0) > 0x7e));
  }
  return result;
}

export interface NonAsciiCharacter {
  char: string;
  codePoint: string;
}

/** Every non-ASCII character in a string with its U+XXXX code point (deduplicated, bounded). */
export function nonAsciiCharacters(value: string): NonAsciiCharacter[] {
  const seen = new Map<string, NonAsciiCharacter>();
  for (const char of Array.from(value.slice(0, 253))) {
    const cp = char.codePointAt(0) ?? 0;
    if (cp > 0x7e && !seen.has(char)) {
      seen.set(char, { char, codePoint: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}` });
    }
  }
  return [...seen.values()];
}
