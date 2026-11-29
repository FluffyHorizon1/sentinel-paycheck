/**
 * Client-side checks for call-back number forms (usability only; the server re-validates). Limits follow
 * API.md: label 1..200, phone 7..32, source note 1..500, retirement reason 3..500 characters.
 */
import type { ContactSource } from '../../api/types';
import { CONTACT_SOURCE_OPTIONS } from '../../lib/labels';

const SOURCES: ReadonlySet<string> = new Set(CONTACT_SOURCE_OPTIONS);

export function isContactSource(value: string): value is ContactSource {
  return SOURCES.has(value);
}

export function labelError(label: string): string | undefined {
  const text = label.trim();
  return text.length < 1 || text.length > 200 ? 'Describe who this number reaches, for example "Accounts office"' : undefined;
}

export function phoneError(phone: string): string | undefined {
  const text = phone.trim();
  return text.length < 7 || text.length > 32 || !/^\+?[\d\s().-]+$/.test(text)
    ? 'Enter a phone number, like 01752 000101 or +44 1752 000101'
    : undefined;
}

export function sourceError(source: string): string | undefined {
  return isContactSource(source) ? undefined : 'Choose where you found this number';
}

export function sourceNoteError(note: string): string | undefined {
  const text = note.trim();
  return text.length < 1 || text.length > 500
    ? 'Say exactly where you found the number (up to 500 characters), for example "Signed contract dated 3 March 2025, page 4"'
    : undefined;
}

export function retireReasonError(reason: string): string | undefined {
  const text = reason.trim();
  return text.length < 3 || text.length > 500 ? 'Explain why this number is being retired (3 to 500 characters)' : undefined;
}

/** Shown wherever a number is entered: the source must be independent of the documents being verified. */
export const SOURCE_RULE =
  'It must be independent of any invoice or e-mail: never a number printed on an invoice, in an e-mail signature, or in a message ' +
  'asking you to update details.';
