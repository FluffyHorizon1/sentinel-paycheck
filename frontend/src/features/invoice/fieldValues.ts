/**
 * Presentation and client-side normalisation of extracted field values.
 *
 * Corrections are sent in the same normalised forms the extractor produces (contracts.ExtractedField:
 * "6-digit sort code, integer pence, ISO date"), so the server never has to guess what "1,250.5" meant.
 * Validation here is for usability only; the server re-validates everything.
 */
import type { FieldName } from '../../api/contracts';
import type { ExtractedFieldView } from '../../api/types';
import { formatDate, formatMoney } from '../../lib/format';

export function displayFieldValue(field: ExtractedFieldView, currency = 'GBP'): string {
  if (field.value === null || field.value === '') return 'Not found';
  if (field.name === 'total_amount' && /^\d+$/.test(field.value)) return formatMoney(Number(field.value), currency);
  if ((field.name === 'invoice_date' || field.name === 'due_date') && /^\d{4}-\d{2}-\d{2}$/.test(field.value)) {
    return formatDate(field.value);
  }
  return field.value;
}

function ibanValid(iban: string): boolean {
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const digits = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const d of digits) remainder = (remainder * 10 + Number(d)) % 97;
  }
  return remainder === 1;
}

export type Normalised = { ok: true; value: string } | { ok: false; error: string };

export function normaliseCorrection(field: FieldName, raw: string): Normalised {
  const input = raw.trim();
  if (input === '') return { ok: false, error: 'Enter the corrected value' };
  if (input.length > 200) return { ok: false, error: 'The value must be 200 characters or fewer' };
  switch (field) {
    case 'sort_code': {
      const digits = input.replace(/[\s-]/g, '');
      return /^\d{6}$/.test(digits) ? { ok: true, value: digits } : { ok: false, error: 'Enter a 6-digit sort code, like 60-16-13' };
    }
    case 'account_number': {
      const digits = input.replace(/\s/g, '');
      return /^\d{6,8}$/.test(digits)
        ? { ok: true, value: digits.padStart(8, '0') }
        : { ok: false, error: 'Enter a 6 to 8 digit UK account number' };
    }
    case 'iban': {
      const compact = input.replace(/[\s-]/g, '').toUpperCase();
      return ibanValid(compact) ? { ok: true, value: compact } : { ok: false, error: 'Enter a valid IBAN (the check digits do not match)' };
    }
    case 'total_amount': {
      const cleaned = input.replace(/[£,\s]/g, '').replace(/^GBP/i, '');
      if (!/^\d+(\.\d{1,2})?$/.test(cleaned)) return { ok: false, error: 'Enter an amount like 1250.50' };
      const [pounds = '0', pence = ''] = cleaned.split('.');
      return { ok: true, value: String(Number(pounds) * 100 + Number(pence.padEnd(2, '0'))) };
    }
    case 'invoice_date':
    case 'due_date':
      return /^\d{4}-\d{2}-\d{2}$/.test(input) && !Number.isNaN(Date.parse(`${input}T00:00:00Z`))
        ? { ok: true, value: input }
        : { ok: false, error: 'Enter a real date' };
    case 'currency':
      return /^[A-Za-z]{3}$/.test(input) ? { ok: true, value: input.toUpperCase() } : { ok: false, error: 'Enter a 3-letter currency code, like GBP' };
    case 'vat_number': {
      const compact = input.replace(/[\s.-]/g, '').toUpperCase();
      return /^(GB)?(\d{9}|\d{12}|GD\d{3}|HA\d{3})$/.test(compact)
        ? { ok: true, value: compact.startsWith('GB') ? compact : `GB${compact}` }
        : { ok: false, error: 'Enter a UK VAT number, like GB980780684' };
    }
    case 'supplier_name':
    case 'invoice_number':
    case 'account_name':
    case 'phone':
    case 'email':
    case 'company_number':
      return { ok: true, value: input };
    default:
      return { ok: true, value: input };
  }
}

export function inputTypeFor(field: FieldName): 'date' | 'text' {
  return field === 'invoice_date' || field === 'due_date' ? 'date' : 'text';
}

export const FIELD_HINTS: Partial<Readonly<Record<FieldName, string>>> = {
  sort_code: 'Six digits, with or without dashes.',
  account_number: 'Six to eight digits. Shorter numbers are padded with leading zeros.',
  iban: 'Spaces are allowed. The check digits are verified.',
  total_amount: 'The invoice total including VAT, in pounds and pence.',
  vat_number: 'UK VAT registration number.',
  currency: 'Three-letter ISO currency code.',
};
