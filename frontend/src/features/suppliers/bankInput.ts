/** Client-side checks for bank details typed by a user (usability only; the server re-validates). */
import { normaliseCorrection } from '../invoice/fieldValues';

export interface BankInput {
  sortCode: string;
  accountNumber: string;
  iban: string;
  accountName: string;
}

export interface BankInputResult {
  errors: Partial<Record<keyof BankInput, string>>;
  value: { sort_code: string | null; account_number: string | null; iban: string | null; account_name: string };
}

export function checkBankInput(input: BankInput): BankInputResult {
  const errors: BankInputResult['errors'] = {};
  let sort: string | null = null;
  let account: string | null = null;
  let iban: string | null = null;
  const hasDomestic = input.sortCode.trim() !== '' || input.accountNumber.trim() !== '';
  if (hasDomestic) {
    const s = normaliseCorrection('sort_code', input.sortCode);
    const a = normaliseCorrection('account_number', input.accountNumber);
    if (s.ok) sort = s.value;
    else errors.sortCode = s.error;
    if (a.ok) account = a.value;
    else errors.accountNumber = a.error;
  }
  if (input.iban.trim() !== '') {
    const i = normaliseCorrection('iban', input.iban);
    if (i.ok) iban = i.value;
    else errors.iban = i.error;
  }
  if (!hasDomestic && input.iban.trim() === '') {
    errors.sortCode = 'Enter a sort code and account number, or an IBAN';
  }
  if (sort && account && iban?.startsWith('GB') && iban.slice(8) !== `${sort}${account}`) {
    errors.iban = 'This IBAN contains a different sort code or account number from the ones entered';
  }
  const name = input.accountName.trim().replace(/\s+/g, ' ');
  if (name.length < 1 || name.length > 200) errors.accountName = 'Enter the account name exactly as the bank holds it';
  return { errors, value: { sort_code: sort, account_number: account, iban, account_name: name } };
}
