/**
 * Feature catalogue mirrored from FEATURE_SPECS in paycheck/contracts.py (order, group, description).
 * Used to explain model contributions in plain language; checked by tests/contract/contracts-drift.test.ts.
 */
export type FeatureGroup = 'email' | 'document' | 'behaviour' | 'temporal';

export interface FeatureInfo {
  readonly name: string;
  readonly group: FeatureGroup;
  readonly description: string;
}

export const FEATURE_SPECS: readonly FeatureInfo[] = [
  { name: 'spf_pass', group: 'email', description: '1 if SPF result is pass' },
  { name: 'spf_fail', group: 'email', description: '1 if SPF result is fail or softfail' },
  { name: 'dkim_present', group: 'email', description: '1 if at least one DKIM-Signature header is present' },
  { name: 'dkim_aligned_pass', group: 'email', description: '1 if a DKIM signature verifies with d= aligned to the From domain' },
  { name: 'dmarc_pass', group: 'email', description: '1 if DMARC evaluates to pass' },
  { name: 'dmarc_fail', group: 'email', description: '1 if DMARC evaluates to fail' },
  { name: 'dmarc_policy_strength', group: 'email', description: 'none/missing=0, quarantine=0.5, reject=1 for the From org domain' },
  { name: 'sender_domain_known', group: 'email', description: '1 if the From org domain is a verified domain of the matched supplier' },
  { name: 'lookalike_score', group: 'email', description: '0..1 similarity to a known supplier domain when not an exact match' },
  { name: 'domain_age_log', group: 'email', description: 'log1p(age in days) of the From domain; 0 when unknown' },
  { name: 'domain_age_unknown', group: 'email', description: '1 if the From domain age could not be determined' },
  { name: 'reply_to_mismatch', group: 'email', description: '1 if Reply-To org domain differs from From org domain' },
  { name: 'return_path_mismatch', group: 'email', description: '1 if Return-Path org domain differs from From org domain' },
  { name: 'display_name_spoof', group: 'email', description: '1 if the display name impersonates a supplier or embeds another address' },
  { name: 'free_webmail_sender', group: 'email', description: '1 if the From domain is a free webmail provider' },
  { name: 'header_anomaly_count', group: 'email', description: 'count (capped at 5) of structural header anomalies' },
  { name: 'urgency_score', group: 'email', description: '0..1 lexicon score for urgency/secrecy/pressure language' },
  { name: 'bank_change_language', group: 'email', description: '1 if the email body announces changed bank details' },
  { name: 'email_missing', group: 'email', description: '1 if no original email accompanied the invoice' },
  { name: 'pdf_active_content', group: 'document', description: '1 if JavaScript/Launch/EmbeddedFile/RichMedia/XFA present' },
  { name: 'pdf_incremental_updates', group: 'document', description: 'number of incremental revisions (capped at 5)' },
  { name: 'pdf_producer_changed', group: 'document', description: '1 if Producer is not among the supplier\'s historical producers' },
  { name: 'pdf_metadata_anomaly', group: 'document', description: '1 if ModDate-CreationDate > 1 day, ModDate < CreationDate, or either date is > 1 day after submission' },
  { name: 'ocr_used', group: 'document', description: '1 if text came from OCR rather than a text layer' },
  { name: 'extraction_min_conf', group: 'document', description: 'minimum confidence over extracted bank fields (0 if none)' },
  { name: 'iban_inconsistent', group: 'document', description: '1 if a GB IBAN contradicts the printed sort code/account' },
  { name: 'vat_invalid', group: 'document', description: '1 if a VAT number is present and fails HMRC check digits' },
  { name: 'vat_mismatch_ledger', group: 'document', description: '1 if invoice and ledger VAT numbers are both present and different' },
  { name: 'phone_mismatch', group: 'document', description: '1 if the invoice prints phone numbers and none are on file' },
  { name: 'pdf_visual_mismatch', group: 'document', description: '1 if the text layer contradicts the rendered page (hidden/overprinted/substituted text)' },
  { name: 'bank_details_invalid', group: 'document', description: '1 if bank details are printed but fail validation (no usable account identity)' },
  { name: 'bank_details_changed', group: 'behaviour', description: '1 if extracted payee differs from the active verified mandate' },
  { name: 'no_active_mandate', group: 'behaviour', description: '1 if the supplier has no active verified mandate' },
  { name: 'days_since_mandate_change_log', group: 'behaviour', description: 'log1p(days since the active mandate took effect); 3650 days if unknown' },
  { name: 'mandate_changes_180d', group: 'behaviour', description: 'mandate changes in the previous 180 days (capped at 5)' },
  { name: 'payee_seen_other_supplier', group: 'behaviour', description: '1 if the payee account is linked to a different supplier' },
  { name: 'amount_robust_z', group: 'behaviour', description: '(amount - median) / (1.4826 * MAD) over prior invoices, clipped to [-10, 10]' },
  { name: 'amount_log10', group: 'behaviour', description: 'log10(amount in pounds + 1)' },
  { name: 'amount_near_threshold', group: 'behaviour', description: '1 if amount is within 10% below the high-value threshold' },
  { name: 'round_amount', group: 'behaviour', description: '1 if amount is a whole multiple of GBP 100' },
  { name: 'interval_ratio_log', group: 'behaviour', description: 'log((days since last invoice + 1) / (median interval + 1)); 0 if < 3 priors' },
  { name: 'invoice_number_anomaly', group: 'behaviour', description: '1 if invoice number breaks the supplier\'s pattern or sequence' },
  { name: 'duplicate_suspect', group: 'behaviour', description: '1 if the invoice number repeats, or the same amount recurs within min(7 days, half the usual billing interval)' },
  { name: 'history_count_log', group: 'behaviour', description: 'log1p(number of prior invoices for the supplier)' },
  { name: 'supplier_unmatched', group: 'behaviour', description: '1 if no ledger supplier could be matched' },
  { name: 'hour_sin', group: 'temporal', description: 'sin(2*pi*local_hour/24) of submission time' },
  { name: 'hour_cos', group: 'temporal', description: 'cos(2*pi*local_hour/24) of submission time' },
  { name: 'weekend', group: 'temporal', description: '1 if submitted on Saturday or Sunday (local time)' },
  { name: 'off_hours', group: 'temporal', description: '1 if submitted outside 07:00-19:00 local time' },
];

const BY_NAME: ReadonlyMap<string, FeatureInfo> = new Map(FEATURE_SPECS.map((spec) => [spec.name, spec]));

export function featureInfo(name: string): FeatureInfo | undefined {
  return BY_NAME.get(name);
}

/** `lookalike_score` -> "Lookalike score" (feature names are snake_case identifiers). */
export function featureLabel(name: string): string {
  const words = name.replace(/_log$/, '').replace(/_/g, ' ').trim();
  return words.length === 0 ? name : words.charAt(0).toUpperCase() + words.slice(1);
}
