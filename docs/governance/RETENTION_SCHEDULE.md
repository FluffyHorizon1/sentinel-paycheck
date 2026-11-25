# Retention schedule: PayCheck

**Purpose.** This schedule implements UK GDPR Art. 5(1)(e) (storage limitation) and supports Art. 30(1)(f) (envisaged time limits; see `ROPA.md`). It matches the database seed exactly: the `retention_rule` table in `db/migrations/0001_core.sql`, read at run time by `paycheck/retention/service.py`. Rows R-1 to R-5 are **implemented and tested**. Rows R-6 to R-13 are classes the code does **not** yet cover; each carries a proposed rule and its justification as a **recommendation**.

## 1. Implemented rules (seeded in `retention_rule`)

| ID | `data_class` | `retain_days` | `action` | What the job does (`paycheck/retention/service.py`) | Justification and source |
|---|---|---|---|---|---|
| R-1 | `email_raw` | 90 | `PURGE_FILE` | Deletes the raw `.eml` from quarantine (`stored_file.storage_name` set to NULL, `purged_at` set) and nulls `email_message.subject`, `from_address` and `from_display_name`. The PII-free verdict (`email_authentication`) stays with the invoice | Seed text: "Raw email only needed for provenance analysis and short-term investigation". A verdict is computed at arrival and stored (DKIM verification time is the time first received; `docs/handoff/provenance.md` §3). After that, the full message is needed only if a fraud is investigated promptly, so minimisation favours a short period. The verdict snapshot deliberately omits sender identity (`paycheck/ingest/analysis.py`, `provenance_evidence`) |
| R-2 | `invoice_document` | 2190 | `PURGE_FILE` | Deletes the stored invoice document, its PNG previews and the cached redacted renderings (same folder; `docs/handoff/workflow.md` §3.4) | Seed text: "HMRC: VAT records kept 6 years (VAT Notice 700/21)". HMRC: "Generally, you must keep all your business records for VAT purposes for at least 6 years", including purchase invoices (HMRC, 2024, ss.2.3–2.4). Failing to preserve records exposes Harbourside to a £500 penalty under VATA 1994 s.69(2) (HMRC, n.d.). It also aligns with the 6-year limitation period for contract claims (Limitation Act 1980, s.5) |
| R-3 | `callback_notes` | 2190 | `NULLIFY_PII` | Sets `callback_verification.spoke_to_ct` and `notes_ct` to NULL and records `pii_purged_at`. The verification record (who, when, number id, outcome, the six checks, amount) stays. The CHECK `callback_spoke_to_present` lets the name be NULL only once the purge is recorded (`0003_workflow.sql` (7)) | Seed text: "Evidence of payment verification for the same period as the invoice". The record proves the control operated, which matters in a dispute or a Fraud Act investigation. Where fraud is involved, limitation does not start until it could have been discovered (Limitation Act 1980, s.32(1)). That is why the *non-personal* record outlives the name |
| R-4 | `session` | 30 | `DELETE_ROW` | Deletes `user_session` rows whose end (revocation, else the earlier of idle and absolute expiry) is more than 30 days ago | Seed text: "Security monitoring of authentication sessions". This is short-term security analysis. Authentication *events* remain in the PII-free audit chain (R-10), so deleting sessions loses no accountability. Proportionate staff monitoring (ICO, 2023) |
| R-5 | `rejected_mandate` | 730 | `NULLIFY_PII` | **Owner role only** (`paycheck retention purge-rejected-mandates`, `PAYCHECK_ADMIN_DSN`). Nulls the sort code, account, IBAN, account name and verification-evidence ciphertexts of REJECTED mandates proposed more than 730 days ago. **The HMAC blind index stays**, so the mule-account check (R7) still recognises a re-used fraudulent account. `mandate_guard` allows this change only to the owner role (`0001_core.sql`) | Seed text: "Fraud-pattern evidence; account blind index retained, plaintext removed". Two years gives a realistic window for police enquiries and civil recovery. After that, only the keyed, pseudonymous index is needed (`paycheck/crypto/blind_index.py`; `DPIA.md` DR12) |

**How the clock works.**
- Ages are measured from the artefact's **last use**. For files this is `greatest(uploaded_at, latest submitted_at of any invoice referencing the file)`, so a byte-identical re-upload restarts the clock.
- Ages use the workflow clock (`paycheck/auth/clock.py`), which the tests can control.
- Database changes commit first, together with a `retention.purged` audit event carrying counts only.
- Files are deleted afterwards. Every run re-sweeps purged rows whose file still exists, so a failed deletion is retried rather than leaving a row that claims a purge that never happened (module docstring).
- Batches are capped at 10,000 rows per class per run (`BATCH_LIMIT`).

**Operation.** Schedule `paycheck retention run` daily (host cron or a systemd timer, like the audit-checkpoint timer in `deploy/README.md` §7), and `paycheck retention purge-rejected-mandates` monthly with the owner DSN. Both support `--dry-run`. Proposed review: the Security Auditor checks the `retention.purged` events each month.

**Verification.**
- `tests/workflow/test_retention.py::test_retention_purges_files_previews_callback_pii_and_sessions` covers R-1 to R-4.
- `tests/workflow/test_retention.py::test_rejected_mandate_plaintext_is_purged_by_the_owner_only` covers R-5.
- `tests/workflow/test_redaction.py::test_redacted_cache_is_private_exclusive_keyed_and_purged_with_the_document` covers the redacted cache under R-2.

## 2. Observations on the implemented rules

1. **Six calendar years.** 2190 days (6 × 365) is one to two days shorter than six calendar years when leap days fall in the period. In practice this is harmless, because the clock starts at last use, which is after the end of the VAT period the invoice belongs to. **Recommendation:** use 2192 days, or measure from the end of the VAT accounting period, so compliance holds by construction rather than by margin.
2. **MLR periods do not apply.** The Money Laundering Regulations' five-year rule (MLR 2017, reg 40) covers customer due diligence. It does not cover Harbourside's own accounts payable, so it is not used here (`LEGAL_OBLIGATIONS_REGISTER.md` §3.9).

## 3. Classes not yet covered: recommendations

| ID | Data | Current behaviour | Proposed rule | Justification |
|---|---|---|---|---|
| R-6 | Incidental special-category content in stored documents | Kept with the document (R-2) | Same period. Restrict viewing of sensitive-service invoices (`DPIA.md` DR10) | VAT obligation still applies to the document |
| R-7 | `invoice` row and its subtree: `extracted_field` (encrypted bank and contact fields), `field_correction`, `risk_assessment` and its child tables, `approval`, `invoice_rejection`, `callback_verification` record | **Kept indefinitely** | 6 years after the invoice reaches a terminal state (BATCHED or REJECTED). Then `NULLIFY_PII` on every ciphertext column (`value_ct`, `old_value_ct`/`new_value_ct`, `reason_ct`, `comment_ct`), keeping the PII-free score, reasons and timestamps for statistics and model monitoring. Implement as an owner-run command (the application role cannot UPDATE several of these columns by design) | Same evidential period as R-2 and R-3 (VAT and limitation). Approval *signatures* stay verifiable after nulling because statements bind `payee_mac`, not plaintext (`paycheck/policy/statement.py`) |
| R-8 | Payment export files in `exports/` (**plaintext** payee names and bank details) | **Kept indefinitely** (the retention job does not touch the exports directory) | Delete the file 90 days after `payment_date`, once month-end reconciliation is complete. Keep the `payment_batch` row (signed manifest, `file_sha256`, signature) | The manifest carries only ids, amounts and payee MACs (`paycheck/export/manifest.py`), so it proves what was paid without the bank details. A plaintext file with bank details is the most sensitive artefact in the system |
| R-9 | Staff accounts (`app_user`, `user_role`, `mfa_totp`, wrapped signing keys) | Deactivated accounts are kept indefinitely. `audit_event.actor_user_id` and `approval.approver_id` reference the row | On deactivation: delete `mfa_totp` and the wrapped private key, but **keep the public key** so approvals can still be verified. 6 years after deactivation: owner-run anonymisation of `username` and `display_name` | Approver identity is payment evidence for the same 6 years. After that, pseudonymisation lets the audit chain stay verifiable (`DPIA.md` §4.9) |
| R-10 | Audit chain (`audit_event`, `audit_checkpoint`, witness) | Kept indefinitely; append-only, so it cannot be deleted | **Retain indefinitely.** Documented exception | It contains no personal data by construction (PII guard). Its integrity depends on completeness: deleting a prefix breaks hash verification. Fraud limitation can run beyond 6 years (Limitation Act 1980, s.32). Accountability under Art. 5(2) |
| R-11 | Proxy and container logs (nginx JSON access log with **full client IP** and User-Agent; API logs) | Rotated by size only (10 MB × 5; `deploy/docker-compose.yml`). Unbounded once shipped to a SIEM (`deploy/README.md` §7) | 90 days in the SIEM. Consider truncating IPs at the edge, as the API already does with `client_net` | Security monitoring needs recent logs. Full IPs are personal data, so a time bound is needed |
| R-12 | Supplier ledger: `supplier`, contacts, domains, sender addresses, ACTIVE and SUPERSEDED mandates | Kept indefinitely | While the supplier relationship is active, plus 6 years after the last payment. Then status `ARCHIVED` and `NULLIFY_PII` on contact and mandate ciphertexts (owner role; `mandate_guard` already allows the owner to change SUPERSEDED/REJECTED ciphertexts). Keep blind indexes for mule detection | Contract limitation (s.5). The baseline must not expire while the supplier is active, or every invoice would raise `NO_ACTIVE_MANDATE` |
| R-13 | Backups | **None exist** (no backup tooling in `deploy/` or `scripts/`; risk R19) | When introduced, use rolling 35-day encrypted backups, so that a purge reaches every backup within 35 days. Document this in the privacy notice | Restorability (Art. 32(1)(c)) must not defeat storage limitation |

**Outside personal-data retention.** Model bundles and `reports/` contain no personal data. The synthetic corpus is fictional. Their lifetime is governed by model management (`docs/specs/MODEL_FORMAT.md`), not by this schedule.

## 4. Owners and review

- **Schedule owner:** Harbourside's data protection lead.
- **Implementation of R-7 to R-12:** workflow / schema owner, with the Security Lead.
- **Review:** annually, and whenever a new data class is added. A new migration that adds personal data must add a `retention_rule` row in the same change.

## References

Accessed 25 November 2026.

- HMRC (2024) *Record keeping (VAT Notice 700/21)*. Available at: https://www.gov.uk/guidance/record-keeping-for-vat-notice-70021
- HMRC (n.d.) *VAT Civil Penalties manual VCP11133*. Available at: https://www.gov.uk/hmrc-internal-manuals/vat-civil-penalties/vcp11133
- ICO (2023) *ICO publishes guidance to ensure lawful monitoring in the workplace*. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2023/10/ico-publishes-guidance-to-ensure-lawful-monitoring-in-the-workplace
- Limitation Act 1980, c. 58, ss. 5, 32. Available at: https://www.legislation.gov.uk/ukpga/1980/58/section/5 ; https://www.legislation.gov.uk/ukpga/1980/58/section/32
- Money Laundering, Terrorist Financing and Transfer of Funds (Information on the Payer) Regulations 2017, SI 2017/692, reg 40. Available at: https://www.legislation.gov.uk/uksi/2017/692/regulation/40
