# Record of processing activities (UK GDPR Art. 30): PayCheck

| Item | Value |
|---|---|
| Controller (Art. 30(1)(a)) | Harbourside Accountancy Ltd (fictional client), Plymouth. Contact: the data protection lead named by Harbourside (see `DPIA.md` Step 7). Joint controllers: none. UK representative: not applicable. DPO: none designated (not mandatory under Art. 37(1); see `DPIA.md` Step 7) |
| Processors | None while PayCheck runs on Team Sentinel's isolated staging stack with synthetic data. Any future host or managed-service operator will be a processor under an Art. 28 contract |
| Prepared by | Team Sentinel Security Lead (Cameron), from the code as of 25 November 2026 |
| Why a record is kept | The under-250-employees exemption does not apply. Art. 30(5) disapplies it where the processing "is not occasional", may "result in a risk", or includes Art. 10 data (UK GDPR, Art. 30). PayCheck processes every supplier invoice, so it is not occasional |
| Security measures (Art. 30(1)(g)) | General description in §3. Detail in `DPIA.md` §4.8 and `RISK_ASSESSMENT_ISO27005.md` |

## 1. Processing activities

Abbreviations used in the tables:
- **Retention.** "See R-x" refers to `RETENTION_SCHEDULE.md`.
- **Recipients.** "None external" means only Harbourside staff in the stated roles: **C** = FINANCE_CLERK, **A** = FINANCE_APPROVER, **S** = SECURITY_AUDITOR, **X** = SYSTEM_ADMIN (`paycheck/contracts.py`, `docs/specs/API.md`).
- **Transfers (Art. 30(1)(e)).** None to third countries for any activity, except the domain-name lookups noted in PA3.

### PA1: Supplier onboarding and ledger maintenance

| Field | Record |
|---|---|
| Purpose (b) | Keep an accurate, verified register of suppliers: legal identity, verified domains and sender addresses, call-back numbers and the active bank mandate. This register is the baseline for payment verification |
| Lawful basis | Sole traders: Art. 6(1)(b). Contacts at corporate suppliers: Art. 6(1)(f). Mandate changes: also fraud prevention, Art. 6(1)(f) (`DPIA.md` Annex A) |
| Data subjects (c) | Sole-trader suppliers. Supplier contacts. Bank account holders |
| Personal data (c) | Legal and trading name (plaintext); Companies House number and VAT number (plaintext); verified domains and sender addresses (plaintext); contact name and phone (**encrypted**, phone HMAC blind index); for each call-back number its stated source, the proposer's and the verifier's notes on where it was found and the reason it was retired (**encrypted**), who proposed, verified and retired it, and each verifier's signed attestation (identifiers and the phone's blind index only; migration 0014 — two verifiers per number since migration 0016); sort code, account number, IBAN and account name (**encrypted**, account HMAC blind index); verification evidence for a mandate proposal (**encrypted**, `evidence_ct`) |
| Source | Supplier onboarding by staff (`POST /api/suppliers`, `/mandates`, `/contacts`; approvers other than the proposer verify each call-back number from sources of their own, `/contacts/{id}/verify` — two of them since migration 0016). Owner-run historical import (`paycheck seed`, DB-9) |
| Recipients (d) | C, A, S (masked views); reveals are audited. None external |
| Retention (f) | No rule yet for active or superseded ledger rows: **gap, see R-12** (call-back numbers cannot be deleted or purged at all since migration 0014, by any role: open action, designed but not implemented). REJECTED mandates: plaintext removed after 730 days (R-5) |
| Systems | Tables `supplier`, `supplier_domain`, `supplier_sender_address`, `supplier_contact`, `contact_verification`, `bank_mandate` (`db/migrations/0001_core.sql`, `0003_workflow.sql`, `0014_verified_callback_numbers.sql`, `0016_two_person_callback_numbers.sql`). Code: `paycheck/ledger/`, `paycheck/policy/suppliers.py`, `paycheck/policy/contacts.py` |

### PA2: Invoice ingestion, extraction and storage of VAT records

| Field | Record |
|---|---|
| Purpose | Receive supplier invoices, extract the payment and tax fields, keep the document as a VAT record |
| Lawful basis | Art. 6(1)(b)/(f) as PA1. Document retention: Art. 6(1)(c) (VAT Notice 700/21 s.2.4; HMRC, 2024) |
| Data subjects | Sole traders. Supplier contacts named or printed on invoices. Bank account holders. Fraudsters (on fraudulent invoices) |
| Personal data | The whole document (stored in the 0700 quarantine directory by SHA-256 name). PNG page previews (redacted by default when served). Extracted fields: sort code, account, IBAN, account name, phone and e-mail **encrypted** (`ENCRYPTED_FIELDS`); supplier name, invoice number, dates, amount, VAT number and company number in plaintext. Corrections with **encrypted** reasons (`0004_encrypted_free_text.sql`) |
| Special category / Art. 10 | None intended. Incidental special-category data may appear in a document (`DPIA.md` DR10) |
| Source | Uploaded by a clerk (C). The data subjects did not supply it to PayCheck directly |
| Recipients | C, A, S. Never the raw PDF: only sandbox-rendered PNG previews (C37) |
| Retention | Documents and previews: 2190 days after last use (R-2). Invoice rows and extracted fields: **gap, see R-7** |
| Systems | `stored_file`, `document_analysis` (PII-free evidence), `invoice`, `extracted_field`, `field_correction`; quarantine and page stores. Code: `paycheck/ingest/`, `paycheck/document/` |

### PA3: E-mail provenance analysis

| Field | Record |
|---|---|
| Purpose | Authenticate the sender of an invoice e-mail (SPF, DKIM, DMARC, ARC), detect lookalike or spoofed domains, and detect pressure or bank-change language |
| Lawful basis | Art. 6(1)(f) fraud prevention (`DPIA.md` Annex A) |
| Data subjects | Senders (supplier contacts or fraudsters) and other people named in headers |
| Personal data | Raw `.eml` (quarantine). Sender address, display name and subject: **plaintext for at most 90 days**, then nulled (R-1). Domains of From, Reply-To and Return-Path. Authentication verdict snapshot **without** the sender's address or display name (`provenance_evidence`) |
| Recipients | C, A, S. **Live mode only:** domain names are sent to DNS resolvers (`dns_nameservers`) and to RDAP registries for domain age (`paycheck/provenance/dns.py`, `registry.py`). These may be outside the UK. Staging uses fixture mode (`deploy/docker-compose.yml`, `PAYCHECK_DNS_MODE: fixture`) |
| Transfers | Domain-name queries only, as above. Low risk (`DPIA.md` DR11) |
| Retention | Raw e-mail and sender identity: 90 days after last use (R-1). PII-free verdict: with the invoice |
| Systems | `email_message`, `email_authentication`. Code: `paycheck/provenance/`, `paycheck/ingest/email_meta.py` |

### PA4: Risk assessment (rules, anomaly and supervised model)

| Field | Record |
|---|---|
| Purpose | Score invoices for fraud and duplication. Decide whether out-of-band verification is required (a hold). Explain the result with reason codes |
| Lawful basis | Art. 6(1)(f). Not Art. 6(1)(ea): see `DPIA.md` §4.2 |
| Art. 22 | No solely automated significant decision. Holds route the invoice to human verification, and every invoice is decided by two people (`DPIA.md` §4.3) |
| Art. 10 | Possible suspicion about identifiable people, for example a mule-account holder. Condition: DPA 2018 Sch 1 Pt 2 para 10, via Pt 3 para 36, with an appropriate policy document (**recommendation**; `DPIA.md` §2.5) |
| Data subjects | As PA1–PA3 |
| Personal data | 49 numeric features (`FEATURE_SPECS`, schema `fs-2`), with no identity attributes. Score, band, rule hits and reason codes (PII-free catalogue). The account's blind index compared with other suppliers (mule detection) |
| Recipients | C, A, S. Model card and cluster view for A and S only |
| Retention | With the invoice (R-7 gap) |
| Systems | `risk_assessment`, `assessment_feature`, `assessment_reason`, `assessment_rule_hit`, `assessment_acknowledgement`. Code: `paycheck/features/`, `paycheck/risk/`, `paycheck/ml/serving.py` |

### PA5: Out-of-band call-back verification

| Field | Record |
|---|---|
| Purpose | Confirm changed or new bank details with the supplier using a number already on file that **another user verified independently**, never one printed on the invoice |
| Lawful basis | Art. 6(1)(f) |
| Data subjects | The supplier employee or sole trader who answers the call |
| Personal data | The contact called (a reference to `supplier_contact`). Outcome. Six checklist results. Amount confirmed. **Encrypted** name of the person spoken to and notes. The clerk's identity and their signed attestation of the outcome (identifiers, blind indexes and the SHA-256 of the encrypted text only; migration 0013) |
| Recipients | C, A, S. The full number is shown only after a `callback`-purpose reveal |
| Retention | The person's name and notes are removed after 2190 days. The verification record is kept (R-3) |
| Systems | `callback_verification`, `callback_check` (`callback_guard`, DB-3). Code: `paycheck/policy/callbacks.py` |

### PA6: Dual-control approval and payment export

| Field | Record |
|---|---|
| Purpose | Two different authorised people approve each payment with step-up authentication. The system produces a signed payment file for upload to the bank |
| Lawful basis | Art. 6(1)(b)/(f). Accountability for payments |
| Data subjects | Approvers (staff). Payees |
| Personal data | Ed25519-signed approval statements (approver id, terms, `payee_mac`) and signed mandate-activation statements (activator and proposer ids, account MAC). **Encrypted** approval comments and rejection reasons. Payment CSV with payee name, sort code / account / IBAN and amount: stored **encrypted** (AES-256-GCM, bound to its batch; file 0600, named by the ciphertext's SHA-256) and decrypted only for an authorised download. The signed manifest carries only ids, amounts and payee MACs |
| Recipients | A (download). **External: the bank** (independent controller), by manual upload |
| Retention | Approvals: with the invoice. Export files: 90 days after the batch was created (R-8, migration 0005); the batch row, manifest and signature remain |
| Systems | `approval`, `approval_acknowledgement`, `invoice_rejection`, `mandate_activation`, `payment_batch`, `payment_batch_item`; exports directory. Code: `paycheck/policy/approvals.py`, `paycheck/policy/activation.py`, `paycheck/export/` |

### PA7: Staff identity, authentication and access control

| Field | Record |
|---|---|
| Purpose | Authenticate staff (password + TOTP), enforce roles and separation of duties, and hold each user's approval signing key |
| Lawful basis | Art. 6(1)(f), security of network and information systems (Art. 6(11) example; UK GDPR, Art. 6) and the employment relationship |
| Data subjects | Harbourside staff with console accounts |
| Personal data | Username, display name, Argon2id hash (after a reset: of a single-use recovery code, until the user's own password replaces it), failed-login count and lock state. TOTP secret (**encrypted**). Wrapped private key, public key and the server's certificate over it (owner, key, creation time). Sessions: token and CSRF token stored only as keyed HMACs, User-Agent hash, timestamps. Device cookie in the browser (random id, issue time, MAC; strictly necessary, `LEGAL_OBLIGATIONS_REGISTER.md` §3.2). Login-throttle entries in API memory only (HMAC of the username typed, client address or /64, counters). The user's own security notices, read from the audit events |
| Recipients | X (administration), S (audit). None external |
| Retention | Sessions: 30 days after end (R-4). Recovery codes: until changed, unusable after 24 hours. Device cookies: 90 days in the browser, voided by a password change. Throttle entries: in memory, forgotten after 24 quiet hours or a restart. Accounts: **gap, see R-9** |
| Systems | `app_user`, `user_role`, `mfa_totp`, `user_signing_key`, `user_session`. Code: `paycheck/auth/` |

### PA8: Security audit logging and monitoring

| Field | Record |
|---|---|
| Purpose | Tamper-evident accountability for uploads, reveals, call-backs, approvals, exports, role changes and refused access. Fraud and insider-misuse investigations |
| Lawful basis | Art. 6(1)(f), proportionate staff monitoring (ICO, 2023) |
| Data subjects | Staff (actors). Suppliers indirectly, through object UUIDs |
| Personal data | **Identifiers only** (PII guard): actor id, action, object UUID, enums, counts, hashes, and `client_net` (/24 or /48, never a full IP) (`paycheck/audit/pii.py`). **Proxy access logs** (`deploy/nginx/nginx.conf`, `paycheck_json`) record the client's full IP address and User-Agent |
| Recipients | S, through the audit API. Hosting operator or SIEM if logs are shipped (`deploy/README.md` §7) |
| Retention | Audit chain: indefinite. It contains no personal data by construction, and its integrity depends on being complete (R-10). Container logs: rotated by size (10 MB × 5), with **no time limit; gap, see R-11** |
| Systems | `audit_event`, `audit_checkpoint`, `audit_chain_head`; witness file. Code: `paycheck/audit/` |

### PA9: Model development and evaluation (CITY2161)

| Field | Record |
|---|---|
| Purpose | Train and evaluate the fraud model and its features |
| Personal data | **None.** The corpus is fictional: Ofcom drama telephone ranges, RFC 5737 IP addresses, `.example` infrastructure (`data/corpus/CORPUS_CARD.md`, disclaimer) |
| Note | Training on real Harbourside data would be a new processing activity. It would need a purpose-compatibility assessment and a DPIA addendum (`DPIA.md` §4.2) |

## 2. Categories of recipients (summary)

| Recipient | Activities | Basis / safeguard |
|---|---|---|
| Harbourside staff in roles C, A, S, X | All | Role-based access, masked views, audited reveals |
| Bank (independent controller) | PA6 | Needed to make the payment |
| DNS resolvers and RDAP registries (live mode only) | PA3 | Domain names only |
| Hosting provider (future) | All | Art. 28 contract (recommendation) |
| Police / Action Fraud (on fraud) | PA3–PA6 evidence | Disclosure for crime prevention. Assess case by case |

## 3. General description of the security measures (Art. 30(1)(g))

- **Data at rest.** Field-level AES-256-GCM encryption with row-bound AAD, using purpose-separated HKDF subkeys; payment files encrypted the same way. Keyed HMAC blind indexes. Backups signed and encrypted to an offline key (`scripts/backup.sh`).
- **Database.** Least-privilege roles with column grants and SCRAM-SHA-256 password verifiers. Security invariants enforced by triggers (DB-1 to DB-12), every function with a pinned `search_path`.
- **Authentication.** TOTP MFA and Argon2id hashing, with lockout. Sessions are hardened (`__Host-` cookie, SameSite=Strict) and protected by CSRF tokens and Origin checks.
- **Access.** Deny-by-default RBAC, audited at start-up. Bank details (account names included) masked by default, revealed only with a stated purpose, audited and rate-limited. Page previews redacted inside the sandbox.
- **Untrusted input.** Uploaded documents are parsed in an isolated sandbox with no network and no secrets.
- **Integrity.** Hash-chained audit log, every event carrying an HMAC under the key ring, with Ed25519 checkpoints. Approvals and mandate activations signed by server-certified keys; signed export manifests.
- **Infrastructure.** Hardened containers on internal networks. TLS everywhere.
- **Testing.** CI security gates.

Evidence for each measure is in `DPIA.md` §4.8.

## 4. Review

Review this record whenever an activity, recipient or retention rule changes, and at least annually alongside the DPIA.

## References

Accessed 25 November 2026.

- HMRC (2024) *Record keeping (VAT Notice 700/21)*. Available at: https://www.gov.uk/guidance/record-keeping-for-vat-notice-70021
- ICO (2023) *ICO publishes guidance to ensure lawful monitoring in the workplace*. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2023/10/ico-publishes-guidance-to-ensure-lawful-monitoring-in-the-workplace
- UK GDPR, Arts 6, 30, 37. Available at: https://www.legislation.gov.uk/eur/2016/679/article/30 ; https://www.legislation.gov.uk/eur/2016/679/article/6 ; https://www.legislation.gov.uk/eur/2016/679/article/37
