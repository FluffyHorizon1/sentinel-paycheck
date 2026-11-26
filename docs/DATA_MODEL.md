# PayCheck data model

*Team Sentinel, CITY2165 / CITY2161 (proposal WBS 3.2). The schema is defined only by the migrations in
`db/migrations/` (`0001_core.sql`, `0002_hardening.sql`, `0003_workflow.sql`, `0004_encrypted_free_text.sql`,
`0005_payment_export_retention.sql`, `0006_mandate_activation.sql`, `0007_callback_separation_of_duties.sql`,
`0010_password_change_stage.sql`, `0011_signing_key_certification.sql`, `0012_audit_checkpoint_slots.sql`,
`0013_signed_callbacks.sql`, `0014_verified_callback_numbers.sql`, `0015_audit_checkpoint_anomalies.sql`,
`0016_two_person_callback_numbers.sql`, `0020_pin_function_search_path.sql`), applied in lexical order by `paycheck/db/migrate.py` as the owner role, which
then re-applies the database hardening (`harden_database`); reference data is synchronised from `paycheck/contracts.py`.
This document describes the schema after these fifteen migrations: the fixes of the first security review (commit
`fb6a7a9`), of round 2 of the second (0013 signed call-backs and "paid before", N1 and variant A; 0014
independently verified call-back numbers and the rejection of a never-paid mandate, N3 and N5; 0015 checkpoint format
v2, N2) and of round 3 (0016 two-person verification of call-back numbers, R3-1). The header comments of 0014 and 0016
name threat ids as their authors used them (0014: T02 for the ghost supplier; 0016: T03, T07, T41), where
[`THREAT_MODEL.md`](THREAT_MODEL.md) files both under T45 and T58; they are left unchanged on purpose, because
`paycheck/db/migrate.py` records the SHA-256 of every applied file, comments included, and refuses a database whose
applied migration has changed. Appendix A is derived from the migration files and lists every column. The security reasoning behind the
constraints is in [`SECURITY.md`](SECURITY.md) §10; roles and grants are summarised there in §10.1.*

## 1. Scope and conventions

* **One schema**, `paycheck`, in PostgreSQL 16; 42 tables, 3 views, 29 triggers, 30 functions (the trigger
  functions and six `STABLE` helpers), 22 explicit indexes.
  `PUBLIC` has no access to the schema and no `TEMPORARY` privilege on the database, and every function pins
  `search_path = paycheck, pg_temp` (0020, re-applied by `harden_database` on every migration run).
* **Two identifiers per business entity.** An internal surrogate key `bigint GENERATED ALWAYS AS IDENTITY` used for
  joins, and an external `public_id uuid` (random, `UNIQUE`) that is the only identifier the API exposes, so ids cannot
  be enumerated (C34). The `public_id` is also the row identity bound into encrypted columns (§4.2).
* **Time** is `timestamptz` throughout; dates without time (`invoice_date`, `due_date`, `payment_date`) are `date`.
* **Money** is an integer number of pence (`bigint`, `CHECK > 0`, invoices below £1,000,000,000) with an ISO 4217
  `currency char(3)`; no floating-point money anywhere.
* **Cryptographic values** are `bytea` with length checks: SHA-256 digests and blind indexes 32 bytes, Ed25519 public
  keys 32 and signatures 64 bytes. Columns ending `_ct` hold AES-256-GCM ciphertexts in the `PCE1` format; columns
  ending `_bidx` hold keyed HMAC-SHA-256 blind indexes.
* **Vocabularies** (states, roles, reason codes, field names) are reference tables filled from `paycheck/contracts.py`
  by every migration run, so Python and SQL cannot disagree about them.
* **Files are not in the database.** Original documents, e-mails, page previews and payment CSVs live in content-addressed
  directories under `<data_dir>`; the database holds their SHA-256 and storage name (§4.7). Payment CSVs are stored
  encrypted, named by the ciphertext's SHA-256 (§4.7).
* **Signed and MAC'd rows.** The database cannot verify a signature or a MAC (the key ring never reaches it). Where a
  row must be authentic — an approval, a mandate activation, a signing key, an audit event, a session token — it
  carries a signature, certificate or MAC made by the application and re-verified in Python; the constraints make such
  rows consistent and immutable ([`SECURITY.md`](SECURITY.md) §5, §6).

## 2. Conceptual model

The diagram shows entities and relationships without attributes. Every `*_by` column (who created, verified, proposed,
activated, uploaded, performed, granted, corrected, rejected) also references `app_user`; those relationships are
omitted for readability. Reference entities (`role`, `invoice_state`, `reason_code`, `field_name`, …) are listed in §3.1.

```mermaid
erDiagram
  APP_USER ||--o{ USER_ROLE : holds
  ROLE ||--o{ USER_ROLE : "granted as"
  APP_USER ||--o| MFA_TOTP : enrols
  APP_USER ||--o{ USER_SIGNING_KEY : owns
  APP_USER ||--o{ USER_SESSION : opens
  SUPPLIER ||--o{ SUPPLIER_DOMAIN : "verified domain"
  SUPPLIER ||--o{ SUPPLIER_SENDER_ADDRESS : "verified sender"
  SUPPLIER ||--o{ SUPPLIER_CONTACT : "call-back number"
  SUPPLIER_CONTACT ||--o{ CONTACT_VERIFICATION : "verified by (signed, one per verifier)"
  USER_SIGNING_KEY ||--o{ CONTACT_VERIFICATION : "signs"
  SUPPLIER ||--o{ BANK_MANDATE : "mandate version"
  BANK_MANDATE ||--o| MANDATE_ACTIVATION : "activated by (signed)"
  USER_SIGNING_KEY ||--o{ MANDATE_ACTIVATION : "signs"
  STORED_FILE ||--o| DOCUMENT_ANALYSIS : "analysed as"
  STORED_FILE ||--o| EMAIL_MESSAGE : "parsed as"
  EMAIL_MESSAGE ||--o| EMAIL_AUTHENTICATION : "verdict"
  STORED_FILE |o--o{ INVOICE : "document of"
  EMAIL_MESSAGE |o--o{ INVOICE : "delivered"
  SUPPLIER |o--o{ INVOICE : "billed by"
  BANK_MANDATE |o--o{ INVOICE : "payee of"
  INVOICE ||--o{ EXTRACTED_FIELD : "has"
  INVOICE ||--o{ FIELD_CORRECTION : "corrected by"
  INVOICE ||--o| INVOICE_REJECTION : "rejected with"
  INVOICE ||--o{ RISK_ASSESSMENT : "assessed by"
  INVOICE |o--o| RISK_ASSESSMENT : "current assessment"
  RISK_ASSESSMENT ||--o{ ASSESSMENT_FEATURE : "feature vector"
  RISK_ASSESSMENT ||--o{ ASSESSMENT_REASON : "explained by"
  RISK_ASSESSMENT ||--o{ ASSESSMENT_RULE_HIT : "rule hits"
  RISK_ASSESSMENT ||--o{ ASSESSMENT_ACKNOWLEDGEMENT : "requires acknowledgement of"
  INVOICE ||--o{ CALLBACK_VERIFICATION : "verified by"
  SUPPLIER_CONTACT ||--o{ CALLBACK_VERIFICATION : "number dialled"
  BANK_MANDATE ||--o{ CALLBACK_VERIFICATION : "details confirmed"
  CALLBACK_VERIFICATION ||--|{ CALLBACK_CHECK : "checklist"
  USER_SIGNING_KEY ||--o{ CALLBACK_VERIFICATION : "signs"
  INVOICE ||--o{ APPROVAL : "signed off by"
  USER_SIGNING_KEY ||--o{ APPROVAL : "signs"
  RISK_ASSESSMENT ||--o{ APPROVAL : "approved"
  APPROVAL ||--o{ APPROVAL_ACKNOWLEDGEMENT : "acknowledges"
  PAYMENT_BATCH ||--|{ PAYMENT_BATCH_ITEM : "contains"
  INVOICE ||--o| PAYMENT_BATCH_ITEM : "paid by"
  BANK_MANDATE ||--o{ PAYMENT_BATCH_ITEM : "paid to"
  APP_USER |o--o{ AUDIT_EVENT : "acted"
  AUDIT_EVENT ||--o{ AUDIT_CHECKPOINT : "signed at"
```

Since migration 0012 several checkpoint rows may name the same `seq` (`||--o{`): the application role can insert rows,
so forged ones may exist beside the authentic one, and only rows whose signature verifies under the key ring count.

**Business rules that the cardinalities alone do not express** (each is enforced as named):

| Rule | Enforced by |
|---|---|
| A supplier has at most one ACTIVE mandate; mandates are versioned per supplier | partial unique index `bank_mandate_one_active`; `UNIQUE (supplier_id, version)` |
| A mandate becomes ACTIVE only together with one immutable activation record of the same activator and time (or the owner's import) | `mandate_activation` PK `mandate_id`; `mandate_activation_guard`, deferred `mandate_activation_required` (DB-8, 0006) |
| An invoice has at most one live approval per stage, and stage 1 and stage 2 are by different people; the checker confirmed none of its call-backs and corrected none of its payment terms | `approval_one_live_per_stage`; `invoice_guard`, `approval_guard`, `approval_sod_guard` (DB-2, 0007) |
| A call-back verifies one mandate and one amount, through a number on file of the same supplier that was verified before the call and is not retired; the uploader, the supplier's creator, the number's proposer and every one of its verifiers and the payee mandate's proposer never confirm, nobody confirms the same payee twice, a payee change needs two confirmers | `callback_guard`, `callback_sod_guard`, `invoice_callback_guard` (DB-3, 0007); `callback_verified_number_guard`, `callback_sod_guard` redefined (0014, 0016) |
| A call-back number is created pending; it collects one immutable verification record per FINANCE_APPROVER other than its proposer (or one record of the owner's import) and becomes VERIFIED once, only together with the last of the `verifications_required` records it needs (default 2); it is retired at most once and never deleted | `contact_verification` PK `verification_id`, unique `(contact_id, verifier_id)` and at most one import record per number; `supplier_contact.verifications_required`; `supplier_contact_guard`, `contact_verification_guard`, `contact_fully_verified` (DB-3, 0014, 0016) |
| An ACTIVE mandate becomes REJECTED only while it has never been paid, and only with a signed DENIED call-back on it | `mandate_rejection_guard` (DB-8, 0014) |
| Every call-back carries its performer's signed statement, which describes exactly its row; record, signature and checks are immutable; unsigned rows never count | `callback_statement_guard`, `callback_check_guard`, `callback_statement_digest`; counting functions redefined (DB-3, 0013) |
| An invoice is paid at most once | `payment_batch_item.invoice_id UNIQUE` (DB-5) |
| A user holds at most one live signing key, and a live key is certified | partial unique index `user_signing_key_one_active`; CHECK `user_signing_key_live_is_certified`, `signing_key_guard` (DB-11, 0011) |
| A domain or sender address is verified for exactly one supplier | primary keys `supplier_domain.domain`, `supplier_sender_address.address` |
| Invoices move only along the legal transitions | `invoice_guard` + `invoice_state_transition` (DB-1) |

## 3. Logical model

Relations by subject area. **Bold** attributes form the primary key; *AK* marks an alternate (candidate) key;
→ marks a foreign key. Types and constraints are in §4 and Appendix A.

### 3.1 Reference data (synchronised from `paycheck/contracts.py`)

| Relation | Key | Content in this release |
|---|---|---|
| `role` | **role_code** | 4 roles: FINANCE_CLERK, FINANCE_APPROVER, SECURITY_AUDITOR, SYSTEM_ADMIN |
| `toxic_role_pair` | **role_a, role_b** (→ role; `role_a < role_b`) | 4 pairs: each finance role with SECURITY_AUDITOR and with SYSTEM_ADMIN (DB-7) |
| `invoice_state` | **state** | 9 states; `is_terminal` true for BATCHED and REJECTED |
| `invoice_state_transition` | **from_state, to_state** (→ invoice_state) | 23 legal transitions (`contracts.INVOICE_TRANSITIONS`, including the re-scoring self-loops READY→READY and HELD→HELD) |
| `reason_code` | **reason_code** | 47 explainable reasons with title, severity and description (including the policy reasons `UNPROVEN_MANDATE`, F3, and `DOCUMENT_NOT_IN_EMAIL`, F9, and `DMARC_TEMPERROR`, stream B) |
| `field_name` | **field_name** | 14 extracted fields; `encrypted` marks the six confidential ones (reference only, §5.3) |
| `retention_rule` | **data_class** | 6 rules (§4.7) |
| `schema_migration` | **version** | applied migration files with their SHA-256 (drift check) |

### 3.2 Identity and access

| Relation | Key / AK | Foreign keys | Other attributes |
|---|---|---|---|
| `app_user` | **user_id**; AK public_id, AK username | created_by → app_user | display_name, password_hash (Argon2id PHC string — after a reset, of the single-use recovery code until the user's own password replaces it), password_changed_at (also the start of an administrator-issued credential's lifetime), must_change_password, is_active, failed_login_count, locked_until (the in-session budget), created_at |
| `user_role` | **user_id, role_code** | user_id → app_user, role_code → role, granted_by → app_user | granted_at |
| `mfa_totp` | **user_id** | → app_user | secret_ct, confirmed_at, last_used_step (replay protection), created_at |
| `user_signing_key` | **signing_key_id**; AK public_key; AK user_id where revoked_at IS NULL | user_id → app_user | wrapped_private_key, kdf_salt, kdf_params, wrap_key_id, created_at, revoked_at, certificate, cert_key_id (0011) |
| `user_session` | **session_id**; AK token_hash | user_id → app_user | stage, csrf_token_hash, created_at, last_seen_at, idle_expires_at, absolute_expires_at, client_hash, revoked_at, revoke_reason, mfa_verified_at |

### 3.3 Supplier ledger

| Relation | Key / AK | Foreign keys | Other attributes |
|---|---|---|---|
| `supplier` | **supplier_id**; AK public_id | created_by → app_user | legal_name, trading_name, companies_house_number, vat_number, is_sole_trader, status, created_at |
| `supplier_domain` | **domain** | supplier_id → supplier, verified_by → app_user | verified_at |
| `supplier_sender_address` | **address** | supplier_id → supplier, verified_by → app_user | verified_at |
| `supplier_contact` | **contact_id**; AK public_id | supplier_id → supplier, proposed_by, verified_by, retired_by → app_user | label, contact_name_ct, phone_ct, phone_bidx, is_callback_number, source, source_note_ct, proposed_at, verified_at (NULL while pending), retired_at, retire_reason_ct (0014), verifications_required (0016) |
| `contact_verification` (0014; several per number since 0016) | **verification_id** (0016; until then contact_id); AK (contact_id, verifier_id) where a verifier is named; at most one import record per contact | contact_id → supplier_contact, verifier_id → app_user, signing_key_id → user_signing_key | import_key_id (a root key id, for the owner-run import), source (the verifier's own), source_note_ct, statement, statement_sha256, signature, verified_at; either verifier and key, or import key (CHECK) |
| `bank_mandate` | **mandate_id**; AK public_id; AK (supplier_id, version); AK supplier_id where status = 'ACTIVE' | supplier_id → supplier, proposed_by, activated_by → app_user | sort_code_ct, account_number_ct, iban_ct, account_name_ct, evidence_ct, account_bidx, status, source, proposed_at, activated_at, superseded_at |
| `mandate_activation` (0006) | **mandate_id** (→ bank_mandate) | activator_id → app_user, signing_key_id → user_signing_key | import_key_id (a root key id, for an owner-run import), statement, statement_sha256, signature, activated_at; either activator and key, or import key (CHECK) |

### 3.4 Artefacts and invoices

| Relation | Key / AK | Foreign keys | Other attributes |
|---|---|---|---|
| `stored_file` | **file_id**; AK public_id; AK sha256; AK storage_name | uploaded_by → app_user | media_type, size_bytes, uploaded_at, purged_at |
| `document_analysis` | **file_id** | → stored_file | page_count, ocr_used, ocr_mean_confidence, text_chars, pdf_producer, pdf_incremental_updates, pdf_active_content, evidence, parser_version, duration_ms, analysed_at |
| `email_message` | **message_id**; AK public_id; AK file_id | file_id → stored_file | rfc_message_id, from_address, from_display_name, from_domain, reply_to_domain, return_path_domain, subject, sent_at, received_at |
| `email_authentication` | **message_id** | → email_message | spf_result, spf_domain, dkim_result, dkim_domain, dmarc_result, dmarc_policy, dmarc_spf_aligned, dmarc_dkim_aligned, lookalike_reference_domain, lookalike_score, domain_age_days, evidence, analyser_version, analysed_at |
| `invoice` | **invoice_id**; AK public_id | supplier_id → supplier, file_id → stored_file, message_id → email_message, payee_mandate_id → bank_mandate, current_assessment_id → risk_assessment (deferred), state → invoice_state, uploaded_by → app_user | source, invoice_number, invoice_date, due_date, currency, amount_pence, bank_details_changed, document_producer, state_version, hold_required, risk_score, risk_band, submitted_at, created_at |
| `extracted_field` | **invoice_id, field_name** | → invoice, → field_name | value_ct *xor* value_text, confidence, source, validation, page, bbox, visual_check |
| `field_correction` | **correction_id**; AK public_id | invoice_id → invoice, field_name → field_name, corrected_by → app_user | old_value_ct, new_value_ct, reason_ct, corrected_at |
| `invoice_rejection` | **rejection_id**; AK public_id; AK invoice_id | → invoice, rejected_by → app_user | rejected_at, reason_ct, reason_sha256 |

### 3.5 Risk assessment

| Relation | Key / AK | Foreign keys | Other attributes |
|---|---|---|---|
| `risk_assessment` | **assessment_id** | invoice_id → invoice | score, band, ml_probability, ml_score, anomaly_score, anomaly_flag, rule_floor, hold_required, hold_threshold_applied, model_id, model_sha256, scorer, feature_schema_hash, assessed_at, superseded_at |
| `assessment_feature` | **assessment_id, feature_name** | → risk_assessment | value, contribution |
| `assessment_reason` | **assessment_id, reason_code, source** | → risk_assessment, → reason_code | contribution, rank, detail |
| `assessment_rule_hit` | **assessment_id, rule_id** | → risk_assessment, reason_code → reason_code | floor, hold, acknowledgement_required |
| `assessment_acknowledgement` | **assessment_id, reason_code** | → risk_assessment, → reason_code | — (the reasons a checker must acknowledge) |

### 3.6 Workflow, payment and audit

| Relation | Key / AK | Foreign keys | Other attributes |
|---|---|---|---|
| `callback_verification` | **callback_id**; AK public_id; AK statement_sha256 (where not null, 0013) | invoice_id → invoice, mandate_id → bank_mandate, contact_id → supplier_contact, performed_by → app_user, signing_key_id → user_signing_key (0013) | amount_pence, currency, performed_at, outcome, spoke_to_ct, notes_ct, invalidated_at, pii_purged_at, statement, statement_sha256, signature (0013) |
| `callback_check` | **callback_id, check_code** | → callback_verification | passed (six checks: number on file used, invoice contact details ignored, sort code, account number, account name, amount confirmed) |
| `approval` | **approval_id**; AK public_id; AK (invoice_id, stage) where invalidated_at IS NULL | invoice_id → invoice, approver_id → app_user, signing_key_id → user_signing_key, assessment_id → risk_assessment | stage, decision, statement, statement_sha256, signature, comment_ct, signed_at, invalidated_at, invalidation_reason |
| `approval_acknowledgement` | **approval_id, reason_code** | → approval, → reason_code | — |
| `payment_batch` | **batch_id**; AK public_id; AK storage_name | created_by → app_user | created_at, payment_date, item_count, total_pence, file_sha256, manifest, signature, signing_key_id (a root key id), file_purged_at |
| `payment_batch_item` | **batch_id, invoice_id**; AK invoice_id | → payment_batch, → invoice, mandate_id → bank_mandate | amount_pence |
| `audit_event` | **seq**; AK hash | actor_user_id → app_user | occurred_at, action, object_type, object_id, payload, prev_hash |
| `audit_chain_head` | **singleton** (always true: one row) | — | last_seq, last_hash |
| `audit_checkpoint` | **checkpoint_id** (`seq` no longer unique since 0012) | seq → audit_event | head_hash, created_at, key_id, public_key, signature, format_version, since_seq, anomalies (0015) |

## 4. Physical model

### 4.1 Platform settings that shape the design

* Objects are owned by the `NOLOGIN` role `paycheck_owner`; the application connects as `paycheck_app` with
  table- and column-level grants only (`0001`, extended in `0002`–`0006`, `0010`; `0011` adds certificate columns
  without any UPDATE grant), and the security auditor as `paycheck_auditor` (read-only, no access to sessions, TOTP
  secrets or signing keys). Details: [`SECURITY.md`](SECURITY.md) §10.1.
* Every pooled connection sets `search_path = paycheck, pg_temp`, `statement_timeout = 15 s` and
  `idle_in_transaction_session_timeout = 30 s` (`paycheck/db/__init__.py`). **Every function** of the schema pins its
  own `search_path = paycheck, pg_temp` (migration 0020; functions added later declare it themselves, and
  `paycheck/db/migrate.py:harden_database` re-pins any that does not on every migration run), and `TEMPORARY` is
  revoked from `PUBLIC` on the database, so a session-local table can never shadow one a trigger reads (F7, DB-12).
  Because database ACLs are not copied by `CREATE DATABASE … TEMPLATE` or a logical restore, `harden_database` runs on
  every `migrate()` — run `paycheck db migrate` after any restore.
* Three constraints are deferred to commit so that mutually referencing rows can be written in one transaction:
  `invoice_current_assessment_fk` (invoice ↔ its current assessment), the constraint trigger
  `approval_acknowledgement_guard` (an approval and its acknowledgements, DB-10) and the constraint trigger
  `mandate_activation_required` (a mandate's status change and its activation record, in either order, DB-8).
* `gen_random_uuid()` (core PostgreSQL since 13) supplies database-side UUID defaults; rows whose `public_id` is bound
  into ciphertext AAD (mandates, contacts, call-backs, corrections, rejections, approvals) get their UUID from the
  application *before* the insert, because the AAD must be known when encrypting.

### 4.2 Encrypted columns

Every `_ct` column is `b"PCE1" ‖ key id ‖ 96-bit nonce ‖ ciphertext ‖ tag` under the HKDF `field-encryption` key;
the AAD is `paycheck-field-v1|<table>|<column>|<owner id>` (`paycheck/crypto/aead.py`, `FieldContext`). A ciphertext
moved to another row or column fails authentication (T11).

| Column(s) | Content | Owner id in the AAD | Nullable | Removed by retention |
|---|---|---|---|---|
| `bank_mandate.sort_code_ct`, `account_number_ct`, `iban_ct`, `account_name_ct`, `evidence_ct` | bank details and the evidence they came from | mandate `public_id` | yes (CHECK: sort code + account, or IBAN, unless REJECTED) | REJECTED mandates after 730 days (owner role) |
| `supplier_contact.phone_ct`, `contact_name_ct` | call-back number and contact name | contact `public_id` | phone no, name yes | — |
| `supplier_contact.source_note_ct`, `retire_reason_ct` (0014) | where the proposer found the number; why it was retired | contact `public_id` | note: NULL only for an import; reason: until retired | — |
| `contact_verification.source_note_ct` (0014) | where the verifier found the number | contact `public_id` | NULL only for an import | — |
| `extracted_field.value_ct` | the six confidential fields (sort code, account number, IBAN, account name, phone, e-mail) | `<invoice public_id>.<field name>` | exactly one of `value_ct` / `value_text` | — |
| `field_correction.old_value_ct`, `new_value_ct` | corrected values | `<invoice public_id>.<field>.<corrected_at in µs>` | old yes, new no | — |
| `field_correction.reason_ct` | operator's reason (0004) | correction `public_id` | CHECK `NOT NULL` for new rows (`NOT VALID`) | — |
| `callback_verification.spoke_to_ct`, `notes_ct` | person spoken to, call notes | call-back `public_id` | `spoke_to_ct` required until purged | after 2,190 days (`pii_purged_at`) |
| `invoice_rejection.reason_ct` | rejection reason (+ salted `reason_sha256` for the audit trail) | rejection `public_id` | no | — |
| `approval.comment_ct` | approver's comment (0004) | approval `public_id` | yes | — |
| `mfa_totp.secret_ct` | TOTP secret | user `public_id` | no | — |
| `user_signing_key.wrapped_private_key` | Ed25519 private key under two wrap layers (Argon2id of the password, and the ring's `signing-key-wrap` key) | user `public_id` | no | — |

**Signed, not encrypted.** `user_signing_key.certificate` (0011) is the key ring's Ed25519 signature over the owner's
public id, the public key and `created_at`; `approval.statement`/`signature`, `mandate_activation.statement`/`signature` (0006),
`callback_verification.statement`/`signature` (0013) and `contact_verification.statement`/`signature` (0014) are
canonical JSON and their signatures. None of them contains bank details or contact data — the statements carry public
ids, the account's and the phone's blind indexes (`account_mac`, `payee_account_mac`, `contact_phone_mac`) and the
SHA-256 of encrypted free text. `audit_event.payload` ends with a `mac`
member (HMAC under the ring's `audit-event-mac` key, F6) and `user_session.token_hash` / `csrf_token_hash` are keyed
MACs under `session-token-mac`, not plain hashes.

**Blind indexes.** `bank_mandate.account_bidx` (indexed: `bank_mandate_account`) and `supplier_contact.phone_bidx`
(indexed: `supplier_contact_phone`) are `HMAC-SHA-256` under purpose-specific keys of a fixed key id, over a canonical
form (a GB IBAN and its embedded sort code and account give the same index). They are the only way the database can
answer equality questions about encrypted values, because AES-GCM with random nonces makes equal plaintexts look
different.

**Plaintext personal data that remains**: supplier names, VAT and company numbers (business identifiers, often of sole
traders), the e-mail sender address, display name and subject (until the 90-day purge), user names and display names,
and `user_session.client_hash` (a keyed digest, not an address).

### 4.3 Indexes

Primary keys and `UNIQUE` constraints create the implicit indexes (`public_id`, `sha256`, `token_hash`, `hash`,
`storage_name`, `username`, `payment_batch_item.invoice_id`, `mandate_activation.mandate_id`, …); migration 0012
dropped the implicit `audit_checkpoint_seq_key`. The 22 explicit indexes and the queries they serve:

| Index | Definition | Serves |
|---|---|---|
| `user_signing_key_one_active` | UNIQUE (user_id) WHERE revoked_at IS NULL | one live key per user; key look-up at sign-off |
| `user_session_user` | (user_id) WHERE revoked_at IS NULL | revoking all of a user's sessions |
| `supplier_domain_supplier`, `supplier_sender_address_supplier`, `supplier_contact_supplier` | (supplier_id) | supplier detail; the provenance directory |
| `supplier_contact_phone` | (phone_bidx) | "is this number on file?" |
| `contact_verification_contact` (0016) | (contact_id) | the verification records of a number (the primary key no longer serves this) |
| `contact_verification_one_per_verifier` (0016) | UNIQUE (contact_id, verifier_id) WHERE verifier_id IS NOT NULL | nobody verifies the same number twice |
| `contact_verification_one_import` (0016) | UNIQUE (contact_id) WHERE import_key_id IS NOT NULL | at most one import attestation per number |
| `bank_mandate_one_active` | UNIQUE (supplier_id) WHERE status = 'ACTIVE' | at most one ACTIVE mandate (DB-8) |
| `bank_mandate_account` | (account_bidx) | mule detection: the same account at another supplier (R7) |
| `invoice_supplier_time` | (supplier_id, submitted_at DESC) | point-in-time supplier history (`history_for`) |
| `invoice_supplier_number` | (supplier_id, invoice_number) | duplicate detection (R8) |
| `invoice_state_idx` | (state) WHERE state NOT IN ('BATCHED','REJECTED') | work queues; terminal invoices excluded |
| `invoice_file` | (file_id) | invoices sharing a byte-identical document |
| `risk_assessment_invoice` | (invoice_id) | assessment history |
| `callback_invoice` | (invoice_id) | call-backs of an invoice |
| `callback_statement_digest` (0013) | UNIQUE (statement_sha256) WHERE statement_sha256 IS NOT NULL | approval statements (v2) commit to call-backs by statement digest: one digest, one record |
| `approval_one_live_per_stage` | UNIQUE (invoice_id, stage) WHERE invalidated_at IS NULL | one live approval per stage (T16) |
| `audit_event_object` | (object_type, object_id) | an object's history |
| `audit_event_action_time` | (action, occurred_at) | security queries and the page-reveal window (`authorising_reveal`) |
| `audit_checkpoint_seq` (0012) | (seq, checkpoint_id) | newest checkpoints first, bounded scan for the newest *authentic* one; not unique, so a forged row cannot occupy a real checkpoint's slot |

### 4.4 Triggers

| Trigger | Table, timing | Function | Purpose (invariant) |
|---|---|---|---|
| `user_role_guard` | `user_role` BEFORE INSERT OR UPDATE | `user_role_guard` (re-created in 0002 to lock the user row first) | no toxic role pair (DB-7) |
| `invoice_historical_guard`, `mandate_historical_guard` | `invoice`, `bank_mandate` BEFORE INSERT OR UPDATE OF source | `historical_import_guard` | historical rows only by the owner role (DB-9) |
| `invoice_guard` | `invoice` BEFORE INSERT OR UPDATE | `invoice_guard` | state machine, version, immutable and frozen terms, dual control and call-back at the gates (DB-1, DB-2, DB-3, DB-4, DB-5) |
| `approval_guard` | `approval` BEFORE INSERT OR UPDATE | `approval_guard` | signer owns a live key; current assessment; immutability (DB-2) |
| `approval_acknowledgement_guard` | `approval` AFTER INSERT, constraint trigger, deferred | `approval_acknowledgement_guard` | stage-2 approval acknowledges every required reason (DB-10) |
| `callback_guard` | `callback_verification` BEFORE INSERT OR UPDATE | `callback_guard` | number on file, payee mandate and exact amount (DB-3) |
| `mandate_guard` | `bank_mandate` BEFORE INSERT OR UPDATE | `mandate_guard` | immutable details and index; dual-control activation (DB-8) |
| `mandate_activation_required` | `bank_mandate` AFTER INSERT OR UPDATE, constraint trigger, deferred | `mandate_activation_required` (0006) | a mandate becomes ACTIVE only with an activation record of the same activator and time, or the import's (DB-8) |
| `mandate_activation_guard` | `mandate_activation` BEFORE INSERT OR UPDATE OR DELETE | `mandate_activation_guard` (0006) | the record describes a PROPOSED/ACTIVE mandate, uses the activator's own live key, activator holds FINANCE_APPROVER and ≠ proposer; import records only by the owner for imported mandates; immutable (DB-8, DB-9) |
| `invoice_callback_guard` | `invoice` BEFORE UPDATE | `invoice_callback_guard` (0007) | VERIFIED / STAGE1_APPROVED / AUTHORISED need enough independent confirmed call-backs (two for a payee change); the checker is not a confirmer (DB-2, DB-3) |
| `callback_sod_guard` | `callback_verification` BEFORE INSERT | `callback_sod_guard` (0007, redefined in 0014 and 0016) | the uploader cannot confirm; nobody confirms the same payee twice; since 0014 neither the supplier's creator, the number's proposer nor the payee mandate's proposer, and since 0016 none of the number's verifiers (`contact_verified_by_user`) (DB-3) |
| `callback_statement_guard` | `callback_verification` BEFORE INSERT OR UPDATE OR DELETE | `callback_statement_guard` (0013) | a new call-back carries statement, hash and signature bound to the performer's live key, and its statement describes exactly this row; record and signature immutable except `invalidated_at` (once) and the retention purge of the free text (once); no deletes (DB-3) |
| `callback_check_guard` | `callback_check` BEFORE INSERT OR UPDATE OR DELETE | `callback_check_guard` (0013) | each check row is written once and equals the value the signed statement records for it (DB-3) |
| `callback_verified_number_guard` | `callback_verification` BEFORE INSERT | `callback_verified_number_guard` (0014, redefined in 0016) | the number dialled was completely verified (`contact_fully_verified`: an import record, or enough distinct verifiers other than the proposer, and `verified_at` equal to a record's time) before the call and is not retired (DB-3) |
| `supplier_contact_guard` | `supplier_contact` BEFORE INSERT OR UPDATE OR DELETE | `supplier_contact_guard` (0014, redefined in 0016) | created pending (`HISTORICAL_IMPORT` only by the owner role, without proposer); proposer with a finance role and a note; immutable — `verifications_required` included — but for the step to VERIFIED, which needs the last signed record and `verifications_required` distinct verifiers other than the proposer (or the import record), and one final retirement with who and why; never deleted, by any role (DB-3) |
| `contact_verification_guard` | `contact_verification` BEFORE INSERT OR UPDATE OR DELETE | `contact_verification_guard` (0014, redefined in 0016) | written for a pending, unretired number, one record per verifier (0016); `sha256(statement)`; an import only by the owner for an imported number; otherwise the verifier's own live key, FINANCE_APPROVER, verifier ≠ proposer; the statement describes exactly this number, its proposal and this verification; immutable (DB-3) |
| `mandate_rejection_guard` | `bank_mandate` BEFORE UPDATE OF status | `mandate_rejection_guard` (0014) | ACTIVE → REJECTED only without a BATCHED invoice or batch item and with a signed DENIED call-back on the mandate (DB-8, N5) |
| `approval_sod_guard` | `approval` BEFORE INSERT | `approval_sod_guard` (0007) | a stage-2 APPROVE is refused from a call-back confirmer or a corrector of the payment terms (DB-2) |
| `signing_key_guard` | `user_signing_key` BEFORE INSERT OR UPDATE | `signing_key_guard` (0011) | no pre-revoked insert; owner, public key, creation time and certificate immutable; revocation final (DB-11) |
| `batch_item_guard` | `payment_batch_item` BEFORE INSERT | `batch_item_guard` | item equals authorised terms; ACTIVE mandate of the invoice's supplier (DB-5) |
| `payment_batch_guard` | `payment_batch` BEFORE UPDATE | `payment_batch_guard` (0005) | batch immutable except `file_purged_at`, which cannot be undone or re-dated |
| `audit_append_guard` | `audit_event` BEFORE INSERT | `audit_append_guard` (`SECURITY DEFINER`) | sequence, link and hash checked against the head; head advanced (DB-6) |
| `audit_event_no_update`, `audit_event_no_truncate`, `audit_checkpoint_no_update`, `audit_checkpoint_no_truncate`, `audit_head_no_delete` | audit tables | `forbid_mutation` | append-only evidence (DB-6) |
| `checkpoint_guard` | `audit_checkpoint` BEFORE INSERT | `checkpoint_guard` | a checkpoint's head equals the stored hash at its `seq` (DB-6) |

Triggers of one table and timing fire in name order, which several guards rely on for their precise messages (for
example `invoice_callback_guard` runs before `invoice_guard`, `callback_guard` before `callback_sod_guard`). Helper
functions `confirmed_callback_by(invoice, mandate)`, `user_has_role(user, role)` (0001),
`confirmed_callback_users(invoice, mandate, amount, supplier)` and `payee_changing(invoice, mandate, assessment)`
(0007), `contact_fully_verified(contact)` and `contact_verified_by_user(contact, user)` (0016) (`STABLE`, SQL) are
shared by the guards; 0013 redefined the first three so that unsigned call-back rows never
count and the confirmed currency must match, and `payee_changing` so that only a BATCHED historical import or a
payment-batch item makes a mandate "paid" (the workflow additionally verifies the batch manifest's signature,
`paycheck/ledger/repository.py:mandate_paid_before`). 0014 redefined `confirmed_callback_by` and
`confirmed_callback_users` once more, to mirror `paycheck/policy/records.py:counts_towards` exactly: a signed, live,
fully checked CONFIRMED row of the invoice's payee, amount and currency, through a number of its supplier verified
before the call and not retired then, by a performer who is none of the uploader (0001's version had counted the
uploader), the supplier's creator, the number's proposer and verifier and the payee mandate's proposer, and whose
signing key is still live. 0016 redefined both again for several verification records per number: the number must
have been completely verified before the call, and *every* verifier is excluded. `callback_statement_guard` sorts after `callback_guard` and `callback_sod_guard`, and
`callback_verified_number_guard` after `callback_statement_guard`, so the earlier, more precise refusals still come
first. Triggers are a backstop: the application performs the
same checks first, so in the workflow tests their refusal branches are never reached;
`tests/traceability/test_trace_db_backstops.py` exercises each one directly ([`TRACEABILITY.md`](TRACEABILITY.md)
§3–§4), `tests/workflow/test_review_round2.py` the call-back guards of 0013 and `tests/db/test_verified_numbers_db.py`
every guard and both counting functions of 0014 as redefined by 0016 (the file was updated for two verifiers).

### 4.5 Life-cycle columns instead of deletes

Business rows are never deleted by the application: they are invalidated, superseded, revoked, retired or purged, and
the time is recorded — `approval.invalidated_at` (with reason), `callback_verification.invalidated_at`,
`risk_assessment.superseded_at`, `bank_mandate.superseded_at` and `status`, `supplier_contact.retired_at` (with
`retired_by` and `retire_reason_ct`, 0014) and `verified_at`,
`user_signing_key.revoked_at`, `user_session.revoked_at`, `stored_file.purged_at` (with `storage_name` set to NULL:
`CHECK ((storage_name IS NULL) = (purged_at IS NOT NULL))`), `callback_verification.pii_purged_at`,
`payment_batch.file_purged_at`. The partial unique indexes then apply to the live rows only. Some of these life-cycle
columns are final once set, even for the owner role: `user_signing_key.revoked_at` (`signing_key_guard`, 0011),
`payment_batch.file_purged_at` (`payment_batch_guard`, 0005), invalidation of approvals and call-backs, and a call-back
number's verification and retirement (`supplier_contact_guard`, 0014); `mandate_activation` and
`contact_verification` rows are never updated or deleted at all (`mandate_activation_guard`, 0006;
`contact_verification_guard`, 0014), and since 0014 neither are `supplier_contact` rows — a number is retired, never
deleted, and its ciphertext columns cannot be changed, even by the owner role. **Open action:** retention rule R-12
can therefore not be executed for supplier contact data today; the intended design — an owner-run purge that nulls
the ciphertext columns of retired numbers past retention and stamps a `pii_purged_at` column, which the guard would
permit once — is not implemented ([`governance/RETENTION_SCHEDULE.md`](governance/RETENTION_SCHEDULE.md), R-12). The exceptions are
sessions (deleted 30 days after ending), role assignments (revocation deletes the `user_role` row; the audit chain keeps
the history), TOTP enrolments (deleted on an MFA reset), `extracted_field` rows (replaced on re-analysis; corrections keep
the history in `field_correction`) and domain or sender-address verifications removed from the ledger.

### 4.6 Data volumes and growth

Per invoice the schema writes one `invoice`, up to 14 `extracted_field` rows, one or more `risk_assessment` rows each
with 49 `assessment_feature` rows plus its reasons and rule hits, any call-backs, two approvals, one batch item and
the audit events of each step. `assessment_feature` therefore grows fastest (49 rows per assessment) and `audit_event`
is the other large append-only table. At the proposal's scale (a small finance team, thousands of invoices a year)
both remain small for a single PostgreSQL instance; the audit chain's verification is a streamed O(n) pass
([`OPERATIONS.md`](OPERATIONS.md) §5).

### 4.7 Storage outside the database and retention

| Store | Path | Named by | Database link | Retention (`retention_rule`) |
|---|---|---|---|---|
| Originals and `.eml` files | `<data_dir>/quarantine/` | SHA-256 hex | `stored_file.storage_name` | `invoice_document` 2,190 days `PURGE_FILE`; `email_raw` 90 days `PURGE_FILE` (also nulls sender and subject) |
| Page previews | `<data_dir>/pages/<sha256>/<n>.png`, `<n>.redacted.png` | document SHA-256, page | `document_analysis.page_count` | with the document |
| Payment CSVs (AES-256-GCM ciphertext, AAD `payment_batch\|file\|<batch public_id>`) | `<data_dir>/exports/` | SHA-256 hex of the ciphertext (batches written before encryption: of the plaintext) | `payment_batch.storage_name`; the plaintext's digest in `file_sha256`, bound by the signed manifest | `payment_export` 90 days `PURGE_FILE` → `file_purged_at` (0005) |
| Checkpoint witness | `<data_dir>/checkpoints/witness.jsonl` | — | duplicates `audit_checkpoint` | kept |
| — | — | — | `callback_verification.spoke_to_ct`, `notes_ct` | `callback_notes` 2,190 days `NULLIFY_PII` |
| — | — | — | `user_session` | `session` 30 days `DELETE_ROW` |
| — | — | — | REJECTED `bank_mandate` details | `rejected_mandate` 730 days `NULLIFY_PII`, blind index kept |

## 5. Normalisation

### 5.1 Method

The relations of §3 were checked against the functional dependencies (FDs) of the domain, using Zaniolo's
characterisation of third normal form: R is in 3NF if, for every non-trivial FD X → A that holds in R, X is a superkey
or A is a prime attribute (Zaniolo, 1982); Boyce–Codd normal form (BCNF) drops the second alternative (Date, 2019).
First normal form is read in the modern sense (Date, 2019): an attribute value is atomic with respect to the relational
operators applied to it, so an opaque signed document or a fixed-size box is a single value of a suitable type as long
as the database never queries inside it.

### 5.2 Functional dependencies and the result

Apart from the dependencies on each relation's keys (§3), the domain contributes these FDs and constraints; each was
checked against the relation that contains it.

| FD or dependency | Where it lies | Consequence |
|---|---|---|
| `domain → supplier_id`, `address → supplier_id` | `supplier_domain`, `supplier_sender_address` | key of its own relation: BCNF |
| `(supplier_id, version) → mandate`; `supplier_id → mandate` for ACTIVE rows | `bank_mandate` | both are keys (the second a conditional key, enforced by a partial unique index) |
| `invoice_id → batch_id, mandate_id, amount_pence` | `payment_batch_item` | `invoice_id` is a candidate key; the primary key `(batch_id, invoice_id)` is a superkey chosen for clustering by batch: BCNF |
| `signing_key_id → approver_id`; `assessment_id → invoice_id` | `approval` | transitive: deliberate, checked (§5.3, E5) |
| `current_assessment_id → risk_score, risk_band` | `invoice` | transitive: deliberate cache (§5.3, E1) |
| `payee_mandate_id → supplier_id` (when set) | `invoice` (via `bank_mandate`) | inclusion dependency checked at payment (§5.3, E2) |
| `score → band` (`contracts.band_for_score`) | `risk_assessment` | transitive: deliberate (§5.3, E3) |
| `rule_id → floor, hold, acknowledgement_required` | would make `assessment_rule_hit` violate 2NF — but it **does not hold over time** (§5.3, E4) | — |
| `from_address → from_domain` | `email_message` | deliberate, for minimisation (§5.3, E7) |
| `sha256 → storage_name` | `stored_file` | encoding redundancy (§5.3, E8); in `payment_batch` the storage name is the ciphertext's digest and no longer follows from `file_sha256` |
| `mandate_id → activator_id, activated_at` in `mandate_activation`, equal to `bank_mandate.activated_by, activated_at` | `mandate_activation` | checked redundancy (§5.3, E16) |
| `(user_id, public_key, created_at) → certificate` | `user_signing_key` | derived, checked (§5.3, E17) |
| `callback_id → statement` facts (mandate, account MAC, amount, currency, number, phone MAC, checks, performer, time) | `callback_verification` | checked redundancy (§5.3, E18) |
| `verification_id → contact_id, verifier_id, verified_at` in `contact_verification`; the last record's `verifier_id, verified_at` equal `supplier_contact.verified_by, verified_at` | `contact_verification` | checked redundancy (§5.3, E19) |
| `plaintext → blind index` | `bank_mandate`, `supplier_contact` | derived attribute (§5.3, E9) |

Every other relation is in BCNF: the only determinants are its candidate keys. The composite-key relations
(`user_role`, `toxic_role_pair`, `invoice_state_transition`, `extracted_field`, `assessment_feature`,
`assessment_reason`, `assessment_rule_hit`, `assessment_acknowledgement`, `callback_check`, `approval_acknowledgement`)
have no partial dependencies: each non-key attribute (confidence, value, contribution, rank, passed, …) is a fact about
the whole key. Not deliberately enforced and therefore *not* dependencies: `(supplier_id, invoice_number)` is not
unique because a duplicate invoice is evidence to keep and flag (rule R8), not an error to reject; `vat_number` and
`companies_house_number` are not unique across suppliers, so the database does not prevent two suppliers from sharing
one (the ledger matcher refuses ambiguous matches instead).

### 5.3 Deliberate exceptions

Each departure from BCNF is listed with the reason and with what keeps the copies consistent. Most are
**checked redundancy**: a security-relevant fact is stored twice on purpose so that one copy can be verified against
the other, the opposite of the update anomaly normalisation guards against.

| # | Exception | Why | Kept consistent by |
|---|---|---|---|
| E1 | `invoice.risk_score`, `risk_band` copy the current assessment; `invoice.hold_required` = assessment hold **or** a PROPOSED payee (P-1) **or** a never-paid ACTIVE payee (P-2) | work queues and list views without a join; `hold_required` is the workflow's own decision, read by `invoice_guard` at every gate | written in the same statement as `current_assessment_id`, in the transaction that stores the assessment (`paycheck/ingest/analysis.py:apply_outcome`); not checked by the database |
| E2 | `invoice.supplier_id` and the supplier of `payee_mandate_id` | the supplier is matched before a payee exists, and an unmatched supplier must remain representable | `batch_item_guard` refuses a payee that is not the invoice supplier's ACTIVE mandate (DB-5); the signed statement binds both |
| E3 | `risk_assessment.band` = `band_for_score(score)` | the band is what the operator was shown; it is part of the evidence | application only; a `CHECK` could pin it if the banding is declared permanent |
| E4 | `assessment_rule_hit.floor`, `hold`, `acknowledgement_required` | rule parameters live in code and change between releases; the row records the parameters *as applied*, a temporal snapshot rather than a partial dependency | written once, never updated (no UPDATE grant) |
| E5 | `approval.approver_id` (derivable from the key), `approval.invoice_id` (derivable from the assessment), `approval.statement` (canonical JSON repeating amount, payee MAC, supplier and assessment) and `statement_sha256` | the statement is the signed evidence and must be self-contained; the copies let triggers and the export compare what was signed with what is current | `approval_guard` (key belongs to the approver and is live; assessment is the invoice's current one); export rebuilds the statement and compares bytes (C20) |
| E6 | `payment_batch.item_count`, `total_pence`, `manifest`; `payment_batch_item.mandate_id`, `amount_pence` | the batch is a signed, immutable record of what was paid; its items freeze the terms | `batch_item_guard` (item = authorised terms), manifest signature, `payment_batch_guard` (immutable) |
| E7 | `email_message.from_domain` beside `from_address` | data minimisation: the address and subject are nulled after 90 days while the domain stays for supplier matching and features | retention job |
| E8 | `stored_file.storage_name` = hex of `sha256` | a separate column can be NULL when a file is purged and carries a path-safety `CHECK` (`^[a-f0-9]{64}$`, T39). In `payment_batch` it is no longer redundant: since payment files are encrypted it names the ciphertext, while `file_sha256` is the plaintext's digest the manifest signs | `CHECK ((storage_name IS NULL) = (purged_at IS NOT NULL))`; the application derives the name; a downloaded batch file must match both digests (`paycheck/export/service.py:_read_file`) |
| E9 | blind indexes beside the ciphertexts | random-nonce AEAD makes equality impossible to test in SQL; the index is the only equality-preserving form | written with the ciphertext; `mandate_guard` forbids changing it |
| E10 | `audit_event.seq, occurred_at, actor_user_id, action, object_type, object_id` project fields of the hashed `payload`; `audit_chain_head` aggregates the chain; `audit_checkpoint.head_hash` repeats `audit_event.hash` at `seq` | indexed queries over an append-only log whose canonical form is the payload; the head serialises appends | `audit_append_guard`, `checkpoint_guard`; `paycheck/audit/verify.py` reports any disagreement as `hash_mismatch` |
| E11 | `document_analysis.evidence`, `email_authentication.evidence` (`jsonb`) next to projected columns (`pdf_producer`, `spf_result`, …) | the evidence document is the unit of evidence, versioned by `parser_version` / `analyser_version`, immutable and never queried inside; projected columns serve queries and features. Field values are stripped from the evidence before it is stored | no UPDATE grant; projections written from the same object |
| E12 | `extracted_field` as one row per field, beside the accepted terms in `invoice` (`invoice_number`, dates, `amount_pence`, `currency`) | each extracted value is a fact with its own provenance (confidence, source, page, box, visual check) and protection; the invoice columns are the accepted terms that approvals bind and DB-4 freezes | analysis transaction 2 writes both (`paycheck/ingest/fields.py:replace_fields`, `paycheck/ingest/analysis.py:apply_outcome`); a correction updates both in one transaction (`paycheck/policy/corrections.py`) |
| E13 | `assessment_feature` as name–value rows | feature schemas evolve (`fs-1` → `fs-2`) without DDL; `risk_assessment.feature_schema_hash` identifies the set | `paycheck/policy/assessment.py:persist_assessment` writes one row per feature of the schema in force |
| E14 | `extracted_field.bbox real[4]` | a box is one geometric value, never queried by component | `CHECK (array_length(bbox, 1) = 4)` |
| E15 | `callback_verification.mandate_id`, `amount_pence` | not redundancy: they are the facts the caller confirmed; the invoice may change later, and DB-3 compares them | `callback_guard`, `confirmed_callback_by`, `confirmed_callback_users` |
| E16 | `mandate_activation.activator_id`, `activated_at` repeat `bank_mandate.activated_by`, `activated_at`; `mandate_activation.statement` repeats the mandate's public id, supplier, account blind index, version, source, proposer and activator (0006) | the signed statement is the evidence of who made the details payable and must be self-contained; the copies let the database tie the record to the status change and let Python compare what was signed with what is current | `mandate_activation_required` (same activator and time, at commit), `mandate_activation_guard` (`sha256(statement)`, live key of the activator, immutable); `paycheck/policy/activation.py:activation_problems` rebuilds the statement from the current rows and compares bytes |
| E17 | `user_signing_key.certificate`, `cert_key_id` — a signature over the owner's public id, `public_key` and `created_at` (0011) | a stored public key proves nothing on its own; the certificate proves the server created the key for that user | `signing_key_guard` (the certified columns never change), CHECK `user_signing_key_live_is_certified`; `ApprovalSigningService.certificate_valid` re-checks it against the ring |
| E18 | `callback_verification.statement` repeats the row's call-back, invoice, outcome, mandate, amount, currency, number, performer and time, the account and phone blind indexes and the six checks (0013) | the performer's signed attestation must be self-contained; the copies let the database tie it to its row and Python compare what was signed with what is current | `callback_statement_guard` (the statement describes the row; immutable), `callback_check_guard` (each check equals the signed value); `paycheck/policy/records.py:callbacks_for` rebuilds the statement and compares bytes |
| E19 | the `verifier_id`, `verified_at` of a number's last `contact_verification` record repeat `supplier_contact.verified_by`, `verified_at`; each statement repeats the number's supplier, public id, phone blind index, label, source, proposer and times (0014, 0016) | each verification is the signed evidence that another person checked the number independently; two are needed | `supplier_contact_guard` (verification only together with a matching record), `contact_verification_guard` (hash, statement describes the number, immutable); `paycheck/policy/contact_statement.py:contact_problems` rebuilds the statement and compares bytes |

### 5.4 What normalisation cannot do with encrypted data

Because each ciphertext is bound to its row (§4.2), two rows holding the same account number hold different bytes.
The database therefore cannot enforce any dependency or uniqueness *on* encrypted values — "no two suppliers share an
account" or "the call-back number equals a contact's number" are not expressible as constraints over `_ct` columns.
PayCheck moves such rules to the keyed blind indexes (indexable, comparable) and to application code that decrypts in
memory. `field_name.encrypted` is likewise only reference data: the rule that confidential fields are stored as
ciphertext is enforced by `paycheck/ingest/fields.py:write_field` and the `CHECK ((value_ct IS NULL) <> (value_text IS
NULL))`, not by the flag.

## 6. Feature store

PayCheck has no separate feature-store product; three structures play its roles, and one rule keeps them consistent:
**features are computed once, by one function, from data that existed strictly before the invoice was submitted.**

| Role | Structure | Written by | Read by |
|---|---|---|---|
| Feature definition | `paycheck/contracts.py:FEATURE_SPECS` — schema `fs-2`: 49 features (e-mail 19, document 12, behaviour 14, temporal 4), each with group, polarity, `attacker_controllable` flag and description; `FEATURE_SCHEMA_HASH` | code review | builder, trainer, bundle verification (the manifest pins the hash) |
| Point-in-time context | `paycheck/ledger/history.py:history_for` (prior invoices by `submitted_at`, mandates by activation and proposal time, contacts and domains by `verified_at`, all strictly before `as_of`) | — (computed) | `paycheck/features/builder.py:build_features` |
| Online store (serving and evidence) | `assessment_feature` (`value`, per-feature `contribution`) with `risk_assessment.feature_schema_hash`, `model_id`, `model_sha256`, `scorer` | ingestion, at every assessment | console explanations, analytics, audit |
| Offline store (training) | `reports/features.csv` from `paycheck replay` (the corpus replayed in time order through the real workflow; labels joined by invoice id) | `paycheck/replay/simulate.py` | `python -m paycheck.ml.train`, `paycheck.ml.evaluate` |

Because the replay drives the same builder and the same point-in-time history as production, training and serving
features are identical for the same timeline: no train/serve skew and no label leakage ([`handoff/ml.md`](handoff/ml.md)
§9). The one documented approximation is that "not rejected" is evaluated on the current state when an invoice is
re-assessed after a correction.

**The three views** in `0001_core.sql` are granted to the application but **used by no code or test**:

| View | Definition | Assessment |
|---|---|---|
| `assessment_feature_wide` | one row per assessment with `jsonb_object_agg(feature_name, value)` | a convenient wide (pivoted) read of the online store for analysis; safe |
| `supplier_amount_baseline` | per supplier: count, median, mean, standard deviation, first and last `submitted_at` of non-rejected invoices | aggregates over **all** time, including invoices after the one being scored: not point-in-time correct |
| `supplier_mandate_history` | per supplier: mandates used, last activation, activations in the last 180 days **relative to `now()`**, rejected proposals | depends on the wall clock: the same invoice gives different values on different days |

The last two would leak future information into training data if used as features, which is why the builder computes
its baselines from `history_for` instead. They are suitable only for current-state reporting; renaming them as
reporting views, or dropping them, would prevent accidental use.

## References

* Codd, E.F. (1972) 'Further normalization of the data base relational model', in Rustin, R. (ed.) *Data Base
  Systems*. Englewood Cliffs, NJ: Prentice-Hall, pp. 33–64.
* Date, C.J. (2019) *Database Design and Relational Theory: Normal Forms and All That Jazz*. 2nd edn. Berkeley, CA:
  Apress.
* Kent, W. (1983) 'A simple guide to five normal forms in relational database theory', *Communications of the ACM*,
  26(2), pp. 120–125.
* Zaniolo, C. (1982) 'A new normal form for the design of relational database schemata', *ACM Transactions on
  Database Systems*, 7(3), pp. 489–499.
* PostgreSQL Global Development Group (2025) *PostgreSQL 16 Documentation*: §5.8 Privileges, §39 Triggers,
  `CREATE CONSTRAINT TRIGGER`.

## Appendix A. Column catalogue

Generated from `db/migrations/*.sql` with every `ALTER TABLE` applied; "Since" is the migration that introduced the
column (`0001/0003` = created in 0001, nullability changed in 0003). Encrypted and blind-index columns are marked.

#### `role`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `role_code` | text | no | `PRIMARY KEY CHECK (role_code ~ '^[A-Z_]{3,32}$')` | 0001 |
| `description` | text | no |  | 0001 |

#### `toxic_role_pair`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `role_a` | text | no | `REFERENCES role` | 0001 |
| `role_b` | text | no | `REFERENCES role` | 0001 |

Table constraints: `PRIMARY KEY (role_a, role_b)`; `CHECK (role_a < role_b)`.

#### `invoice_state`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `state` | text | no | `PRIMARY KEY CHECK (state ~ '^[A-Z0-9_]{3,32}$')` | 0001 |
| `is_terminal` | boolean | no |  | 0001 |

#### `invoice_state_transition`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `from_state` | text | no | `REFERENCES invoice_state` | 0001 |
| `to_state` | text | no | `REFERENCES invoice_state` | 0001 |

Table constraints: `PRIMARY KEY (from_state, to_state)`.

#### `reason_code`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `reason_code` | text | no | `PRIMARY KEY CHECK (reason_code ~ '^[A-Z0-9_]{3,40}$')` | 0001 |
| `title` | text | no |  | 0001 |
| `severity` | text | no | `CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical'))` | 0001 |
| `description` | text | no |  | 0001 |

#### `field_name`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `field_name` | text | no | `PRIMARY KEY CHECK (field_name ~ '^[a-z_]{2,32}$')` | 0001 |
| `encrypted` | boolean | no |  | 0001 |

#### `schema_migration`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `version` | text | no | `PRIMARY KEY` | 0001 |
| `sha256` | text | no | `CHECK (sha256 ~ '^[0-9a-f]{64}$')` | 0001 |
| `applied_at` | timestamptz | no | `DEFAULT now()` | 0001 |

#### `retention_rule`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `data_class` | text | no | `PRIMARY KEY CHECK (data_class ~ '^[a-z_]{3,40}$')` | 0001 |
| `retain_days` | integer | no | `CHECK (retain_days > 0)` | 0001 |
| `action` | text | no | `CHECK (action IN ('PURGE_FILE', 'NULLIFY_PII', 'DELETE_ROW'))` | 0001 |
| `legal_basis` | text | no |  | 0001 |

#### `app_user`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `user_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `username` | text | no | `UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,63}$')` | 0001 |
| `display_name` | text | no | `CHECK (char_length(display_name) BETWEEN 1 AND 128)` | 0001 |
| `password_hash` | text | no | `CHECK (password_hash LIKE '$argon2id$%')` | 0001 |
| `password_changed_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `is_active` | boolean | no | `DEFAULT true` | 0001 |
| `failed_login_count` | integer | no | `DEFAULT 0 CHECK (failed_login_count >= 0)` | 0001 |
| `locked_until` | timestamptz | yes |  | 0001 |
| `created_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `created_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |
| `must_change_password` | boolean | no | `DEFAULT false` | 0002 |

#### `user_role`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `user_id` | bigint | no | `REFERENCES app_user ON DELETE CASCADE` | 0001 |
| `role_code` | text | no | `REFERENCES role` | 0001 |
| `granted_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |
| `granted_at` | timestamptz | no | `DEFAULT now()` | 0001 |

Table constraints: `PRIMARY KEY (user_id, role_code)`.

#### `mfa_totp`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `user_id` | bigint | no | `PRIMARY KEY REFERENCES app_user ON DELETE CASCADE` | 0001 |
| `secret_ct` | bytea | no |  **AES-256-GCM (PCE1)** | 0001 |
| `confirmed_at` | timestamptz | yes |  | 0001 |
| `last_used_step` | bigint | no | `DEFAULT 0 CHECK (last_used_step >= 0)` | 0001 |
| `created_at` | timestamptz | no | `DEFAULT now()` | 0001 |

#### `user_signing_key`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `signing_key_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `user_id` | bigint | no | `REFERENCES app_user` | 0001 |
| `public_key` | bytea | no | `UNIQUE CHECK (octet_length(public_key) = 32)` | 0001 |
| `wrapped_private_key` | bytea | no | `CHECK (octet_length(wrapped_private_key) BETWEEN 60 AND 512)` **wrapped (§5 of SECURITY.md)** | 0001 |
| `kdf_salt` | bytea | no | `CHECK (octet_length(kdf_salt) = 16)` | 0001 |
| `kdf_params` | text | no | `CHECK (kdf_params LIKE 'argon2id$v=19$%')` | 0001 |
| `wrap_key_id` | text | no | `CHECK (wrap_key_id ~ '^[A-Za-z0-9]{1,16}$')` | 0001 |
| `created_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `revoked_at` | timestamptz | yes |  | 0001 |
| `certificate` | bytea | yes | `CHECK (certificate IS NULL OR octet_length(certificate) = 64)` **Ed25519 certificate by the key ring** | 0011 |
| `cert_key_id` | text | yes | `CHECK (cert_key_id IS NULL OR cert_key_id ~ '^[A-Za-z0-9]{1,16}$')` | 0011 |

Table constraints: `CONSTRAINT user_signing_key_live_is_certified CHECK (revoked_at IS NOT NULL OR (certificate IS NOT NULL AND cert_key_id IS NOT NULL)) (0011)`. Migration 0011 revoked every key that was live when it ran (`UPDATE … SET revoked_at = now() WHERE revoked_at IS NULL`).

#### `user_session`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `session_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `token_hash` | bytea | no | `UNIQUE CHECK (octet_length(token_hash) = 32)` | 0001 |
| `user_id` | bigint | no | `REFERENCES app_user ON DELETE CASCADE` | 0001 |
| `stage` | text | no |  | 0001 |
| `csrf_token_hash` | bytea | no | `CHECK (octet_length(csrf_token_hash) = 32)` | 0001 |
| `created_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `last_seen_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `idle_expires_at` | timestamptz | no |  | 0001 |
| `absolute_expires_at` | timestamptz | no |  | 0001 |
| `client_hash` | bytea | yes | `CHECK (client_hash IS NULL OR octet_length(client_hash) = 32)` | 0001 |
| `revoked_at` | timestamptz | yes |  | 0001 |
| `revoke_reason` | text | yes | `CHECK (revoke_reason IS NULL OR char_length(revoke_reason) <= 64)` | 0001 |
| `mfa_verified_at` | timestamptz | yes |  | 0010 |

Table constraints: `CHECK (idle_expires_at <= absolute_expires_at)`; `CONSTRAINT user_session_stage_check CHECK (stage IN ('password_change_required', 'password_verified', 'mfa_enrolment', 'mfa_verified')) (0010)`; `CONSTRAINT user_session_mfa_before_verified CHECK (stage <> 'mfa_verified' OR mfa_verified_at IS NOT NULL) (0010)`.

#### `supplier`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `supplier_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `legal_name` | text | no | `CHECK (char_length(legal_name) BETWEEN 1 AND 200)` | 0001 |
| `trading_name` | text | yes | `CHECK (trading_name IS NULL OR char_length(trading_name) BETWEEN 1 AND 200)` | 0001 |
| `companies_house_number` | text | yes | `CHECK (companies_house_number IS NULL OR companies_house_number ~ '^[A-Z0-9]{8}$')` | 0001 |
| `vat_number` | text | yes | `CHECK (vat_number IS NULL OR vat_number ~ '^GB([0-9]{9}\|GD[0-9]{3}\|HA[0-9]{3})$')` | 0001 |
| `is_sole_trader` | boolean | no | `DEFAULT false` | 0001 |
| `status` | text | no | `DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED'))` | 0001 |
| `created_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `created_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |

#### `supplier_domain`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `domain` | text | no | `PRIMARY KEY CHECK (domain = lower(domain) AND domain ~ '^[a-z0-9]([a-z0-9.-]{1,251}[a-z0-9])?$')` | 0001 |
| `supplier_id` | bigint | no | `REFERENCES supplier` | 0001 |
| `verified_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `verified_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |

#### `supplier_sender_address`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `address` | text | no | `PRIMARY KEY CHECK (address = lower(address) AND char_length(address) BETWEEN 3 AND 320 AND address ~ '^[^@[:space:]]+@[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$')` | 0003 |
| `supplier_id` | bigint | no | `REFERENCES supplier` | 0003 |
| `verified_at` | timestamptz | no | `DEFAULT now()` | 0003 |
| `verified_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0003 |

#### `supplier_contact`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `contact_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `supplier_id` | bigint | no | `REFERENCES supplier` | 0001 |
| `label` | text | no | `CHECK (char_length(label) BETWEEN 1 AND 200)` (`supplier_contact_label_check`, 1..80 until 0014) | 0001/0014 |
| `contact_name_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001 |
| `phone_ct` | bytea | no |  **AES-256-GCM (PCE1)** | 0001 |
| `phone_bidx` | bytea | no | `CHECK (octet_length(phone_bidx) = 32)` **HMAC-SHA-256 blind index** | 0001 |
| `is_callback_number` | boolean | no | `DEFAULT true` | 0001 |
| `verified_at` | timestamptz | yes | NULL while pending (0014: `NOT NULL DEFAULT now()` dropped) | 0001/0014 |
| `verified_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |
| `retired_at` | timestamptz | yes |  | 0001 |
| `source` | text | no | `DEFAULT 'OTHER'`; `CHECK (source IN ('SIGNED_CONTRACT', 'OFFICIAL_WEBSITE', 'PUBLIC_DIRECTORY', 'PRIOR_VERIFIED_CORRESPONDENCE', 'OTHER', 'HISTORICAL_IMPORT'))` | 0014 |
| `source_note_ct` | bytea | yes | `CHECK (… octet_length ≤ 8192)` **AES-256-GCM (PCE1)** | 0014 |
| `proposed_by` | bigint | yes | `REFERENCES app_user (user_id)` (NULL only for an import) | 0014 |
| `proposed_at` | timestamptz | no | `DEFAULT now()` | 0014 |
| `retired_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0014 |
| `retire_reason_ct` | bytea | yes | `CHECK (… octet_length ≤ 8192)` **AES-256-GCM (PCE1)** | 0014 |
| `verifications_required` | smallint | no | `DEFAULT 2`; `CHECK (verifications_required BETWEEN 1 AND 5)`; immutable (`supplier_contact_guard`) | 0016 |

Table constraints (0014): `supplier_contact_verified_pair CHECK (verified_by IS NULL OR verified_at IS NOT NULL)`. Rows
written before 0014 became pending: their `verified_at`/`verified_by` moved to `proposed_at`/`proposed_by`. 0016 set
`verified_at`/`verified_by` back to NULL for every unretired, non-imported number with fewer distinct verifiers than
`verifications_required`; its existing record stays as the first verification. Grants:
`paycheck_app` SELECT, INSERT, UPDATE (`retired_at`; since 0014 also `verified_at`, `verified_by`, `retired_by`,
`retire_reason_ct`); trigger `supplier_contact_guard`.

#### `contact_verification`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `verification_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0016 |
| `contact_id` | bigint | no | `REFERENCES supplier_contact` (the primary key until 0016) | 0014/0016 |
| `verifier_id` | bigint | yes | `REFERENCES app_user (user_id)` (NULL for a ledger import) | 0014 |
| `signing_key_id` | bigint | yes | `REFERENCES user_signing_key` (the verifier's key) | 0014 |
| `import_key_id` | text | yes | `CHECK (import_key_id ~ '^[A-Za-z0-9]{1,16}$')` (root key id of the `ledger-import-signing` key) | 0014 |
| `source` | text | no | the five `ContactSource` values or `HISTORICAL_IMPORT` (the verifier's own source) | 0014 |
| `source_note_ct` | bytea | yes | `CHECK (… octet_length ≤ 8192)` **AES-256-GCM (PCE1)** | 0014 |
| `statement` | bytea | no | `CHECK (octet_length(statement) BETWEEN 16 AND 8192)` **the verifier's `PAYCHECK-CONTACT-VERIFICATION-V1` statement** | 0014 |
| `statement_sha256` | bytea | no | `CHECK (octet_length(statement_sha256) = 32)` | 0014 |
| `signature` | bytea | no | `CHECK (octet_length(signature) = 64)` **Ed25519** | 0014 |
| `verified_at` | timestamptz | no |  | 0014 |

Table constraints: `CHECK ((verifier_id IS NOT NULL AND signing_key_id IS NOT NULL AND import_key_id IS NULL AND source <> 'HISTORICAL_IMPORT' AND source_note_ct IS NOT NULL) OR (verifier_id IS NULL AND signing_key_id IS NULL AND import_key_id IS NOT NULL AND source = 'HISTORICAL_IMPORT' AND source_note_ct IS NULL))`. Indexes (0016): `contact_verification_contact (contact_id)`, `UNIQUE contact_verification_one_per_verifier (contact_id, verifier_id) WHERE verifier_id IS NOT NULL`, `UNIQUE contact_verification_one_import (contact_id) WHERE import_key_id IS NOT NULL`. Grants: `paycheck_app` SELECT, INSERT; `paycheck_auditor` SELECT; trigger `contact_verification_guard`.

#### `bank_mandate`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `mandate_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `supplier_id` | bigint | no | `REFERENCES supplier` | 0001 |
| `version` | integer | no | `CHECK (version >= 1)` | 0001 |
| `sort_code_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001 |
| `account_number_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001 |
| `iban_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001 |
| `account_name_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001 |
| `account_bidx` | bytea | no | `CHECK (octet_length(account_bidx) = 32)` **HMAC-SHA-256 blind index** | 0001 |
| `status` | text | no | `CHECK (status IN ('PROPOSED', 'ACTIVE', 'SUPERSEDED', 'REJECTED'))` | 0001 |
| `source` | text | no | `CHECK (source IN ('ONBOARDING', 'INVOICE', 'HISTORICAL_IMPORT', 'MANUAL'))` | 0001 |
| `proposed_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `proposed_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |
| `activated_at` | timestamptz | yes |  | 0001 |
| `activated_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |
| `superseded_at` | timestamptz | yes |  | 0001 |
| `evidence_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0003 |

Table constraints: `UNIQUE (supplier_id, version)`; `CHECK (status = 'REJECTED' OR (sort_code_ct IS NOT NULL AND account_number_ct IS NOT NULL) OR iban_ct IS NOT NULL)`; `CHECK (status NOT IN ('ACTIVE', 'SUPERSEDED') OR activated_at IS NOT NULL)`.

#### `mandate_activation`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `mandate_id` | bigint | no | `PRIMARY KEY REFERENCES bank_mandate` | 0006 |
| `activator_id` | bigint | yes | `REFERENCES app_user (user_id)` (NULL for a ledger import) | 0006 |
| `signing_key_id` | bigint | yes | `REFERENCES user_signing_key` (the activator's key) | 0006 |
| `import_key_id` | text | yes | `CHECK (import_key_id ~ '^[A-Za-z0-9]{1,16}$')` (root key id of the `ledger-import-signing` key) | 0006 |
| `statement` | bytea | no | `CHECK (octet_length(statement) BETWEEN 16 AND 8192)` | 0006 |
| `statement_sha256` | bytea | no | `CHECK (octet_length(statement_sha256) = 32)` | 0006 |
| `signature` | bytea | no | `CHECK (octet_length(signature) = 64)` | 0006 |
| `activated_at` | timestamptz | no |  | 0006 |

Table constraints: `CHECK ((activator_id IS NOT NULL AND signing_key_id IS NOT NULL AND import_key_id IS NULL) OR (activator_id IS NULL AND signing_key_id IS NULL AND import_key_id IS NOT NULL))`. Grants: `paycheck_app` SELECT, INSERT; `paycheck_auditor` SELECT.

#### `stored_file`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `file_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `sha256` | bytea | no | `UNIQUE CHECK (octet_length(sha256) = 32)` | 0001 |
| `media_type` | text | no | `CHECK (media_type IN ('application/pdf', 'image/png', 'image/jpeg', 'message/rfc822'))` | 0001 |
| `size_bytes` | integer | no | `CHECK (size_bytes > 0 AND size_bytes <= 26214400)` | 0001 |
| `storage_name` | text | yes | `UNIQUE CHECK (storage_name IS NULL OR storage_name ~ '^[a-f0-9]{64}$')` | 0001 |
| `uploaded_by` | bigint | no | `REFERENCES app_user (user_id)` | 0001 |
| `uploaded_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `purged_at` | timestamptz | yes |  | 0001 |

Table constraints: `CHECK ((storage_name IS NULL) = (purged_at IS NOT NULL))`.

#### `document_analysis`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `file_id` | bigint | no | `PRIMARY KEY REFERENCES stored_file` | 0001 |
| `page_count` | smallint | no | `CHECK (page_count >= 0)` | 0001 |
| `ocr_used` | boolean | no |  | 0001 |
| `ocr_mean_confidence` | real | yes | `CHECK (ocr_mean_confidence IS NULL OR ocr_mean_confidence BETWEEN 0 AND 1)` | 0001 |
| `text_chars` | integer | no | `CHECK (text_chars >= 0)` | 0001 |
| `pdf_producer` | text | yes | `CHECK (pdf_producer IS NULL OR char_length(pdf_producer) <= 256)` | 0001 |
| `pdf_incremental_updates` | smallint | yes | `CHECK (pdf_incremental_updates IS NULL OR pdf_incremental_updates >= 0)` | 0001 |
| `pdf_active_content` | boolean | yes |  | 0001 |
| `evidence` | jsonb | no |  | 0001 |
| `parser_version` | text | no |  | 0001 |
| `duration_ms` | integer | no | `CHECK (duration_ms >= 0)` | 0001 |
| `analysed_at` | timestamptz | no | `DEFAULT now()` | 0001 |

#### `email_message`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `message_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `file_id` | bigint | no | `UNIQUE REFERENCES stored_file` | 0001 |
| `rfc_message_id` | text | yes | `CHECK (rfc_message_id IS NULL OR char_length(rfc_message_id) <= 998)` | 0001 |
| `from_address` | text | yes | `CHECK (from_address IS NULL OR char_length(from_address) <= 320)` | 0001 |
| `from_domain` | text | yes | `CHECK (from_domain IS NULL OR char_length(from_domain) <= 253)` | 0001 |
| `reply_to_domain` | text | yes | `CHECK (reply_to_domain IS NULL OR char_length(reply_to_domain) <= 253)` | 0001 |
| `return_path_domain` | text | yes | `CHECK (return_path_domain IS NULL OR char_length(return_path_domain) <= 253)` | 0001 |
| `subject` | text | yes | `CHECK (subject IS NULL OR char_length(subject) <= 998)` | 0001 |
| `sent_at` | timestamptz | yes |  | 0001 |
| `received_at` | timestamptz | no |  | 0001 |
| `from_display_name` | text | yes | `CHECK (from_display_name IS NULL OR char_length(from_display_name) <= 256)` | 0003 |

#### `email_authentication`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `message_id` | bigint | no | `PRIMARY KEY REFERENCES email_message ON DELETE CASCADE` | 0001 |
| `spf_result` | text | no | `CHECK (spf_result IN ('pass','fail','softfail','neutral','none','temperror','permerror','policy'))` | 0001 |
| `spf_domain` | text | yes |  | 0001 |
| `dkim_result` | text | no | `CHECK (dkim_result IN ('pass','fail','softfail','neutral','none','temperror','permerror','policy'))` | 0001 |
| `dkim_domain` | text | yes |  | 0001 |
| `dmarc_result` | text | no | `CHECK (dmarc_result IN ('pass','fail','none','temperror','permerror'))` | 0001 |
| `dmarc_policy` | text | yes | `CHECK (dmarc_policy IS NULL OR dmarc_policy IN ('none', 'quarantine', 'reject'))` | 0001 |
| `dmarc_spf_aligned` | boolean | no |  | 0001 |
| `dmarc_dkim_aligned` | boolean | no |  | 0001 |
| `lookalike_reference_domain` | text | yes |  | 0001 |
| `lookalike_score` | real | yes | `CHECK (lookalike_score IS NULL OR lookalike_score BETWEEN 0 AND 1)` | 0001 |
| `domain_age_days` | integer | yes |  | 0001 |
| `evidence` | jsonb | no |  | 0001 |
| `analyser_version` | text | no |  | 0001 |
| `analysed_at` | timestamptz | no |  | 0001 |

#### `invoice`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `invoice_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `source` | text | no | `CHECK (source IN ('UPLOAD', 'HISTORICAL_IMPORT'))` | 0001 |
| `supplier_id` | bigint | yes | `REFERENCES supplier` | 0001 |
| `file_id` | bigint | yes | `REFERENCES stored_file` | 0001 |
| `message_id` | bigint | yes | `REFERENCES email_message` | 0001 |
| `invoice_number` | text | yes | `CHECK (invoice_number IS NULL OR char_length(invoice_number) <= 64)` | 0001 |
| `invoice_date` | date | yes |  | 0001 |
| `due_date` | date | yes |  | 0001 |
| `currency` | char(3) | no | `DEFAULT 'GBP' CHECK (currency ~ '^[A-Z]{3}$')` | 0001 |
| `amount_pence` | bigint | yes | `CHECK (amount_pence IS NULL OR (amount_pence > 0 AND amount_pence < 100000000000))` | 0001 |
| `payee_mandate_id` | bigint | yes | `REFERENCES bank_mandate` | 0001 |
| `bank_details_changed` | boolean | no | `DEFAULT false` | 0001 |
| `document_producer` | text | yes | `CHECK (document_producer IS NULL OR char_length(document_producer) <= 256)` | 0001 |
| `state` | text | no | `DEFAULT 'RECEIVED' REFERENCES invoice_state` | 0001 |
| `state_version` | integer | no | `DEFAULT 0 CHECK (state_version >= 0)` | 0001 |
| `hold_required` | boolean | no | `DEFAULT false` | 0001 |
| `risk_score` | smallint | yes | `CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100)` | 0001 |
| `risk_band` | text | yes | `CHECK (risk_band IS NULL OR risk_band IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))` | 0001 |
| `current_assessment_id` | bigint | yes |  | 0001 |
| `uploaded_by` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |
| `submitted_at` | timestamptz | no |  | 0001 |
| `created_at` | timestamptz | no | `DEFAULT now()` | 0001 |

Table constraints: `CHECK (source = 'HISTORICAL_IMPORT' OR (file_id IS NOT NULL AND uploaded_by IS NOT NULL))`; `CONSTRAINT invoice_current_assessment_fk FOREIGN KEY (current_assessment_id) REFERENCES risk_assessment DEFERRABLE INITIALLY DEFERRED (0001)`.

#### `extracted_field`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `invoice_id` | bigint | no | `REFERENCES invoice ON DELETE CASCADE` | 0001 |
| `field_name` | text | no | `REFERENCES field_name` | 0001 |
| `value_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001 |
| `value_text` | text | yes | `CHECK (value_text IS NULL OR char_length(value_text) <= 512)` | 0001 |
| `confidence` | real | no | `CHECK (confidence BETWEEN 0 AND 1)` | 0001 |
| `source` | text | no | `CHECK (source IN ('text-layer', 'ocr', 'operator'))` | 0001 |
| `validation` | text | no | `CHECK (validation IN ('valid', 'invalid', 'unchecked'))` | 0001 |
| `page` | smallint | yes | `CHECK (page IS NULL OR page >= 0)` | 0001 |
| `bbox` | real[] | yes | `CHECK (bbox IS NULL OR array_length(bbox, 1) = 4)` | 0001 |
| `visual_check` | text | no | `DEFAULT 'not-applicable' CHECK (visual_check IN ('verified', 'override', 'hidden-candidate', 'unconfirmed', 'skipped', 'not-applicable'))` | 0003 |

Table constraints: `PRIMARY KEY (invoice_id, field_name)`; `CHECK ((value_ct IS NULL) <> (value_text IS NULL))`.

#### `field_correction`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `correction_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `invoice_id` | bigint | no | `REFERENCES invoice ON DELETE CASCADE` | 0001 |
| `field_name` | text | no | `REFERENCES field_name` | 0001 |
| `old_value_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001 |
| `new_value_ct` | bytea | no |  **AES-256-GCM (PCE1)** | 0001 |
| `corrected_by` | bigint | no | `REFERENCES app_user (user_id)` | 0001 |
| `corrected_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `public_id` | uuid | no | `DEFAULT gen_random_uuid()` | 0004 |
| `reason_ct` | bytea | yes | `CHECK (reason_ct IS NULL OR octet_length(reason_ct) <= 4096)` **AES-256-GCM (PCE1)** | 0004 |

Table constraints: `CONSTRAINT field_correction_public_id_key UNIQUE (public_id) (0004)`; `CONSTRAINT field_correction_reason_encrypted CHECK (reason_ct IS NOT NULL) NOT VALID (0004)`.

#### `invoice_rejection`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `rejection_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0003 |
| `public_id` | uuid | no | `UNIQUE` | 0003 |
| `invoice_id` | bigint | no | `UNIQUE REFERENCES invoice` | 0003 |
| `rejected_by` | bigint | no | `REFERENCES app_user (user_id)` | 0003 |
| `rejected_at` | timestamptz | no |  | 0003 |
| `reason_ct` | bytea | no |  **AES-256-GCM (PCE1)** | 0003 |
| `reason_sha256` | bytea | no | `CHECK (octet_length(reason_sha256) = 32)` | 0003 |

#### `risk_assessment`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `assessment_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `invoice_id` | bigint | no | `REFERENCES invoice ON DELETE CASCADE` | 0001 |
| `score` | smallint | no | `CHECK (score BETWEEN 0 AND 100)` | 0001 |
| `band` | text | no | `CHECK (band IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))` | 0001 |
| `ml_probability` | real | yes | `CHECK (ml_probability IS NULL OR ml_probability BETWEEN 0 AND 1)` | 0001 |
| `anomaly_score` | real | yes |  | 0001 |
| `anomaly_flag` | boolean | no | `DEFAULT false` | 0001 |
| `rule_floor` | smallint | no | `CHECK (rule_floor BETWEEN 0 AND 100)` | 0001 |
| `hold_required` | boolean | no |  | 0001 |
| `model_id` | text | yes |  | 0001 |
| `model_sha256` | text | yes | `CHECK (model_sha256 IS NULL OR model_sha256 ~ '^[0-9a-f]{64}$')` | 0001 |
| `scorer` | text | no | `CHECK (scorer IN ('native', 'python', 'rules-only'))` | 0001 |
| `feature_schema_hash` | text | no | `CHECK (feature_schema_hash ~ '^[0-9a-f]{64}$')` | 0001 |
| `assessed_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `superseded_at` | timestamptz | yes |  | 0001 |
| `ml_score` | smallint | yes | `CHECK (ml_score IS NULL OR ml_score BETWEEN 0 AND 100)` | 0003 |
| `hold_threshold_applied` | smallint | yes | `CHECK (hold_threshold_applied IS NULL OR hold_threshold_applied BETWEEN 0 AND 100)` | 0003 |

#### `assessment_feature`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `assessment_id` | bigint | no | `REFERENCES risk_assessment ON DELETE CASCADE` | 0001 |
| `feature_name` | text | no | `CHECK (feature_name ~ '^[a-z0-9_]{2,48}$')` | 0001 |
| `value` | double precision | no |  | 0001 |
| `contribution` | double precision | yes |  | 0001 |

Table constraints: `PRIMARY KEY (assessment_id, feature_name)`.

#### `assessment_reason`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `assessment_id` | bigint | no | `REFERENCES risk_assessment ON DELETE CASCADE` | 0001 |
| `reason_code` | text | no | `REFERENCES reason_code` | 0001 |
| `source` | text | no | `CHECK (source IN ('rule', 'model', 'anomaly'))` | 0001 |
| `contribution` | double precision | no |  | 0001 |
| `rank` | smallint | no | `CHECK (rank >= 1)` | 0001 |
| `detail` | text | yes | `CHECK (detail IS NULL OR char_length(detail) <= 500)` | 0001 |

Table constraints: `PRIMARY KEY (assessment_id, reason_code, source)`.

#### `assessment_rule_hit`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `assessment_id` | bigint | no | `REFERENCES risk_assessment ON DELETE CASCADE` | 0001 |
| `rule_id` | text | no | `CHECK (rule_id ~ '^R[0-9]{1,2}_[A-Z0-9_]{2,40}$')` | 0001 |
| `reason_code` | text | no | `REFERENCES reason_code` | 0001 |
| `floor` | smallint | no | `CHECK (floor BETWEEN 0 AND 100)` | 0001 |
| `hold` | boolean | no |  | 0001 |
| `acknowledgement_required` | boolean | no |  | 0001 |

Table constraints: `PRIMARY KEY (assessment_id, rule_id)`.

#### `assessment_acknowledgement`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `assessment_id` | bigint | no | `REFERENCES risk_assessment ON DELETE CASCADE` | 0003 |
| `reason_code` | text | no | `REFERENCES reason_code` | 0003 |

Table constraints: `PRIMARY KEY (assessment_id, reason_code)`.

#### `callback_verification`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `callback_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `invoice_id` | bigint | no | `REFERENCES invoice` | 0001 |
| `mandate_id` | bigint | no | `REFERENCES bank_mandate` | 0001 |
| `contact_id` | bigint | no | `REFERENCES supplier_contact` | 0001 |
| `amount_pence` | bigint | no | `CHECK (amount_pence > 0)` | 0001 |
| `performed_by` | bigint | no | `REFERENCES app_user (user_id)` | 0001 |
| `performed_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `outcome` | text | no | `CHECK (outcome IN ('CONFIRMED', 'DENIED', 'NO_ANSWER'))` | 0001 |
| `spoke_to_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001/0003 |
| `notes_ct` | bytea | yes |  **AES-256-GCM (PCE1)** | 0001 |
| `invalidated_at` | timestamptz | yes |  | 0001 |
| `pii_purged_at` | timestamptz | yes |  | 0003 |
| `currency` | char(3) | yes | `CHECK (currency IS NULL OR currency ~ '^[A-Z]{3}$')` — completes the binding of `amount_pence` | 0013 |
| `statement` | bytea | yes | `CHECK (statement IS NULL OR octet_length(statement) BETWEEN 16 AND 8192)` **the performer's call-back statement** | 0013 |
| `statement_sha256` | bytea | yes | `CHECK (statement_sha256 IS NULL OR octet_length(statement_sha256) = 32)`; unique index `callback_statement_digest` | 0013 |
| `signature` | bytea | yes | `CHECK (signature IS NULL OR octet_length(signature) = 64)` **Ed25519 (`PAYCHECK-CALLBACK-V1`)** | 0013 |
| `signing_key_id` | bigint | yes | `REFERENCES user_signing_key` | 0013 |

Table constraints: `CONSTRAINT callback_spoke_to_present CHECK (spoke_to_ct IS NOT NULL OR pii_purged_at IS NOT NULL) (0003)`.
Rows written before 0013 keep NULL attestation columns and never count; every new row needs all of them
(`callback_statement_guard`).

#### `callback_check`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `callback_id` | bigint | no | `REFERENCES callback_verification ON DELETE CASCADE` | 0001 |
| `check_code` | text | no | `CHECK (check_code IN ( 'USED_NUMBER_ON_FILE', 'IGNORED_INVOICE_CONTACT_DETAILS', 'CONFIRMED_SORT_CODE', 'CONFIRMED_ACCOUNT_NUMBER', 'CONFIRMED_ACCOUNT_NAME', 'CONFIRMED_AMOUNT'))` | 0001 |
| `passed` | boolean | no |  | 0001 |

Table constraints: `PRIMARY KEY (callback_id, check_code)`.

#### `approval`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `approval_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `invoice_id` | bigint | no | `REFERENCES invoice` | 0001 |
| `stage` | smallint | no | `CHECK (stage IN (1, 2))` | 0001 |
| `decision` | text | no | `CHECK (decision IN ('APPROVE', 'REJECT'))` | 0001 |
| `approver_id` | bigint | no | `REFERENCES app_user (user_id)` | 0001 |
| `signing_key_id` | bigint | no | `REFERENCES user_signing_key` | 0001 |
| `assessment_id` | bigint | no | `REFERENCES risk_assessment` | 0001 |
| `statement` | bytea | no | `CHECK (octet_length(statement) BETWEEN 16 AND 8192)` | 0001 |
| `statement_sha256` | bytea | no | `CHECK (octet_length(statement_sha256) = 32)` | 0001 |
| `signature` | bytea | no | `CHECK (octet_length(signature) = 64)` | 0001 |
| `signed_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `invalidated_at` | timestamptz | yes |  | 0001 |
| `invalidation_reason` | text | yes | `CHECK (invalidation_reason IS NULL OR char_length(invalidation_reason) <= 200)` | 0001 |
| `comment_ct` | bytea | yes | `CHECK (comment_ct IS NULL OR octet_length(comment_ct) <= 10240)` **AES-256-GCM (PCE1)** | 0004 |

#### `approval_acknowledgement`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `approval_id` | bigint | no | `REFERENCES approval ON DELETE CASCADE` | 0001 |
| `reason_code` | text | no | `REFERENCES reason_code` | 0001 |

Table constraints: `PRIMARY KEY (approval_id, reason_code)`.

#### `payment_batch`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `batch_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `public_id` | uuid | no | `UNIQUE DEFAULT gen_random_uuid()` | 0001 |
| `created_by` | bigint | no | `REFERENCES app_user (user_id)` | 0001 |
| `created_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `payment_date` | date | no |  | 0001 |
| `item_count` | integer | no | `CHECK (item_count > 0)` | 0001 |
| `total_pence` | bigint | no | `CHECK (total_pence > 0)` | 0001 |
| `file_sha256` | bytea | no | `CHECK (octet_length(file_sha256) = 32)` | 0001 |
| `manifest` | bytea | no |  | 0001 |
| `signature` | bytea | no | `CHECK (octet_length(signature) = 64)` | 0001 |
| `signing_key_id` | text | no | `CHECK (signing_key_id ~ '^[A-Za-z0-9]{1,16}$')` | 0001 |
| `storage_name` | text | no | `UNIQUE CHECK (storage_name ~ '^[a-f0-9]{64}$')` | 0001 |
| `file_purged_at` | timestamptz | yes | `CHECK (file_purged_at IS NULL OR file_purged_at >= created_at)` | 0005 |

#### `payment_batch_item`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `batch_id` | bigint | no | `REFERENCES payment_batch` | 0001 |
| `invoice_id` | bigint | no | `UNIQUE REFERENCES invoice` | 0001 |
| `mandate_id` | bigint | no | `REFERENCES bank_mandate` | 0001 |
| `amount_pence` | bigint | no | `CHECK (amount_pence > 0)` | 0001 |

Table constraints: `PRIMARY KEY (batch_id, invoice_id)`.

#### `audit_chain_head`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `singleton` | boolean | no | `PRIMARY KEY DEFAULT true CHECK (singleton)` | 0001 |
| `last_seq` | bigint | no | `CHECK (last_seq >= 0)` | 0001 |
| `last_hash` | bytea | no | `CHECK (octet_length(last_hash) = 32)` | 0001 |

#### `audit_event`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `seq` | bigint | no | `PRIMARY KEY CHECK (seq >= 1)` | 0001 |
| `occurred_at` | timestamptz | no |  | 0001 |
| `actor_user_id` | bigint | yes | `REFERENCES app_user (user_id)` | 0001 |
| `action` | text | no | `CHECK (action ~ '^[a-z][a-z0-9_.]{2,63}$')` | 0001 |
| `object_type` | text | yes | `CHECK (object_type IS NULL OR object_type ~ '^[a-z_]{2,32}$')` | 0001 |
| `object_id` | text | yes | `CHECK (object_id IS NULL OR char_length(object_id) <= 64)` | 0001 |
| `payload` | bytea | no | `CHECK (octet_length(payload) <= 16384)` | 0001 |
| `prev_hash` | bytea | no | `CHECK (octet_length(prev_hash) = 32)` | 0001 |
| `hash` | bytea | no | `UNIQUE CHECK (octet_length(hash) = 32)` | 0001 |

#### `audit_checkpoint`

| Column | Type | Null | Constraints, default | Since |
|---|---|---|---|---|
| `checkpoint_id` | bigint | no | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | 0001 |
| `seq` | bigint | no | `REFERENCES audit_event (seq)`; its `UNIQUE` constraint (`audit_checkpoint_seq_key`) was dropped in 0012, index `audit_checkpoint_seq (seq, checkpoint_id)` | 0001/0012 |
| `head_hash` | bytea | no | `CHECK (octet_length(head_hash) = 32)` | 0001 |
| `created_at` | timestamptz | no | `DEFAULT now()` | 0001 |
| `key_id` | text | no | `CHECK (key_id ~ '^[A-Za-z0-9]{1,16}$')` | 0001 |
| `public_key` | bytea | no | `CHECK (octet_length(public_key) = 32)` | 0001 |
| `signature` | bytea | no | `CHECK (octet_length(signature) = 64)` | 0001 |
| `format_version` | smallint | no | `DEFAULT 1` | 0015 |
| `since_seq` | bigint | yes | v2: the authentic checkpoint (0 = genesis) after which the events were re-verified | 0015 |
| `anomalies` | jsonb | yes | v2: signed list of event-authenticity anomaly runs `[first_seq, last_seq, kind]` | 0015 |

Table constraints: `CONSTRAINT audit_checkpoint_format CHECK ((format_version = 1 AND since_seq IS NULL AND anomalies IS NULL) OR (format_version = 2 AND since_seq IS NOT NULL AND since_seq >= 0 AND since_seq <= seq AND anomalies IS NOT NULL AND jsonb_typeof(anomalies) = 'array' AND octet_length(anomalies::text) <= 65536)) (0015)`. Format-1 rows (no `since_seq`, no anomalies) keep verifying under the v1 message.
