# PayCheck: Software Requirements Specification (ISO/IEC/IEEE 29148:2018 style)

| Item | Value |
|---|---|
| Document | `docs/REQUIREMENTS.md`, version 1.0, 25 November 2026 |
| Proposal reference | WBS 1.3 ("numbered functional and non-functional requirements in IEEE 830 style") and assessed deliverable 3 |
| Standard | **ISO/IEC/IEEE 29148:2018** (2nd edition, 2018-11), *Requirements engineering*. IEEE 830-1998, which the proposal names, has the status "Superseded Standard" and was replaced by ISO/IEC/IEEE 29148:2011 (IEEE SA, n.d.). The 2018 edition is the current revision. The outline below follows its clause 9.6 "Software requirements specification (SRS) content" (ISO/IEC/IEEE, 2018) |
| Baseline | Repository state of 25 November 2026. Every test cited below exists in `tests/` or `frontend/` at that date |
| Owners | Requirements: Finnian (lead), Cameron and Dawid (proposal WBS 1.3). Verification evidence: the component owners named in `docs/handoff/` |

## 1. Introduction (29148 §9.6.1–9.6.3)

### 1.1 Purpose

This SRS states what PayCheck shall do and how well. Each requirement can be verified, and each is traced to its **source** (proposal section, threat ID in `docs/THREAT_MODEL.md`, or law in `docs/governance/LEGAL_OBLIGATIONS_REGISTER.md`) and to the **automated test(s)** that verify it.

### 1.2 Scope

PayCheck is an invoice mandate-fraud detection and dual-control payment approval platform for a small UK finance team. The reference client is the fictional Harbourside Accountancy Ltd.

- **In scope:** proposal §5:
  - PDF/image ingestion and extraction
  - `.eml` provenance analysis
  - supplier ledger
  - risk scoring
  - two-person approval with an out-of-band call-back
  - hash-chained audit
  - signed payment-file export
  - accessible web console
- **Out of scope:** live bank transfers (PayCheck outputs a signed file); ERP integration; mobile apps; any testing of third-party systems.

### 1.3 Requirement attributes and quality rules

Each requirement has:
- an identifier: **FR** (functional), **NFR** (non-functional), **SEC** (security), **PRIV** (privacy);
- a "shall" statement;
- a rationale;
- a priority (MoSCoW: M must, S should, C could);
- a source;
- a verification method and its evidence;
- a status.

We aimed for the nine characteristics ISO/IEC/IEEE 29148 sets for individual requirements: necessary, appropriate, unambiguous, complete, singular, feasible, verifiable, correct, conforming (Lubos et al., 2024).

**Verification methods.** *T* = automated test (named file), *A* = analysis of measured data, *I* = inspection of code or configuration, *D* = demonstration.

**Status values:**
- **Verified**: the named test passes on the baseline, as reported in the component's handoff note.
- **Partially verified**: the mechanism is verified, but the quantitative target is not yet demonstrated on representative data.
- **Not met** or **Not implemented**: stated plainly.

## 2. References

Normative inputs:
- `docs/THREAT_MODEL.md`
- `docs/specs/API.md`
- `docs/specs/MODEL_FORMAT.md`
- `docs/specs/FIXTURES.md`
- `docs/governance/*`
- the project proposal (14 October 2026)

External standards are cited inline and listed at the end.

## 3. Product overview (29148 §9.6.4–9.6.9)

**Product perspective.** PayCheck is a stand-alone web application:
- React console behind an nginx proxy;
- FastAPI back end;
- PostgreSQL;
- a network-less document sandbox;
- a signed tree-model scorer (Python, with a C++17 native path).

The component and trust-zone design is in `deploy/README.md` §2 and `THREAT_MODEL.md` §3.

**User characteristics.**

| Role | Can do |
|---|---|
| FINANCE_CLERK | Upload, triage, call-back, stage-1 (maker) sign-off |
| FINANCE_APPROVER | Stage-2 (checker) sign-off, mandate activation, payment batches |
| SECURITY_AUDITOR | Read-only: audit, model and metrics |
| SYSTEM_ADMIN | User administration only; can never move money |

Roles are defined in `paycheck/contracts.py`. Users are non-technical finance staff and may use assistive technology.

**Limitations.** The model is trained on synthetic data only. Tesseract OCR is English-only. The bank portal does not verify PayCheck's signature (`THREAT_MODEL.md` §8).

**Assumptions and dependencies.**
- A verified call-back number exists on file for every supplier.
- Harbourside's boundary MTA is `mx.harbourside-accounts.example` (`paycheck/config.py`).
- PostgreSQL 16 and Tesseract 5 are available.

## 4. Specified requirements (29148 §9.6.10–9.6.18)

### 4.1 Functions

| ID | Requirement | Rationale | Pri. | Source | Verification (method: evidence) | Status |
|---|---|---|---|---|---|---|
| FR-01 | The system shall accept an invoice as PDF, PNG or JPEG of at most 10 MiB, with an optional RFC 5322 `.eml` of at most 2 MiB. The type is identified by magic bytes, never by client MIME type or file name. Anything else is refused with 413 or 415 | Hostile and oversized uploads | M | Proposal §5 (component 2); T29, T39 | T: `tests/api/test_invoices_api.py::test_upload_rejects_unsupported_and_oversized_files`; `tests/document/test_document_sniff.py`; `tests/workflow/test_ingest.py::test_upload_validation_never_trusts_the_client` | Verified |
| FR-02 | The system shall extract supplier name, invoice number, invoice and due dates, total, currency, VAT number, sort code, account number, IBAN, account name, phone, e-mail and company number. Each field gets a confidence in [0, 1] and a validation result (checksums where they exist: IBAN MOD 97-10, HMRC VAT check digits) | Comparison with the ledger needs structured fields | M | Proposal §5 (component 2); WBS 2.4 | T: `tests/document/test_document_extract.py`; `tests/document/test_document_values.py`; `tests/document/test_document_ocr.py`. A: corpus accuracy, text-layer bank fields 3,360/3,360 and scans 97.4 % (`docs/handoff/document.md` §8.1) | Verified (synthetic) |
| FR-03 | The system shall flag document tampering: incremental updates, active content, producer and metadata anomalies, hidden or overprinted text, text-layer versus rendering mismatch, and IBAN inconsistent with the sort code and account | Edited genuine PDFs | M | T09; C17, C18 | T: `tests/document/test_document_triage.py`; `tests/document/test_document_extract.py::test_hidden_text_is_dropped_and_the_page_flagged`; `tests/features/test_features_document.py::test_pdf_visual_mismatch`; `tests/risk/test_rules.py` | Verified |
| FR-04 | The system shall evaluate SPF (RFC 7208), DKIM (RFC 6376, RFC 8463), DMARC (RFC 7489) and ARC (RFC 8617) independently. It shall honour Authentication-Results only from trusted authserv-ids above the boundary (RFC 8601), and report From/Reply-To/Return-Path mismatches, display-name spoofing, lookalike score and domain age | Spoofed and lookalike senders | M | Proposal §5 (component 1); T01, T02, T04, T43 | T: `tests/provenance/test_spf.py` (including `test_rfc7208_s7_4_expansion_examples`); `tests/provenance/test_dkim.py::test_rfc8463_appendix_a_vector`; `tests/provenance/test_dmarc.py`; `tests/provenance/test_arc.py`; `tests/provenance/test_analyse.py`; `tests/provenance/test_corpus_conformance.py::test_authentication_verdicts_match_expectations` | Verified |
| FR-05 | The system shall match an invoice to a ledger supplier in this order: verified sender address or domain, then VAT number, then company number, then a conservative name match. A lookalike domain shall never produce a match | Wrong match means wrong baseline | M | WBS 3.2; T02 | T: `tests/workflow/test_ledger.py::test_match_precedence_and_lookalike_never_matches_by_domain`, `::test_conservative_name_matching` | Verified |
| FR-06 | The system shall compute the 49-feature vector (schema `fs-2`) only from history strictly before the invoice's submission time | No look-ahead leakage | M | WBS 4.1; CITY2161 | T: `tests/workflow/test_ledger.py::test_history_uses_only_rows_strictly_before_as_of`; `tests/features/test_features_properties.py` | Verified |
| FR-07 | The system shall produce a 0–100 risk score, a band (LOW < 30 ≤ MEDIUM < 60 ≤ HIGH < 85 ≤ CRITICAL) and ordered, PII-free reason codes, from hard rules R1–R13 and the signed model. Rule floors shall bound the score from below | Explainable, monotone-safe scoring | M | Proposal §5 (component 4); T40; C53 | T: `tests/risk/test_rules.py::test_rule_table_matches_design`; `tests/risk/test_engine.py::test_invariants`, `::test_ml_cannot_lower_rule_floor_or_cancel_hold` | Verified |
| FR-08 | The system shall hold an invoice for out-of-band verification when its bank details differ from the active mandate, when any hold rule fires, when the model score reaches the hold threshold, or when its payee mandate is PROPOSED | Mandate change is the defining step of the fraud | M | Proposal §5 (component 5); T03; P-1 | T: `tests/workflow/test_workflow_flows.py::test_bank_change_is_held_verified_by_callback_and_activates_the_new_mandate`; `tests/risk/test_engine.py::test_model_alone_can_hold_and_require_acknowledgement` | Verified |
| FR-09 | A call-back shall be recordable only on a held invoice, to a verified call-back number on file for the same supplier, for the invoice's payee mandate and exact amount, and with all six checklist items passed to count as CONFIRMED. A DENIED outcome shall reject the invoice and the proposed mandate | Defeats the "call the number on the invoice" attack | M | T07; C13; DB-3 | T: `tests/workflow/test_workflow_flows.py::test_callback_must_use_a_number_on_file`, `::test_fraudulent_bank_change_denied_on_callback_rejects_invoice_and_mandate`; `tests/e2e/test_e2e_held_and_fraud.py::test_fraudulent_change_denied_on_callback` | Verified |
| FR-10 | Payment authorisation shall require two live APPROVE signatures from different users. The checker shall hold FINANCE_APPROVER and be neither the uploader nor the call-back performer. Each signature shall be an Ed25519 signature over a canonical statement binding supplier, amount, payee MAC and assessment, after step-up (password plus a fresh TOTP code) | Dual control and non-repudiation | M | Proposal §5 (component 5); T08, T17, T41; DB-2 | T: `tests/workflow/test_workflow_flows.py::test_separation_of_duties_is_enforced_with_precise_errors`; `tests/security/test_signing_service.py`; `tests/security/test_stepup_service.py`; `tests/e2e/test_e2e_benign_payment.py` | Verified |
| FR-11 | A stage-2 approval shall acknowledge every reason code that the assessment requires | Prevents rubber-stamping critical reasons | M | T42; DB-10 | T: `tests/workflow/test_workflow_flows.py::test_ml_high_risk_requires_acknowledgement` | Verified |
| FR-12 | Correcting an extracted field shall validate the value on the server, invalidate live approvals and call-backs, record an encrypted reason, and re-score as of submission | Terms cannot change under a signature | M | T10; DB-4 | T: `tests/workflow/test_workflow_flows.py::test_field_correction_invalidates_approvals_and_rescoring_follows`; `tests/workflow/test_workflow_units.py::test_correction_values_are_validated_server_side`; `tests/workflow/test_free_text_encryption.py` | Verified |
| FR-13 | A bank mandate shall become ACTIVE only through dual control: proposer and activator differ, the activator holds FINANCE_APPROVER, with step-up; or through an owner-run historical import | Ghost-supplier fraud | M | Attack tree (§6 of the threat model); DB-8, DB-9 | T: `tests/api/test_suppliers_api.py::test_mandate_dual_control_with_step_up`; `tests/db/test_schema_invariants.py::test_app_role_cannot_write_historical_imports` | Verified |
| FR-14 | The system shall export AUTHORISED invoices as a formula-injection-safe CSV, named by its SHA-256, with an Ed25519-signed manifest. It shall re-verify every approval signature and rebuild every statement before writing, and pay each invoice at most once | Payment-file integrity | M | Proposal §5 (component 5); T14, T16; DB-5 | T: `tests/api/test_exports_api.py`; `tests/workflow/test_workflow_security.py::test_double_export_pays_each_invoice_exactly_once`, `::test_post_approval_amount_tampering_with_triggers_disabled_is_refused_at_export`; `tests/workflow/test_workflow_units.py::test_formula_triggers_are_neutralised` | Verified |
| FR-15 | The console shall show the ledger mandate and the incoming bank details side by side with a character-level diff, masked by default | Proposal's diff inspector | M | Proposal §5 (UI); WBS 5.2 | T: `tests/workflow/test_workflow_units.py::test_masking_and_character_diff`; `frontend/src/features/invoice/mandate.test.tsx` | Verified |
| FR-16 | The system shall detect duplicate invoices: the same invoice number, the same amount within a window scaled to the supplier's billing cadence, or a byte-identical document | Duplicate and inflated invoices (F5) | M | WBS 2.3 fraud class F5 | T: `tests/features/test_features_behaviour.py::test_duplicate_by_number_is_case_and_space_insensitive`, `::test_duplicate_by_amount_within_seven_days`, `::test_duplicate_window_scales_with_billing_interval`; `tests/workflow/test_workflow_flows.py::test_byte_identical_upload_reuses_file_and_analysis_and_is_flagged_duplicate` | Verified |
| FR-17 | The system shall provide an analytics summary, a cluster explorer (PCA, k-means, Isolation Forest) and a model card | CITY2161 explorer | S | Proposal §5 (UI); WBS 4.3 | T: `tests/api/test_analytics_api.py` | Verified |
| FR-18 | When no model is deployed, or the deployed bundle fails verification, the system shall run in explicit, audited rules-only mode and never score with an unverified model | Fail-safe | M | T13; C25 | T: `tests/api/test_invoices_model_startup.py` | Verified |
| FR-19 | Administrators shall create users, assign roles (refusing toxic role pairs), deactivate users, reset MFA and unlock accounts, but never administer their own account. An administrator-set password shall be changed at first use | Joiner/mover/leaver | M | T19, T36; DB-7 | T: `tests/api/test_admin_users.py`; `tests/api/test_auth_password_change.py` | Verified |

### 4.2 Performance and other non-functional requirements (includes the proposal's measurable goals)

| ID | Requirement | Rationale | Pri. | Source | Verification (method: evidence) | Status |
|---|---|---|---|---|---|---|
| **NFR-01** | Held at analysis shall cover **at least 95 %** of the simulated invoice mandate and domain-spoofing attacks in the evaluation corpus. Measured on the temporal test block of the replayed corpus, for fraud classes F1–F4, with a Wilson 95 % interval | Project goal | M | Proposal §5 ("detects at least 95 % …") | A: `python -m paycheck.ml.evaluate` on replay `features.csv`. The harness is verified by `tests/ml/test_ml_evaluate.py` (metrics, Wilson intervals, `test_system_evaluation_uses_the_risk_engine`), `tests/ml/test_ml_train.py::test_threshold_feasible_picks_smallest_feasible`, `tests/replay/test_replay_subset.py`. Component evidence: `tests/provenance/test_corpus_conformance.py::test_lookalike_calibration_on_corpus` (30/30 lookalikes held) | **Partially verified.** The corpus-scale evaluation has not been run yet (`reports/` is a synthetic fs-1 demonstration). Synthetic system recall 97.0 % [92.5, 100] (`docs/handoff/ml.md` §5). 40-invoice replay: 2/2 frauds held |
| **NFR-02** | Benign invoices held at analysis shall be **fewer than 5 %** on the same test block. Report policy-mandated holds (genuine bank changes, missing mandate) separately from model-driven holds | Project goal; supplier harm (`ETHICS_ANALYSIS.md` §4.1) | M | Proposal §5 ("false-positive holds below 5 %") | A: as NFR-01 | **Not met on synthetic data:** system 9.1 % [6.3, 12.0]; ML alone 3.9 % (`docs/handoff/ml.md` §5). 40-invoice replay: 1 false hold of 38 benign (2.6 %). Acceptance criterion pending the real-data definition decision (R21) |
| **NFR-03** | Parsing and scoring an uploaded single-page invoice (upload to decision, through the real sandbox) shall take **less than 3 s** (median) on the reference host | Interactive use | M | Proposal §5 ("under 3 seconds"); `docs/specs/API.md` | T and A: `tests/workflow/test_ingest.py::test_end_to_end_ingestion_latency_through_the_real_sandbox` (measured 1,337–1,462 ms); `tests/document/test_document_performance.py::test_text_layer_end_to_end_latency`, `::test_ocr_page_latency`. These record the median but fail only above 3× target, so they tolerate the shared 2-CPU CI. Acceptance uses the recorded median | **Verified under normal load.** Replay median 637 ms, p95 1,319 ms. Not met under heavy parallel load (max 3,359 ms) (`docs/handoff/workflow.md` §6) |
| NFR-04 | E-mail provenance analysis of a typical message shall take less than 50 ms (median) | Budget within NFR-03 | S | `docs/handoff/provenance.md` §5 | T: `tests/provenance/test_performance.py::test_typical_message_latency`, `::test_lookalike_message_latency` | Verified (2.5–6.6 ms) |
| NFR-05 | Concurrent stage-2 approvals on one invoice shall lead to exactly one success. Concurrent audit appends shall produce a gapless linear chain | Race conditions (T16) | M | T16, T32 | T: `tests/workflow/test_workflow_security.py::test_two_concurrent_stage2_approvals_exactly_one_succeeds`; `tests/audit/test_audit_concurrency.py::test_parallel_appenders_yield_a_linear_gapless_chain` | Verified |
| NFR-06 | Training and evaluation shall be deterministic for a fixed seed and dataset | Reproducible science | S | CITY2161 | T: `tests/ml/test_ml_evaluate.py::test_evaluation_is_deterministic`; `tests/ml/test_ml_train.py::test_same_seed_gives_identical_metrics` | Verified |
| NFR-07 | The C++17 native scorer shall be bit-identical to the Python scorer for RF and GB, and shall fall back to Python if the library is absent or fails parity | CITY2160 hot path without semantic drift | S | WBS 4.6 | T: `tests/native/test_native_parity.py::test_sklearn_python_native_three_way_parity`, `::test_serving_uses_native_and_falls_back_on_parity_failure`, `::test_ctest_suites_pass` | Verified (native GB about 10–18× faster per call; `docs/handoff/serving.md` §6) |
| NFR-08 | The deployment shall support backup and restore of the database, quarantine and exports, with a tested restore | Availability; 6-year VAT records | M | Art. 32(1)(c); R19 | D: restore test | **Not implemented** (no backup tooling in `deploy/` or `scripts/`) |

### 4.3 Usability requirements (29148 §9.6.13)

| ID | Requirement | Pri. | Source | Verification | Status |
|---|---|---|---|---|---|
| NFR-09 | The console shall conform to WCAG 2.2 Level AA. Gate: zero serious or critical axe-core violations on every view and dialog; text contrast ≥ 4.5:1 and non-text ≥ 3:1 in both themes; reflow at 320 CSS px; full keyboard operation | M | Proposal §5 (accessibility layer); Equality Act 2010 s.20 | T: `frontend/src/test/a11y.test.tsx`; `frontend/tests/design/token-contrast.test.ts`; `frontend/tests/e2e/smoke.test.ts` | **Partially verified.** Automated gates pass. The manual screen-reader pass is outstanding (`frontend/ACCESSIBILITY.md`) |
| NFR-10 | Risk states shall never be conveyed by colour alone: icon, text and colour are used together | M | Proposal §5 | I: `frontend/ACCESSIBILITY.md` SC 1.4.1; T: `frontend/src/test/a11y.test.tsx` | Verified |

### 4.4 Security requirements

| ID | Requirement | Pri. | Source | Verification | Status |
|---|---|---|---|---|---|
| SEC-01 | Every account shall use TOTP (RFC 6238) as a second factor. Codes are single-use per time step, and secrets are encrypted at rest | M | T05; C09; Cyber Essentials (User Access Control) | T: `tests/security/test_totp_service.py::test_rfc6238_sha1_test_vector`, `::test_concurrent_use_of_one_code_succeeds_exactly_once`; `tests/api/test_auth_mfa.py` | Verified |
| SEC-02 | Passwords shall be at least 12 code points after NFKC, checked against a blocklist, hashed with Argon2id (64 MiB default), and never truncated | M | NIST SP 800-63B rev. 4 (per `docs/handoff/security-core.md` §1); C10 | T: `tests/security/test_passwords.py` | Verified |
| SEC-03 | Login shall be limited per client and per account: 5 failures lock for 15 minutes; unknown usernames are treated identically; there is no timing oracle | M | T27, T30; C11, C38, C41 | T: `tests/security/test_lockout_policy.py`; `tests/security/test_ratelimit.py`; `tests/api/test_auth_login.py::test_wrong_password_and_unknown_user_are_indistinguishable`, `::test_unknown_usernames_lock_exactly_like_real_ones` | Verified |
| SEC-04 | Sessions shall use 256-bit tokens stored only as hashes, in a `__Host-` cookie that is Secure, HttpOnly and SameSite=Strict. They expire after 15 minutes idle and 8 hours absolute, rotate on every stage change, and are revoked on password change | M | T06; C12 | T: `tests/security/test_session_manager.py`; `tests/api/test_auth_sessions.py`; `tests/api/test_auth_transport.py::test_session_cookie_flags` | Verified |
| SEC-05 | Unsafe requests shall carry a valid per-session CSRF token and an allow-listed Origin, and shall not be `Sec-Fetch-Site: cross-site` | M | T15; C28 | T: `tests/api/test_auth_transport.py::test_csrf_header_missing_or_invalid_is_403`, `::test_cross_site_requests_are_refused_even_with_a_valid_csrf_token` | Verified |
| SEC-06 | Every API route shall be deny-by-default and guarded by exactly its documented permission. The application shall refuse to start otherwise | M | T35; C47 | T: `tests/api/test_auth_rbac_matrix.py::test_the_real_application_passes_its_own_audit`, `::test_startup_audit_rejects_unguarded_routes`; `tests/security/test_rbac_policy.py`; `tests/api/test_invoices_rbac.py` | Verified |
| SEC-07 | Database invariants DB-1 to DB-10 shall hold even if the application layer is bypassed, including for the application's own database role | M | T10, T12, T16, T36; C48 | T: `tests/db/test_schema_invariants.py`; `tests/workflow/test_workflow_security.py::test_payee_swap_by_superuser_is_detected` | Verified |
| SEC-08 | Bank details, contact phone and e-mail, TOTP secrets and operator free text shall be AES-256-GCM encrypted with associated data bound to table, column and row. Equality search shall use keyed HMAC blind indexes | M | T11, T20; C21, C31; UK GDPR Art. 32 | T: `tests/foundation/test_crypto_canonical.py::test_ciphertext_cannot_be_moved`, `::test_blind_index_equates_presentations_and_is_keyed`; `tests/workflow/test_ledger.py::test_bank_details_and_numbers_are_encrypted_and_bound_to_their_row`; `tests/workflow/test_free_text_encryption.py` | Verified |
| SEC-09 | Untrusted documents shall be parsed only in a separate process with no network, no secrets, non-root, `no_new_privs` and resource limits. Its output shall be validated as hostile | M | T28, T33; C39, C44 | T: `tests/document/test_document_sandbox.py::test_worker_runs_inside_every_isolation_layer`, `::test_memory_limit_is_enforced`, `::test_flate_bomb_never_reaches_the_parent`; `tests/document/test_document_validation.py`; `tests/document/test_document_service.py` | Verified |
| SEC-10 | Model bundles shall load only if their Ed25519-signed manifest verifies (and, when configured, appears on the SHA-256 allow-list). Serving shall not unpickle anything | M | T13; C25, C26 | T: `tests/ml_serving/test_bundle.py::test_flipped_model_byte_is_detected`, `::test_rollback_protection_allow_list` | Verified |
| SEC-11 | The audit log shall be append-only and hash-chained, with Ed25519-signed checkpoints. Verification shall detect edited, deleted, truncated or re-hashed events before the last checkpoint | M | T12, T17–T19; C22–C24 | T: `tests/audit/test_audit_tamper.py`; `tests/audit/test_audit_chain.py`; `tests/api/test_audit_api.py::test_verify_endpoint_reports_tampering` | Verified (window after the last checkpoint is accepted residual: `test_window_of_vulnerability_tail_after_last_checkpoint_is_not_detectable`) |
| SEC-12 | Responses shall carry a strict CSP with Trusted Types, HSTS, nosniff, `no-store` on `/api`, and shall never echo submitted values in errors | M | T22, T25; C33, C36 | T: `tests/api/test_auth_transport.py::test_content_security_policy_enforces_trusted_types`, `::test_security_headers_on_success_and_error_responses`, `::test_validation_errors_never_echo_submitted_values` | Verified |
| SEC-13 | `X-Forwarded-For` shall be honoured only from configured trusted proxies (rightmost untrusted hop) | S | T30; C41 | T: `tests/security/test_network.py`; `tests/api/test_auth_proxies.py` | Verified |
| SEC-14 | Production start-up shall fail closed with development keys, fixture DNS, plain-HTTP origins, weak Argon2 or trust-all proxies | M | Config hardening | T: `tests/foundation/test_crypto_canonical.py::test_production_validation_fails_closed` | Verified |
| SEC-15 | Dependencies shall be hash-pinned and audited for known vulnerabilities on every push and weekly, with SBOMs produced | M | T37; C50; Cyber Essentials (Security Update Management) | I and D: `.github/workflows/ci.yml` (`supply-chain` job); `scripts/check_locks.py`; `scripts/audit-locks.sh` | Verified by inspection. CI not run in this sandbox (`docs/handoff/devsecops.md` §6) |
| SEC-16 | Raw uploaded PDFs shall never be served to the browser; only sandbox-rendered PNG previews | M | T26; C37 | T: `tests/api/test_invoices_api.py::test_page_preview_is_a_png_of_this_invoice_only` | Verified |

### 4.5 Privacy requirements

| ID | Requirement | Pri. | Source | Verification | Status |
|---|---|---|---|---|---|
| PRIV-01 | Bank details, phones and e-mails shall be masked in every response, and in page previews (redacted pixels), unless revealed through an audited, purpose-bound, rate-limited reveal (10 per user per 10 minutes) | M | T21; C32; UK GDPR Art. 25 | T: `tests/api/test_invoices_api.py::test_reveal_is_masked_by_default_audited_with_purpose_and_rate_limited`; `tests/api/test_invoices_pages.py::test_default_preview_has_confidential_regions_blacked_out_in_the_bytes`, `::test_unredacted_preview_needs_a_recent_audited_reveal_by_the_same_user`; `tests/workflow/test_redaction.py` | Verified |
| PRIV-02 | Audit-event details and object ids shall contain no personal data (names, e-mail addresses, phone numbers, bank identifiers, full IP addresses) | M | T24; C35; Art. 17 compatibility | T: `tests/audit/test_audit_pii_guard.py`; `tests/api/test_auth_proxies.py::test_audit_records_the_client_network_never_the_address` | Verified |
| PRIV-03 | Stored analysis evidence shall omit field values and the sender's identity | M | Art. 5(1)(c) | T: `tests/workflow/test_ingest.py::test_email_evidence_is_stored_without_sender_identity` | Verified |
| PRIV-04 | The retention schedule (`retention_rule`) shall be applied by `paycheck retention run` and the owner-only rejected-mandate purge | M | Art. 5(1)(e); `docs/governance/RETENTION_SCHEDULE.md` | T: `tests/workflow/test_retention.py` | Verified for R-1 to R-5. **Not implemented** for R-7 to R-12 |
| PRIV-05 | Reason codes, explanations and evaluation reports shall be PII-free | M | Art. 5(1)(c) | T: `tests/risk/test_rules.py::test_details_are_pii_free_descriptions`; `tests/ml_serving/test_explain.py::test_real_model_reasons_are_pii_free`; `tests/ml/test_ml_evaluate.py::test_reports_contain_no_feature_rows_or_contact_data`; `tests/features/test_features_describe.py::test_no_long_digit_runs_leak` | Verified |
| PRIV-06 | Browser storage shall be limited to two enumerated display preferences. No token or personal data shall be stored | M | PECR reg 6 / Sch A1 | T: `frontend/src/lib/preferences.test.ts`; I: ESLint storage rule (`docs/handoff/frontend.md` §5) | Verified. Notice to users recommended (`LEGAL_OBLIGATIONS_REGISTER.md` §3.2) |
| PRIV-07 | Development and evaluation shall use only the fictional corpus | M | Art. 5(1)(c) | I: `data/corpus/CORPUS_CARD.md` | Verified by inspection |
| PRIV-08 | The system should support subject-access export and anonymisation of former staff accounts | S | Arts 15, 17; `docs/governance/DPIA.md` §4.9 | — | **Not implemented** |

### 4.6 Logical database, design constraints and standards compliance (29148 §9.6.15–9.6.17)

| ID | Requirement | Source | Verification | Status |
|---|---|---|---|---|
| NFR-11 | The schema shall be in third normal form, with security invariants enforced by triggers and least-privilege grants (`db/migrations/0001`–`0004`, `0010`) | WBS 3.2 | I: migrations; T: `tests/db/test_schema_invariants.py::test_reference_data_matches_contracts` | Verified |
| NFR-12 | All SQL shall be parameterised (Semgrep rule) | T34; C45 | I: `.semgrep/paycheck.yml`; CI `lint` job | Verified by inspection |
| NFR-13 | The frontend shall mirror the back-end contracts, and drift shall fail the build | Maintainability | T: `frontend/tests/contract/*.test.ts` | Verified |

## 5. Verification summary (29148 §9.6.19)

| Category | Requirements | Verified | Partially verified | Not met / not implemented |
|---|---|---|---|---|
| Functional | 19 | 19 | 0 | 0 |
| Non-functional (incl. usability and database) | 13 | 9 | 2 (NFR-01, NFR-09) | 2 (NFR-02 not met on synthetic data; NFR-08 not implemented) |
| Security | 16 | 16 (SEC-15 by inspection) | 0 | 0 |
| Privacy | 8 | 6 | 1 (PRIV-04) | 1 (PRIV-08) |

**Assessment of the three measurable goals.**
- **< 3 s** (NFR-03) is **met** under normal load.
- **≥ 95 % detection** (NFR-01) is **supported by component evidence** (lookalikes 30/30, tampering flags 30/30, replay 2/2). It awaits the full corpus evaluation.
- **< 5 % false-positive holds** (NFR-02) is **not met** by the full system on the synthetic demonstration (9.1 %), mainly because of policy-mandated call-backs.

The definition question behind NFR-02 is recorded as risk R21: should a mandatory call-back for a genuine bank change count as a false positive? The team must decide it with the client before the corpus evaluation, and must not quietly redefine the metric afterwards.

## 6. Traceability

- Threat → control → test: `docs/THREAT_MODEL.md` §5–§7.
- Risk → control → test: `docs/governance/risk_register.csv` (`evidence` column).
- Law → control: `docs/governance/LEGAL_OBLIGATIONS_REGISTER.md`.

## References

Accessed 25 November 2026.

- IEEE SA (n.d.) *IEEE 830-1998: IEEE Recommended Practice for Software Requirements Specifications* (status: superseded). Available at: https://standards.ieee.org/ieee/830/1222
- ISO/IEC/IEEE (2018) *ISO/IEC/IEEE 29148:2018 Systems and software engineering: Life cycle processes: Requirements engineering*, 2nd edn. Table of contents preview available at: https://assets.vde-verlag.de/iec-normen/preview-pdf/info_isoiecieee29148%7Bed2.0%7Den.pdf
- Lubos, S., Felfernig, A., Tran, T.N.T., Garber, D., El Mansi, M., Polat Erdeniz, S. and Le, V.-M. (2024) 'Leveraging LLMs for the quality assurance of software requirements', arXiv:2408.10886. Available at: https://arxiv.org/pdf/2408.10886
