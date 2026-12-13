# Data Protection Impact Assessment (UK GDPR Art. 35): PayCheck

This DPIA follows the structure of the ICO's *Sample DPIA template*, Steps 1–7 (ICO, 2018). The sections the brief asks for (Art. 22, minimisation, retention, the Art. 32 mapping and data-subject rights) are covered in Steps 4 and 5.

## Submitting controller details

| Item | Value |
|---|---|
| Name of controller | Harbourside Accountancy Ltd (fictional client; Plymouth) |
| Subject/title of DPO | None designated. A DPO is not mandatory: see Step 7. A **data protection lead** is to be named by Harbourside |
| Prepared by | Team Sentinel: Security Lead (governance, data modelling and risk; Cameron), per the proposal's role table. Technical input from the Offensive Lead (Finnian) and the Lead Developer (Dawid) |
| Version / date | 1.1, 26 November 2026. Covers the repository state of that date (migrations `0001`–`0007`, `0010`–`0016` and `0020`), including the fixes of the three security-review rounds (`../SECURITY_REVIEWS.md`). Version 1.0 (25 November 2026) covered migrations `0001`–`0004` and `0010` |
| Processing status | Not yet live. Staging uses only the synthetic corpus (`data/corpus/CORPUS_CARD.md`). This DPIA is completed **before** any real personal data is processed, as Art. 35(1) requires ("prior to the processing") |

---

## Step 1: Identify the need for a DPIA

**Aim.** PayCheck sits between the arrival of an invoice and the payment. It:
1. extracts banking and tax fields from supplier invoices in a sandboxed parser;
2. checks the authenticity of any accompanying e-mail (SPF, DKIM, DMARC, lookalike domains);
3. compares the payee with the verified supplier ledger;
4. scores the invoice using rules and a signed machine-learning model;
5. holds risky invoices until a clerk has called the supplier back on a number already on file;
6. requires two different people to sign before a signed payment file can be exported.

**Why a DPIA is required.** The ICO's list of processing that requires a DPIA (ICO, 2026a) includes:
- **data matching**, "combining, comparing or matching personal data obtained from multiple sources", with fraud prevention as an example. PayCheck matches invoice data against e-mail evidence and against the ledger;
- **innovative technology**, including machine learning, where combined with another criterion. PayCheck's model *scores* invoices, which is an evaluation/scoring criterion;
- **invisible processing**, meaning personal data "not obtained direct from the data subject". Supplier contacts' names, phone numbers and e-mail addresses arrive inside invoices and e-mails.

The processing may also produce **criminal-offence data** in the form of suspicions of fraud about identifiable people (§2.5). We therefore treat a DPIA as mandatory, not merely best practice.

## Step 2: Describe the processing

### 2.1 Nature: collection, use, storage, deletion, sharing

```mermaid
flowchart LR
  subgraph EXT["Data subjects / sources (outside Harbourside)"]
    SUP["Supplier (company or sole trader)<br/>invoice PDF/image; e-mail"]
    FR["Fraudster<br/>spoofed e-mail / forged invoice"]
  end
  subgraph HB["Harbourside staff"]
    CL["Finance clerk"]:::p
    AP["Finance approver"]:::p
    SA["Security auditor / admin"]:::p
  end
  subgraph PC["PayCheck (controller: Harbourside)"]
    API["P2 API<br/>sessions, RBAC, audit"]
    SBX["P4 Sandbox<br/>(no network, no secrets)"]
    PROV["P3 Provenance<br/>(DNS / RDAP lookups in live mode)"]
    RISK["P5 Risk engine<br/>rules + signed model"]
    WF["P6 Workflow<br/>call-back, dual approval"]
    EXP["P7 Export signer"]
    DB[("D1 PostgreSQL<br/>encrypted bank + contact fields")]
    Q[("D2 Quarantine: raw files<br/>page store; D6 signed exports")]
    AUD[("P8 Audit chain<br/>PII-free by construction")]
  end
  BANK["Bank portal<br/>(independent controller)"]
  SUP --> CL
  FR --> CL
  CL -->|"upload: invoice + .eml<br/>(names, phones, e-mails, bank details)"| API
  API --> Q
  API -->|"raw bytes"| SBX
  SBX -->|"fields + previews"| API
  API -->|".eml"| PROV
  API --> RISK --> WF
  WF -->|"call-back record<br/>(person spoken to, notes: encrypted)"| DB
  AP -->|"signed approvals"| WF
  SA -->|"read-only audit / admin"| API
  WF --> AUD
  WF --> EXP
  EXP -->|"signed CSV (payee bank details)"| BANK
  PROV -.->|"domain names only"| DNSR["Public DNS / RDAP<br/>(live mode only)"]
  classDef p fill:#fff,stroke:#333;
```

This diagram is derived from the level-1 data-flow diagram in `docs/THREAT_MODEL.md` §3 and the sequence diagrams in `docs/handoff/workflow.md` §3.

| Stage | What happens | Where in the system |
|---|---|---|
| Collection | A clerk uploads the document (PDF/PNG/JPEG, ≤ 10 MiB) and, optionally, the original `.eml` (≤ 2 MiB). The supplier ledger is created during onboarding (`POST /api/suppliers`) and by owner-run historical import. Staff accounts are created by an administrator | `paycheck/ingest/service.py`; `paycheck/policy/suppliers.py`; `paycheck/auth/provisioning.py` |
| Use | Extraction (sandbox). Provenance analysis. Supplier matching (verified address/domain, then VAT, then company number, then conservative name match). Features, risk score and reason codes. Hold, call-back, maker/checker signatures. Export | `paycheck/document/`; `paycheck/provenance/`; `paycheck/ledger/matching.py`; `paycheck/features/`; `paycheck/risk/`; `paycheck/policy/`; `paycheck/export/` |
| Storage | PostgreSQL (third normal form). Bank details, phone numbers, e-mail fields, contact names, call-back names and notes, where each call-back number was found and why it was retired, rejection/correction reasons, approval comments and mandate evidence are all **AES-256-GCM encrypted with row-bound AAD**. Raw files are kept in a 0700 quarantine directory, previews in a page store, signed and **encrypted** payment files in an exports directory | migrations `0001`–`0007`, `0010`–`0016`, `0020` (`db/migrations/`); `paycheck/crypto/aead.py`; `paycheck/ingest/storage.py`; `paycheck/export/service.py` |
| Deletion | `paycheck retention run` and the owner-only `purge-rejected-mandates` | `paycheck/retention/service.py`; `RETENTION_SCHEDULE.md` |
| Sharing | **Bank:** the payment file (payee name, sort code / account / IBAN, amount) is uploaded by hand by an approver. **DNS resolvers and RDAP registries:** in live mode only, *domain names* are sent for SPF/DKIM/DMARC and domain-age checks (`paycheck/provenance/dns.py`, `registry.py`). No other recipients. No marketing. No sale | `paycheck/export/csvfile.py`; `paycheck/config.py` (`dns_mode`, `registry_mode`) |

### 2.2 Scope: categories, volumes, frequency, retention, geography

| Data subject | Personal data | Source | Stored as |
|---|---|---|---|
| **Sole-trader suppliers** (4 of the corpus's 42 suppliers, e.g. S017, S018; `data/fixtures/ledger_seed.json`) | Name (also their legal name), trading name, VAT number, sender e-mail address, domain (which may contain their name, e.g. `marisolortega.design`), **personal bank account** (sort code, account number, IBAN, account name), phone numbers | Invoice, e-mail, onboarding | Bank fields and phones encrypted (`ENCRYPTED_FIELDS`, `paycheck/contracts.py`). `supplier.legal_name` and `vat_number` are **plaintext** (needed for matching and search). Sender address plaintext in `email_message` for 90 days |
| **Contacts at corporate suppliers** | Name, job label, phone, e-mail address, display name; for each call-back number, staff notes on where it was found and why it was retired (since migration 0014) | Invoice, e-mail, onboarding; staff | `supplier_contact.contact_name_ct`, `phone_ct`, `source_note_ct`, `retire_reason_ct` and `contact_verification.source_note_ct` encrypted. Phone blind index (HMAC). A number can be retired but, since 0014, not deleted (§4.7) |
| **Bank account holders** | Account name | Invoice | Encrypted |
| **People spoken to on call-backs** | Name and free-text notes | Clerk | Encrypted (`spoke_to_ct`, `notes_ct`). Purged after 6 years |
| **Suspected fraudsters and mule-account holders** | Bank details, lookalike domains, sender addresses, phone numbers printed on fraudulent invoices | Fraudulent invoice and e-mail | Encrypted. Plaintext of REJECTED mandates purged after 730 days; blind index kept |
| **Harbourside staff** (corpus: 9 users) | Username, display name, Argon2id password hash, TOTP secret (encrypted), wrapped Ed25519 key with the server's certificate over its public key, session records (token and CSRF token stored only as keyed HMACs, User-Agent hash), audit events (actor id, action, object id, `client_net` /24 or /48, never a full IP), approvals and reasons; since the second security review also: the Argon2id hash of a single-use **recovery code** (it replaces the password hash after a reset until the user sets their own password; it expires after 24 hours), a **device cookie** in the browser (random identifier, issue time and a MAC; nothing stored on the server), **login-throttle entries** in API memory only (an HMAC of the submitted username, the client's IPv4 address or IPv6 /64, failure counters), the user's own **security notices** (read from the audit events of the last 30 days), and the record of which call-back numbers each user proposed, verified or retired | Administrator; system | `app_user`, `user_session`, `mfa_totp`, `user_signing_key`, `audit_event`, `supplier_contact`, `contact_verification`; browser cookie `__Host-paycheck_device`; process memory (`paycheck/auth/lockout.py:LoginThrottle`) |

- **Personal data added by the second security review** (assessed briefly; measures in Step 6):
  - *Recovery-code hashes* (B2): an Argon2id hash of a random 100-bit code, i.e. a credential, not information about the person; it lives in `app_user.password_hash` only between a reset and the user's own new password, and stops working after 24 hours. Necessary for secure account recovery (Art. 32); the code itself is never stored, logged or audited.
  - *Device cookie* (B1): an online identifier stored on the user's terminal, so PECR reg 6 applies. It only selects which login-failure budget a browser uses after a completed sign-in — a security measure of the service the user requested, within the "strictly necessary" exception, whose examples since the DUAA include "authentication, security" (ICO, 2025b; `LEGAL_OBLIGATIONS_REGISTER.md` §3.2). HttpOnly, 90 days, voided by any password change or reset; logout keeps it. To be mentioned in the staff privacy notice.
  - *Login-throttle entries* (B1): pseudonymous (HMAC of whatever username was typed — possibly a mistyped or someone else's name — under a key-ring key) and short-lived: process memory only, bounded, forgotten after 24 quiet hours and at every restart. The full client address is held only there, as the existing rate limiter already does.
  - *Call-back number source notes* (N3): free text typed by staff (for example a URL or the name of a directory); encrypted, never audited, but — like every `supplier_contact` row since migration 0014 — never deletable by the application or the owner role, which matters for the ledger's retention gap (`RETENTION_SCHEDULE.md` R-12). Since round 3 (migration 0016) each number carries **two** verifiers' notes and signed attestations instead of one — the same kind of data about two members of staff, for the same purpose; no new data class.
  - *Login attempts in the form of a recovery code* (round 3, B3-3): the audit event of such a failed attempt carries the flag `code_shaped: true` and aggregated refusals carry counts (`refused`, `refused_before`); neither is personal data beyond the existing authentication events.
  - *Security notices* (B2): no new store; each user sees only their own account's events (action, time, client network).
- **Volume and frequency.** The corpus models 1,000 invoices over 18 months from 42 suppliers to one client, about 55 a month (`CORPUS_CARD.md` §2). It contains 25 genuine bank-detail changes and 150 frauds by design. Real volumes will be confirmed with Harbourside.
- **Retention.** See `RETENTION_SCHEDULE.md`.
- **Geography.** UK. No international transfers in the staging design. A production host outside the UK would need a transfer assessment.
- **Special-category data.** None is intended (§2.5).
- **Criminal-offence data.** Possible (§2.5).

### 2.3 Context

- **Relationship.** These are business-to-business relationships. Sole traders are both businesses and individuals. Staff are employees.
- **Expectations.** Suppliers reasonably expect payers to verify changed bank details. Industry guidance tells payers to confirm changes directly with the supplier, and UK Finance reports 2,305 invoice and mandate scam cases in 2025, with losses of £41.3 million (UK Finance, 2026).
- **Control.** Suppliers do not control the screening. Transparency comes from the privacy notice (recommendation, §4.5).
- **Vulnerable groups.** Children and vulnerable people are not targeted. Micro-businesses are financially vulnerable to payment delays (§5, DR1).
- **Novelty.** ML scoring of invoices is novel for a small practice.
- **Public concern.** There is public concern about automated decision-making. The DUAA reformed ADM law in force from 5 February 2026 (SI 2026/82).
- **Codes of conduct.** None applicable.

### 2.4 Purposes

1. **Prevent diversion of payments** (authorised push payment / mandate fraud) and duplicate or inflated payments.
2. **Pay suppliers correctly** (accounts payable).
3. **Keep VAT records.**
4. **Secure, accountable dual control:** evidence of who approved what.

The intended effect on suppliers is positive: their money reaches them, and fraudsters cannot impersonate them successfully. Harbourside avoids losses that, for a non-micro business, carry no mandatory reimbursement (`LEGAL_OBLIGATIONS_REGISTER.md` §3.11).

### 2.5 Special-category data and criminal-offence data

**Special-category data (Art. 9): none intended.**
- None of the 14 extracted fields (`FieldName` in `paycheck/contracts.py`) is special-category data.
- None of the 49 model features describes a person.
- Line items are never extracted.
- No Art. 9 condition is relied on, and the Art. 22B restriction on automated decisions involving special-category data does not arise.

Special-category data can still turn up *incidentally* in two places:
- in a stored **document**, for example an occupational-health provider's invoice that names an employee;
- in **free text** typed by staff (call-back notes, rejection or correction reasons, approval comments). All free text is encrypted (`0004_encrypted_free_text.sql`) and covered by the retention schedule.

Both are handled as risk DR10 (Step 5).

**Criminal-offence data (Art. 10): possible, and treated as present.** The ICO states that criminal-offence data includes "suspicion or allegations". It also states that victims and witnesses are not criminal-offence data (ICO, 2026b).

PayCheck records suspicion about identifiable people in these cases:
- a **DENIED call-back** (`security.callback_denied`);
- a **`MULE_ACCOUNT_REUSE`** reason that links a person's account to another supplier;
- a **rejection for fraud** of an invoice sent by a named person.

A sole trader whose own mailbox was compromised (threat T03) is a *victim*, not a suspect.

**Condition.** Where Art. 10 data arises, the condition is DPA 2018 Sch 1 Pt 2 para 10, "preventing or detecting unlawful acts". That condition requires processing to be carried out without consent "so as not to prejudice those purposes". Pt 3 para 36 extends it to criminal-offence data without the substantial-public-interest requirement. Pt 2 para 5 requires an **appropriate policy document** (Data Protection Act 2018, Sch 1 Pts 2–3). The ICO notes that satisfying the recognised-legitimate-interest crime condition would also satisfy a DPA condition (ICO, 2026b). Because this DPIA relies on Art. 6(1)(f) (§4.2), the para 10 / para 36 route is used. **Recommendation:** Harbourside adopts an appropriate policy document before go-live.

Para 14 (disclosure to or by an anti-fraud organisation) applies only if Harbourside joins such an arrangement.

**Design safeguards already in place:**
- Allegations about named people never enter the immutable audit chain. Events carry identifiers only, enforced by `paycheck/audit/pii.py`.
- Reasons and notes are encrypted.
- Only the finance and audit roles can see an invoice's reasons (`docs/specs/API.md` route table).

## Step 3: Consultation process

| Stakeholder | How and when |
|---|---|
| Harbourside finance staff | Client reviews (WBS 3.7 and later phases). Demonstrations on synthetic data. Usability of the hold and call-back flow |
| Suppliers (data subjects) | Not consulted individually: the screening must not be disclosed in a way that helps fraudsters (Art. 21 / transparency balance). **Recommendation:** brief a sample of sole-trader suppliers on the privacy notice and the call-back practice, and record their feedback |
| Staff representatives | On monitoring aspects (audited reveals and logins), in line with the ICO's monitoring-at-work expectations of transparency and least intrusion (ICO, 2023) |
| Information-security experts | Team threat model (`docs/THREAT_MODEL.md`). Semester-2 PTES test (`RULES_OF_ENGAGEMENT.md`). Module assessors |
| Processors | If a host is used: a contract covering Art. 28 terms, and the processor's incident notification (Art. 33(2)) |
| DPO / data protection lead | Sign-off in Step 7 |

## Step 4: Assess necessity and proportionality

### 4.1 Does the processing achieve its purpose?

The following evidence was measured on synthetic data:
- **Lookalike domains.** All 30 lookalike-domain frauds in the corpus are held, and none of the other 890 corpus e-mails is flagged as a lookalike (`docs/handoff/provenance.md` §4).
- **Document tampering.** The tampering flag (`hidden-text`) fires on 30/30 tampered PDFs and 0/934 others (`docs/handoff/document.md` §8.1).
- **Replay.** A 40-invoice replay held 2/2 frauds with 1 false hold (`docs/handoff/workflow.md` §7).

The full-corpus model evaluation is **not yet done**: `reports/` still contains a synthetic fs-1 demonstration (`docs/handoff/ml.md` §5).

### 4.2 Lawful basis per purpose

| Purpose | Basis | Reasoning |
|---|---|---|
| Accounts payable for **sole-trader** suppliers | Art. 6(1)(b) contract | Paying the data subject under their contract |
| Accounts payable: **contacts at corporate suppliers** | Art. 6(1)(f) | Business contact data needed to deal with the supplier |
| Keeping invoices as VAT records for 6 years | Art. 6(1)(c) legal obligation | VAT Notice 700/21 s.2.4 (HMRC, 2024) |
| **Fraud detection and verification**: provenance, forensics, scoring, holds, call-backs, mule detection | **Art. 6(1)(f) legitimate interests**, documented in the LIA (Annex A) | Recital 47: processing "strictly necessary for the purposes of preventing fraud also constitutes a legitimate interest" (UK GDPR, recital 47). See "Why not (ea)?" below |
| Staff identity, access control, security logging | Art. 6(1)(f) | Art. 6(11) names processing "necessary for the purposes of ensuring the security of network and information systems" as an example (UK GDPR, Art. 6) |
| Model development (CITY2161) | No personal data: synthetic corpus only | A move to real data needs a DPIA addendum and a purpose-compatibility assessment under the amended purpose-limitation rules (DUAA s.71, in force 5 February 2026; SI 2026/82) |

**Why not Art. 6(1)(ea), the recognised legitimate interest "crime" condition?** Since 5 February 2026, Annex 1 para 5 recognises processing necessary for "detecting, investigating or preventing crime" (UK GDPR, Annex 1). The ICO says this covers fraud "against people or organisations". Its example is an insurer using fraud indicators to flag claims for review (ICO, 2026b). We deliberately choose (f) instead, for four reasons:
1. PayCheck also serves purposes that are **not** crime prevention: duplicate detection, OCR data quality and VAT records.
2. **Art. 22B(4)** forbids a significant decision based solely on automated processing where the processing relies "entirely or partly" on (ea) (UK GDPR, Art. 22B). PayCheck has meaningful human involvement today (§4.3), so (ea) would be lawful now, but a later design change such as auto-rejection would silently become unlawful.
3. The ICO's draft guidance states plainly that "you can't use this as your lawful basis if you want to carry out ADM" (ICO, 2026c).
4. A documented LIA forces an explicit balancing test that protects sole traders.

The right to object (Art. 21(1)) applies to both (ea) and (f). Harbourside may continue only where it shows "compelling legitimate grounds" or a legal-claims need (UK GDPR, Art. 21). Preventing payment diversion on the objector's own account usually meets that test, but each objection must be assessed and logged.

### 4.3 Article 22: does PayCheck take solely automated significant decisions?

**Legal test.**
- A decision is *based solely on automated processing* if "there is no meaningful human involvement in the taking of the decision". Profiling must be considered when judging that (Art. 22A(1)(a), (2)).
- It is *significant* if it "produces a legal effect" or "has a similarly significant effect" (Art. 22A(1)(b)) (UK GDPR, Art. 22A).
- Where such decisions are taken, the safeguards in Art. 22C apply: information, representations, human intervention and contest (UK GDPR, Art. 22C).
- The Secretary of State may refine both concepts by regulations (Art. 22D) (UK GDPR, Art. 22D).
- The ICO's (draft) guidance describes meaningful human involvement as follows (ICO, 2026c): it must be "active and not just a token gesture"; it must come "before you apply the decision to a person"; the reviewer must "have discretion and authority to alter the decision", "be suitably trained", and "take into account the relevant data and factors"; and "ad hoc spot-checking isn't sufficient".

**Analysis of each automated output**

| Automated output | Is it a *decision* with an effect? | Human involvement | Conclusion |
|---|---|---|---|
| Risk score, band and reason codes | No direct effect. Advisory input to people | Shown to clerk and approver | Not a decision |
| **Hold** (`hold_required`: any rule hold, or ML score ≥ threshold; policy floor P-1 always holds a PROPOSED payee, P-2 the first payment to an ACTIVE mandate that has never been paid) | Yes: payment is routed to verification, which can **delay** payment. It cannot refuse payment. A hold never rejects. The only automatic transitions are `RECEIVED→READY/HELD/ANALYSIS_FAILED`, and every transition to `REJECTED` is a human action: a clerk records a DENIED call-back or a person rejects with an encrypted reason (`INVOICE_TRANSITIONS`, `paycheck/contracts.py`; `paycheck/policy/approvals.py`) | **Every** held invoice is reviewed: a call-back by a clerk other than the uploader (two, by different users, when the payee changes or has never been paid), then two signatures (DB-2, DB-3). Reviewers have authority to release (VERIFIED→STAGE1_APPROVED→AUTHORISED) or reject. They see the reasons, the mandate diff and the evidence (`policy/views.py`). They must acknowledge each critical reason (DB-10). This is not spot-checking: it is every case, before the outcome | The hold is a **triage step**. The *payment decision* is taken by people. Delay can become **similarly significant** for a micro-supplier if a hold drags on (see below) |
| **Not held** (READY) | No effect on its own. Still needs two signatures | Every invoice: maker and checker (DB-2) | Human decision |
| Lookalike, mule or duplicate refusal at **onboarding** (`policy/suppliers.py` refuses webmail, already-registered and lookalike domains, and mule accounts) | Refuses to *record* a domain or mandate. A person can escalate | A person performs onboarding | Human-in-the-loop data validation |

**Residual Art. 22 risk.** Two situations could still amount to a solely automated significant decision:
1. A supplier whose phone number on file is unreachable stays **HELD indefinitely**. Delay is then the *de facto* outcome, with no person actively deciding.
2. Reviewers **rubber-stamp** the score (automation bias, T42).

**Measures:**
- **(a)** Hold-resolution service level (recommendation): attempt the call-back on the same working day, escalate to the Finance Manager after 2 working days, and tell the supplier through the normal payables channel that verification is pending, with **no reasons that would help a fraudster**.
- **(b)** Mandatory acknowledgements (implemented, DB-10) and reviewer training (recommendation).
- **(c)** An Art. 22C-style route for suppliers to make representations and obtain human intervention, through the privacy notice and the payables contact (recommendation).

With these measures we conclude that PayCheck does **not** take solely automated significant decisions. This conclusion is kept under review whenever the workflow changes (Step 7).

### 4.4 Data minimisation and function creep

| Measure | Evidence |
|---|---|
| Line items are not extracted. Only the 14 fields in `FieldName` (`paycheck/contracts.py`) | `paycheck/document/extract.py` |
| Evidence snapshots are PII-free. `document_analysis.evidence` drops field values and printed phone numbers. `email_authentication.evidence` drops the sender's address and display name | `paycheck/ingest/analysis.py` (`document_evidence`, `provenance_evidence`); `tests/workflow/test_ingest.py::test_email_evidence_is_stored_without_sender_identity` |
| The audit chain is identifiers-only (PII guard). Network /24 or /48, never a full IP | `paycheck/audit/pii.py`; `tests/audit/test_audit_pii_guard.py`; `tests/api/test_auth_proxies.py::test_audit_records_the_client_network_never_the_address` |
| Features carry no identity attributes. Explanations are PII-free | `paycheck/features/describe.py`; `tests/features/test_features_describe.py::test_no_long_digit_runs_leak`; `tests/ml_serving/test_explain.py::test_real_model_reasons_are_pii_free` |
| Masked by default. Reveals are purpose-bound, audited and rate-limited (10 per user per 10 minutes). Page previews are redacted by default | `paycheck/policy/reveal.py`; `paycheck/policy/pages.py`; `paycheck/config.py` (`reveal_limit`, `reveal_window_minutes`, `reveal_ttl_seconds`) |
| Function creep: there is no productivity monitoring of staff. Analytics are aggregate (at most 2,000 assessments, roles A/S only for clusters). Purposes are fixed in `ROPA.md`. MLR/AML use of PayCheck data is excluded (`LEGAL_OBLIGATIONS_REGISTER.md` §3.9) | `paycheck/analytics/__init__.py`; `docs/specs/API.md` route table |

### 4.5 Information to individuals

**Recommendations:**
- A **supplier privacy notice** in Harbourside's supplier terms and on its website. It covers:
  - bank-detail verification and call-backs;
  - automated risk scoring with human review;
  - the retention periods;
  - the right to object and how to make representations;
  - the complaints route, with acknowledgement within 30 days (ICO, 2026d).
- A **staff privacy notice** covering the audit of authentication, reveals and approvals.

### 4.6 Processors, transfers and data quality

- **Processors.** None in staging. Any host needs an Art. 28 contract.
- **Transfers.** None in staging. Live DNS/RDAP lookups send *domain names* to resolvers and registries, possibly outside the UK. This is low risk, but it is listed in the ROPA.
- **Data quality.** OCR confidence scores. Visual cross-check (`visual_check`). Rule R9 requires eyes-on acknowledgement for low confidence. Operator corrections are validated, re-scored and invalidate earlier approvals (`tests/workflow/test_workflow_flows.py::test_field_correction_invalidates_approvals_and_rescoring_follows`).

### 4.7 Retention (summary)

| Data | Retention | Action |
|---|---|---|
| Raw e-mail | 90 days | File purged; sender identity nulled |
| Invoice documents and previews | 2190 days | Purged |
| Call-back person and notes | 2190 days | Removed; the verification record is kept |
| Sessions | 30 days after end | Deleted |
| Rejected-mandate plaintext | 730 days | Removed; blind index kept |
| Payment files (encrypted at rest) | 90 days after the batch was created | Purged; batch, items, signed manifest kept |
| Recovery codes (hash) | Until the user sets their own password; unusable after 24 hours | Replaced by the user's own password hash (or by the next reset) |
| Device cookies | 90 days in the browser; voided earlier by any password change or reset | Expire in the browser; nothing to delete on the server |
| Login-throttle entries | In memory: forgotten after 24 quiet hours, and at every API restart | Discarded |
| Security notices | A 30-day window over the audit events (no copy is kept) | — |

**Gaps.** No rule yet for invoice rows, extracted fields, the supplier ledger or staff accounts. See `RETENTION_SCHEDULE.md` §3. Since migration 0014 call-back numbers and their verification records cannot be deleted or rewritten even by the owner role. **Open action (not implemented):** the ledger rule R-12 therefore cannot be executed for supplier contact data today — a retired contact's name and number stay, encrypted, for as long as the database exists, which is a storage-limitation gap (Art. 5(1)(e)) this assessment records rather than treats as closed. The intended design is an owner-run purge that nulls the ciphertext columns of retired numbers past the retention period and stamps `pii_purged_at`, which the guard would permit once (`RETENTION_SCHEDULE.md` R-12).

### 4.8 Security of processing: Art. 32 mapping

| Art. 32(1) element | PayCheck measures (implemented) | Gap / recommendation |
|---|---|---|
| (a) pseudonymisation and encryption | AES-256-GCM per field with AAD bound to table, column and row (C21). HKDF key separation per purpose (`paycheck/crypto/keys.py`). Keyed HMAC blind indexes instead of plaintext lookup (C31). Payment files AES-256-GCM-encrypted at rest, bound to their batch (C68). Session tokens stored only as keyed HMACs (C12). Database role passwords stored as SCRAM-SHA-256 verifiers (C67). Backups signed and encrypted to an offline key (`scripts/backup.sh`). TLS 1.2/1.3 at the proxy. TLS 1.3 with `verify-full` and channel binding to the database (`deploy/README.md` §4) | Keys are held by the application. KMS/HSM recommended (R23) |
| (b) confidentiality, integrity, availability and resilience | TOTP MFA plus Argon2id and lockout (C09–C11). Deny-by-default RBAC checked at start-up (C47). Database triggers for separation of duties and integrity (DB-1–DB-12). Approvals, call-backs, call-back number verifications and mandate activations signed by server-certified keys (C58, C59, C69, C80). Login throttling that cannot lock users out, single-use expiring recovery codes, bounded Argon2 memory and no request body read before authentication (C87–C90). Hostile-document sandbox (C44). Hash-chained audit with an HMAC on every event and signed checkpoints (C22–C24, C60). Hardened containers: read-only, `cap_drop: ALL`, internal networks | Availability: rate limits and resource limits exist; backup and restore tooling exists, but no restore has been demonstrated on a deployment (R19) |
| (c) restore availability and access after an incident | Signed and encrypted backup sets of the database and the files (`scripts/backup.sh`); an authenticated restore test into a scratch database followed by audit verification (`scripts/restore-test.sh`; `OPERATIONS.md` §8) | **Recommendation:** a second medium and an off-site immutable copy (3-2-1), a recorded monthly restore test, a documented manual payment fallback |
| (d) regular testing and evaluation | CI on every push: tests, Semgrep, bandit, pip-audit, npm audit, gitleaks, Trivy (`.github/workflows/ci.yml`). Audit verification command (`paycheck audit verify`). Semester-2 PTES test | Retest findings (the Capita lesson; ICO, 2025a) |

### 4.9 Data-subject rights

| Right | How it is met | Notes |
|---|---|---|
| Access (Art. 15). Only "a reasonable and proportionate search" is required (Art. 15(1A); DUAA s.78) | Staff can locate a supplier's data by supplier UUID across `supplier`, `invoice`, `extracted_field`, `bank_mandate`, `callback_verification`. Audit events are listed by object (`GET /api/invoices/{id}/audit`). The operator procedure is [`OPERATIONS.md`](../OPERATIONS.md) §7.1 | Free-text ciphertexts are decrypted only by the application. **Recommendation:** an owner-run SAR export command |
| Rectification (Art. 16) | Field corrections are validated, reasoned, encrypted and audited (`paycheck/policy/corrections.py`). Mandates change through dual control | — |
| **Erasure (Art. 17)** versus the immutable audit chain | (1) The chain holds **no personal data** by construction: details are identifiers, enums, counts and hashes, and the PII guard refuses names, e-mail addresses, phone numbers, bank identifiers and full IPs (`paycheck/audit/pii.py`; design decision 11 in `docs/handoff/security-core.md`). Erasing personal data from the business tables leaves only opaque UUIDs and integer ids in the chain, so the chain never has to be edited. (2) Most supplier data is under a legal obligation for 6 years (Art. 17(3)(b): "compliance with a legal obligation"), and approval evidence may be needed for legal claims (Art. 17(3)(e)) (UK GDPR, Art. 17). (3) **Staff accounts.** `audit_event.actor_user_id` is a foreign key to `app_user`, so a former employee's row cannot be deleted. The application role can update `display_name` but not `username` (`0001_core.sql` grants). **Recommendation:** an owner-run `user anonymise` procedure that replaces the username and display name with a pseudonym once retention ends. The steps an operator follows today, including what must not be deleted, are [`OPERATIONS.md`](../OPERATIONS.md) §7.1 | The design makes "the immutable log never conflicts with GDPR erasure" a mechanical property rather than a convention |
| Objection (Art. 21) | Assessed case by case against compelling legitimate grounds (§4.2) | Log each decision |
| ADM safeguards (Art. 22C) | §4.3 | — |
| Complaints (DPA 2018 s.164A) | **Recommendation:** an electronic complaint form, acknowledgement within 30 days, a log (ICO, 2026d) | In force since 19 June 2026 |

## Step 5: Identify and assess risks to individuals

Scale (ICO template): likelihood of harm is remote, possible or probable; severity of harm is minimal, significant or severe; overall risk is low, medium or high.

| ID | Source of risk and impact on individuals | Likelihood | Severity | Overall (inherent) |
|---|---|---|---|---|
| DR1 | **False-positive hold** delays payment to a micro-supplier or sole trader, causing cash-flow hardship. On the independent synthetic corpus B the full system held 4.9 % (42/850) of benign invoices against a < 5 % target, 29 of them mandatory verification holds (genuine bank changes, first payments to new mandates); discretionary false alarms 1.5 % (`README.md` §Evaluation) | Probable | Significant | High |
| DR2 | Supplier wrongly **suspected** of fraud (e.g. `MULE_ACCOUNT_REUSE`, `DISPLAY_NAME_SPOOF`), harming the relationship or reputation | Possible | Significant | Medium |
| DR3 | **Breach** of bank details and contact data, enabling fraud against or impersonation of suppliers | Possible | Severe | High |
| DR4 | **Insider misuse**: staff look up or leak bank details | Possible | Significant | Medium |
| DR5 | **Over-retention**: no rule for extracted fields, ledger or staff accounts | Probable | Minimal | Medium |
| DR6 | **Opaque scoring**: individuals cannot understand or challenge a flag | Possible | Significant | Medium |
| DR7 | **Staff monitoring intrusion**: audited logins, reveals and approvals | Possible | Minimal | Low |
| DR8 | **Inaccurate data**: an OCR misread produces a wrong flag or a wrong payee | Possible | Significant | Medium |
| DR9 | **Indirect discrimination**: features correlated with being a micro-business (webmail, evening invoicing, scans, new domains, short history) or with non-English text | Possible | Significant | Medium |
| DR10 | **Incidental special-category data** in stored documents and previews (e.g. an occupational-health invoice naming an employee) | Possible | Significant | Medium |
| DR11 | **Third parties learn which domains are looked up** (live DNS/RDAP) | Remote | Minimal | Low |
| DR12 | **Blind-index equality leakage**: identical accounts are linkable across rows, as accepted in `paycheck/crypto/blind_index.py` | Remote | Minimal | Low |
| DR13 | **Erasure blocked** by the immutable chain | Remote | Minimal | Low |

## Step 6: Identify measures to reduce risk

| Risk | Options to reduce or eliminate risk | Effect on risk | Residual risk | Measure approved |
|---|---|---|---|---|
| DR1 | Implemented: two humans decide every invoice; holds never reject; reason codes; rule floors keep ML from being the sole driver. Recommended: hold-resolution service level; release on a confirmed call-back the same day; FP-hold-rate target < 5 % monitored monthly by segment (`ETHICS_ANALYSIS.md` §4) | Reduced | Medium → Low once the service level is in place | Implemented items yes. Recommendations pending sign-off |
| DR2 | Implemented: suspicion stays internal; codes are PII-free; the chain carries no allegations about named people (PII guard); DENIED call-back evidence is encrypted. Recommended: an appropriate policy document (Art. 10); restrict reason visibility to finance and audit roles | Reduced | Low | As above |
| DR3 | Implemented: §4.8, including encrypted payment files and encrypted backups. Recommended: KMS/HSM, FIDO2 | Reduced | Medium (until KMS) → Low | As above |
| DR4 | Implemented: masked views (account names included), purpose-bound reveals, rate limit, previews redacted inside the sandbox — including bank details drawn as images or annotations, which are read or painted whole (N4) — audit, separation of duties. Recommended: monthly reveal-count review by the Security Auditor; bind the reveal window to the session (`docs/handoff/workflow.md` §10, limitation 3) | Reduced | Low | As above |
| DR5 | Recommended: retention rules for the missing classes (`RETENTION_SCHEDULE.md` §4). **Open:** the purge of retired call-back numbers (R-12) is designed but not implemented; supplier contact data cannot be erased by any role today | Reduced only once implemented | Low (after implementation) | Pending — open action |
| DR6 | Implemented: 48 reason codes with plain-English descriptions (`REASON_CATALOG`; round 3 added `CALLBACK_NUMBER_RECENTLY_CHANGED`). Feature contributions (Saabas) with a polarity guard against misleading reasons (`paycheck/ml/explain.py`). Recommended: supplier-facing explanation route (§4.3c) | Reduced | Low | As above |
| DR7 | Implemented: security events only; `client_net` instead of full IP; no productivity metrics; each user sees the security events of their own account after signing in (transparency); login-throttle state only in memory. Recommended: staff privacy notice; consult staff representatives (ICO, 2023) | Reduced | Low | As above |
| DR8 | Implemented: visual cross-check; confidence; R9 acknowledgement; corrections re-score and invalidate approvals | Reduced | Low | Yes |
| DR9 | Recommended: fairness monitoring of FP-hold rates by supplier segment, with Wilson intervals (`ETHICS_ANALYSIS.md` §4.3); review features with high disparity | Reduced | Low (after monitoring) | Pending |
| DR10 | Recommended: route sensitive-service invoices (occupational health, legal, counselling) outside PayCheck or flag them "restricted"; preview redaction already blacks out bank fields only | Reduced | Low | Pending |
| DR11 | Implemented: fixture mode in staging; only domains are sent. Recommended: a local validating resolver (`docs/handoff/provenance.md` §6) | Accepted | Low | Yes |
| DR12 | Accepted by design (HMAC keyed; equality is needed for mule detection) | Accepted | Low | Yes |
| DR13 | Implemented: PII-free chain. Recommended: staff anonymisation command | Eliminated (suppliers) / Reduced (staff) | Low | Yes / Pending |

## Step 7: Sign off and record outcomes

**Outcome.** No *residual* high risk remains once the recommended measures are approved and integrated into the project plan. **Prior consultation with the Information Commission under Art. 36 is therefore not required.** If Harbourside declines DR1 or DR3 measures, leaving a high residual risk, it must consult the Commission before processing, as the template states ("If accepting any residual high risk, consult the ICO before going ahead"; ICO, 2018).

**DPO decision.** No DPO is mandatory. Art. 37(1) requires one only for public authorities, for core activities of "regular and systematic monitoring of data subjects on a large scale", or for large-scale special-category or criminal-offence data (UK GDPR, Art. 37). Harbourside's core activity is accountancy, and the PayCheck processing is not large-scale. A named data protection lead performs the DPO-advice role below.

| Item | Name / position / date | Notes |
|---|---|---|
| Measures approved by | ______________________ / ____________ | Integrate actions into the project plan with dates and owners |
| Residual risks approved by | ______________________ / ____________ | If any residual high risk is accepted, consult the Information Commission first |
| DPO (data protection lead) advice provided | ______________________ / ____________ | Advise on compliance, Step 6 measures, and whether processing can proceed |
| Summary of DP lead advice | ______________________________________________ | |
| DP lead advice accepted or overruled by | ______________________ / ____________ | If overruled, record reasons |
| Consultation responses reviewed by | ______________________ / ____________ | If the decision departs from individuals' views, record reasons |
| This DPIA will be kept under review by | ______________________ / ____________ | Review at go-live, after the Semester-2 PTES report, on any change to holds, the model, retention or hosting, and at least annually |

---

## Annex A: Legitimate interests assessment (fraud detection and verification)

Uses the ICO three-part test: purpose, necessity and balancing, including reasonable expectations (ICO, 2026e).

| Test | Assessment |
|---|---|
| **1. Purpose** | Preventing payment diversion and duplicate payments is a legitimate interest of Harbourside. It also serves suppliers, who receive their money, and the public interest in reducing fraud. Recital 47 states that processing "strictly necessary for the purposes of preventing fraud also constitutes a legitimate interest" (UK GDPR, recital 47). Scale of the harm prevented: in 2025 UK Finance recorded 2,305 invoice and mandate scam cases and £41.3 million of losses, of which only 48 % was returned to victims (UK Finance, 2026) |
| **2. Necessity** | Each element is targeted at a known attack path in the threat model's attack tree (`THREAT_MODEL.md` §6): e-mail checks against spoofing and lookalikes (T01, T02); call-backs against mailbox compromise (T03); document forensics against tampering (T09); mule detection (R7); duplicate detection (F5). **Less intrusive alternatives considered:** (i) a manual call-back for every bank change without scoring. This *is* the core control (C06) and is independent of the ML, but it misses duplicates, inflated amounts and lookalike requests that do not change bank details. (ii) Not storing documents. Not possible, because VAT records must be kept. (iii) Not extracting phones and e-mail addresses. Rejected, because `PHONE_MISMATCH` protects against the attack in which the fraudster supplies a number for the verification call (T07). Data is minimised (§4.4) |
| **3. Balancing** | *Nature of data.* Business contact data and bank details; no special-category data intended. *Reasonable expectations.* A supplier reasonably expects a payer to check changed bank details and to call back. *Impact.* Possible delay (DR1) and possible suspicion (DR2), mitigated by human review, the service level and confidentiality. *Safeguards.* §4.3–§4.9. *Vulnerable people.* Micro-suppliers' cash flow is protected by the service level. **Conclusion:** the interests are not overridden, provided the Step 6 measures for DR1, DR2 and DR9 are adopted. Review with the DPIA |

## References

All online sources accessed 25 November 2026.

- Data Protection Act 2018, c. 12, Sch. 1 Pts 2–3. Available at: https://www.legislation.gov.uk/ukpga/2018/12/schedule/1/part/2 ; https://www.legislation.gov.uk/ukpga/2018/12/schedule/1/part/3
- Data (Use and Access) Act 2025 (Commencement No. 6 and Transitional and Saving Provisions) Regulations 2026, SI 2026/82. Available at: https://www.legislation.gov.uk/uksi/2026/82/made
- HMRC (2024) *Record keeping (VAT Notice 700/21)*. Available at: https://www.gov.uk/guidance/record-keeping-for-vat-notice-70021
- ICO (2018) *Sample DPIA template*. Available at: https://ico.org.uk/media2/migrated/2553993/dpia-template.docx
- ICO (2023) *ICO publishes guidance to ensure lawful monitoring in the workplace*, 3 October. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2023/10/ico-publishes-guidance-to-ensure-lawful-monitoring-in-the-workplace
- ICO (2025a) *Capita fined £14m for data breach affecting over 6m people*. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/10/capita-fined-14m-for-data-breach-affecting-over-6m-people
- ICO (2025b) *Fact vs fiction: ICO debunks myths on storage and access technologies*, 11 September. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/09/fact-vs-fiction-ico-debunks-myths-on-storage-and-access-technologies
- ICO (2026a) *Examples of processing likely to result in high risk*. Available at: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/accountability-and-governance/data-protection-impact-assessments-dpias/examples-of-processing-likely-to-result-in-high-risk
- ICO (2026b) *Recognised legitimate interest: crime condition*. Available at: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/lawful-basis/recognised-legitimate-interest-detailed/what-are-the-recognised-legitimate-interest-conditions/crime-condition/
- ICO (2026c) *What does the UK GDPR say about ADM?* (draft guidance under consultation; updated 31 March 2026). Available at: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/automated-decision-making/what-does-the-uk-gdpr-say-about-adm/
- ICO (2026d) *The Data Use and Access Act 2025 (DUAA): what does it mean for organisations?* Available at: https://ico.org.uk/about-the-ico/what-we-do/legislation-we-cover/data-use-and-access-act-2025/the-data-use-and-access-act-2025-what-does-it-mean-for-organisations/
- ICO (2026e) *How do we apply legitimate interests in practice?* Available at: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/lawful-basis/legitimate-interests/how-do-we-apply-legitimate-interests-in-practice/
- UK Finance (2026) *Annual Fraud Report 2026*. Available at: https://www.ukfinance.org.uk/system/files/2026-06/UK%20Finance%20Fraud%20Report%202026.pdf
- UK GDPR, recitals 47 and 71; Arts 6, 17, 21, 22A–22D, 35, 37; Annex 1. Available at: https://www.legislation.gov.uk/eur/2016/679/introduction ; https://www.legislation.gov.uk/eur/2016/679/article/6 ; …/article/17 ; …/article/21 ; …/article/22A ; …/article/22B ; …/article/22C ; …/article/22D ; …/article/35 ; …/article/37 ; …/annex/1
