# PayCheck threat model

*Status: design-time model (written before implementation, per threat-driven design) and validated against the
built system — see the traceability matrix in §7, which names the control's implementation and the test that
proves it.*

## 1. Method

* **STRIDE-per-element** (Shostack, *Threat Modeling: Designing for Security*, 2014) over the level-1 data-flow
  diagram in §3, plus an **attack tree** (Schneier, 1999) for the adversary's primary goal.
* Likelihood and impact use the **NIST SP 800-30 Rev. 1** five-point qualitative scales (Very Low … Very High),
  matching the ISO/IEC 27005:2022 risk assessment produced for CITY2162; *risk = likelihood × impact* on 1–5 scales.
* Every threat gets an ID (`T01`…), every control an ID (`C01`…), and every control is traced to the code that
  implements it and the automated test that verifies it (§7). A control without a test is treated as unverified.
* The model is a living document: the OWASP Threat Dragon export (`docs/threat-model/paycheck.threatdragon.json`)
  is generated from the same tables.

## 2. Assets and security objectives

| ID | Asset | Objective | Why it matters |
|---|---|---|---|
| A1 | **Payment integrity** — money reaches the genuine supplier, once | Integrity | Authorised push payment (APP) fraud losses are irrecoverable in practice; the system's raison d'être |
| A2 | Supplier bank details and personal data (sole traders, contacts) | Confidentiality, integrity | UK GDPR Art. 5(1)(f) and Art. 32; a leaked mandate list is a fraud toolkit |
| A3 | Approval evidence and audit trail | Integrity, non-repudiation | Fraud Act 2006 investigations and disputes need admissible, tamper-evident evidence |
| A4 | Credentials, MFA secrets, signing keys, root keys | Confidentiality | Compromise of A4 defeats A1–A3 |
| A5 | Availability of the month-end payment run | Availability | Late supplier payments carry contractual and reputational cost |
| A6 | Fraud-model integrity | Integrity | A poisoned or swapped model silently lowers detection |

## 3. System decomposition (level-1 DFD)

```mermaid
flowchart LR
  subgraph Internet["Untrusted: Internet"]
    SUP[Genuine supplier]:::ext
    FR[Fraudster]:::ext
    USR[Finance staff browser]:::ext
  end
  subgraph DMZ["TB1/TB2: edge"]
    PX[P1 Reverse proxy<br/>TLS 1.3, rate limits]
  end
  subgraph APP["Trusted: application zone"]
    API[P2 PayCheck API<br/>FastAPI]
    PROV[P3 Provenance analyser<br/>SPF/DKIM/DMARC/lookalike]
    RISK[P5 Risk engine<br/>rules + signed model]
    WF[P6 Workflow / policy engine]
    EXP[P7 Export signer]
    AUD[P8 Audit chain]
  end
  subgraph SBX["TB3: hostile-content sandbox (no network, no secrets)"]
    PAR[P4 Document worker<br/>PDF/OCR]
  end
  subgraph DATA["TB4/TB5: data zone"]
    DB[(D1 PostgreSQL<br/>least-privilege roles)]
    Q[(D2 Quarantine volume<br/>noexec)]
    K[(D3 Key ring / secrets)]
    M[(D4 Signed model bundles)]
    W[(D5 Checkpoint witness)]
    X[(D6 Signed exports)]
  end
  BANK[Bank online portal]:::ext

  SUP -- invoice email --> USR
  FR -- spoofed email / invoice --> USR
  USR -- HTTPS upload, approvals --> PX --> API
  API -- raw .eml --> PROV
  API -- raw document bytes --> PAR
  PAR -- untrusted JSON + PNG previews --> API
  API --> RISK --> WF
  WF <--> DB
  WF --> AUD --> DB
  AUD --> W
  API --> Q
  RISK -. verify signature .-> M
  WF --> EXP --> X
  API -. keys .-> K
  X -- manual upload --> BANK
  classDef ext fill:#fff,stroke:#333,stroke-dasharray: 4 2;
```

**Trust boundaries.** TB1 Internet ↔ proxy · TB2 proxy ↔ API · **TB3 API ↔ document sandbox** (the sandbox's
*output* is untrusted) · TB4 API ↔ database (`paycheck_app` role, column-level grants, triggers) · TB5 API ↔ key
material · TB6 build/CI ↔ runtime (lock files, model signing key held offline) · TB7 PayCheck ↔ bank (signed file
crosses by hand).

## 4. Adversaries

| ID | Adversary | Capability | Primary goal |
|---|---|---|---|
| ADV1 | External BEC fraudster | Sends email/invoices, registers lookalike domains, may spoof From | Divert a payment (A1) |
| ADV2 | Fraudster controlling a genuine supplier mailbox | Fully authenticated email (SPF/DKIM/DMARC pass) | Divert a payment (A1) |
| ADV3 | Malicious or coerced finance clerk | Valid account, uploads, triage, callbacks, stage-1 sign-off | Collude in diversion; snoop on A2 |
| ADV4 | Malicious approver | Stage-2 sign-off | Approve a fraudulent change |
| ADV5 | Rogue DBA / infrastructure insider | Database superuser, no application key ring | Alter payment history or approvals; exfiltrate A2 |
| ADV6 | External web attacker | Network access to the console | OWASP Top 10 exploitation |
| ADV7 | Hostile-document author | Crafts PDFs/images processed by the parser | Code execution in the parser, pivot to A2/A4 |
| ADV8 | Supply-chain attacker | Poisons a dependency, CI action or model artefact | Persistent compromise; silent detection loss (A6) |
| ADV9 | Adaptive ML adversary | Knows the feature set and thresholds | Evade the fraud score |

## 5. STRIDE analysis

L = likelihood, I = impact (1–5); R = L×I before controls; *Res.* = residual rating after controls.

### Spoofing
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T01 | P3 | Exact-domain spoof of a supplier's From address (ADV1) | 5 | 5 | 25 | C01 independent SPF/DKIM/DMARC evaluation; C02 rule R3 (DMARC fail + known sender → hold, score ≥ 85) | Low |
| T02 | P3 | Lookalike / cousin / homoglyph / IDN domain (ADV1) | 5 | 5 | 25 | C03 skeleton + edit-distance + TLD-swap + embedding detection; C04 rule R4; C05 domain-age feature | Low |
| T03 | P3/P6 | Genuine supplier mailbox compromised (ADV2) — authentication passes | 4 | 5 | 20 | **C06 mandatory out-of-band callback on any mandate change, to the number on file (R1 + DB-3)**; C07 behavioural model | Low–Med |
| T04 | P3 | Attacker-injected `Authentication-Results: pass` headers | 4 | 4 | 16 | C08 honour only trusted authserv-id above the boundary `Received` (RFC 8601 §5) | Very Low |
| T05 | P2 | Phished staff password | 3 | 4 | 12 | C09 TOTP MFA; C10 Argon2id + breached-password blocklist; administrator-set passwords must be changed at the next login — after the second factor when an authenticator is enrolled (session stage `password_change_required`, migration 0010); C11 lockout | Med (AiTM relays TOTP → FIDO2 recommended) |
| T06 | P2 | Session hijack or fixation | 3 | 4 | 12 | C12 `__Host-` cookie, Secure/HttpOnly/SameSite=Strict, token rotation on stage change, hashed tokens, idle/absolute expiry | Low |
| T07 | P6 | Callback to the fraudster's number printed on the invoice | 4 | 5 | 20 | C13 callback contact must be a verified callback number of the same supplier (DB trigger), UI shows only numbers on file; C14 `PHONE_MISMATCH` warning | Low |
| T08 | P6 | Approval forged in another approver's name | 2 | 5 | 10 | C15 per-user Ed25519 keys wrapped by Argon2id(password) + server pepper, created only when the user sets their own password and revoked on an administrator reset, MFA reset or deactivation; C16 step-up password + fresh TOTP | Low |
| T43 | P3 | Forged boundary `Received`/`Return-Path` in an uploaded .eml (insider, or a clerk tricked into uploading an attacker-supplied .eml) makes SPF — and SPF-aligned DMARC — pass | 3 | 3 | 9 | C57 `provenance_trust_mode=arc-required` (implemented, opt-in; the default is `uploaded-headers`): boundary headers trusted only under a valid ARC seal (RFC 8617) from a sealer in `arc_trusted_sealers`, bound to the boundary MTA, otherwise SPF is reported unverifiable and DMARC needs aligned DKIM; `boundary_trust` shown to the operator; C06 is independent of email authentication | Low (arc-required) / Med (uploaded-headers mode) |

### Tampering
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T09 | P4 | Genuine PDF edited to change bank details (ADV1/2) | 4 | 5 | 20 | C17 PDF forensics (incremental updates, producer change, metadata) and a visual cross-check of the text layer against the rendered page (rule R13 `PDF_VISUAL_MISMATCH`); C18 IBAN ↔ sort-code consistency (R6) and bank-detail validity (R12); C06 | Low |
| T10 | D1/P6 | Payment terms changed after sign-off (ADV3/5) | 3 | 5 | 15 | C19 DB-4 term freeze + approval invalidation; **C20 statements bind amount, payee MAC, supplier, assessment; export re-verifies signatures and rebuilds statements** | Very Low |
| T11 | D1 | Ciphertext swapped between rows/columns (ADV5) | 2 | 5 | 10 | C21 AES-256-GCM with AAD = table/column/public_id | Very Low |
| T12 | D1/P8 | Audit history altered or deleted (ADV5) | 3 | 4 | 12 | C22 append-only triggers + privileges; C23 DB-verified hash chain; C24 Ed25519-signed checkpoints with app-held key + witness file (`checkpoints/witness.jsonl`, a local stand-in for an external witness: copy it off-host) | Low (window after last checkpoint) |
| T13 | D4 | Model bundle swapped or modified (ADV8) | 2 | 4 | 8 | C25 signed manifest pinning file hashes, verified before parsing; key held offline; rollback allow-list of manifest digests (`PAYCHECK_MODEL_ALLOWED_SHA256`); C26 no pickle in serving (CWE-502) | Very Low |
| T14 | D6/TB7 | Export file altered before bank upload | 2 | 5 | 10 | C27 signed manifest + SHA-256, re-verified on download | Med (bank portal does not check our signature → reconcile totals) |
| T15 | P2 | Cross-site request forgery | 3 | 4 | 12 | C28 SameSite=Strict + per-session CSRF token + Origin/Sec-Fetch-Site checks | Very Low |
| T16 | P6/D1 | Race on dual approval / double payment | 3 | 5 | 15 | C29 `SELECT … FOR UPDATE` + `state_version`; partial unique index one live approval per stage; `UNIQUE(invoice_id)` on batch items; DB-1/DB-2 | Very Low |

### Repudiation
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T17 | P6 | Approver denies approving | 3 | 4 | 12 | C15, C20, C23 signed statement + audit chain | Low (server-side key use, ADR-005) |
| T18 | P6 | Clerk denies a callback or a data reveal | 3 | 3 | 9 | C30 audit events `callback.recorded`, `bank_details.revealed` (with purpose) | Very Low |
| T19 | P2 | Admin denies a role grant | 2 | 4 | 8 | C30 `admin.role.granted` audit | Very Low |

### Information disclosure
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T20 | D1 | Bank details from a database dump | 3 | 5 | 15 | C21 field encryption, including operator free text (migration 0004); payment CSVs deleted 90 days after export (migration 0005); C31 keyed blind indexes (HMAC) — unkeyed hashes of 10^14-space identifiers are brute-forceable | Low |
| T21 | P2 | Unnecessary viewing of bank details | 4 | 3 | 12 | C32 masked by default, purpose-bound audited reveal, auto re-mask, rate limit; page previews redacted server-side — confidential regions painted black inside the sandbox — and served redacted by default; the unredacted page only within the same user's audited reveal window (`bank_details.page_revealed`) | Low |
| T22 | P2 | Error responses leak internals or submitted secrets | 3 | 3 | 9 | C33 sanitised error handlers (no validation-input echo, request-id only) | Very Low |
| T23 | P2 | IDOR / enumeration | 3 | 4 | 12 | C34 UUID public ids, per-request authorisation, 404 for not-permitted | Very Low |
| T24 | logs | PII in logs or the immutable audit trail | 3 | 4 | 12 | C35 audit PII guard, redacted `BankDetails` repr, PII-free reason codes; audit events and the access logs of the API and nginx record the client's /24 or /48 network, never the full address | Very Low |
| T25 | browser | XSS exfiltrating data | 2 | 4 | 8 | C36 React escaping, no `dangerouslySetInnerHTML`, strict CSP with Trusted Types enforced (`require-trusted-types-for 'script'; trusted-types 'none'`), no tokens in JS-readable storage | Very Low |
| T26 | browser | Hostile PDF executed by the browser's viewer | 3 | 4 | 12 | C37 raw PDF never served; sandbox-rendered PNG previews only | Very Low |
| T27 | P2 | Username enumeration via login timing | 3 | 2 | 6 | C38 uniform errors + dummy Argon2 verification | Very Low |

### Denial of service
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T28 | P4 | Decompression / pixel bombs, pathological PDFs | 4 | 3 | 12 | C39 rlimits (AS, CPU, FSIZE, NOFILE), wall-clock timeout, page/pixel/output caps | Low |
| T29 | P1/P2 | Upload flooding | 3 | 3 | 9 | C40 body-size limits at proxy and app, `limit_req`, authenticated uploads only | Low |
| T30 | P2 | Password brute force (and lockout abuse) | 4 | 3 | 12 | C11 lockout (bounded 15 min) + C41 per-IP limiter; admin unlock | Low |
| T31 | P3 | DNS amplification via SPF includes | 3 | 2 | 6 | C42 RFC 7208 §4.6.4 lookup/void limits, timeouts, per-message budget | Very Low |
| T32 | P8 | Audit-lock contention stalls writes | 2 | 3 | 6 | C43 transaction-scoped advisory lock, statement/idle timeouts | Low |

### Elevation of privilege
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T33 | P4 | Parser RCE through a malicious PDF (ADV7) | 3 | 5 | 15 | **C44 separate process/container: no network, no secrets, non-root, `no_new_privs`, read-only rootfs, seccomp default, output treated as untrusted and schema-validated**; previews and their redacted versions rendered in the sandbox and never decoded by the API, whose image contains no PDF, OCR or image library; parser-service peers checked with `SO_PEERCRED` | Low |
| T34 | P2/D1 | SQL injection | 2 | 5 | 10 | C45 parameterised SQL only (Semgrep rule); C46 least-privilege role with column grants | Very Low |
| T35 | P2 | Broken access control | 3 | 5 | 15 | C47 deny-by-default RBAC on every route; C48 DB triggers re-check roles and SoD | Very Low |
| T36 | P2 | Toxic role combination / self-escalation | 2 | 5 | 10 | C49 DB-7 toxic pairs; admins cannot change their own roles; role grants audited | Med (one admin can create two colluding identities → dual control on privileged grants recommended) |
| T37 | TB6 | Malicious dependency or CI action (ADV8) | 2 | 5 | 10 | C50 hash-pinned lock files, pip-audit/npm audit, SBOM, Dependabot, minimal dependencies | Low–Med |
| T38 | P2 | Mass assignment / over-posting | 2 | 4 | 8 | C51 request models `extra="forbid"`, bounded lengths | Very Low |
| T39 | P2/D2/D4 | Path traversal via filenames or model ids | 2 | 4 | 8 | C52 server-generated SHA-256 storage names, model-id allow-list regex | Very Low |
| T40 | P5 | ML evasion by an adaptive adversary (ADV9) | 4 | 4 | 16 | **C53 monotone safety: rule floors and the mandate-change callback do not depend on the model**; C54 evasion study quantifies residual detection | Low–Med |
| T41 | P6 | Clerk + fraudster collusion (fake CONFIRMED callback) | 2 | 5 | 10 | C55 callback performer ≠ checker (DB-2); checker sees callback evidence and must acknowledge critical reasons | Med (two colluding insiders defeat any dual control) |
| T42 | P6 | Rubber-stamp approvals | 3 | 4 | 12 | C56 mandatory acknowledgement of critical reasons; step-up friction | Med (human factors) |

## 6. Attack tree — "divert a supplier payment to an attacker-controlled account"

```
OR  Divert payment
├── AND  Fraudulent mandate change accepted through the normal workflow
│   ├── OR   Deliver a convincing change request
│   │   ├── Spoof supplier domain .................................. blocked by C01/C02 (T01)
│   │   ├── Lookalike domain ....................................... blocked by C03/C04 (T02)
│   │   ├── Compromise supplier mailbox ............................ passes email checks (T03)
│   │   └── Edit a genuine PDF ..................................... flagged by C17/C18 (T09)
│   ├── Defeat the out-of-band callback (C06 is mandatory for every change)
│   │   ├── Clerk phones the number on the invoice ................. impossible in-app: C13 (T07)
│   │   ├── Hijack the supplier's phone number on file ............. out of scope (telco SIM-swap) — residual
│   │   └── Colluding clerk logs a fake CONFIRMED .................. needs a second insider: C55 (T41)
│   └── Obtain stage-2 sign-off from a different FINANCE_APPROVER ... C15/C16/DB-2 (T08)
├── AND  Ghost supplier
│   ├── Create supplier + mandate ................................. mandate activation requires dual control (DB-8)
│   └── Pass callback + dual approval .............................. as above
├── AND  Post-approval tampering (ADV5)
│   ├── Change amount/payee in the database ........................ DB-4 blocks; bypassing triggers needs owner rights
│   └── Get it exported ............................................ export rebuilds and re-verifies signed statements (C20)
└── AND  Alter the exported file before bank upload ................. detectable via signed manifest (C27); residual at TB7
```

Every path that does not require **two colluding insiders** or **compromise of the supplier's telephone line**
is blocked by at least one control that does not depend on the machine-learning model.

## 7. Security invariants and traceability

Database-enforced invariants (defence in depth; hold even if the application layer is bypassed):
DB-1 legal state transitions · DB-2 dual control with distinct maker/checker, checker ≠ uploader, checker ≠ callback
verifier · DB-3 callback to a verified number for the exact payee mandate and amount · DB-4 payment-term freeze ·
DB-5 single payment per invoice · DB-6 append-only, DB-verified hash chain · DB-7 toxic role pairs · DB-8 dual-control
mandate activation · DB-9 historical imports by the owner role only · DB-10 a stage-2 approval acknowledges every
reason code its risk assessment requires (deferred constraint trigger). (Definitions: `db/migrations/0001_core.sql`;
DB-10 in `0003_workflow.sql`; the schema is described in [`DATA_MODEL.md`](DATA_MODEL.md).)

The control → implementation → verification matrix is maintained in [`docs/TRACEABILITY.md`](TRACEABILITY.md).

## 8. Residual risks and recommendations

| Residual risk | Recommendation |
|---|---|
| AiTM phishing relays TOTP (T05) | FIDO2/WebAuthn with transaction confirmation for approvals (also removes ADR-005's server-side key exposure) |
| Two colluding insiders (T41) | Rotation of duties, periodic callback sampling by the security auditor, anomaly review of approver pairs |
| One administrator can mint colluding identities (T36) | Dual control on privileged role grants; HR-driven provisioning |
| Telephone-number takeover at the supplier | Confirmation of Payee (Pay.UK) name check at the bank as a second, independent verification |
| Events after the last checkpoint (T12) | Lower `audit_checkpoint_every`; verify before each scheduled checkpoint, because a checkpoint signs the head without re-verifying ([`OPERATIONS.md`](OPERATIONS.md) §5); ship checkpoints to WORM storage (e.g. S3 Object Lock) |
| Export crosses to the bank by hand (T14) | Reconcile bank-portal totals against the signed manifest; Open Banking payment initiation (out of scope) |
| Key ring held by the application (TB5) | Cloud KMS/HSM envelope encryption; separate KMS keys per purpose |
| Synthetic training data (T40/A6) | Re-train and re-evaluate on consented, real but de-identified client data before production use |
| Uploaded email headers are forgeable (T43) | Seal inbound mail with ARC at the boundary MTA and run `arc-required` (implemented: `PAYCHECK_PROVENANCE_TRUST_MODE=arc-required` with `PAYCHECK_ARC_TRUSTED_SEALERS`), or ingest directly from the mailbox (IMAP/JMAP) instead of user uploads |
