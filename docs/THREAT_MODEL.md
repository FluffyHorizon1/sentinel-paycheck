# PayCheck threat model

*Status: design-time model (written before implementation, per threat-driven design) and validated against the
built system — see the traceability matrix in §7, which names the control's implementation and the test that
proves it. Updated on 25 November 2026 for the first independent security review (findings F1–F9, commit
`fb6a7a9`: threats T44–T49, controls C58–C68, adversary ADV10, invariants DB-11–DB-12) and for the second review
(round 2: N1–N6, variant A and the follow-up items C, E and G; stream B: B1–B10 and informational items): threats
T50–T65 and controls C69–C90 were appended; nothing was renumbered. Every finding, its fix and its regression tests
are listed in [`SECURITY_REVIEWS.md`](SECURITY_REVIEWS.md). Updated on 26 November 2026 for the third round (a
re-attack of every fix: R3-1 and R3-2; stream B: B3-1–B3-8 and informational items) and its verification round
(round 4: no new finding): no threat or control was added — the fixes strengthen existing controls, listed after the
control tables in §5 — so T01–T65 and C01–C90 keep their numbers.*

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
    PAR[P4 Document worker<br/>PDF/OCR, previews, redaction]
  end
  subgraph DATA["TB4/TB5: data zone"]
    DB[(D1 PostgreSQL<br/>least-privilege roles)]
    Q[(D2 Quarantine volume<br/>noexec)]
    K[(D3 Key ring / secrets)]
    M[(D4 Signed model bundles)]
    W[(D5 Checkpoint witness)]
    X[(D6 Signed, encrypted exports)]
  end
  BANK[Bank online portal]:::ext

  SUP -- invoice email --> USR
  FR -- spoofed email / invoice --> USR
  USR -- HTTPS upload, approvals --> PX --> API
  API -- raw .eml --> PROV
  API -- raw document bytes --> PAR
  PAR -- untrusted JSON + PNG previews (plain and redacted) --> API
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

**What TB4 does not give the database.** The key ring never reaches PostgreSQL, so the database cannot verify a
signature or a MAC. Since the first security review, every row whose authenticity matters is therefore *signed or
MAC'd in the application tier and re-verified in Python* — mandate activations (C58), signing-key certificates
(C59), audit events (C60), session tokens (C12) — while the triggers enforce structure, consistency and
immutability. Since round 2 the same holds for call-back outcomes (signed attestations, C69) and for the payment
history behind policy P-2 (only signature-verified batch manifests or owner-written imports count, C71). What the
application role can still do is *block*: rows it forges are never counted, but they can stop honest users through
the separation-of-duties exclusions or make an export refuse (§8).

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
| ADV10 | Holder of the application role's database credentials (leaked DSN, SQL injection, a copied secrets directory without the key ring) | DML within `paycheck_app`'s column grants; no DDL, no owner rights, no key ring | Write rows the application would trust: a payable mandate, an approval key, a session, audit evidence (security review F1, F2, F6, F8), call-back confirmations, a call-back number and a payment history (round 2: N1, N3, variant A) |

## 5. STRIDE analysis

L = likelihood, I = impact (1–5); R = L×I before controls; *Res.* = residual rating after controls.

### Spoofing
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T01 | P3 | Exact-domain spoof of a supplier's From address (ADV1) | 5 | 5 | 25 | C01 independent SPF/DKIM/DMARC evaluation; C02 rule R3 (DMARC fail + known sender → hold, score ≥ 85) and, since round 3, two policy floors in `paycheck/ingest/analysis.py:assess_invoice`: a known sender whose `_dmarc` lookup fails temporarily is held for a call-back (`DMARC_TEMPERROR`), and a DMARC permanent error (several mailboxes in From, no usable From domain) is held with `DMARC_FAIL` to acknowledge; C75 boundary walk | Low (a supplier domain that publishes no DMARC record evaluates to `none`, §8) |
| T02 | P3 | Lookalike / cousin / homoglyph / IDN domain (ADV1) | 5 | 5 | 25 | C03 skeleton + edit-distance + TLD-swap + embedding detection — since B10 the full UTS #39 skeleton (C76), since B3-8 with the Unicode 16.0/17.0 confusables; C04 rule R4; C05 domain-age feature | Low |
| T03 | P3/P6 | Genuine supplier mailbox compromised (ADV2) — authentication passes | 4 | 5 | 20 | **C06 mandatory out-of-band callback on any mandate change, to the number on file (R1 + DB-3)**; C07 behavioural model; C62 the first payment to a never-paid mandate is held too (P-2), "never paid" decided only from provable payments (C71); C63 a payee change needs two independent call-backs; C69 each call-back is its performer's signed attestation; C80 the number dialled was verified by two approvers other than its proposer, each from an independent source, and a payee change shortly after a change of numbers must be acknowledged (`CALLBACK_NUMBER_RECENTLY_CHANGED`); C81 independent confirmers | Low–Med (a compromised supplier phone line or a social-engineered supplier, §8) |
| T04 | P3 | Attacker-injected `Authentication-Results: pass` headers | 4 | 4 | 16 | C08 honour only trusted authserv-id above the boundary `Received` (RFC 8601 §5); C75 the boundary field is found by walking from the top | Very Low |
| T05 | P2 | Phished staff password | 3 | 4 | 12 | C09 TOTP MFA; C10 Argon2id + breached-password blocklist; administrator-set passwords must be changed at the next login — after the second factor when an authenticator is enrolled (session stage `password_change_required`, migration 0010); C11/C87 lockout and login throttling; C88 resets issue a single-use, expiring recovery code | Med (AiTM relays TOTP → FIDO2 recommended) |
| T06 | P2 | Session hijack or fixation; or a usable session row minted by a database writer (ADV10) | 3 | 4 | 12 | C12 `__Host-` cookie, Secure/HttpOnly/SameSite=Strict, token rotation on stage change, tokens and CSRF tokens stored only as HMAC-SHA-256 under the key ring's `session-token-mac` key, idle/absolute expiry | Low |
| T07 | P6 | Callback to the fraudster's number printed on the invoice | 4 | 5 | 20 | C13 callback contact must be a verified callback number of the same supplier (DB trigger), UI shows only numbers on file; C14 `PHONE_MISMATCH` warning; C80 "verified" means attested by two approvers other than the proposer, each from an independent source, re-verified before every call-back | Low |
| T08 | P6 | Approval forged in another approver's name — including with a signing key planted for that approver with the application role's credentials (ADV10, F2) | 2 | 5 | 10 | C15 per-user Ed25519 keys wrapped by Argon2id(password) + server pepper, created only when the user sets their own password and revoked on an administrator reset, MFA reset or deactivation; C16 step-up password + fresh TOTP; C59 every public key certified by the key ring; a signature counts only from a certified key of the stated signer, made within the key's validity period; C83 until payment, a sign-off by a since-revoked key no longer counts | Low |
| T43 | P3 | Forged boundary `Received`/`Return-Path` in an uploaded .eml (insider, or a clerk tricked into uploading an attacker-supplied .eml) makes SPF — and SPF-aligned DMARC — pass | 3 | 3 | 9 | C57 `provenance_trust_mode=arc-required` (implemented, opt-in; the default is `uploaded-headers`): boundary headers trusted only under a valid ARC seal (RFC 8617) from a sealer in `arc_trusted_sealers`, bound to the boundary MTA, otherwise SPF is reported unverifiable and DMARC needs aligned DKIM; `boundary_trust` shown to the operator; C06 is independent of email authentication | Low (arc-required) / Med (uploaded-headers mode) |
| T47 | P3 | An authenticated e-mail is uploaded with a document it never carried, so a forged invoice inherits the e-mail's SPF/DKIM/DMARC pass and its supplier match (F9) | 3 | 4 | 12 | C66 the e-mail vouches only for a document among its own MIME attachments; otherwise it is ignored for matching and features and `DOCUMENT_NOT_IN_EMAIL` is recorded; C06 | Very Low |
| T54 | P3 | An external spoof passes SPF and DMARC because a receiving host (backup or renamed MX, front-end) is missing from `boundary_mta_hosts`: the attacker's own forged `by mx…` field below the genuine top field was taken as the boundary (B4) | 3 | 5 | 15 | C75 boundary walk: from the top, only hosts in `internal_mta_hosts` are skipped and the first other field must be by a listed boundary host, otherwise the boundary is absent (SPF `none`, header anomaly, Authentication-Results and Return-Path untrusted); since B3-2 the walk descends below a boundary field only when its client is in `reinjection_clients` (default loopback), so an MX behind a source-NAT front-end no longer hands the boundary to the attacker's forged field; C06 | Low (front-ends whose names change per message cannot be listed; a front-end must pass the real client address, §8) |
| T58 | P6/D1 | The call-back reaches the fraudster through the number on file: one insider onboards a supplier — or adds a "new accounts line" — whose call-back number rings a phone they control (a ghost supplier), or a number is planted with the application role's credentials, so every honest colleague's genuine, signed call-back confirms the mule account (ADV3, ADV10; N3); or one approver alone verifies a fraudster's "new direct line", proposed by an honest clerk from a compromised supplier mailbox, and retires the genuine number (R3-1) | 3 | 5 | 15 | C80 numbers are proposed `PENDING_VERIFICATION` and become VERIFIED only when two FINANCE_APPROVERs other than the proposer (`callback_number_verifiers_required`, default 2; production refuses fewer) have each signed an attestation after looking the number up in an independent source of their own, re-verified before every call-back, view and reveal; a payee change within `callback_number_change_window_days` (30) of a change to the supplier's numbers carries `CALLBACK_NUMBER_RECENTLY_CHANGED` for the checker to acknowledge, and retiring a supplier's last verified number raises a critical alert; C81 the uploader, the supplier's creator, the proposer and every verifier of the number and the proposer of the payee mandate never confirm; C62/C63 the first payment is held for two independent call-backs; C82; C85 | Low–Med (two colluding approvers, or two lying confirmers; a compromised supplier phone line; a fabricated supplier whose sources deceive two honest verifiers — §6, §8) |
| T60 | P6 | A sign-off by a key revoked afterwards — a departed employee, a reset authenticator, a compromised account — keeps counting for invoices not yet paid (round 2, C) | 2 | 5 | 10 | C83 until an invoice is BATCHED, an approval or call-back by a since-revoked key does not count (views, stage 1 and 2, export; the SQL counts); the revocation invalidates what the key signed on unpaid invoices and restates them in the revoking transaction, failing closed | Low (a revocation by a process that uses the security core without the workflow's listener — the CLI registers it since round 3, §8) |
| T63 | P2 | An administrator's reset leaves a usable credential: after an MFA reset the old password still opened the account, so whoever had phished it could enrol their own authenticator first; administrator-chosen temporary passwords were known to the administrator and never expired (B2) | 3 | 4 | 12 | C88 every reset replaces the password with a server-generated 100-bit recovery code, shown once, stored only as an Argon2id hash, redeemed once and expiring after `temporary_credential_ttl_hours` (24); sessions and the signing key revoked; the user is notified at the next sign-in; C10 | Low (the code's delivery channel, §8) |

### Tampering
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T09 | P4 | Genuine PDF edited to change bank details (ADV1/2) | 4 | 5 | 20 | C17 PDF forensics (incremental updates, producer change, metadata) and a visual cross-check of the text layer against the rendered page (rule R13 `PDF_VISUAL_MISMATCH`) — since R3-2 also for text whose font draws other glyphs than its text layer claims (C74); C18 IBAN ↔ sort-code consistency (R6) and bank-detail validity (R12); C06 | Low |
| T10 | D1/P6 | Payment terms changed after sign-off (ADV3/5), or changed through a field correction by someone who then signs as checker (F5) | 3 | 5 | 15 | C19 DB-4 term freeze + approval invalidation; **C20 statements bind amount, payee MAC, supplier, assessment; export re-verifies signatures and rebuilds statements**; C64 the corrector of a payee, amount or supplier field cannot give stage 2 | Very Low |
| T11 | D1 | Ciphertext swapped between rows/columns (ADV5) | 2 | 5 | 10 | C21 AES-256-GCM with AAD = table/column/public_id | Very Low |
| T12 | D1/P8 | Audit history altered or deleted (ADV5); or convincing events or checkpoint rows forged with the application role's credentials (ADV10, F6) | 3 | 4 | 12 | C22 append-only triggers + privileges; C23 DB-verified hash chain; C24 Ed25519-signed checkpoints with app-held key + witness file (`checkpoints/witness.jsonl`, a local stand-in for an external witness: copy it off-host); C60 every payload carries an HMAC under the key ring (`mac_invalid`); C61 checkpoint rows that do not verify are ignored and reported, a forged row cannot occupy a real checkpoint's slot (0012), and no checkpoint is signed over a structurally damaged segment; C72 forged events are recorded by the next signed checkpoint, never laundered and never blocking; C73 the anchor comes from the witness | Low (a superuser can delete the uncheckpointed tail, §8) |
| T13 | D4 | Model bundle swapped or modified (ADV8) | 2 | 4 | 8 | C25 signed manifest pinning file hashes, verified before parsing; key held offline; rollback allow-list of manifest digests (`PAYCHECK_MODEL_ALLOWED_SHA256`); C26 no pickle in serving (CWE-502); C78 output bound; C79 native library loaded only from a trusted path; C86 a strict deployment does not start without its model | Very Low |
| T14 | D6/TB7 | Export file altered before bank upload | 2 | 5 | 10 | C27 signed manifest + SHA-256, re-verified on download | Med (bank portal does not check our signature → reconcile totals) |
| T15 | P2 | Cross-site request forgery | 3 | 4 | 12 | C28 SameSite=Strict + per-session CSRF token + Origin/Sec-Fetch-Site checks | Very Low |
| T16 | P6/D1 | Race on dual approval / double payment | 3 | 5 | 15 | C29 `SELECT … FOR UPDATE` + `state_version`; partial unique index one live approval per stage; `UNIQUE(invoice_id)` on batch items; DB-1/DB-2 | Very Low |
| T44 | D1/P6 | A mule mandate made payable by writing the database with the application role's credentials: one `UPDATE` to ACTIVE, or a forged activation record (ADV10, F1) | 3 | 5 | 15 | C58 signed mandate activation: the database requires an immutable activation record by the activator at commit (0006); ingestion, the views and the export re-verify its Ed25519 signature, rebuild the statement and check its evidence; an ACTIVE mandate whose activation does not verify is no mandate (held, `security.signature_invalid`) and is never paid; DB-8 | Low |
| T45 | P6 | A mandate activated outside an invoice's call-back path — on the supplier page, or for a newly onboarded ("ghost") supplier — is paid without any call-back (F3) | 3 | 5 | 15 | C62 policy P-2: the first payment to a never-paid ACTIVE mandate is held (`UNPROVEN_MANDATE`, acknowledgement required) for two independent call-backs (C63, C69); C71 only provable payments end the hold; C58; C80 and C81 the ghost supplier's own number and circle cannot confirm (T58); C82 a DENIED call-back rejects the never-paid mandate; C85 cooling-off before the first payment | Low (T58's residuals) |
| T50 | D1/P6 | Call-back confirmations forged with the application role's credentials: two CONFIRMED rows "by" two real finance users and a forced VERIFIED state, so honest colleagues see "2 of 2 confirmed", sign and pay the mule account (ADV10, N1) | 3 | 5 | 15 | C69 every call-back outcome is its performer's signed attestation, counted only when signature and rebuilt statement verify; C70 approvals commit to the call-backs they relied on and the export checks the committed set; migration 0013 refuses unsigned rows and makes the records immutable | Low (availability: forged rows still block, §8) |
| T51 | D1/P6 | A mule mandate made to look "paid before" — an uploaded invoice forced to BATCHED, a fabricated payment batch — so its invoices go READY without the P-2 call-backs (ADV10, variant A) | 3 | 5 | 15 | C71 "paid before" only from a BATCHED historical import (owner-only, DB-9) or an item of a batch whose manifest signature verifies; at most 100 items examined, beyond that unproven (fail-safe); SQL `payee_changing` ignores BATCHED uploads (0013) | Low |
| T55 | backups | A forged or malicious backup set is restored: the recipient certificate is public, so anyone could encrypt an archive that decrypts with a valid GCM tag, and the restore test ran `pg_restore` as a superuser on the host that holds the offline key and the key ring (B5) | 2 | 5 | 10 | C77 sign-then-encrypt with a signed manifest; the restore verifies against a pinned signer certificate before decrypting, checks the dump's object types against an allow-list and restores as an ephemeral non-superuser role — since round 3 (B3-4–B3-6) a role that is a member of no role and owns only the scratch database, with `--no-owner --no-privileges` and timeouts; signer certificates judged at the set's stamp; every archive the signed manifest names required and copied once before use | Low (a compromised backup host holds the signing key; its dumps still cannot run programs, §8) |
| T59 | P6 | A DENIED call-back on the first payment to a never-paid ACTIVE mandate rejected only that invoice and left the mule as the supplier's verified mandate, so the next invoice paid it (ADV1, ADV3; N5) | 3 | 5 | 15 | C82 a DENIED call-back rejects a never-paid payee mandate — PROPOSED, or ACTIVE but not proven paid — without restoring the previous one, pulls back every other unpaid invoice paying it and refuses call-backs to it; migration 0014 allows ACTIVE → REJECTED only for an unpaid mandate with a signed DENIED call-back | Low (pull-backs can stop invoices a colleague still believes in, §8) |
| T61 | D4/P5 | The model is removed or made unverifiable (`models/CURRENT` deleted, a garbage bundle) so that the service silently starts rules-only, losing the detection no rule covers without anyone deciding it (B7) | 2 | 4 | 8 | C86 with a rollback allow-list or `env = prod` a missing or rejected model stops the start; only `model_break_glass` runs rules-only, with a CRITICAL log line and `security.model_break_glass` at every start; `security.model_absent` / `security.model_rejected` at every start; C53 rule floors | Very Low |
| T56 | P5 | A validly signed model whose sums overflow produces ±inf or NaN — a silent probability of exactly 0 or 1, NaN contributions — and the parity check's `max` hides the NaN (B8) | 2 | 4 | 8 | C78 parse-time output bound (W ≤ 1e30, both parsers); score-time finiteness checks fail closed (`ANALYSIS_FAILED`); C ABI 1.1.0 status −6; NaN-aware parity | Very Low |

### Repudiation
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T17 | P6 | Approver denies approving | 3 | 4 | 12 | C15, C20, C23 signed statement + audit chain; C59 the key is certified for that approver | Low (server-side key use, ADR-005) |
| T18 | P6 | Clerk denies a callback or a data reveal | 3 | 3 | 9 | C30 audit events `callback.recorded`, `bank_details.revealed` (with purpose); C69 every call-back outcome is signed by its performer after step-up | Very Low |
| T19 | P2 | Admin denies a role grant | 2 | 4 | 8 | C30 `admin.role.granted` audit | Very Low |

### Information disclosure
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T20 | D1 | Bank details from a database dump | 3 | 5 | 15 | C21 field encryption, including operator free text (migration 0004); C31 keyed blind indexes (HMAC) — unkeyed hashes of 10^14-space identifiers are brute-forceable; the payment files outside the database are T49 | Low |
| T21 | P2 | Unnecessary viewing of bank details | 4 | 3 | 12 | C32 masked by default — the account name too (F8) —, purpose-bound audited reveal, auto re-mask, rate limit; page previews redacted server-side — confidential regions painted black inside the sandbox — and served redacted by default; the unredacted page only within the same user's audited reveal window (`bank_details.page_revealed`); C74 content drawn without a text layer is read or painted whole | Low (what redaction does not cover, §8) |
| T22 | P2 | Error responses leak internals or submitted secrets | 3 | 3 | 9 | C33 sanitised error handlers (no validation-input echo, request-id only) | Very Low |
| T23 | P2 | IDOR / enumeration | 3 | 4 | 12 | C34 UUID public ids, per-request authorisation, 404 for not-permitted | Very Low |
| T24 | logs | PII in logs or the immutable audit trail | 3 | 4 | 12 | C35 audit PII guard, redacted `BankDetails` repr, PII-free reason codes; audit events and the access logs of the API and nginx record the client's /24 or /48 network, never the full address | Very Low |
| T25 | browser | XSS exfiltrating data | 2 | 4 | 8 | C36 React escaping, no `dangerouslySetInnerHTML`, strict CSP with Trusted Types enforced (`require-trusted-types-for 'script'; trusted-types 'none'`), no tokens in JS-readable storage | Very Low |
| T26 | browser | Hostile PDF executed by the browser's viewer | 3 | 4 | 12 | C37 raw PDF never served; sandbox-rendered PNG previews only | Very Low |
| T27 | P2 | Username enumeration via login timing, or via lockout answers before and after a restart | 3 | 2 | 6 | C38 uniform errors + dummy Argon2 verification; C87/C89 real and unknown usernames share one in-memory throttle, so blocks look the same and reset together | Very Low |
| T48 | logs | A database role password written in clear to the PostgreSQL server log, statement statistics or an error report when it is set (`ALTER ROLE … PASSWORD '…'` with `log_statement ≥ ddl`) | 3 | 4 | 12 | C67 `paycheck db set-role-password` sends only a SCRAM-SHA-256 verifier computed on the client | Very Low |
| T49 | D6 | Payee bank details read from the payment CSVs on the exports volume or in a file backup | 3 | 4 | 12 | C68 payment files AES-256-GCM encrypted at rest, AAD bound to the batch; deletion 90 days after export (C21, migration 0005); C77 backups signed and encrypted to an offline recipient key ([`OPERATIONS.md`](OPERATIONS.md) §8) | Low |
| T53 | P4 | Bank details drawn without a text layer on a text-layer page — a pasted image of the bank-details box, an annotation appearance — are never OCR'd, extracted or redacted: legible in the "redacted" preview, and able to show the human new details while the text layer keeps the genuine ones for the fraud checks (N4); the same through an embedded font whose glyphs differ from its text layer — letters drawn as digits (R3-2) | 3 | 4 | 12 | C74 render-diff detection of every region the text layer does not account for; OCR, extraction, visual cross-check (`text-layer-visual-mismatch`, rule R13) and redaction; anything not read is painted whole (`drawn-content-not-read`); since R3-2 text drawn by any font that cannot be vouched for is read back from the rendering and a bank-shaped value the text layer does not explain makes the page be read as drawn; C32 | Low (what redaction does not cover, §8) |

### Denial of service
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T28 | P4 | Decompression / pixel bombs, pathological PDFs | 4 | 3 | 12 | C39 rlimits (AS, CPU, FSIZE, NOFILE), wall-clock timeout, page/pixel/output caps | Low |
| T29 | P1/P2 | Upload flooding | 3 | 3 | 9 | C40 body-size limits at proxy and app, `limit_req`, authenticated uploads only; C90 nothing read or stored before authentication | Low |
| T30 | P2 | Password brute force (and lockout abuse) | 4 | 3 | 12 | C11 lockout + C41 per-IP limiter; since B1 C87 progressive throttling that never touches the in-session budget; admin unlock | Low |
| T31 | P3 | DNS amplification via SPF includes | 3 | 2 | 6 | C42 RFC 7208 §4.6.4 lookup/void limits, timeouts, per-message budget | Very Low |
| T32 | P8 | Audit-lock contention stalls writes | 2 | 3 | 6 | C43 transaction-scoped advisory lock, statement/idle timeouts | Low |
| T52 | P8 | Checkpointing stopped or made expensive with the application role's credentials: one forged event made every later checkpoint refuse, so the tail a superuser could delete grew without bound; a flood of forged checkpoint rows made a fresh process anchor at genesis and re-verify the whole chain under the lock (ADV10, N2, N6) | 3 | 4 | 12 | C72 only chain-structural damage refuses a checkpoint; event-authenticity anomalies are recorded in the signed v2 checkpoint and alerted (`security.audit_event_forged`); C73 the anchor comes from the last authentic witness line, forged rows are skipped and the segment is verified outside the lock | Low |
| T62 | P2 | Lockout as denial of service: five anonymous wrong passwords for a known username locked an approver out of step-up inside a live session and undid an administrator's unlock; and a correct password reset the second-factor budget, so a holder of the password could alternate logins and TOTP guesses without ever being locked (B1) | 4 | 3 | 12 | C87 two budgets that never touch — the in-session budget (second factor, step-up, password change) and the anonymous login throttle keyed by an HMAC of the username: per trusted device, per (account, client) and account-wide for untrusted clients — with progressive blocks from 15 min doubling to 24 h; `423` + `Retry-After` without Argon2 work; since B3-3 an attempt whose password has the form of a recovery code is counted per client only, so a recovery code stays redeemable while the account-wide counter is kept blocked; C41 | Low (per-process anonymous counters; a new device can be blocked during a distributed attack; an administrator-set initial password stays under the account-wide counter, §8) |
| T64 | P2 | Memory exhaustion: concurrent Argon2id computations (64 MiB each — logins, step-ups, key unwraps) or a hash planted with huge parameters push the API out of memory and into restarts (B3); once the gate bounded them, an anonymous login flood could fill it and starve step-up, and a sign-off could meet `503` after its TOTP step was spent (B3-1); the login throttle's own memory ceiling was about 2.8 GiB (round 3, informational) | 3 | 3 | 9 | C89 one process-wide weighted Argon2 gate (256 MiB, 16 waiters, 2 s, otherwise `503 SERVICE_BUSY`) with two lanes since B3-1: logins without a valid device cookie get at most `argon2_anonymous_share_percent` (50 %) of the budget and `argon2_anonymous_max_waiting` (4) places and are refused `503` before any lookup, counter, audit event or Argon2 work when those are full; session-bound work may use the whole budget, goes first, and a step-up reserves once for password check and key unwrap; stored parameters checked against a ceiling before computing; start-up memory check; `MALLOC_ARENA_MAX=2`; C87 throttle ceilings (measured 31 MiB) | Low (during an anonymous flood a sign-in from a new device can itself meet `503`, §8) |
| T65 | P1/P2 | Request bodies read, parsed or stored before authentication: the API parsed and spooled whole 13 MiB multipart bodies for a self-made cookie, and nginx buffered uploads into its `/tmp`, so three trickling unauthenticated uploads blocked every upload (B6) | 3 | 3 | 9 | C90 session and stored CSRF MAC checked before a body byte is read; multipart bodies are accepted on `POST /api/invoices` only, from a fully authenticated holder of `invoice.upload` (otherwise `403` before the body and without a slot; `415` on every other route — B3-7), with one upload slot per user; a total body deadline (`408`); the edge streams uploads (`Content-Length` required, `411`), keeps JSON bodies ≤ 128 KiB in memory and caps concurrent credential and upload connections | Low (an authenticated uploader can hold one upload slot for the deadline; the edge configuration is checked as text only, §8) |

### Elevation of privilege
| ID | Element | Threat | L | I | R | Controls | Res. |
|---|---|---|---|---|---|---|---|
| T33 | P4 | Parser RCE through a malicious PDF (ADV7) | 3 | 5 | 15 | **C44 separate process/container: no network, no secrets, non-root, `no_new_privs`, read-only rootfs, seccomp default, output treated as untrusted and schema-validated**; previews and their redacted versions rendered in the sandbox and never decoded by the API, whose image contains no PDF, OCR or image library; parser-service peers checked with `SO_PEERCRED` (the shipped compose file allows only the API's uid, `--allowed-uid 10001`) | Low |
| T34 | P2/D1 | SQL injection | 2 | 5 | 10 | C45 parameterised SQL only (Semgrep rule); C46 least-privilege role with column grants | Very Low |
| T35 | P2 | Broken access control | 3 | 5 | 15 | C47 deny-by-default RBAC on every route — since round 2 an `/api` route listed in no permission table stops the start, whatever guard it carries; C48 DB triggers re-check roles and SoD | Very Low |
| T36 | P2 | Toxic role combination / self-escalation | 2 | 5 | 10 | C49 DB-7 toxic pairs; admins cannot change their own roles; role grants audited | Med (one admin can create two colluding identities → dual control on privileged grants recommended) |
| T37 | TB6 | Malicious dependency or CI action (ADV8) | 2 | 5 | 10 | C50 hash-pinned lock files (the lock consistency gate passes since the round-2 lock fix), pip-audit/npm audit, SBOM, Dependabot, minimal dependencies, a reviewed sdist allow-list; gitleaks catches root-key entries with any key id; since round 3 every CI action is pinned to a commit SHA (its version as a comment) and the scanner images to digests, checked by `tests/ops/test_ci_pinning.py`; registry `FROM` and compose `image:` lines are pinned by manifest-list digest (`tests/ops/test_image_digests.py`) | Low–Med (the CI postgres service container still tracks its patch tag; built images are unsigned, SECURITY.md R30) |
| T38 | P2 | Mass assignment / over-posting | 2 | 4 | 8 | C51 request models `extra="forbid"`, bounded lengths | Very Low |
| T39 | P2/D2/D4 | Path traversal via filenames or model ids | 2 | 4 | 8 | C52 server-generated SHA-256 storage names, model-id allow-list regex | Very Low |
| T40 | P5 | ML evasion by an adaptive adversary (ADV9) | 4 | 4 | 16 | **C53 monotone safety: rule floors and the mandate-change callback do not depend on the model**; C54 evasion study quantifies residual detection | Low–Med |
| T41 | P6 | Clerk + fraudster collusion (fake CONFIRMED callback) | 2 | 5 | 10 | C55 callback performer ≠ checker (DB-2); checker sees callback evidence and must acknowledge critical reasons; C63 a payee-changing invoice needs two CONFIRMED call-backs by two different users, neither of them the uploader, and the checker may have confirmed neither — at least four distinct recorded identities (uploader, two confirmers, checker); C69 each confirmation is its performer's signature; C70 the sign-offs commit to them; C64; C80 the number dialled was independently verified; C81 the creator, the number's proposer and every verifier and the payee's proposer never confirm — a payee change takes four distinct people, five through a number added in the application | Med (two colluding insiders defeat any dual control, and since round 3 every internal path to new bank details needs at least two: §6) |
| T42 | P6 | Rubber-stamp approvals | 3 | 4 | 12 | C56 mandatory acknowledgement of critical reasons; step-up friction | Med (human factors) |
| T46 | D1 | A session-local temporary table shadows a relation a trigger function reads (PostgreSQL searches `pg_temp` first unless it is pinned last) — for example an empty `toxic_role_pair` — so a guard checks the wrong table (ADV10, F7) | 2 | 5 | 10 | C65 every function of the schema pins `search_path = paycheck, pg_temp`; `TEMPORARY` revoked from `PUBLIC`; both re-applied by `harden_database` on every migration run | Very Low |
| T57 | P5 | The native scorer library is replaced through a group- or world-writable directory, a foreign-owned ancestor, or a symlink swapped between the permission check and `dlopen` (B9) | 2 | 5 | 10 | C79 descriptor-based loading: absolute path resolved component by component with `O_NOFOLLOW`; every directory up to `/` owned by root or the service user and not group/world-writable; the file checked on its descriptor and loaded through `/proc/self/fd`; any refusal falls back to the Python scorer | Low (FUSE mounts with `allow_other`, §8) |

### Controls added after the first security review (C58–C68)

| ID | Control | Finding | Threats |
|---|---|---|---|
| C58 | Signed mandate activation: an Ed25519 activation statement by the activator's certified key (supplier page, or stage 2 of the invoice that proposed the mandate) or by the key ring's `ledger-import-signing` key (owner-run historical import); the database requires an immutable, consistent record at commit (migration 0006); ingestion, the views and the export re-verify signature, statement and evidence | F1 | T44, T45, T03 |
| C59 | Server-certified per-user signing keys: every public key carries a certificate by the key ring's `signing-key-certification` key; signatures (approvals, activations) count only from a certified key of the stated signer within `[created_at, revoked_at)`; key identity immutable and revocation final in the database (migration 0011); an uncertified live key is replaced at the next password login | F2 | T08, T17 |
| C60 | Per-event audit MACs: each payload carries `HMAC-SHA-256(keyring.subkey("audit-event-mac"), payload)`, checked under every key id of the ring; verification reports `mac_invalid` | F6 | T12 |
| C61 | Checkpoint authenticity: checkpoint rows whose signature does not verify are ignored and logged, never counted as "already checkpointed"; `UNIQUE (seq)` dropped so a forged row cannot occupy a real checkpoint's slot (migration 0012); the segment since the newest authentic checkpoint is re-verified before any head is signed | F6 | T12 |
| C62 | Policy P-2: an invoice whose payee is an ACTIVE mandate that has never been paid is held, with the reason `UNPROVEN_MANDATE` that the checker must acknowledge | F3 | T45, T03 |
| C63 | Independent call-backs: a payee-changing invoice (P-1 PROPOSED payee, or P-2) needs two CONFIRMED call-backs by two different users, neither the uploader; any other hold needs one, not by the uploader; the checker confirmed none (migration 0007 and the workflow) | F4 | T41, T03, T45 |
| C64 | Corrector ≠ checker: whoever corrected a field that decides supplier, payee or amount cannot give stage 2; a mandate proposed while correcting is attributed to the corrector (migration 0007 and the workflow) | F5 | T10, T41 |
| C65 | Function hardening: every function in schema `paycheck` pins `search_path = paycheck, pg_temp` and `TEMPORARY` is revoked from `PUBLIC` (migration 0020); `harden_database` re-applies both on every `migrate()` run and on every test database copy | F7 | T46, T35 |
| C66 | An e-mail vouches only for its own attachment: when the provenance report lists attachment digests and the document is not among them, the e-mail is ignored for supplier matching and features and `DOCUMENT_NOT_IN_EMAIL` is recorded | F9 | T47 |
| C67 | Role passwords set as SCRAM-SHA-256 verifiers computed on the client (`set_role_password`); the password never reaches the server | review (informational) | T48 |
| C68 | Payment CSVs encrypted at rest with AES-256-GCM, AAD bound to the batch's public id; the file is named by the ciphertext's SHA-256, the manifest binds the plaintext's | review (informational) | T49 |

Strengthened without a new ID: C12 (tokens stored as keyed MACs, so a database writer cannot mint a session —
informational review finding), C32 (account name masked — F8), C44 (redaction moved into the sandbox, so the API
never decodes an image — `paycheck/ingest/redaction.py` deleted; the compose file now passes the API's uid to the
parser's peer allow-list).

### Controls added after the second security review (C69–C90)

| ID | Control | Finding | Threats |
|---|---|---|---|
| C69 | Signed call-back attestations: every outcome (CONFIRMED, DENIED, NO_ANSWER) is signed after step-up with the performer's certified key under `PAYCHECK-CALLBACK-V1`, over a canonical statement binding call-back, invoice, outcome, supplier, payee mandate and its account MAC, amount, currency, number dialled and its phone MAC, the six checks, free-text digests, performer and time; migration 0013 requires the attestation, binds it to the row and the performer's live key and makes record and checks immutable; a call-back counts — in views, stage 1 and 2, activation evidence and export — only if its signature and the statement rebuilt from the current rows verify | N1 | T50, T41, T03, T18 |
| C70 | Approval statement version 2 commits to the call-backs relied on (sorted SHA-256 of their statements); the export checks that each committed call-back exists, is live and authentic and that the committed set alone meets the requirement (`callback_invalid`, `callback_missing`); version 1 is no longer accepted | N1 | T50, T41, T10 |
| C71 | Provable "paid before" for policy P-2: only a BATCHED historical import (owner-only, DB-9) or an item listed in a payment-batch manifest whose export-key signature verifies; at most 100 batch items are examined per mandate, beyond that the mandate is unproven (fail-safe) | variant A | T51, T45, T03 |
| C72 | Audit availability: chain-structural problems refuse signing; event-authenticity anomalies (MAC, payload structure, indexed columns) never block — the checkpoint (format v2, migration 0015) signs `since` and the anomaly runs, one `security.audit_event_forged` per run is appended and re-raised if suppressed; `paycheck audit verify` exits 4 when the only problems are recorded anomalies | N2 | T52, T12 |
| C73 | Witness-anchored checkpointing: the anchor is the highest of the process floor, the last authentic witness line and the first authentic row among at most 64 rows above it; forged rows are remembered and skipped; the segment is verified before the chain lock is taken; `paycheck audit witness-rotate` archives (never deletes) a witness that contradicts the database | N6 | T52, T12 |
| C74 | Drawn content covered by extraction and redaction: on text-layer pages with images or annotations, a render diff (preview with and without image objects and annotations) finds every region the text layer does not account for; regions are OCR'd, merged with the text layer, extracted, cross-checked and redacted; whatever cannot be read within the bounds is painted whole, with the warning `drawn-content-not-read`. Since R3-2 the glyph check (`paycheck/document/glyphs.py`): text drawn by a font that cannot be vouched for — anything but a non-embedded standard Type 1 text font whose ToUnicode agrees with its encoding — is read back at 120 DPI; a sort code, account number, IBAN, phone number, e-mail address or labelled total the text layer does not explain is confirmed at two sharper sizes, and then the page is read from its rendering (flag `text-layer-visual-mismatch`, warning `hidden-text-layer-ignored`); beyond 0.6 MP per document `drawn-content-not-read`, on OCR failure `visual-check-unavailable` | N4, R3-2 | T53, T21, T09 |
| C75 | Boundary walk: `Received` fields are read from the top; only hosts in `internal_mta_hosts` (`PAYCHECK_INTERNAL_MTA_HOSTS`) are skipped, and the first other field must be by a host in `boundary_mta_hosts`, otherwise the boundary is absent; a boundary field that records an internal client is followed downwards only when that client is in `reinjection_clients` (`PAYCHECK_REINJECTION_CLIENTS`, default `127.0.0.0/8, ::1/128`; empty disables), only into a field by the same host, at most five times and each time with a `HEADER_ANOMALY` — any other internal-looking client means the boundary is absent | B4, B3-2 | T54, T01, T04 |
| C76 | Full UTS #39 skeleton for lookalike detection, from a vendored, hash-pinned `confusables.txt` 13.0.0, verified equal to ICU 74.2 for every code point assigned in Unicode 15.1; what Unicode 16.0/17.0 added for look-alikes of ASCII is covered by 68 `DOMAIN_PROTOTYPES` keys (83 in all) verified against the official 17.0.0 file, with a repeatable comparison (`confusables_build compare`) | B10, B3-8 | T02 |
| C77 | Authenticated backups: each archive signed, then encrypted; a signed manifest binds the set; the restore test verifies against a pinned signer certificate bundle before decrypting (validity judged at the set's stamp, so a set signed by a certificate that has since expired still restores while the certificate stays in the bundle), requires every archive the manifest names, copies each once into a private work directory and uses that copy, checks the dump's object types against an allow-list and restores with `--no-owner --no-privileges` as an ephemeral login role that is a member of no role and owns only the scratch database, under statement, lock and idle timeouts | B5, B3-4, B3-5, B3-6 | T55, T49 |
| C78 | Model output bound: a model is valid only if W = \|base\| + Σ (2·I + 1)·M over its trees is at most 1e30 (both parsers, identical); score-time checks fail closed (`ModelOutputError` → `ANALYSIS_FAILED`); C ABI 1.1.0 status −6 (`PC_ERR_NON_FINITE_OUTPUT`); parity comparisons treat NaN and infinity as an infinite gap | B8 | T56, T13 |
| C79 | Descriptor-based loading of the native scorer: absolute path resolved component by component with `O_NOFOLLOW`; every directory up to `/` owned by root or the service user and not group- or world-writable (root-owned sticky directories may only be traversed); the file checked on its descriptor and loaded through `/proc/self/fd/<n>` under a unique name; refusals fall back to the Python scorer | B9 | T57, T13 |
| C80 | Independently verified call-back numbers: a number is proposed `PENDING_VERIFICATION` with its proposer, stated source and an encrypted note; it becomes VERIFIED only when two FINANCE_APPROVERs other than the proposer (`callback_number_verifiers_required`, default 2, production refuses fewer; fixed on the row as `verifications_required`, which cannot lower the setting's floor) have each, after step-up, signed `PAYCHECK-CONTACT-VERIFICATION-V1` having looked it up in an independent source of their own (numbers of the owner-run import: the `ledger-import-signing` key alone); every attestation is re-verified — statement rebuilt, signature, rules, ciphertext against blind index — before every call-back and in every view, reveal and history build; only VERIFIED, unretired numbers whose attestation verifies are dialled or revealed (otherwise `400`, and `security.signature_invalid` with `stage: contact`); one phone number on file for one supplier; migrations 0014 and 0016 make the records immutable, one per verifier. A payee-changing invoice uploaded within `callback_number_change_window_days` (30; 0 disables) of any proposal, verification or retirement of the supplier's numbers carries the critical reason `CALLBACK_NUMBER_RECENTLY_CHANGED`, which the checker must acknowledge — re-derived at stage 2 and at export, so a number changed after the analysis counts too; retiring a supplier's last verified number raises the critical alert `security.callback_number_retired` | N3, R3-1 | T58, T07, T03 |
| C81 | Independent confirmers: CONFIRMED never by the uploader, the supplier's creator, the proposer or any verifier of the number dialled, the proposer of the payee mandate or a repeat confirmer; the checker confirms nothing; mirrored in SQL (0014 and 0016: `callback_sod_guard`, `confirmed_callback_by`, `confirmed_callback_users`, which exclude the uploader too); a payee change takes four distinct people, five through a number added in the application (§6) | N3, R3-1 | T58, T41, T45 |
| C82 | DENIED on a never-paid payee: the mandate (PROPOSED, or ACTIVE but not proven paid) is REJECTED without restoring the previous one; every other unpaid invoice paying it is pulled back (AUTHORISED → REJECTED, other open states → HELD) and call-backs to it are refused (`409`); 0014 `mandate_rejection_guard` | N5 | T59, T45 |
| C83 | Revoked signers: until an invoice is BATCHED, an approval or call-back by a key revoked since does not count (views, stage 1 and 2, export `signature_key_revoked` / `callback_key_revoked`; the SQL counts skip revoked keys); the revocation hook (`paycheck/policy/revocation.py` on `paycheck.auth.hooks`) invalidates, inside the revoking transaction, what the key signed on unpaid invoices and restates them by legal transitions; a listener error aborts the revocation; activations that happened are exempt; since round 3 the CLI registers the listener before any command that revokes a key (`paycheck/cli.py:CliContext.workflow`) | round 2, C | T60, T08 |
| C84 | Forced-state alarm: stage 1 of a VERIFIED and stage 2 of a STAGE1_APPROVED invoice re-derive the evidence the state claims; if it does not hold, `409` and one critical `security.signature_invalid` (`stage: approval`) per attempt | round 2, E | T50, T60 |
| C85 | First-payment cooling-off: the export does not pay a never-paid mandate activated less than `new_payee_cooling_off_hours` (24) ago — a routine run leaves the invoice AUTHORISED, an explicit selection is `409` | round 2, G | T45, T58, T59 |
| C86 | Strict model start-up: with a rollback allow-list or `env = prod`, a missing or rejected model refuses the start; `model_break_glass` runs rules-only with a CRITICAL log line and `security.model_break_glass` at every start; `security.model_absent` / `security.model_rejected` at every start | B7 | T61, T13 |
| C87 | Login throttling that cannot lock anyone out of step-up: the in-session budget (second factor, step-up, password change) and the anonymous `LoginThrottle` (HMAC of the submitted username under `login-throttle`; per trusted device — cookie `__Host-paycheck_device`, MAC under `device-cookie` — per (account, client) and account-wide for untrusted clients) never touch; blocks of 15 min doubling to 24 h; `423` + `Retry-After` without Argon2 work; a correct password no longer refills the second-factor budget. Since round 3: an attempt whose password has the form of a recovery code is neither refused by nor counted in the account-wide counter (per client only — B3-3); the throttle's memory is capped (50,000 accounts, 32 clients and 16 devices per account, 65,536 client counters; 31 MiB measured with every ceiling reached); refused logins are audited in aggregate (first refusal at once, then at most one event per account per minute with a `refused` count, at most 30 per minute overall) | B1, B3-3 | T62, T30, T27 |
| C88 | Single-use, expiring recovery codes: every MFA or password reset replaces the password with a 100-bit code, shown once and stored only as an Argon2id hash, redeemed once under the user-row lock and bound to the redeeming session; administrator-issued credentials expire after `temporary_credential_ttl_hours` (24); sessions and signing key revoked; security notices at the next sign-in and an out-of-band notifier hook; since B3-3 the form of a code is defined narrowly (four groups of five Crockford symbols, separators only between the groups) and the password policy refuses new passwords of that form (`recovery_code_form`) | B2, B3-3 | T63, T05 |
| C89 | Bounded Argon2 memory: one process-wide weighted gate (`argon2_memory_budget_mib` 256, 16 waiters, 2 s, otherwise `503 SERVICE_BUSY` + `Retry-After`) with two lanes since B3-1 — *anonymous* (password checks of logins without a valid device cookie: at most `argon2_anonymous_share_percent` 50 % of the budget and `argon2_anonymous_max_waiting` 4 places; `503` before the database is asked when they are full) and *session* (step-up, signing, password change, logins from a trusted device, administration: the whole budget, served first); a step-up reserves `max(password check, key unwrap)` once and keeps it for the signature that follows until the response starts; stored parameters checked against a ceiling before computing; start-up memory check; `MALLOC_ARENA_MAX=2` | B3, B3-1 | T64, T27 |
| C90 | Authentication before the body: session and stored CSRF MAC checked before a body byte is read; multipart bodies are accepted on `POST /api/invoices` only, from a fully authenticated holder of `invoice.upload` — otherwise `403` before a body byte is read and without taking a slot, and `415` on every other unsafe request (B3-7) — and need an upload slot (1 per user, `upload_max_concurrent` per process); total body deadline `request_body_timeout_seconds` (`408`); the edge streams uploads (`Content-Length` required, `411`), keeps JSON bodies ≤ 128 KiB in memory, never spills responses to disk, absorbs slow readers in its buffers (272 KiB per connection; page previews capped at 6 per client and 32 overall), keys every limit on the IPv4 address or the IPv6 /64 and caps concurrent credential, step-up (all five step-up routes) and upload connections | B6, B3-7 | T65, T29 |

Strengthened without a new ID in the second review: C01 (`DMARC_TEMPERROR` reason, MEDIUM; a hold floor for known
senders since round 3), C11 (realised by C87), C13 (a number on file counts only if C80 attests it), C24 (checkpoint format
v2, witness rotation), C47 (an `/api` route listed in none of `ROUTE_PERMISSIONS`, `STAGE_ROUTES` and
`PUBLIC_ROUTES` stops the start, whatever guard it carries), C50 (lock drift fixed so the consistency gate passes;
`authres` on the reviewed sdist allow-list; the gitleaks root-key rule accepts any 1–16 character key id), C63
(extended by C81), C67 (`paycheck db set-role-password` also covers `paycheck_migrator`) and the proxy's Host
allow-list (nginx validates both `$host` and the forwarded `$http_host` and forwards only the validated value). The
key ring gained two purposes, `login-throttle` and `device-cookie`.

Strengthened without a new ID in the third review (round 3, 26 November 2026; the rows above carry the detail):
C01/C02 (two policy floors: a known sender whose DMARC lookup fails temporarily is held, a DMARC permanent error is
held with `DMARC_FAIL` to acknowledge), C17 and C74 (glyph check, R3-2), C50 (CI actions pinned to commit SHAs,
scanner images to digests), C75 (`reinjection_clients`, B3-2), C76 (Unicode 16.0/17.0 confusables, B3-8), C77
(restore role, certificate validity at the set's stamp, every archive required: B3-4–B3-6), C80 and C81 (two-person
verification of call-back numbers, every verifier excluded from confirming, `CALLBACK_NUMBER_RECENTLY_CHANGED`,
the last-number alert: R3-1), C83 (the CLI registers the revocation listener), C87 and C88 (recovery-code-shaped
attempts, throttle memory ceilings, aggregated audit of refused logins: B3-3), C89 (two lanes, one reservation per
sign-off: B3-1) and C90 (multipart authorised before the body, one upload slot per user, slow readers absorbed at the
edge, limits keyed per IPv4 address or IPv6 /64: B3-7). The reason catalogue gained `CALLBACK_NUMBER_RECENTLY_CHANGED`
(48 codes); the feature schema is unchanged — the three round-3 holds are policy floors, not model features.

## 6. Attack tree — "divert a supplier payment to an attacker-controlled account"

```
OR  Divert payment
├── AND  Fraudulent mandate change accepted through the normal workflow
│   ├── OR   Deliver a convincing change request
│   │   ├── Spoof supplier domain .................................. blocked by C01/C02 (T01)
│   │   ├── Spoof a supplier (sub)domain whose DMARC lookup fails .. held: known sender + DMARC temperror (T01)
│   │   ├── Add a second mailbox to a spoofed From ................. held: DMARC permanent error, DMARC_FAIL acknowledged (T01)
│   │   ├── Lookalike domain ....................................... blocked by C03/C04 (T02)
│   │   ├── Forge the boundary field behind a source-NAT front-end . boundary absent, SPF none: C75 (T54, B3-2)
│   │   ├── Compromise supplier mailbox ............................ passes email checks (T03)
│   │   ├── Attach a forged invoice to a genuine authenticated e-mail  e-mail ignored: C66 (T47)
│   │   ├── Edit a genuine PDF ..................................... flagged by C17/C18 (T09)
│   │   └── Draw other bank details than the text layer says (image, annotation, font)  read from the rendering, flagged: C74 (T53)
│   ├── Defeat the out-of-band callback (C06 is mandatory for every change)
│   │   ├── Clerk phones the number on the invoice ................. impossible in-app: C13 (T07)
│   │   ├── Propose or plant a number the fraudster answers ........ dialable only once two approvers other than its proposer have verified it: C80 (T58)
│   │   ├── One approver verifies the fraudster's "new line" and retires the genuine number  the number stays pending (two verifiers), the payee change carries CALLBACK_NUMBER_RECENTLY_CHANGED, a last-number retirement is alerted: C80 (T58, R3-1)
│   │   ├── Hijack the supplier's phone number on file ............. out of scope (telco SIM-swap) — residual: Confirmation of Payee
│   │   ├── Uploader "confirms" their own payee change ............. refused: C63 (T41)
│   │   ├── Creator, number proposer or any verifier, or payee proposer confirms  refused: C81 (T58)
│   │   ├── Forge CONFIRMED rows with the app's credentials ........ never counted: C69 (T50)
│   │   ├── Add or swap call-backs after sign-off .................. export refused: C70 (T50)
│   │   ├── Rely on a sign-off whose signer's key was revoked ...... no longer counts, invalidated at revocation: C83 (T60)
│   │   └── Colluding clerk logs a fake CONFIRMED .................. needs a second insider: C55, C63, C69, C81 (T41)
│   └── Obtain stage-2 sign-off from a different FINANCE_APPROVER ... C15/C16/C59/DB-2; checker neither confirmer nor corrector: C63/C64 (T08, T41)
├── AND  Activate a mule mandate outside the workflow (ADV10)
│   ├── UPDATE the mandate to ACTIVE with the app's credentials ... refused at commit: C58, DB-8 (T44)
│   └── Insert a forged activation record ......................... no mandate at ingestion, batch refused at export: C58 (T44)
├── AND  Ghost supplier
│   ├── Create supplier + mandate ................................. mandate activation requires dual control (DB-8)
│   ├── Give it a call-back number the fraudster answers .......... pending until two approvers verify it, each from an independent source of their own: C80 (T58)
│   ├── First payment to the new mandate .......................... held for two call-backs: C62/C63 (T45)
│   ├── Fake a payment history to lift the hold ................... never counted: C71 (T51)
│   ├── Confirm it from inside the onboarding circle .............. creator, number proposer, every verifier and payee proposer never confirm: C81 (T58)
│   ├── Survive a DENIED call-back ................................ never-paid mandate rejected, its invoices pulled back: C82 (T59)
│   ├── Be paid before anyone notices ............................. first payment waits new_payee_cooling_off_hours: C85
│   └── Pass callback + dual approval .............................. as above: two colluding insiders, or sources the fraudster controls (§8)
├── AND  Post-approval tampering (ADV5)
│   ├── Change amount/payee in the database ........................ DB-4 blocks; bypassing triggers needs owner rights
│   └── Get it exported ............................................ export rebuilds and re-verifies signed statements (C20) and the payee's activation (C58)
├── AND  Sign in another approver's name (ADV10)
│   └── Plant a signing key for the approver ....................... never verifies: uncertified (C59, T08)
└── AND  Alter the exported file before bank upload ................. detectable via signed manifest (C27); residual at TB7
```

**What the tree establishes.** Every leaf that ends in a payment is blocked by a control that does not depend on
the model or on e-mail authentication, except these: **a payee change — new bank details for a known supplier, or
the first payment to a new supplier — needs two colluding insiders, or a compromised supplier phone line, or a fully
fabricated supplier whose "independent" sources the fraudster controls**. Precisely:

* *Insiders.* No single insider suffices. Paying new bank details takes four distinct people (an uploader who is
  also the maker, a checker, and two confirmers who are neither of them nor each other: C63, C64, C81), and five
  when the call-back uses a number added in the application — every new supplier, every replacement number —
  because such a number is dialable only after two FINANCE_APPROVERs other than its proposer have each signed an
  independent verification, and none of the three may confirm through it (C80, C81;
  `tests/workflow/test_review_round2_phase2.py::test_n3_minimum_people_is_five_for_a_new_number`,
  `tests/workflow/test_review_round3.py::test_r3_one_dishonest_approver_is_no_longer_enough`). The five are a maker
  (creates the supplier, proposes number and mandate, uploads, stage 1), an approver who activates the mandate, gives
  one verification and stage 2, a second approver who gives the other verification, and two confirmers; four is
  reached only through a number of the owner-run ledger import, which carries the import key's attestation instead
  (`tests/workflow/test_review_round3.py::test_r3_imported_numbers_need_no_user_verification`). A lone onboarder's
  number is never dialled
  (`tests/workflow/test_review_round2_phase2.py::test_n3_one_clerk_cannot_pay_a_ghost_supplier_through_deceived_colleagues`),
  and a lone dishonest confirmer meets an honest colleague who calls the genuine supplier. The cheapest collusions
  are two insiders: two approvers who both verify a number the fraudster answers
  (`tests/workflow/test_review_round3.py::test_r3_two_colluding_approvers_still_succeed`), or two confirmers who
  both lie. The first leaves a trail the controls force: two signed verifications, the audited retirement of the
  genuine number, and the checker's signed acknowledgement of `CALLBACK_NUMBER_RECENTLY_CHANGED` (required for any
  payee change within `callback_number_change_window_days`, 30 by default, of a change to the supplier's call-back
  numbers: `tests/workflow/test_review_round3.py::test_r3_a_recent_number_change_must_be_acknowledged_at_stage_2`).
  "Distinct people" means distinct identities: one administrator who mints two finance identities counts as two
  (T36). The property dates from round 3: with one verifier per number (the round-2 design) a lone dishonest
  approver was enough together with an outside fraudster — an honest clerk proposes the fraudster's "new direct
  line" from a compromised supplier mailbox, the approver verifies it alone, retires the genuine number and gives
  stage 2 (finding R3-1, [`SECURITY_REVIEWS.md`](SECURITY_REVIEWS.md)); round 4 re-ran that attack against the fix
  and found it closed.
* *The database credentials alone* (ADV10) count for nothing on this path: forged call-back rows (C69, C70), a planted
  number (C80, `tests/workflow/test_review_round2_phase2.py::test_n3_a_number_planted_in_the_database_is_unusable`), a fabricated payment history (C71), a forged
  activation (C58) and a planted signing key (C59) are refused or never counted; a state forced past its evidence is
  refused and alarmed (C84). What they still allow is blocking honest work (§8).
* *External compromise* that no internal control can see: the supplier's genuine number taken over (SIM swap, number
  porting, a compromised switchboard), or a supplier that does not exist at all and whose website or directory entry
  — the "independent" source the verifier consults — the fraudster has fabricated. A number's verification proves
  that two independent people each attested an independent source, not that the sources were genuine; a call-back signature
  proves who attested the outcome, not that the call happened or that the person who answered was genuine. **Only
  external controls address this residual:** Confirmation of Payee at the bank and supplier due diligence at
  onboarding (§8). The first-payment cooling-off (C85) and a DENIED call-back (C82) limit how fast and how far such a
  mandate is paid.

ADR-011 lists the remaining residuals of the design: verifications made with a since-revoked key stay valid (retire
the numbers that key verified), and a fully compromised application server can sign during a user's own step-up
(ADR-005; FIDO2 transaction confirmation is the upgrade path).

## 7. Security invariants and traceability

Database-enforced invariants (defence in depth; hold even if the application layer is bypassed). Each is defined in
the migration named and re-checked in Python first with a precise error; the SQL backstop of each is tested directly
([`TRACEABILITY.md`](TRACEABILITY.md) §3).

| Invariant | Rule | Enforced by (migration: trigger / constraint) |
|---|---|---|
| DB-1 | Legal state transitions; `state_version` + 1 exactly; terminal states final; uploads start RECEIVED, historical rows BATCHED | 0001: `invoice_guard`, `invoice_state_transition` |
| DB-2 | Dual control: live stage-1 and stage-2 APPROVE by different users; checker ≠ uploader, holds FINANCE_APPROVER, is not a confirmer of the invoice's call-backs (F4) and did not correct a payee, amount or supplier field (F5); approvals immutable | 0001: `approval_guard`, `invoice_guard`; 0007: `approval_sod_guard`, `invoice_callback_guard` |
| DB-3 | Call-back to a verified, current call-back number of the same supplier, for the invoice's payee mandate and exact amount, by a finance role; VERIFIED and held sign-off need enough live, fully checked, *signed* CONFIRMED call-backs: two by different users for a payee-changing invoice (P-1/P-2), otherwise one; the uploader's never counts and nobody confirms the same payee twice. Every new call-back carries a statement, hash and signature bound to the performer's live key and describing exactly its row; record, signature and checks are immutable except invalidation and the retention purge; unsigned rows never count; only BATCHED historical imports or batch items prove "paid before" in SQL. Since 0014 the number dialled must have been VERIFIED, with its immutable verification record, before the call and must not be retired; numbers are created pending (imports only by the owner), verified by FINANCE_APPROVERs other than the proposer, each with their own live key and at most once, retired once and never deleted; since 0016 a number becomes VERIFIED only with the last of its `verifications_required` records (fixed on the row, 1–5, default 2; an import record stands alone) and a call-back needs the number completely verified before the call; CONFIRMED is refused from the supplier's creator, the number's proposer, every one of its verifiers and the payee mandate's proposer; and the counts mirror the workflow's exactly — the uploader excluded, call-backs whose signing key has been revoked ignored | 0001: `callback_guard`, `confirmed_callback_by` in `invoice_guard`; 0007: `callback_sod_guard`, `confirmed_callback_users`, `payee_changing`, `invoice_callback_guard`; 0013: `callback_statement_guard`, `callback_check_guard`, the redefined counting functions and `payee_changing`; 0014: `supplier_contact_guard`, `contact_verification_guard`, `callback_verified_number_guard`, `callback_sod_guard` and the counting functions redefined; 0016: `contact_fully_verified`, `contact_verified_by_user`, and the same four guards and two counting functions redefined |
| DB-4 | Payment terms (supplier, amount, payee mandate, currency) frozen while a live approval exists and once AUTHORISED | 0001: `invoice_guard` |
| DB-5 | One batch per invoice; items equal the authorised terms; payee is the supplier's ACTIVE mandate; BATCHED needs a matching item | 0001: `payment_batch_item.invoice_id UNIQUE`, `batch_item_guard`, `invoice_guard` |
| DB-6 | Audit append-only, gapless, every link checked by the database; a checkpoint matches the stored hash at its `seq`; a v2 checkpoint row carries a bounded `since_seq` and anomaly list | 0001: `audit_append_guard`, `forbid_mutation` (×5), `checkpoint_guard`; 0012: no `UNIQUE (seq)` on checkpoints; 0015: CHECK `audit_checkpoint_format` |
| DB-7 | No toxic role pair | 0001/0002: `user_role_guard` |
| DB-8 | A mandate becomes ACTIVE only through dual control — activator holds FINANCE_APPROVER and differs from the proposer, or (invoice-sourced) is the stage-2 approver of its authorised, call-back-verified invoice — and only together with an immutable activation record of that activator and time (or the owner's import); one ACTIVE mandate per supplier; bank details immutable; an ACTIVE mandate becomes REJECTED only while it has never been paid (no BATCHED invoice, no batch item) and only with a signed DENIED call-back on it (N5) | 0001: `mandate_guard`, `bank_mandate_one_active`; 0006: `mandate_activation_guard`, `mandate_activation_required` (deferred); 0014: `mandate_rejection_guard` |
| DB-9 | Historical imports (invoices, mandates, import activations) only by the owner role | 0001: `historical_import_guard`; 0006: `mandate_activation_guard` |
| DB-10 | A stage-2 APPROVE acknowledges every reason code its assessment requires | 0003: `approval_acknowledgement_guard` (deferred constraint trigger) |
| DB-11 | A live signing key is certified; a key's owner, public key, creation time and certificate never change; it cannot be inserted revoked; revocation is final | 0011: CHECK `user_signing_key_live_is_certified`, `signing_key_guard` |
| DB-12 | No trigger or helper function can be redirected by a temporary relation: every function pins `search_path = paycheck, pg_temp`; `PUBLIC` has no `TEMPORARY` | 0020; `paycheck/db/migrate.py:harden_database` (every migrate run) |

The database cannot verify Ed25519 signatures or HMACs (TB4): DB-3, DB-8 and DB-11 enforce that the records exist,
are consistent and are immutable; their cryptographic checks are C69 and C80, C58 and C59 in Python. The schema is described in
[`DATA_MODEL.md`](DATA_MODEL.md); the control → implementation → verification matrix is maintained in
[`docs/TRACEABILITY.md`](TRACEABILITY.md).

## 8. Residual risks and recommendations

| Residual risk | Recommendation |
|---|---|
| AiTM phishing relays TOTP (T05) | Optional WebAuthn beside TOTP at approver sign-in and step-up ([ADR-012](adr/ADR-012-webauthn-for-approvers.md), proposed). TOTP stays accepted after enrolment, so a relayed TOTP code still succeeds and this record does not reduce T05. The same relay can enrol the attacker's passkey. Until a hold of at least 24 hours ends, or a different user has confirmed it with their own step-up after contacting the holder outside the app, that passkey cannot sign in and cannot step up. The holder's session cannot confirm or shorten the hold. Pending passkeys stay listed until confirmed or revoked, not only until the next sign-in. `LoggingNotifier` is a log-line stub, and enrolment is refused while it is the configured sender. If nobody revokes the credential before the hold ends, the attacker has a durable factor. The hold delays that. It does not prevent it. Refusing TOTP for an enrolled approver is a later decision. Removing ADR-005's server-side key exposure still needs an authenticator signature over the statement, which this record does not decide |
| Two colluding insiders (T41, T58) — the minimum for any internal path to new bank details (§6): two approvers who both verify a number the fraudster answers (`tests/workflow/test_review_round3.py::test_r3_two_colluding_approvers_still_succeed`), or two confirmers who both lie; one administrator who mints two finance identities counts as two (T36) | Rotation of duties; periodic sampling of call-backs and of number verifications (source and note) by the security auditor; review of every acknowledged `CALLBACK_NUMBER_RECENTLY_CHANGED` and every `security.callback_number_retired` alert; anomaly review of recurring approver, verifier and confirmer pairs; dual control on privileged grants |
| A taken-over supplier phone line, or a fully fabricated supplier whose "independent" sources (website, directory entry) deceive two honest verifiers (T58, T45): the number on file is genuinely verified and still reaches the fraudster | External controls only: Confirmation of Payee (Pay.UK) at the bank before the first payment to new details; supplier due diligence at onboarding (Companies House, VAT registration, a source the supplier did not supply); the cooling-off (C85) leaves time to notice |
| Verifications of call-back numbers made with a key revoked since stay valid (judged as of `verified_at`); a revocation by a process that uses the security core without registering the workflow's listener (a maintenance script; the `paycheck` CLI registers it since round 3 — `tests/workflow/test_review_round3.py::test_r26_cli_commands_that_revoke_a_key_register_the_listener_first`) does not restate the invoices the key signed for — they still no longer count, and stage 2 and export refuse them with an alert (T60); a revocation racing a concurrent sign-off, or two simultaneous DENIED call-backs, can deadlock and fail one request | Retire the numbers a compromised key verified (`supplier.contact.verified` names the key fingerprint); revoke keys through the API or the CLI only ([`OPERATIONS.md`](OPERATIONS.md) §3.5); retry a failed request |
| A DENIED call-back pulls back every unpaid invoice of the rejected payee, all or nothing, including ones a colleague still believes in; an AUTHORISED invoice can only become REJECTED (T59) | Accepted: the genuine supplier's denial outweighs; genuine invoices are uploaded fresh once new bank details are verified |
| Anonymous login counters live in process memory: a restart resets them, several API instances do not share them, and during a distributed attack a genuine user on a new device can be blocked — or, during an anonymous login flood, answered `503`, because the newcomer and the flood share the Argon2 gate's anonymous lane (known browsers and signed-in users are unaffected); an administrator-set initial password stays subject to the account-wide counter (a recovery code does not); an authenticated uploader can hold one upload slot for the body deadline (T62, T64, T65) | A shared store behind `LoginThrottle` for multi-instance deployments; administrator unlock clears the process's blocks; issue recovery codes (`reset-password`, `reset-mfa`) rather than initial passwords for accounts under attack; nginx `limit_req`/`limit_conn` persist at the edge and thin the flood |
| Availability against the application role (ADV10, T50, T58): forged call-back or approval rows and planted numbers are never counted, but the separation-of-duties exclusions look at every row, so a forged CONFIRMED "by" a clerk stops that clerk confirming, and invalidating a committed call-back refuses that invoice's export | Accepted: all of it fails loudly (`signature_valid: false`, `409`, `security.signature_invalid`); recovery needs the owner role. A refusal must never depend on a forgery being genuine |
| A call-back signature proves who attested the outcome, not that the call happened or that the person who answered was genuine (C69); a fully compromised application server can sign during a user's own step-up | ADR-009, ADR-011; Confirmation of Payee as an independent check; FIDO2 transaction confirmation (ADR-005) |
| One administrator can mint colluding identities (T36) | Dual control on privileged role grants; HR-driven provisioning |
| Telephone-number takeover at the supplier | Confirmation of Payee (Pay.UK) name check at the bank as a second, independent verification |
| Events after the last checkpoint (T12): at most `audit_checkpoint_every` committed events plus the transactions in flight, which a database superuser can delete (rewinding the head) undetected; editing or forging them is detected (`mac_invalid`). Forged events no longer stop checkpointing (C72), so the bound holds unless the chain is structurally damaged — then signing stops by design | Run `paycheck audit checkpoint` every few minutes and **do not** gate it on `verify` ([`OPERATIONS.md`](OPERATIONS.md) §5.2); lower `audit_checkpoint_every`; ship witness lines to WORM storage (e.g. S3 Object Lock); alert on `security.audit_event_forged` |
| Forged events and forged checkpoint rows stay in the append-only tables for ever (T52) | Accepted: `paycheck audit verify` reports recorded anomalies with exit 4 and alerts on exit 3; a forged checkpoint row keeps exit 3 — after handling it, alert on increases of `unrecorded_total` |
| Export crosses to the bank by hand (T14) | Reconcile bank-portal totals against the signed manifest; Open Banking payment initiation (out of scope) |
| Key ring held by the application (TB5). Since the F-fixes the ring is also what makes activations (C58), key certificates (C59), audit MACs (C60) and session tokens (C12) unforgeable: whoever holds the ring *and* the application's database credentials defeats all four | Cloud KMS/HSM envelope encryption; separate KMS keys per purpose; the certification and import-signing keys in an HSM first |
| Synthetic training data (T40/A6) | Re-train and re-evaluate on consented, real but de-identified client data before production use |
| Uploaded email headers are forgeable (T43) | Seal inbound mail with ARC at the boundary MTA and run `arc-required` (implemented: `PAYCHECK_PROVENANCE_TRUST_MODE=arc-required` with `PAYCHECK_ARC_TRUSTED_SEALERS`), or ingest directly from the mailbox (IMAP/JMAP) instead of user uploads |
| Boundary hosts are matched by exact name (T54): front-ends whose names change per message cannot be listed; their mail gets SPF `none` and a header anomaly and authenticates through DKIM only. The same happens to all mail when a load balancer or proxy before the MX hides the client address (B3-2): an internal client outside `reinjection_clients` means the boundary is absent | List every MX and front-end in `PAYCHECK_BOUNDARY_MTA_HOSTS` and every host above them in `PAYCHECK_INTERNAL_MTA_HOSTS`; make the front-end pass the real client address (PROXY protocol or XCLIENT) and list in `PAYCHECK_REINJECTION_CLIENTS` only addresses nothing but the organisation's own re-injection can connect from; suffix patterns would need the same care as B4; or `arc-required` with the organisation's own seal |
| What the DMARC floors cost and leave (T01). Since round 3 a known sender whose `_dmarc` lookup fails temporarily is held for a call-back (`DMARC_TEMPERROR`) and a DMARC permanent error is held with `DMARC_FAIL` to acknowledge. The cost is availability: while the resolver fails, every e-mailed invoice from a known sender waits for a call-back, and the hold does not lift by itself. Not held by either floor: a supplier domain that publishes **no** DMARC record evaluates to `none` (DMARC cannot fail without a policy), and mail from an unknown or unauthenticated sender that does not change who is paid is scored by the model only — there is no hard rule, because genuine suppliers send from third-party invoicing domains | Accepted: a payee change is held regardless (P-1; a first payment by P-2), so neither gap moves money to new bank details by itself. Monitor the resolver and the rate of `DMARC_TEMPERROR` holds ([`OPERATIONS.md`](OPERATIONS.md) §9); ask suppliers to publish a DMARC policy |
| Lookalike data version (T02): `confusables.txt` is 13.0.0; what Unicode 16.0/17.0 added for look-alikes of ASCII is covered by 68 `DOMAIN_PROTOTYPES` keys verified against the official 17.0.0 file (B3-8), but 217 code points whose key changed between two non-ASCII prototypes are not carried over - a look-alike of a supplier whose own domain is a non-ASCII IDN may be missed | Run `python -m paycheck.provenance.confusables_build compare` against each new Unicode release; regenerate from the official file and repeat the ICU comparison when an ICU with that data is available (`docs/handoff/provenance.md` §0) |
| What redaction and the glyph check do not cover (T21, T53): a font that draws something other than its text layer without showing a bank-shaped value the text layer lacks — an account *name* drawn differently (names carry no pattern); an unlabelled value drawn over a different text-layer value is painted but keeps its text-layer reading; text by unvouched fonts beyond 0.6 MP per document, which is reported (`drawn-content-not-read`) instead of read; glyphs OCR cannot read; details drawn as vector outlines or inside patterns or Type 3 glyphs; content OCR neither reads nor recognises as text (isoluminant colours, handwriting, QR codes); turned text on pages OCR'd as a whole; values in formats the sandbox does not parse; a compromised worker could return an unpainted preview | A redacted preview is never presented as "fully redacted"; the reveal is audited; the worker is contained (C44) |
| Model plausibility (T56): the output bound ensures finiteness, not plausibility — a malicious holder of the model-signing key can still sign any finite model | The signing key stays offline; rule floors (C53) do not depend on the model |
| Library loading trusts kernel-reported ownership (T57): a FUSE mount with `allow_other` controlled by an unprivileged user defeats the checks, as it defeats OpenSSH's | Do not mount user-controlled FUSE file systems on the API host; the container image's library path is root-owned |
| The edge configuration has never been parsed or run by nginx (T29, T65; C40, C90): `deploy/nginx/nginx.conf` is checked as text by tests only, and the container stack has never been started in the project's environment | Run `nginx -t` in the proxy image and `scripts/compose-smoke.sh` before any release ([`OPERATIONS.md`](OPERATIONS.md) §1, item 18) |
| Base images and the CI service container stay on patch-tracking tags (T37): CI actions are pinned to commit SHAs and scanner images to digests, but a rebuild trusts the image tags | Accepted on purpose — rebuilds pick up distribution security fixes; pin by digest with automated updates at release ([`deploy/README.md`](../deploy/README.md) §6); sign and verify images |
| The assurance behind these controls (all threats): the security reviews were carried out by AI agents, on one development host with synthetic data, and every round found new issues in the controls the round before had added | Independent review by human testers before any real use ([`SECURITY_REVIEWS.md`](SECURITY_REVIEWS.md), "Limits of this assurance") |
| The database accepts well-formed rows whose signatures are garbage (approvals, activations, events) (TB4) | Accepted by design: every such row is re-verified in Python before it is trusted (C20, C58, C59, C60); a stored-procedure-only write path would move the checks into the database (ADR-002) |

