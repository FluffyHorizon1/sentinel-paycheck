# PayCheck architecture

*Team Sentinel, CITY2165 (proposal WBS 1.4). Diagrams follow the C4 model's notation (Brown, 2018) drawn as Mermaid
flowcharts so that they render anywhere. Every component is named by its package or file; the security mechanisms are
specified in [`SECURITY.md`](SECURITY.md), the schema in [`DATA_MODEL.md`](DATA_MODEL.md), the decisions in
[`adr/`](adr/README.md) and the threats in [`THREAT_MODEL.md`](THREAT_MODEL.md). Behaviour described here is taken
from the code on 26 November 2026 (branch `round3-hardening`), after the fixes F1–F9 of the first security review
(commit `fb6a7a9`), the round-2 and stream-B fixes of the second and the fixes of the third round
([`SECURITY_REVIEWS.md`](SECURITY_REVIEWS.md)).*

## 1. Purpose and quality goals

PayCheck sits between the arrival of a supplier invoice and the payment run of a small finance team. It analyses the
invoice and its e-mail, compares the payee with the verified supplier ledger, holds anything risky for an out-of-band
call-back to the number on file, and releases money only through two signed approvals and a signed payment file.

| Quality goal | Measure (proposal §5) | Architectural answer |
|---|---|---|
| Payment integrity | no path to payment without dual control; every payee change verified by call-back | database-enforced workflow (ADR-002), signed statements and signed mandate activations re-verified at export (ADR-005), mandatory call-back (ADR-009) |
| Detection | ≥ 95 % of simulated mandate/spoofing attacks held, < 5 % false holds | monotone rule floors + calibrated ML (ADR-008); results in `README.md` (Evaluation) and `reports/EVALUATION.md` |
| Latency | < 3 s from upload to decision | synchronous pipeline with a bounded sandbox and a native scorer (§7) |
| Confidentiality of bank data | encrypted at rest, masked by default, audited reveals | field-level AEAD and encrypted payment files (ADR-003), previews redacted in the sandbox (§6) |
| Evidence | tamper-evident history admissible in a dispute | hash-chained audit with a MAC per event and signed checkpoints (ADR-006) |

## 2. System context (C4 level 1)

```mermaid
flowchart TB
  clerk(["Finance clerk<br/>[person]"])
  approver(["Finance approver<br/>[person]"])
  auditor(["Security auditor<br/>[person]"])
  admin(["System administrator<br/>[person]"])
  sender(["Supplier or fraudster<br/>[external person]"])
  mail["Finance mailbox and boundary MTA<br/>[external system]<br/>optionally ARC-seals inbound mail"]
  paycheck["PayCheck<br/>[software system]<br/>invoice mandate-fraud detection and<br/>dual-control payment approval"]
  dns["DNS resolvers and RDAP registries<br/>[external systems]"]
  bank["Bank online portal<br/>[external system]"]
  release["Release pipeline<br/>[external system]<br/>CI, image build, offline model signing"]

  sender -->|"invoice e-mail with PDF"| mail
  mail -->|"saved .eml and PDF"| clerk
  clerk -->|"upload, triage, call-backs, stage-1 sign-off, HTTPS"| paycheck
  approver -->|"stage-2 sign-off, mandate activation, payment batches, HTTPS"| paycheck
  auditor -->|"audit chain, verification, model card, HTTPS"| paycheck
  admin -->|"users and roles, HTTPS"| paycheck
  clerk -.->|"call-back to the number on file, telephone"| sender
  paycheck -->|"SPF, DKIM, DMARC, ARC lookups and domain age"| dns
  paycheck -->|"signed payment CSV, downloaded"| approver
  approver -->|"manual upload of the CSV, TB7"| bank
  release -->|"container images and signed model bundles, TB6"| paycheck
```

PayCheck never moves money itself (Open Banking initiation is out of scope): the signed CSV crosses to the bank by hand
(TB7). The e-mail reaches PayCheck through a person, which is why uploaded headers are untrusted unless sealed (§4,
[`SECURITY.md`](SECURITY.md) §8).

## 3. Containers (C4 level 2)

```mermaid
flowchart LR
  browser(["Browser<br/>web console: React 19 + TypeScript SPA"])
  subgraph EDGE["edge zone"]
    proxy["Reverse proxy<br/>[nginx 1.30, uid 101]<br/>TLS 1.2/1.3, Host and method allow-lists,<br/>limit_req, body limits"]
  end
  subgraph APP["application zone (internal network)"]
    api["API<br/>[Python 3.12, FastAPI, uvicorn, uid 10001]<br/>security core, workflow, provenance,<br/>features, risk engine, export; serves the SPA"]
    scorer["Native scorer<br/>[C++17 libpaycheck_scorer.so via ctypes]"]
  end
  subgraph SBX["sandbox zone (network_mode none)"]
    parser["Parser service and per-document workers<br/>[Python, pdfplumber, pypdf, PDFium, Tesseract,<br/>uid 10002, no secrets]"]
  end
  subgraph DATA["data zone (internal network)"]
    db[("PostgreSQL 16<br/>schema paycheck: ledger, invoices,<br/>assessments, approvals, audit chain")]
    migrate["migrate (one-shot)<br/>paycheck db migrate as paycheck_migrator"]
  end
  files[("Volumes<br/>quarantine: originals and .eml<br/>appdata: pages, exports, checkpoints")]
  models[("models/<br/>signed PCTREE/1 bundles, read-only")]
  secrets[("Secrets *_FILE<br/>root key ring, DB DSN and TLS cert,<br/>model public key")]

  browser -->|"HTTPS 8443"| proxy
  proxy -->|"HTTP api:8000, X-Forwarded-For from the proxy only"| api
  api -->|"TLS 1.3 verify-full, SCRAM, role paycheck_app"| db
  migrate -->|"SET ROLE paycheck_owner"| db
  api -->|"Unix socket 0660 + SO_PEERCRED, output untrusted"| parser
  api --> files
  api -->|"verify signature, then parse"| models
  api --- scorer
  secrets -.-> api
```

The compose topology, every hardening flag and the per-container secret matrix are in
[`deploy/README.md`](../deploy/README.md). Without containers (development), the API spawns the sandbox workers
itself (`Settings.sandbox_mode = "subprocess"`) and the SPA is served by the Vite dev server with `/api` proxied to
uvicorn.

## 4. Components, responsibilities and trust boundaries

### 4.1 Components (inside the API container unless stated)

| Component | Package / path | Responsibility |
|---|---|---|
| Application shell | `paycheck/api/app.py:create_app`, `middleware.py`, `deps.py`, `errors.py`, `routes/` | ASGI app, security middleware (request id, body limits, Origin/Fetch-Metadata/CSRF, headers), guards, start-up route audit, uniform errors, SPA serving |
| Security core | `paycheck/auth/` (`core.py:SecurityCore.build`) | passwords, TOTP, staged sessions, the in-session budget and the anonymous login throttle with device cookies (`lockout.py`, `devices.py`), rate limits, the process-wide Argon2 memory gate with its anonymous and session lanes (`argon2gate.py`), RBAC, step-up, approval signing keys and their revocation hook (`hooks.py`), user provisioning with single-use recovery codes (`recovery.py`), security notices (`notifications.py`) |
| Audit | `paycheck/audit/` | hash-chained append (`chain.py`), checkpoints and witness (`checkpoints.py`), verifier (`verify.py`), PII guard (`pii.py`), queries |
| Cryptography | `paycheck/crypto/`, `paycheck/canonical.py` | key ring and HKDF purposes, field AEAD, blind indexes, Ed25519 with domains, canonical JSON |
| Database access | `paycheck/db/` | connection pool bound to schema `paycheck`, migrations, reference-data sync and database hardening (`migrate.py:harden_database`), SCRAM verifiers for role passwords (`set_role_password`), security-core repositories |
| Document pipeline | `paycheck/document/` (parent side: `sandbox.py`, `validate.py`, `sniff.py`; service: `service.py`; sandboxed: `worker.py`, `triage.py`, `textlayer.py`, `ocr.py`, `render.py`, `extract.py`, `visual.py`, `regions.py`, `unaccounted.py`, `glyphs.py`, `redact.py`) | hostile-document analysis: triage, visible-text extraction, OCR, field extraction, visual cross-check, content drawn without a text layer and glyphs that differ from their text layer (read back from the rendering), sensitive regions, PNG previews and their redacted twins; runs in the sandbox zone |
| Provenance | `paycheck/provenance/` (`analyse_message`) | boundary walk (`received.py:find_boundary`, `internal_mta_hosts`, `reinjection_clients`), boundary trust, ARC, SPF, DKIM, DMARC, header and language findings, lookalike detection with the full UTS #39 skeleton (`confusables.py`; Unicode 16.0/17.0 additions in `lookalike.py`), domain age, supplier match |
| Ingestion | `paycheck/ingest/` | upload validation, quarantine and page stores, the two-transaction upload, field encryption, payee resolution, assessment persistence |
| Ledger | `paycheck/ledger/` | suppliers, domains, contacts, mandates (encrypted, blind-indexed), supplier matching, leakage-free history, owner connection |
| Features and ML | `paycheck/features/`, `paycheck/ml/` | 49-feature schema `fs-2`; training and evaluation (offline); signed bundle loading (`serving.py`), Python and native scorers, explanations |
| Risk engine | `paycheck/risk/` | hard rules R1–R13 and the combination with the model (`engine.py:assess`) |
| Workflow policy | `paycheck/policy/` | state machine, signed call-backs (`callback_statement.py`), independently verified call-back numbers (`contacts.py`, `contact_statement.py`), approvals, corrections, invalidation and restatement (`invalidation.py`), the key-revocation listener (`revocation.py`), reveals, page previews, supplier onboarding and mandates, signed mandate activations (`activation.py`), user signatures (`signatures.py`), statements and their re-verification, masked views |
| Export | `paycheck/export/` | payment batches, UK bulk CSV with formula neutralisation, encryption of the file at rest, signed manifests, verified download |
| Retention, analytics, replay, CLI | `paycheck/retention/`, `paycheck/analytics/`, `paycheck/replay/`, `paycheck/cli.py` | retention schedule; dashboard, clusters and model card; seed and corpus replay; `paycheck` command |
| Native scorer | `native/` | header-only C++17 PCTREE/1 parser and scorer behind a C ABI (`pc_*`) |
| Web console | `frontend/` | React SPA; masked-by-default views, reveal countdown, call-back and approval dialogs, analytics |

### 4.2 Trust boundaries

| Boundary | Between | What crosses | Controls at the boundary | Assumption |
|---|---|---|---|---|
| **TB1** | Internet ↔ proxy | HTTPS requests from browsers | TLS 1.2/1.3, Host allow-list on `$host` and the forwarded `$http_host`, `limit_req` and `limit_conn`, body limits (JSON ≤ 128 KiB, kept in memory; uploads streamed with `Content-Length` required), method allow-list | anything on the Internet side is hostile |
| **TB2** | proxy ↔ API | HTTP on the internal `proxy_net` | `X-Forwarded-*` trusted only from the proxy's fixed address (`FORWARDED_ALLOW_IPS` / `Settings.trusted_proxies`); CSRF, Origin, session and RBAC checks in the API — for unsafe requests the session and stored CSRF MAC before a body byte is read, upload slots and a total body deadline (B6) | the proxy is trusted for client addresses, nothing else |
| **TB3** | API ↔ document sandbox | document bytes in; JSON and PNG previews out | process + container isolation; strict validation of everything that comes back (`validate_worker_output`, `check_png`); no secrets, no network in the sandbox | **the sandbox's output is untrusted** — it may be compromised by the document |
| **TB4** | API ↔ database | SQL as `paycheck_app` | least-privilege grants, column grants, triggers DB-1–DB-12, functions pinned to `search_path = paycheck, pg_temp` and no `TEMPORARY` (`harden_database`), TLS `verify-full` + SCRAM channel binding | a DBA (ADV5) may act outside the application, and whoever holds the application's credentials (ADV10) can write within its grants; the database cannot verify signatures or MACs, so approvals, mandate activations, call-backs, call-back number verifications, signing keys, audit events and session tokens are signed or MAC'd with the ring or the signer's key and re-verified in Python (C20, C58–C60, C69, C80, C12) |
| **TB5** | API ↔ key material | root key ring, model public key | `*_FILE` secrets, purpose-separated HKDF keys, no core dumps, no swap | the application process is trusted with the ring (no HSM); the ring is also what makes key certificates, import activations, audit MACs and session MACs unforgeable |
| **TB6** | build/CI ↔ runtime | images, dependency locks, model bundles | hash-pinned locks, SBOMs, scans; models signed with an offline key and verified before parsing; rollback allow-list | CI and the registry can be attacked (ADV8) |
| **TB7** | PayCheck ↔ bank | the signed CSV, by hand | SHA-256 + Ed25519 manifest re-verified on download; public verification document | the bank portal does not check PayCheck's signature (reconcile totals) |

## 5. Request flows

### 5.1 Upload → sandbox → provenance → features → risk → workflow

```mermaid
sequenceDiagram
    autonumber
    actor Clerk
    participant API as API POST /api/invoices
    participant Q as Quarantine store
    participant DB as PostgreSQL
    participant SB as Document sandbox (TB3)
    participant PV as Provenance analyser
    participant RE as Features and risk engine
    Clerk->>API: multipart document (PDF/PNG/JPEG) and optional .eml
    API->>API: size limits, magic-byte sniff, RFC 5322 shape check
    API->>Q: store both by SHA-256 (O_EXCL, 0600, dedupe)
    API->>DB: Tx 1: stored_file, email_message, invoice RECEIVED, invoice.uploaded
    Note over API,DB: the upload is durable before any analysis
    API->>SB: analyse_document (no transaction open, bounded concurrency)
    SB-->>API: ExtractionResult JSON, PNG previews and redacted twins, validated as hostile
    API->>Q: pages/sha256/n.png and n.redacted.png (0600)
    API->>PV: analyse_message with the supplier directory as of submission
    PV-->>API: ProvenanceReport (boundary trust, SPF, DKIM, DMARC, lookalike, domain age)
    API->>DB: Tx 2: lock invoice, evidence, supplier match, payee resolution (lock supplier)
    API->>DB: encrypted fields, history strictly before submission
    API->>RE: build_features (fs-2, 49 values), assess with the signed model or rules only
    RE-->>API: RiskAssessment (score, band, rule hits, reasons, acknowledgements, hold)
    API->>DB: risk_assessment and children, RECEIVED to HELD or READY, invoice.analysed
    API-->>Clerk: 201 UploadResponse (state, risk, duplicates)
    Note over API,DB: any failure after Tx 1: ANALYSIS_FAILED and invoice.analysis_failed, re-analysable
```

Steps in code (`paycheck/ingest/service.py:ingest_invoice`):

1. `validate_upload` — size first, then `paycheck/document/sniff.py:sniff_media_type` (PDF/PNG/JPEG signatures at
   offset 0); the client's MIME type and file name are never used; an `.eml` must not sniff as a document and must look
   like RFC 5322 (`paycheck/ingest/email_meta.py:looks_like_rfc5322`).
2. Quarantine by content address (`paycheck/ingest/storage.py:ContentStore.put`).
3. Transaction 1 — `stored_file` with `ON CONFLICT (sha256)` dedupe, `email_message` (sender address, display name and
   subject kept here only, purgeable after 90 days), `invoice` in RECEIVED, `invoice.uploaded`.
4. Sandbox, outside any transaction — `paycheck/document/sandbox.py:analyse_document` (subprocess mode) or the parser
   service over its Unix socket; previews saved by `PageStore.save`.
5. Provenance — `paycheck/provenance/__init__.py:analyse_message` with the directory from
   `paycheck/ledger/history.py:supplier_directory(as_of=submission)` and a per-message DNS budget.
6. Transaction 2 — `paycheck/ingest/analysis.py`: `insert_document_analysis` (evidence without field values),
   `insert_email_authentication` (evidence without the sender identity); the e-mail is ignored for matching and
   features, with reason `DOCUMENT_NOT_IN_EMAIL`, when its attachment digests do not include the uploaded document
   (`assess_invoice`, F9); supplier match (`paycheck/ledger/matching.py:match_supplier`: verified address → domain →
   VAT → company number → conservative name; a lookalike never matches), `resolve_payee` (same account as the
   supplier's *verified* ACTIVE mandate — one whose signed activation does not verify counts as no mandate and raises
   `security.signature_invalid`, F1 — an existing PROPOSED one, or a new PROPOSED mandate from the invoice),
   `replace_fields` (confidential fields encrypted), `history_for`, `build_features`, `assess`, `apply_outcome` (HELD if
   the assessment holds **or** the payee is PROPOSED — policy P-1 — **or** the payee is an ACTIVE mandate that has
   never been paid — policy P-2, reason `UNPROVEN_MANDATE`, F3; "paid" only through a BATCHED historical import or an
   item of a payment batch whose manifest signature verifies, `paycheck/ledger/repository.py:mandate_paid_before`,
   variant A). Three further policy floors of round 3 sit beside the model in `assess_invoice` (the feature schema is
   unchanged): a payee-changing invoice within `callback_number_change_window_days` of a change to the supplier's
   call-back numbers carries `CALLBACK_NUMBER_RECENTLY_CHANGED` for the checker to acknowledge (R3-1); an e-mail from
   a known sender whose DMARC lookup fails temporarily is held for a call-back (`DMARC_TEMPERROR`); and a DMARC
   permanent error is held with `DMARC_FAIL` to acknowledge.
7. Failure — any exception after transaction 1 moves the invoice to ANALYSIS_FAILED with a `FailureReason`
   (`timeout`, `resource_limit`, `schema_violation`, `bad_preview`, `model_integrity`, `internal_error`, …); only the
   exception type and SQLSTATE are logged.

### 5.2 Held-invoice resolution

Since round 2 every call-back outcome is its performer's signed attestation, made after step-up (N1, C69), and only
authentic call-backs count; the sign-offs commit to the call-backs they relied on (approval statement v2, C70). The
number dialled is one that two FINANCE_APPROVERs other than its proposer each verified from an independent source and
signed for (N3, R3-1; C80, migration 0016), re-verified before each call-back; the supplier's creator, the number's
proposer and every one of its verifiers and the payee mandate's proposer never confirm (C81). At stage 2 the checker
acknowledges every reason the assessment requires, including `CALLBACK_NUMBER_RECENTLY_CHANGED`, which is re-derived
then and at export (`paycheck/policy/acknowledgements.py`). Until an invoice is paid, a sign-off by a key revoked
since does not count, and the revocation itself restates the invoice (round 2, C; C83) — from the CLI too since
round 3.

```mermaid
sequenceDiagram
    autonumber
    actor U as Uploader (clerk)
    actor C1 as First caller
    actor C2 as Second caller
    actor A as Approver (checker)
    participant API
    participant DB as PostgreSQL (DB-1 to DB-12)
    C1->>API: POST /reveal purpose callback
    API->>DB: per-user advisory lock, count reveals in the window, decrypt, bank_details.revealed
    API-->>C1: details and the verified numbers on file (attestations re-verified), never the invoice's numbers
    C1->>C1: telephone the supplier on a verified number on file
    C1->>API: POST /callback with contact_id, outcome, six checks, spoke_to, state_version, password and TOTP
    API->>API: pre-check, then step-up on an idle connection
    API->>DB: lock invoice, number VERIFIED for the supplier and its attestation valid, caller none of uploader, creator, number proposer or verifier, payee proposer or earlier confirmer, bind payee mandate and amount, encrypt notes
    API->>DB: sign the call-back statement (Ed25519, caller's certified key, PAYCHECK-CALLBACK-V1); callback_statement_guard binds it to the row
    alt CONFIRMED, payee change (P-1/P-2) and first confirmation
        API->>DB: HELD to HELD (one of two; callback_sod_guard, invoice_callback_guard)
        C2->>API: POST /callback CONFIRMED (a different user, not the uploader)
        API->>DB: HELD to VERIFIED (DB-3 re-checked by the triggers)
    else CONFIRMED, any other hold
        API->>DB: HELD to VERIFIED (DB-3 re-checked by the triggers)
    else DENIED
        API->>DB: never-paid payee mandate REJECTED (PROPOSED, or ACTIVE unproven), its other unpaid invoices pulled back, invoice REJECTED, security.callback_denied
    else NO_ANSWER
        API->>DB: HELD to HELD (state_version bump)
    end
    U->>API: POST /approvals stage 1 with password and TOTP
    API->>API: pre-check state, version and SoD, then step-up on an idle connection
    API->>DB: lock, re-check (authentic call-backs only), sign the statement v2 committing to them (Ed25519, certified key), VERIFIED to STAGE1_APPROVED
    A->>API: POST /approvals stage 2 with acknowledged_reasons, password and TOTP
    API->>API: SoD pre-check (not maker, uploader, call-back confirmer or corrector of the terms), else 403 and approval.denied
    API->>DB: lock invoice, supplier, mandates, acknowledgement coverage (DB-10), sign (approval_sod_guard re-checks)
    API->>DB: STAGE1_APPROVED to AUTHORISED (DB-2), sign the activation statement, supersede ACTIVE, activate PROPOSED (DB-8, record required at commit)
```

Code: `paycheck/policy/reveal.py:reveal`, `paycheck/policy/contact_statement.py:contact_dialable`,
`paycheck/policy/callbacks.py:record_callback`,
`paycheck/policy/approvals.py:approve` → `_sign_and_apply` → `_activate_payee_mandate` →
`paycheck/policy/activation.py:sign_user_activation`. The stage-1 approver may be the uploader or one of the callers;
the checker may be none of them, so a payee change involves at least four distinct people — five through a number
added in the application since round 3 (`tests/workflow/test_review_round2_phase2.py::test_n3_minimum_people_is_five_for_a_new_number`). Before any of this the supplier's
number was proposed and then verified by an approver other than its proposer (`paycheck/policy/contacts.py:verify_contact`,
step-up, `PAYCHECK-CONTACT-VERIFICATION-V1`). Stage 1 of a VERIFIED and stage 2 of a STAGE1_APPROVED invoice re-derive
the evidence the state claims; a forced state is refused and raises a critical `security.signature_invalid` (C84).
The export pays a never-paid mandate only `new_payee_cooling_off_hours` (24) after its activation (C85). A field correction before
AUTHORISED (`paycheck/policy/corrections.py:correct_field`) first invalidates live approvals and call-backs in the same
transaction (DB-4), then re-runs the sandbox outside the transaction and re-scores as of the submission time; a
mandate it proposes is attributed to the corrector, who can then give neither its activation nor stage 2 (F5). Lock order
is invoice → supplier → mandates everywhere, so concurrent analyses and activations cannot deadlock; two checkers
racing are serialised by the row lock and the loser receives `409`.

### 5.3 Export and download

```mermaid
sequenceDiagram
    autonumber
    actor A as Approver
    participant API as API POST /api/exports
    participant DB as PostgreSQL
    participant FS as exports directory
    A->>API: invoice_ids or all, payment_date, password, TOTP
    API->>API: step-up on an idle connection
    API->>DB: Tx: AUTHORISED invoices FOR UPDATE in id order
    loop every invoice
        API->>DB: payment_problems: both signatures by certified keys, statements rebuilt and byte-compared, SoD, committed call-backs authentic and sufficient, payee's signed activation
    end
    alt any problem
        API->>DB: roll back, then a separate Tx appends security.signature_invalid per invoice
        API-->>A: 500 INTEGRITY_FAILURE, the whole batch is refused
    else all valid
        API->>API: decrypt payees in memory, render UK bulk CSV (QUOTE_ALL, CRLF, formulas neutralised)
        API->>API: encrypt the CSV (AES-256-GCM, AAD bound to the batch)
        API->>FS: write the ciphertext named by its SHA-256 (O_EXCL, 0600)
        API->>API: sign the canonical manifest binding the plaintext's SHA-256 (PAYCHECK-PAYMENT-BATCH-V1)
        API->>DB: payment_batch and items (DB-5), AUTHORISED to BATCHED, export.created, commit
        API-->>A: 201 ExportView
    end
    A->>API: GET /exports/id/file
    API->>FS: bounded O_NOFOLLOW read, ciphertext matches its name, decrypt, plaintext SHA-256 equals the batch, signature verified
    API->>DB: export.downloaded (or security.signature_invalid and 500)
    API-->>A: text/csv attachment
```

Code: `paycheck/export/service.py:create_batch` → `_create`, `download` (`_read_file`, `file_context`); `paycheck/export/csvfile.py:render_csv`,
`neutralise` (CWE-1236: leading `= + - @`, tab, CR, full-width `=`, bidi controls); `paycheck/export/manifest.py`. The
signature document `GET /api/exports/{id}/signature` lets anyone verify the manifest independently. A concurrent second
export waits on the row locks and then finds nothing payable (`409`).

## 6. Data flow of bank details

```mermaid
flowchart LR
  doc["Uploaded PDF or image<br/>(plaintext, quarantine, 0600)"] --> worker["Sandbox worker<br/>extract fields (plaintext in worker memory)"]
  worker -->|"JSON over a pipe or socket"| parent["validate_worker_output<br/>ExtractionResult (plaintext in API memory)"]
  worker -->|"n.png and n.redacted.png,<br/>painted in the sandbox"| pages["pages/ PNGs<br/>(n.png: plaintext pixels, 0600)"]
  parent --> enc["write_field / insert_mandate<br/>AES-256-GCM, row-bound AAD;<br/>HMAC blind index"]
  enc --> dbct[("PostgreSQL<br/>ciphertext + blind indexes")]
  dbct --> dec["decrypt_mandate, load_fields,<br/>decrypt_phone (API memory)"]
  dec --> feat["history_for, build_features,<br/>resolve_payee comparisons"]
  dec --> mask["views: masked values only"]
  mask --> client["Browser"]
  dec --> reveal["reveal_view: unmasked,<br/>audited, rate-limited"]
  reveal --> client
  pages -->|"default: n.redacted.png only"| client
  pages -->|"n.png: view=revealed, within the audited window"| client
  dec --> csv["render_csv<br/>(payment CSV in API memory)"]
  csv --> sealed["exports/: AES-256-GCM ciphertext,<br/>AAD bound to the batch (0600)"]
  sealed -->|"download: decrypt, verify digest and manifest"| client
```

Since round 2 the sandbox also reads and paints content drawn without a text layer — images and annotation
appearances on text-layer pages, found by a render diff — and paints whole whatever it cannot read
(`drawn-content-not-read`; N4, C74, `paycheck/document/unaccounted.py`); what redaction still does not cover is listed
in [`SECURITY.md`](SECURITY.md) §7. The flow of bytes is unchanged: painted in the sandbox, never decoded by the API.

**Plaintext in memory.** Bank details exist in clear only inside these code paths:

| Where | Code path | Why |
|---|---|---|
| Sandbox worker process | `paycheck/document/worker.py:analyse_bytes` → `paycheck/document/extract.py` | reading the document |
| API (and parser service) memory | `paycheck/document/validate.py:validate_worker_output` → `contracts.ExtractionResult` | validating the worker's claims (`paycheck/banking.py` re-checks) |
| Ingestion transaction 2 | `paycheck/ingest/analysis.py:resolve_payee` (compares with `repo.decrypt_mandate`, computes `bank_account_index`); `paycheck/ingest/fields.py:replace_fields` → `write_field` (encrypts) | payee resolution and storage |
| Feature building | `paycheck/ledger/history.py:history_for` (decrypts the active mandate and call-back numbers) → `paycheck/features/builder.py:build_features` | `bank_details_changed`, `iban_inconsistent`, `phone_mismatch` |
| Read views | `paycheck/policy/views.py:invoice_detail`, `supplier_summary`, `supplier_detail`, `contact_view` (decrypt, then `paycheck/policy/masking.py`) | masked display and the character-level mandate diff |
| Audited reveal | `paycheck/policy/reveal.py:reveal` → `paycheck/policy/views.py:reveal_view` | the only JSON response that carries unmasked values |
| Operator input | `paycheck/policy/suppliers.py:create_supplier`, `propose_mandate` (request body → `insert_mandate` / `add_contact`); `paycheck/policy/corrections.py:correct_field` → `normalise_correction` | new or corrected details, encrypted before the insert |
| Payment export | `paycheck/export/service.py:_payable` (`decrypt_mandate`) → `paycheck/export/csvfile.py:render_csv` → `encrypt_field`; on download `_read_file` (`decrypt_field_bytes`) | the file the bank needs |
| Development seed | `paycheck/replay/seed.py:seed_ledger` | synthetic fixtures only |

`BankDetails.__repr__` is redacted (`paycheck/banking.py`), the audit PII guard refuses bank details, evidence JSON is
stripped of field values (`paycheck/ingest/analysis.py:document_evidence`), and logs carry ids, exception types and
SQLSTATEs only. Python cannot reliably zero these values after use (ASVS 8.3.6, [`SECURITY.md`](SECURITY.md) §13).

**Plaintext at rest — the exceptions.** Two file stores hold bank details in clear, protected by file-system
permissions (0600 files, 0700 directories owned by the service uid) and container isolation, not by encryption:
(1) the quarantined original documents and `.eml` files (`<data_dir>/quarantine`, kept six years and 90 days
respectively); (2) the unredacted PNG previews (`<data_dir>/pages/<sha256>/<n>.png`, stored beside the sandbox-painted
`<n>.redacted.png`). The payment CSVs (`<data_dir>/exports`), which must contain sort codes and account numbers for
the bank, are AES-256-GCM ciphertext at rest since the security review (C68): the file is named by the ciphertext's
SHA-256, its AAD binds it to the batch's public id, and it exists in clear only in API memory while it is rendered or
downloaded. The retention job deletes `.eml` files and payment CSVs after 90 days (`payment_batch.file_purged_at`,
migration `0005`; a later download is refused with `404` and audited) and originals and previews after six years
([`OPERATIONS.md`](OPERATIONS.md) §7). Encrypted volumes or per-file AEAD for the two plaintext stores are the
recommended mitigation ([`SECURITY.md`](SECURITY.md) §14, R5). Backups are signed and then encrypted to an offline
recipient key ([`OPERATIONS.md`](OPERATIONS.md) §8).

## 7. Performance design

**Budget.** The proposal's goal is a decision in under 3 s per invoice, computed synchronously in the upload request so
that the clerk sees the outcome at once and no queue or worker fleet has to be secured.

| Stage | Bound / measurement | Source |
|---|---|---|
| Validation, sniffing, SHA-256, transaction 1 | milliseconds | — |
| Document sandbox, text-layer PDF (spawn, triage, visibility model, visual check, preview, validation) | 0.55–0.65 s worker CPU (median); 0.57–1.1 s wall on the shared host | [`handoff/document.md`](handoff/document.md) §8.3 |
| Document sandbox, scanned page (render, deskew, OCR) | 1.62 s CPU (1-page PDF), 1.37 s (PNG); about 1.4 s per extra page | same |
| Document sandbox, glyph check (round 3, R3-2) | invoices in the standard PDF fonts — the whole synthetic corpus — are not read back: 0.56 s, unchanged; an invoice set entirely in an embedded font: 1.23 s end to end (glyph check 0.45–0.64 s); about 1.4 s of OCR per megapixel of lines at 120 DPI, capped at 0.6 MP per document (about +1.1 s at worst) | same. **The corpus figures below therefore do not include this cost**; most real invoices embed their fonts and pay about 0.5 s more per page read |
| Provenance (fixture DNS) | 2.5–6.6 ms median per message; ARC validation adds about 4.5 ms | [`handoff/provenance.md`](handoff/provenance.md) §5 |
| Feature vector + model (GB 300 trees + Isolation Forest) | 79 µs native vs 937 µs Python per invoice | [`handoff/serving.md`](handoff/serving.md) §6 |
| Upload to decision through the real sandbox | 1.34–1.46 s (3 uploads) | [`handoff/workflow.md`](handoff/workflow.md) §6 |
| Corpus replay, 40 invoices with e-mail | median 637 ms, p95 1,319 ms, max 1,495 ms; under parallel load max 3,359 ms | same |
| Redacted previews | painted by the worker during the analysis, inside the sandbox time above (not measured separately since redaction moved into the sandbox) | `paycheck/document/redact.py` |

**Design decisions behind the budget.**

* *Bounded credential checks.* Every Argon2id computation passes one process-wide memory gate (256 MiB = four
  64 MiB computations, 16 waiters, 2 s), so a flood of logins or step-ups gets `503 SERVICE_BUSY` at once instead of
  exhausting memory; since round 3 logins without a device cookie are confined to half of it (two computations, four
  waiting places), so such a flood cannot starve step-up or signed-in users (B3-1); one production verification takes about 0.26 s on the 2-vCPU host, so an instance with
  `cpus: 1.0` sustains roughly 2–4 credential checks per second (`docs/handoff/auth-round2.md` §1, B3).
* *Nothing slow inside a transaction.* The sandbox, the step-up Argon2 and DNS run with no transaction open; the
  database terminates sessions idle in a transaction after 30 s (`paycheck/db/__init__.py:Database`). The two-transaction
  upload makes the upload durable first, so a timeout or crash leaves a re-analysable RECEIVED/ANALYSIS_FAILED invoice.
* *Bounded parallelism.* `Settings.parser_concurrency` (default 2) caps simultaneous workers per process or service
  (`paycheck/document/sandbox.py:worker_slots`); `parser_timeout_s` (25 s) and `parser_cpu_s` bound the worst case and
  fail closed.
* *Model loaded once.* The signed bundle is verified and parsed at start-up (`paycheck/policy/context.py:load_model_once`),
  never per request.
* *Native scorer.* The header-only C++17 scorer (`native/include/paycheck/pctree.hpp`) is allocation-free and
  `noexcept` on the hot path; the ctypes binding copies one row into a fixed-size buffer and rounds it to float32 once
  per call. It is 10–18× faster per classifier call than the Python scorer and bit-identical to it, and it is used only
  if its library passes the descriptor-based loading policy (B9) and after a parity check on adversarial probes (NaN or
  infinity counts as an infinite gap; every accepted model's outputs are bounded, B8) (CITY2160 hot path; [`adr/ADR-007-signed-pctree-native-scorer.md`](adr/ADR-007-signed-pctree-native-scorer.md)).
* *Bounded DNS.* At most `dns_max_queries_per_message` (40) queries with per-stage reservations and time budgets. With
  live DNS the SPF stage may take up to max(20 s, 4 × `dns_timeout_s`) — the floor RFC 7208 §4.6.4 asks for — so the 3 s
  target depends on resolver latency in production; use a local caching, validating resolver.
* *Measured in production.* `invoice.analysed` records `latency_ms` and `parser_ms` for every invoice, so the budget is
  observable from the audit trail ([`OPERATIONS.md`](OPERATIONS.md) §9).

The known limit is the synchronous design itself: under heavy parallel load an upload can exceed 3 s or hit the sandbox
time-out (observed maximum 3,359 ms). Scaling out means more API/parser replicas behind the proxy, which also requires
the shared rate-limit store noted in [`SECURITY.md`](SECURITY.md) §3.5.

## 8. Architecture decisions

| ADR | Decision |
|---|---|
| [ADR-001](adr/ADR-001-stack.md) | FastAPI + PostgreSQL + React/TypeScript |
| [ADR-002](adr/ADR-002-database-enforced-invariants.md) | Workflow invariants enforced by the database as well as the application |
| [ADR-003](adr/ADR-003-field-encryption-blind-indexes.md) | Field-level AES-GCM with context-bound AAD and keyed blind indexes |
| [ADR-004](adr/ADR-004-document-sandbox-previews-only.md) | Hostile-document sandbox; previews only, never raw PDFs |
| [ADR-005](adr/ADR-005-password-bound-approval-keys.md) | Password-bound per-user Ed25519 approval keys |
| [ADR-006](adr/ADR-006-tamper-evident-audit.md) | DB-verified hash chain + signed checkpoints + witness |
| [ADR-007](adr/ADR-007-signed-pctree-native-scorer.md) | Signed PCTREE/1 models and a C++17 inline scorer instead of pickle |
| [ADR-008](adr/ADR-008-hybrid-risk-engine.md) | Hybrid risk engine: monotone rule floors + calibrated ML |
| [ADR-009](adr/ADR-009-mandatory-callback.md) | Mandatory out-of-band call-back to the number on file for every mandate change |
| [ADR-010](adr/ADR-010-independent-email-authentication-arc.md) | Independent e-mail authentication with ARC trust modes |
| [ADR-011](adr/ADR-011-signed-callbacks-and-verified-numbers.md) | Call-backs are signed attestations, sign-offs commit to them, numbers are verified independently, and only provable payments count |

## References

* Brown, S. (2018) *The C4 model for visualising software architecture*. Available at: https://c4model.com.
* IETF RFC 7208 (SPF), RFC 8617 (ARC), RFC 5322 (Internet Message Format).
* NIST SP 800-190 (2017) *Application Container Security Guide*.
