# PayCheck architecture

*Team Sentinel, CITY2165 (proposal WBS 1.4). Diagrams follow the C4 model's notation (Brown, 2018) drawn as Mermaid
flowcharts so that they render anywhere. Every component is named by its package or file; the security mechanisms are
specified in [`SECURITY.md`](SECURITY.md), the schema in [`DATA_MODEL.md`](DATA_MODEL.md), the decisions in
[`adr/`](adr/README.md) and the threats in [`THREAT_MODEL.md`](THREAT_MODEL.md). Behaviour described here is taken
from the code on 25 November 2026.*

## 1. Purpose and quality goals

PayCheck sits between the arrival of a supplier invoice and the payment run of a small finance team. It analyses the
invoice and its e-mail, compares the payee with the verified supplier ledger, holds anything risky for an out-of-band
call-back to the number on file, and releases money only through two signed approvals and a signed payment file.

| Quality goal | Measure (proposal §5) | Architectural answer |
|---|---|---|
| Payment integrity | no path to payment without dual control; every payee change verified by call-back | database-enforced workflow (ADR-002), signed statements re-verified at export (ADR-005), mandatory call-back (ADR-009) |
| Detection | ≥ 95 % of simulated mandate/spoofing attacks held, < 5 % false holds | monotone rule floors + calibrated ML (ADR-008); results in `reports/EVALUATION.md` |
| Latency | < 3 s from upload to decision | synchronous pipeline with a bounded sandbox and a native scorer (§7) |
| Confidentiality of bank data | encrypted at rest, masked by default, audited reveals | field-level AEAD (ADR-003), previews redacted in the sandbox (§6) |
| Evidence | tamper-evident history admissible in a dispute | hash-chained audit with signed checkpoints (ADR-006) |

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
| Security core | `paycheck/auth/` (`core.py:SecurityCore.build`) | passwords, TOTP, staged sessions, lockout, rate limits, RBAC, step-up, approval signing keys, user provisioning |
| Audit | `paycheck/audit/` | hash-chained append (`chain.py`), checkpoints and witness (`checkpoints.py`), verifier (`verify.py`), PII guard (`pii.py`), queries |
| Cryptography | `paycheck/crypto/`, `paycheck/canonical.py` | key ring and HKDF purposes, field AEAD, blind indexes, Ed25519 with domains, canonical JSON |
| Database access | `paycheck/db/` | connection pool bound to schema `paycheck`, migrations and reference-data sync, security-core repositories |
| Document pipeline | `paycheck/document/` (parent side: `sandbox.py`, `validate.py`, `sniff.py`; service: `service.py`; sandboxed: `worker.py`, `triage.py`, `textlayer.py`, `ocr.py`, `render.py`, `extract.py`, `visual.py`, `regions.py`, `redact.py`) | hostile-document analysis: triage, visible-text extraction, OCR, field extraction, visual cross-check, sensitive regions, PNG previews and their redacted twins; runs in the sandbox zone |
| Provenance | `paycheck/provenance/` (`analyse_message`) | boundary trust, ARC, SPF, DKIM, DMARC, header and language findings, lookalike detection, domain age, supplier match |
| Ingestion | `paycheck/ingest/` | upload validation, quarantine and page stores, the two-transaction upload, field encryption, payee resolution, assessment persistence |
| Ledger | `paycheck/ledger/` | suppliers, domains, contacts, mandates (encrypted, blind-indexed), supplier matching, leakage-free history, owner connection |
| Features and ML | `paycheck/features/`, `paycheck/ml/` | 49-feature schema `fs-2`; training and evaluation (offline); signed bundle loading (`serving.py`), Python and native scorers, explanations |
| Risk engine | `paycheck/risk/` | hard rules R1–R13 and the combination with the model (`engine.py:assess`) |
| Workflow policy | `paycheck/policy/` | state machine, call-backs, approvals, corrections, reveals, page previews, supplier onboarding and mandates, statements and their re-verification, masked views |
| Export | `paycheck/export/` | payment batches, UK bulk CSV with formula neutralisation, signed manifests, verified download |
| Retention, analytics, replay, CLI | `paycheck/retention/`, `paycheck/analytics/`, `paycheck/replay/`, `paycheck/cli.py` | retention schedule; dashboard, clusters and model card; seed and corpus replay; `paycheck` command |
| Native scorer | `native/` | header-only C++17 PCTREE/1 parser and scorer behind a C ABI (`pc_*`) |
| Web console | `frontend/` | React SPA; masked-by-default views, reveal countdown, call-back and approval dialogs, analytics |

### 4.2 Trust boundaries

| Boundary | Between | What crosses | Controls at the boundary | Assumption |
|---|---|---|---|---|
| **TB1** | Internet ↔ proxy | HTTPS requests from browsers | TLS 1.2/1.3, Host allow-list, `limit_req`, body limits, method allow-list | anything on the Internet side is hostile |
| **TB2** | proxy ↔ API | HTTP on the internal `proxy_net` | `X-Forwarded-*` trusted only from the proxy's fixed address (`FORWARDED_ALLOW_IPS` / `Settings.trusted_proxies`); CSRF, Origin, session and RBAC checks in the API | the proxy is trusted for client addresses, nothing else |
| **TB3** | API ↔ document sandbox | document bytes in; JSON and PNG previews out | process + container isolation; strict validation of everything that comes back (`validate_worker_output`, `check_png`); no secrets, no network in the sandbox | **the sandbox's output is untrusted** — it may be compromised by the document |
| **TB4** | API ↔ database | SQL as `paycheck_app` | least-privilege grants, column grants, triggers DB-1–DB-10, TLS `verify-full` + SCRAM channel binding | a DBA (ADV5) may act outside the application; terms are re-verified cryptographically at export |
| **TB5** | API ↔ key material | root key ring, model public key | `*_FILE` secrets, purpose-separated HKDF keys, no core dumps, no swap | the application process is trusted with the ring (no HSM) |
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
   `insert_email_authentication` (evidence without the sender identity), supplier match
   (`paycheck/ledger/matching.py:match_supplier`: verified address → domain → VAT → company number → conservative name;
   a lookalike never matches), `resolve_payee` (same account as the ACTIVE mandate, an existing PROPOSED one, or a new
   PROPOSED mandate from the invoice), `replace_fields` (confidential fields encrypted), `history_for`, `build_features`,
   `assess`, `apply_outcome` (HELD if the assessment holds **or** the payee is PROPOSED — policy P-1).
7. Failure — any exception after transaction 1 moves the invoice to ANALYSIS_FAILED with a `FailureReason`
   (`timeout`, `resource_limit`, `schema_violation`, `bad_preview`, `model_integrity`, `internal_error`, …); only the
   exception type and SQLSTATE are logged.

### 5.2 Held-invoice resolution

```mermaid
sequenceDiagram
    autonumber
    actor C as Clerk (maker)
    actor A as Approver (checker)
    participant API
    participant DB as PostgreSQL (DB-1 to DB-10)
    C->>API: POST /reveal purpose callback
    API->>DB: per-user advisory lock, count reveals in the window, decrypt, bank_details.revealed
    API-->>C: details and the verified numbers on file, never the invoice's numbers
    C->>C: telephone the supplier on the number on file
    C->>API: POST /callback with contact_id, outcome, six checks, spoke_to, state_version
    API->>DB: lock invoice, contact belongs to the supplier, bind payee mandate and amount, encrypt notes
    alt CONFIRMED
        API->>DB: HELD to VERIFIED (DB-3 re-checked by the trigger)
    else DENIED
        API->>DB: PROPOSED mandate REJECTED, invoice REJECTED, security.callback_denied
    else NO_ANSWER
        API->>DB: HELD to HELD (state_version bump)
    end
    C->>API: POST /approvals stage 1 with password and TOTP
    API->>API: pre-check state, version and SoD, then step-up on an idle connection
    API->>DB: lock, re-check, sign the canonical statement (Ed25519), VERIFIED to STAGE1_APPROVED
    A->>API: POST /approvals stage 2 with acknowledged_reasons, password and TOTP
    API->>API: SoD pre-check (not maker, uploader or call-back performer), else 403 and approval.denied
    API->>DB: lock invoice, supplier, mandates, acknowledgement coverage (DB-10), sign
    API->>DB: STAGE1_APPROVED to AUTHORISED (DB-2), supersede ACTIVE, activate PROPOSED (DB-8)
```

Code: `paycheck/policy/reveal.py:reveal`, `paycheck/policy/callbacks.py:record_callback`,
`paycheck/policy/approvals.py:approve` → `_sign_and_apply` → `_activate_payee_mandate`. A field correction before
AUTHORISED (`paycheck/policy/corrections.py:correct_field`) first invalidates live approvals and call-backs in the same
transaction (DB-4), then re-runs the sandbox outside the transaction and re-scores as of the submission time. Lock order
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
        API->>DB: payment_problems: both signatures, statements rebuilt and byte-compared, SoD, call-back, mandate ACTIVE
    end
    alt any problem
        API->>DB: roll back, then a separate Tx appends security.signature_invalid per invoice
        API-->>A: 500 INTEGRITY_FAILURE, the whole batch is refused
    else all valid
        API->>API: decrypt payees in memory, render UK bulk CSV (QUOTE_ALL, CRLF, formulas neutralised)
        API->>FS: write the file named by its SHA-256 (O_EXCL, 0600)
        API->>API: sign the canonical manifest (PAYCHECK-PAYMENT-BATCH-V1)
        API->>DB: payment_batch and items (DB-5), AUTHORISED to BATCHED, export.created, commit
        API-->>A: 201 ExportView
    end
    A->>API: GET /exports/id/file
    API->>FS: bounded O_NOFOLLOW read, SHA-256 equals manifest, signature verified
    API->>DB: export.downloaded (or security.signature_invalid and 500)
    API-->>A: text/csv attachment
```

Code: `paycheck/export/service.py:create_batch` → `_create`, `download`; `paycheck/export/csvfile.py:render_csv`,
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
  dec --> csv["render_csv<br/>(payment CSV, plaintext at rest, 0600)"]
  csv --> client
```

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
| Payment export | `paycheck/export/service.py:_payable` (`decrypt_mandate`) → `paycheck/export/csvfile.py:render_csv` | the file the bank needs |
| Development seed | `paycheck/replay/seed.py:seed_ledger` | synthetic fixtures only |

`BankDetails.__repr__` is redacted (`paycheck/banking.py`), the audit PII guard refuses bank details, evidence JSON is
stripped of field values (`paycheck/ingest/analysis.py:document_evidence`), and logs carry ids, exception types and
SQLSTATEs only. Python cannot reliably zero these values after use (ASVS 8.3.6, [`SECURITY.md`](SECURITY.md) §13).

**Plaintext at rest — the exceptions.** Three file stores hold bank details in clear, protected by file-system
permissions (0600 files, 0700 directories owned by the service uid) and container isolation, not by encryption:
(1) the quarantined original documents and `.eml` files (`<data_dir>/quarantine`, kept six years and 90 days
respectively); (2) the unredacted PNG previews (`<data_dir>/pages/<sha256>/<n>.png`, stored beside the sandbox-painted
`<n>.redacted.png`);
(3) the payment CSVs (`<data_dir>/exports`), which must contain sort codes and account numbers for the bank. The
retention job deletes `.eml` files and payment CSVs after 90 days (`payment_batch.file_purged_at`, migration `0005`;
a later download is refused with `404` and audited) and originals and previews after six years
([`OPERATIONS.md`](OPERATIONS.md) §7). Encrypted volumes or per-file AEAD are the recommended mitigation
([`SECURITY.md`](SECURITY.md) §14, R5).

## 7. Performance design

**Budget.** The proposal's goal is a decision in under 3 s per invoice, computed synchronously in the upload request so
that the clerk sees the outcome at once and no queue or worker fleet has to be secured.

| Stage | Bound / measurement | Source |
|---|---|---|
| Validation, sniffing, SHA-256, transaction 1 | milliseconds | — |
| Document sandbox, text-layer PDF (spawn, triage, visibility model, visual check, preview, validation) | 0.55–0.65 s worker CPU (median); 0.57–1.1 s wall on the shared host | [`handoff/document.md`](handoff/document.md) §8.3 |
| Document sandbox, scanned page (render, deskew, OCR) | 1.62 s CPU (1-page PDF), 1.37 s (PNG); about 1.4 s per extra page | same |
| Provenance (fixture DNS) | 2.5–6.6 ms median per message; ARC validation adds about 4.5 ms | [`handoff/provenance.md`](handoff/provenance.md) §5 |
| Feature vector + model (GB 300 trees + Isolation Forest) | 79 µs native vs 937 µs Python per invoice | [`handoff/serving.md`](handoff/serving.md) §6 |
| Upload to decision through the real sandbox | 1.34–1.46 s (3 uploads) | [`handoff/workflow.md`](handoff/workflow.md) §6 |
| Corpus replay, 40 invoices with e-mail | median 637 ms, p95 1,319 ms, max 1,495 ms; under parallel load max 3,359 ms | same |
| Redacted previews | painted by the worker during the analysis, inside the sandbox time above (not measured separately since redaction moved into the sandbox) | `paycheck/document/redact.py` |

**Design decisions behind the budget.**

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
  after a parity check on adversarial probes (CITY2160 hot path; [`adr/ADR-007-signed-pctree-native-scorer.md`](adr/ADR-007-signed-pctree-native-scorer.md)).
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

## References

* Brown, S. (2018) *The C4 model for visualising software architecture*. Available at: https://c4model.com.
* IETF RFC 7208 (SPF), RFC 8617 (ARC), RFC 5322 (Internet Message Format).
* NIST SP 800-190 (2017) *Application Container Security Guide*.
