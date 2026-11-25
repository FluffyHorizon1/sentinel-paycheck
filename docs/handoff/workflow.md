# Handoff: workflow back end (ledger, ingestion, approval policy, export, retention, analytics, replay, routes)

Owner scope: `paycheck/{ledger,ingest,policy,export,retention,analytics,replay}/**`,
`paycheck/api/routes/{invoices,suppliers,exports,analytics}.py`, router registration in `paycheck/api/routes/__init__.py`,
`EXTENSION_MODULES` in `paycheck/cli.py`, migration `db/migrations/0003_workflow.sql`, additive models in
`paycheck/api/schemas.py`, and the tests in `tests/workflow/**`, `tests/api/test_{invoices,suppliers,exports,analytics}*.py`,
`tests/e2e/**` and `tests/replay/**`. Shared contracts (`paycheck/contracts.py`, `interfaces.py`, `config.py`) are used
unmodified; migrations `db/migrations/0004_encrypted_free_text.sql`, `0005_payment_export_retention.sql`,
`0006_mandate_activation.sql` and `0007_callback_separation_of_duties.sql` and my rows of `docs/specs/API.md` are also
mine (0008/0009 were reserved for this round and are unused). Threat and control ids (`T..`, `C..`) refer to `docs/THREAT_MODEL.md`; invariants `DB-1`..`DB-9` to the header of
`0001_core.sql`, `DB-10` to `0003_workflow.sql`.

Ground rules applied everywhere: parameterised SQL only (`psycopg.sql` composition where identifiers vary, never string
building); one business operation per transaction with its audit events appended last *in* that transaction
(`policy/audit_events.py`); nothing slow (sandbox, step-up Argon2, DNS) inside a transaction; fail closed; no personal
data in logs, audit details or exception messages (bank and personal fields AES-256-GCM encrypted with row-bound AAD);
constant-time comparison of every digest and statement (`hmac.compare_digest`).

## 1. Module map and public API

| Module | Public API | Notes |
|---|---|---|
| `ledger/repository.py` | `insert_supplier`, `get_supplier(for_update=)`, `add_domain`, `add_sender_address`, `add_contact`, `contacts_for(callback_only=, as_of=)`, `decrypt_phone`, `insert_mandate`, `active_mandate`, `mandate_active_at`, `mandates_for`, `proposed_mandate_with_account`, `account_used_by_other_supplier`, `mandate_paid_before` (P-2), `decrypt_mandate`, `supersede/activate/reject_mandate` | encrypted columns with AAD `FieldContext(table, column, <row public_id>)` (T11/C21); HMAC blind indexes for phone and account (C31) |
| `ledger/matching.py` | `match_supplier(conn, *, provenance, extraction, as_of) -> SupplierMatch` | provenance (verified sender address/domain) -> VAT -> company number -> conservative name (exact or ratio >= 0.92 with a 0.06 margin) -> none; a lookalike domain never matches |
| `ledger/history.py` | `supplier_directory(conn, *, as_of)`, `history_for(conn, keyring, supplier_id, *, as_of, incoming_payee, exclude_invoice_id, mandate_verified=)` | history strictly *before* the submission time: last 100 non-rejected invoices, mandate changes in 180 days, producers, callback numbers decrypted in memory, `payee_seen_with_other_supplier` over every other supplier's mandates of any status (mule detection, R7); a mandate whose signed activation does not verify counts as no mandate (F1) |
| `ledger/owner.py` | `owner_connection()` | `PAYCHECK_ADMIN_DSN[_FILE]` + `SET ROLE paycheck_owner` - seed and the rejected-mandate purge only (DB-9) |
| `ingest/service.py` | `ingest_invoice(context, principal, *, document, email=None)`, `reanalyse(...)`, `quarantine_store`, `page_store` | two transactions with the sandbox outside (section 3.1); `replay_submitted_at` is reachable from the replay tool only |
| `ingest/analysis.py` | `resolve_payee`, `assess_invoice`, `apply_outcome`, `terms_from_extraction`, `operator_field` | shared by upload, re-analysis and field corrections; policy floors P-1 and P-2; an ACTIVE mandate whose activation does not verify is no mandate (+ `security.signature_invalid`, F1); e-mail ignored for a document it did not carry (F9) |
| `ingest/fields.py` | `write_field`, `replace_fields`, `load_fields`, `normalise_correction` | `ENCRYPTED_FIELDS` stored only as ciphertext, AAD `extracted_field/value_ct/<invoice>.<field>` |
| `ingest/storage.py` | `ContentStore`, `PageStore` (`save(..., redacted=)`, `load`, `load_redacted`, `delete`) | SHA-256 names, `O_CREAT\|O_EXCL\|O_NOFOLLOW`, 0600 files, 0700 dirs, bounded verified reads (T39/C52); stores the sandbox's redacted previews, never decodes an image (C44) |
| `policy/context.py` | `WorkflowContext.from_core(core, **overrides)`, `workflow_for_app(app)`, `workflow_lifespan` | signed model loaded and verified once at start-up (`load_current_model`); on `IntegrityFailure` explicit rules-only mode + `security.model_rejected`; reveal policy from `Settings.reveal_limit`, `reveal_window_minutes`, `reveal_ttl_seconds` |
| `policy/callbacks.py` | `record_callback(...)` | DB-3; independent confirmers (F4), refusals audited `callback.denied`; section 3.2 |
| `policy/records.py` | `approvals_for`, `callbacks_for`, `confirming_users(..., as_made=)`, `payee_changing`, `callbacks_required`, `term_correctors` | the call-back requirement (2 / 1 / 0) and its Python mirror of the 0007 SQL |
| `policy/approvals.py` | `approve(...)`, `reject(...)`, `comment_context` | DB-1/2/8/10; pre-check before step-up; stage-2 mandate activation signed by the checker (F1); comment stored only encrypted (0004) |
| `policy/activation.py`, `policy/signatures.py` | `build_statement`, `sign_user_activation`, `sign_import_activation`, `activation_problems`, `activation_verified`; `sign_as_user`, `user_signature_valid` | signed mandate activations (0006, F1); every user signature verified by the security core's `verify_user_signature` (certified key of that user, valid when signed - F2) |
| `policy/corrections.py` | `correct_field(...)`, `reason_context` | invalidates approvals and call-backs first (DB-4), re-runs the sandbox outside the transaction, re-scores as of submission; reason stored only encrypted (0004) |
| `policy/reveal.py` | `reveal(context, principal, invoice_id, *, purpose)` | purpose-bound, audited, `reveal_limit` per user per `reveal_window_minutes` (counted from the audit chain under an advisory lock) |
| `policy/pages.py` | `page_preview(context, principal, invoice_id, page, *, view)` | the stored sandbox-rendered redacted preview by default (`404` if none); unredacted only inside the user's audited reveal window |
| `policy/suppliers.py` | `create_supplier`, `propose_mandate`, `activate_mandate` | dual control (DB-8), step-up, signed activation (F1), mule and lookalike refusals |
| `policy/statement.py`, `policy/verification.py` | `build_statement`, `payment_problems`, `approval_valid` | canonical statement `PAYCHECK-APPROVAL-V1`; signatures re-verified (certified keys) and statements rebuilt from current rows and byte-compared; call-back, SoD and activation conditions re-checked |
| `policy/views.py`, `policy/masking.py`, `policy/actions.py` | `invoice_detail`, `list_invoices`, `supplier_detail`, `allowed_actions`, `required_acknowledgements` | masked by default, account name included (F8); character-level mandate diff; `callbacks_required` / `callbacks_confirmed` |
| `export/service.py`, `export/csvfile.py`, `export/manifest.py` | `create_batch`, `download`, `signature_document`, `render_csv`, `neutralise` | section 3.3 |
| `retention/service.py` | `run_retention(...)`, `purge_rejected_mandates(owner_conn, ...)` | CLI `paycheck retention run [--dry-run]` (incl. payment files after 90 days), `paycheck retention purge-rejected-mandates [--dry-run]` |
| `analytics/__init__.py` | `analytics_summary`, `cluster_explorer`, `model_card` | PCA(2) + k-means + isolation forest on at most 2 000 assessments, fixed seed, 60 s cache keyed by the newest assessment |
| `replay/seed.py`, `replay/simulate.py` | `seed_ledger`, `run_replay`, `Simulator` | `paycheck seed`, `paycheck replay` (section 9) |

## 2. HTTP API (23 routes, exactly the permissions of `ROUTE_PERMISSIONS`)

The start-up route audit of the security core passes with all 23 routes; `tests/api/test_invoices_rbac.py` proves the
role matrix for every route and role. Malformed and unknown ids are both `404` (no existence oracle, T23/C34);
historical imports are never exposed. Handlers are thin; the rules live in `ingest`/`policy`/`export`.

| Route | Permission | Behaviour beyond API.md |
|---|---|---|
| `GET /invoices`, `GET /invoices/{id}` | `invoice.read` | search uses escaped `LIKE` (`_`/`%` literal); risk sort puts unscored invoices first |
| `POST /invoices` | `invoice.upload` | `201 UploadResponse`; `duplicate_of` lists same-file and same-supplier+number invoices |
| `GET /invoices/{id}/pages/{n}` | `invoice.read` (+ `invoice.reveal` for `view=revealed`) | **new query parameter `view=redacted\|revealed`** (default `redacted`: the stored sandbox-rendered redacted preview, `404` if the document has none); response header `X-PayCheck-View: redacted\|revealed`; section 3.4 |
| `POST /invoices/{id}/reveal` | `invoice.reveal` | `RevealResponse.callback_contacts` (numbers on file) only for purpose `callback`; `expires_in_seconds` = `reveal_ttl_seconds`; `429` + `Retry-After` beyond the limit |
| `POST /invoices/{id}/fields/{field}` | `invoice.correct` | unknown field names are `404` |
| `POST /invoices/{id}/callback` | `callback.record` | uploader or repeat confirmer `403 SEPARATION_OF_DUTIES` (audited `callback.denied`) |
| `POST /invoices/{id}/approvals` | `approval.stage1` or `approval.stage2`, re-checked per stage in the handler | SoD refusals `403 SEPARATION_OF_DUTIES` with a precise message, audited |
| `POST /invoices/{id}/reject`, `POST /invoices/{id}/reanalyse` | `invoice.reject`, `invoice.reanalyse` | reanalyse body is the route-local `ReanalyseRequest {state_version}` (as API.md) |
| `GET /invoices/{id}/audit` | `invoice.audit.read` | |
| `GET/POST /suppliers`, `GET /suppliers/{id}`, `POST .../mandates`, `POST .../mandates/{mandate_id}/activate` | `supplier.read/write`, `mandate.propose/activate` | duplicate VAT/company number `409`; webmail, already-registered or lookalike domains refused |
| `GET/POST /exports`, `GET /exports/{id}/file`, `GET /exports/{id}/signature` | `export.read/create/download` | file `404` (audited `export.download_refused`) once retention deleted it; signature document `{manifest, signature_b64, public_key_b64}`; verify with `Ed25519.verify(sig, b"PAYCHECK-PAYMENT-BATCH-V1" + b"\x00" + canonical(manifest))` |
| `GET /analytics/{summary,clusters,model}` | `analytics.read`, `analytics.clusters`, `model.read` | |

## 3. Flows

### 3.1 Upload (`ingest_invoice`)

```mermaid
sequenceDiagram
    autonumber
    actor Clerk
    participant API as API (POST /api/invoices)
    participant Q as Quarantine store (0700 dir, 0600 files)
    participant DB as PostgreSQL
    participant SB as Document sandbox (TB3)
    participant PV as Provenance analyser
    Clerk->>API: multipart document, optional .eml
    API->>API: size bounds, magic-byte sniff, RFC 5322 shape check (client MIME and file name ignored)
    API->>Q: put by SHA-256 (O_EXCL, dedupe, verify on reuse)
    API->>DB: Tx 1 - stored_file (ON CONFLICT dedupe), email_message, invoice RECEIVED, audit invoice.uploaded
    Note over API,DB: the upload is durable before any analysis
    API->>SB: analyse_document (no transaction open)
    SB-->>API: ExtractionResult + PNG previews (schema and PNG-structure checked)
    API->>Q: pages/<sha256>/<n>.png (0600)
    API->>PV: analyse_message with the supplier directory as of submission
    API->>DB: Tx 2 - lock invoice, document_analysis, email_authentication, supplier match, payee resolution (lock supplier), encrypted fields, history as of submission, features, assess, risk_assessment + reasons + acknowledgements, RECEIVED to READY or HELD, audit invoice.analysed (latency_ms)
    API-->>Clerk: 201 UploadResponse
    Note over API,DB: any failure after Tx 1 - RECEIVED to ANALYSIS_FAILED + invoice.analysis_failed (reason), re-analysable
```

Byte-identical documents (corpus class F5) dedupe onto one `stored_file` and one `document_analysis`; each upload is
still its own invoice with its own fields and assessment. Failure reasons recorded: the sandbox's `FailureReason`
values, `bad_preview`, `model_integrity`, `internal_error` (only the exception type and SQLSTATE are logged).

### 3.2 Held-invoice resolution (call-back, maker, checker, mandate activation)

```mermaid
sequenceDiagram
    autonumber
    actor C as Clerk (maker)
    actor A as Approver (checker)
    participant API
    participant DB as PostgreSQL (DB-1..DB-10)
    C->>API: POST /reveal (purpose callback)
    API->>DB: advisory lock per user, count reveals in window, decrypt, audit bank_details.revealed
    API-->>C: details + verified numbers ON FILE (never the invoice's), re-mask after reveal_ttl_seconds
    C->>API: GET /pages/0?view=revealed (inside the window, audited bank_details.page_revealed)
    C->>C: phone the supplier on the number on file
    C->>API: POST /callback (contact_id, outcome, six checks, spoke_to, state_version) - caller is not the uploader
    API->>DB: lock invoice, contact belongs to supplier, bind payee mandate + amount, encrypt spoke_to and notes
    Note over API,DB: payee change (PROPOSED or never-paid mandate) - HELD to HELD after the first confirmation, HELD to VERIFIED after a second one by another user (F4); any other hold - HELD to VERIFIED (DB-3)
    Note over API,DB: DENIED - PROPOSED payee mandate REJECTED, invoice REJECTED, security.callback_denied
    C->>API: POST /approvals (stage 1, password, TOTP, state_version)
    API->>API: pre-check state, version, SoD (no TOTP step consumed if it cannot succeed), then step-up
    API->>DB: lock, re-check, sign canonical statement (Ed25519), approval row, VERIFIED to STAGE1_APPROVED
    A->>API: POST /approvals (stage 2, acknowledged_reasons, password, TOTP)
    API->>API: SoD pre-check (not the stage-1 approver, uploader, a call-back confirmer or a corrector of payee/amount fields), else 403 + approval.denied
    API->>DB: lock invoice, supplier, mandates - acknowledgements cover required (DB-10), sign, STAGE1_APPROVED to AUTHORISED (DB-2), sign the PROPOSED payee's activation statement (F1), supersede ACTIVE and activate it with activated_by = checker (DB-8), audit
```

A field correction at any point before AUTHORISED invalidates live approvals and call-backs in the same transaction
(`approval.invalidated`), then re-resolves the payee and re-scores as of submission (DB-4); a mandate it proposes is the
corrector's, and the corrector of a payee, amount or supplier field cannot be the checker (F5). Two checkers racing
are serialised by the row lock; the loser gets `409` (T16). A payee change therefore involves at least four people:
uploader, two independent call-back confirmers, and a checker who is none of them.

### 3.3 Export (`create_batch`) and download

```mermaid
sequenceDiagram
    autonumber
    actor A as Approver
    participant API as API (POST /api/exports)
    participant DB as PostgreSQL
    participant FS as exports dir (0600)
    A->>API: ExportCreateRequest (invoice_ids or all, payment_date, password, TOTP)
    API->>API: step-up on an idle connection
    API->>DB: Tx - lock AUTHORISED invoices FOR UPDATE in id order
    loop every invoice
        API->>DB: payment_problems - both signatures (certified keys), statements rebuilt and byte-compared, SoD, acknowledgements, call-backs, payee mandate's signed activation
    end
    alt any problem
        API->>DB: roll back, then a separate Tx appends security.signature_invalid per invoice
        API-->>A: 500 INTEGRITY_FAILURE (the whole batch is refused)
    else all valid
        API->>API: decrypt payees in memory, render UK bulk CSV (formula-neutralised, QUOTE_ALL, CRLF)
        API->>FS: AES-256-GCM encrypt (AAD payment_batch/file/batch id), write named by the ciphertext's SHA-256 (O_EXCL, 0600)
        API->>API: canonical manifest signed with the export-signing key (PAYCHECK-PAYMENT-BATCH-V1)
        API->>DB: payment_batch + payment_batch_item (DB-5), AUTHORISED to BATCHED, export.created, commit
        API-->>A: 201 ExportView
    end
    A->>API: GET /exports/{id}/file
    API->>FS: read O_NOFOLLOW + bounded, ciphertext digest = name, decrypt (GCM tag), plaintext SHA-256 = manifest, signature verified, audit export.downloaded
```

A concurrent second export waits on the row locks and then finds nothing payable (`409`); `UNIQUE (invoice_id)` on
batch items is the database backstop against paying twice.

Retention (`payment_export`, 90 days from creation, migration 0005): the CSV is the only artefact with plaintext payee
bank details, needed only until the bank upload is reconciled. `paycheck retention run` sets
`payment_batch.file_purged_at` (the application's only UPDATE grant on the table; `payment_batch_guard` keeps every
other column immutable and a purge irreversible, even for the owner) together with `retention.purged`
(`payment_files`), then deletes the file (re-swept if a deletion fails). The batch, its items, the signed manifest and
signature remain, so the payment stays provable (`GET /exports/{id}/signature` still verifies); `GET .../file` is then
`404` and audited as `export.download_refused`.

### 3.4 Page previews: redacted by default, rendered in the sandbox (C32/T21, C44)

```mermaid
sequenceDiagram
    autonumber
    participant SB as Document sandbox
    participant ING as Ingestion (API process)
    participant PS as Page store (0700 dir, 0600 files)
    actor U as User (invoice.read)
    participant API as API (GET /pages/n)
    participant DB as PostgreSQL
    SB-->>ING: page_images + redacted_page_images (painted in the sandbox, PNG structure walked, never decoded)
    ING->>PS: n.png and n.redacted.png (exclusive create, one redacted preview per page or bad_preview)
    U->>API: GET /api/invoices/id/pages/n
    API->>DB: invoice, file, page in range
    API->>PS: n.redacted.png (missing - 404 preview unavailable, never n.png)
    API-->>U: stored redacted bytes, X-PayCheck-View redacted
    U->>API: GET ...?view=revealed
    API->>API: invoice.reveal checked first (audited 403 if missing)
    API->>DB: same user's bank_details.revealed for this invoice within reveal_ttl_seconds
    alt found
        API->>DB: audit bank_details.page_revealed (page, reveal_seq), commit
        API-->>U: n.png, X-PayCheck-View revealed
    else none
        API->>DB: audit bank_details.page_reveal_refused (page)
        API-->>U: 403 FORBIDDEN
    end
```

* **No image decoding in the API process (C44).** The redacted previews are painted inside the sandbox
  (`paycheck/document/redact.py`, document engineer: the union of every recorded `sensitive_region` - all candidates,
  phone numbers, e-mail addresses, the bank block - and the boxes of the confidential fields, padded
  `max(4 px, 0.35 x box height)`, fail closed to the whole page) and arrive as `DocumentAnalysis.redacted_page_images`.
  Ingestion stores them as `<n>.redacted.png` next to `<n>.png`; the API serves the stored bytes. The earlier
  server-side Pillow renderer and its cache are removed; a fresh interpreter that imports `paycheck.api.app`, signs in
  and fetches a page loads none of Pillow, pypdfium2, pdfminer, pdfplumber, pypdf or pytesseract (test).
* **Fail closed.** A redacted set that is not exactly one bounded PNG per page fails the analysis (`bad_preview`) before
  anything is written; a document without a stored redacted preview (analysed before the sandbox produced them) is
  `404` "preview unavailable" - never the original - until it is analysed again (re-upload or re-analysis then adds
  the missing files; existing files are never overwritten). A symlink planted as `<n>.redacted.png` is refused
  (`O_NOFOLLOW`). Retention deletes both files with the document.
* The sensitive regions are also persisted with the analysis (`document_analysis.evidence -> 'sensitive_regions'`:
  page, box and kind only, no values).
* The window is `Settings.reveal_ttl_seconds` (default 120 s; the reveal's `expires_in_seconds`, the console's re-mask
  countdown) measured from the reveal's audit event; it is per user, read from the audit chain (index
  `audit_event_action_time`). The console requests `?view=revealed` only during its countdown and falls back to the
  redacted image on `403`. The route's own CSP (`default-src 'none'`) is kept; the middleware adds the global policy
  as a second header.

## 4. Invariants: where each is enforced

| Invariant | Python (first, precise error) | SQL (independent backstop) | Tests |
|---|---|---|---|
| DB-1 state machine, `state_version` + 1 | `policy/invoice_state.transition` (guarded `UPDATE ... WHERE state_version = expected`, `check_transition` against `INVOICE_TRANSITIONS`), `expect_version` -> `409` | `invoice_guard` (transition table, exact increment) | flows, security (stage-2 race) |
| DB-2 dual control, checker not uploader / stage-1 approver / call-back confirmer / corrector of payee, amount or supplier fields (F4, F5), holds FINANCE_APPROVER | `actions.stage2_blocker`, `approvals.approve` pre-check and re-check under lock, `verification.payment_problems` at export | `invoice_guard` (AUTHORISED), `approval_guard`, `approval_sod_guard` (0007), `invoice_callback_guard` (checker not a confirmer), `approval_one_live_per_stage` | flows, RBAC, e2e, review regressions |
| DB-3 call-back before VERIFIED / maker sign-off on held invoices, number on file, exact mandate and amount; **two** independent confirmers (neither the uploader) for a payee change, one (not the uploader) for any other hold (F4) | `callbacks.record_callback` (uploader / repeat confirmer refused, `callback.denied`), `records.callbacks_required` + `confirming_users` | `callback_guard`, `confirmed_callback_by` in `invoice_guard`; 0007: `callback_sod_guard`, `invoice_callback_guard` with `confirmed_callback_users` / `payee_changing` (re-derived from mandate status, paid history and the assessment's reasons, not from a flag) | flows (number on file, DENIED, two call-backs), e2e held path, review regressions |
| DB-4 terms frozen with live approvals / after AUTHORISED | `corrections.correct_field` invalidates approvals and call-backs before rewriting terms; `CORRECTABLE_STATES` excludes AUTHORISED | `invoice_guard` (terms) | security (amount tampering, payee swap) |
| DB-5 one batch per invoice, items equal authorised terms, payee ACTIVE | `export.create_batch` (row locks, re-verification) | `UNIQUE (invoice_id)`, `batch_item_guard` | security (double export) |
| DB-6 audit append-only, hash-linked | `AuditEvents.flush` appends last inside the business transaction (security core's `ChainedAuditLog`) | `audit_append_guard`, `forbid_mutation` triggers | every flow checks its events |
| DB-7 toxic role pairs | security core (not touched here) | `user_role_guard` | - |
| DB-8 mandate ACTIVE only by dual control **and a signed activation** (F1) | `suppliers.activate_mandate` (activator != proposer, step-up, approver role, audited refusal) and stage-2 activation with `activated_by` = checker both sign the activation statement (`policy/activation.py`); `activation_problems` re-verifies at ingestion (unverified = no mandate + `security.signature_invalid`), in views (never the trusted side of the diff) and at export (batch refused) | `mandate_guard`, `bank_mandate_one_active`; 0006: `mandate_activation` (append-only for the app role, `mandate_activation_guard`: hash, key of the activator, roles, proposer != activator, imports owner-only) and the deferred `mandate_activation_required` (becoming ACTIVE needs the matching record at commit) | suppliers API, flows, review regressions |
| DB-9 historical imports by owner only | `replay/seed.py` writes them only through `ledger/owner.owner_connection()`; the web app has no path | `historical_import_guard` | ledger |
| DB-10 (new) stage-2 APPROVE acknowledges every required reason | `approve` (`400` listing what is missing); export re-checks via the signed statement's `acknowledged` list | deferred constraint trigger `approval_acknowledgement_guard` (0003) | flows, units |
| P-1 a PROPOSED payee is always held for two independent call-backs | `analysis.AssessmentOutcome.hold_required` (whatever the score) | `invoice_callback_guard`; DB-8 (activation needs the call-back-verified authorised invoice) + DB-5 (payee must be ACTIVE) | flows, replay |
| P-2 (new) the first payment to an ACTIVE mandate never paid before (no other BATCHED invoice or batch item; historical imports count as paid) is held as `UNPROVEN_MANDATE` (acknowledgement required) for two independent call-backs, however the mandate was activated (F3) | `analysis.resolve_payee` (`repository.mandate_paid_before`) + `assess_invoice` (reason first, contribution 1.0) | `payee_changing` in `invoice_callback_guard` (also true while the assessment records `UNPROVEN_MANDATE`) | flows (follow-up of a bank change), review regressions |
| F9 an e-mail vouches only for a document it carried | `assess_invoice`: a non-empty `ProvenanceReport.attachment_sha256` without the document's SHA-256 adds `DOCUMENT_NOT_IN_EMAIL` and builds the features with no e-mail (empty list = unknown, unchanged) | - | review regressions |
| C32 bank details masked unless revealed (incl. page pixels; the account name shows only each word's first letter, F8) | `views` masking, `reveal` (audited, rate-limited), `pages` (stored sandbox-rendered redacted bytes, `404` if absent, reveal window) | column grants; ciphertext only at rest | API reveal and pages tests, page-store units |
| C44 no hostile-content decoder in the key-holding process | the API stores and serves preview bytes only; no Pillow/PDF import (fresh-interpreter test) | - (process boundary; Pillow absent from the API image) | `test_the_api_process_never_imports_an_image_decoder` |
| Storage limitation of payment files (0005) | `run_retention` purges CSVs after `payment_export` days; `download` refuses purged batches | `file_purged_at` column grant only; `payment_batch_guard` (immutable batch, irreversible purge) | `test_retention.py` |
| Payment files encrypted at rest | `create_batch` writes AES-256-GCM ciphertext (`FieldContext("payment_batch", "file", <batch public id>)`) named by its SHA-256; the manifest's `file_sha256` stays the plaintext digest; `download` checks name, tag and plaintext digest | - (keys never reach the database) | exports API (no plaintext at rest, tampered ciphertext refused and audited) |
| C21 free text encrypted at rest (0004) | `corrections` / `approvals` write only `reason_ct` / `comment_ct` (AAD = row public id) | plaintext columns dropped; `field_correction_reason_encrypted` CHECK on every new row; migration refuses to drop legacy plaintext without an explicit opt-in | `test_free_text_encryption.py` |

## 5. Security controls in this scope (by threat)

| Threat | Control here |
|---|---|
| T03/T07 call-back to an attacker's number | only verified numbers on file are dialled or revealed; numbers printed on the invoice are never offered (`PHONE_MISMATCH` warns) |
| T03/T09/T35 mandate redirected with the application's database credentials (F1) | activation is a signed act (0006): the app role can neither activate without a record nor forge one that verifies; verified at ingestion, in views and at export |
| T09/T10 changed bank details or terms after sign-off | statements bind supplier, amount, payee mandate, payee MAC, assessment, acknowledgements; DB-4; rebuild + byte-compare at export |
| T11 ciphertext swapped | AAD binds table, column and row public id (fields additionally bind the field name) |
| T14 export file altered | encrypted, ciphertext-digest-named file bound to its batch by the GCM AAD, plaintext digest in the signed canonical manifest, all re-verified on download |
| T16 races | `FOR UPDATE` + `state_version`; lock order invoice -> supplier -> mandates everywhere (analysis, stage 2, activation) |
| T18/T21 viewing bank details | masked views, purpose-bound audited reveals, per-user rate limit, server-side redaction of page previews, audited unredacted views |
| T20 database dump / file theft | encrypted fields, keyed blind indexes; rejection reasons, correction reasons, approval comments, mandate evidence, call-back names and notes encrypted; payment files encrypted at rest and deleted after 90 days |
| T22 leaks in errors and logs | public messages only; logs carry ids, exception types and SQLSTATEs |
| T26/T28/T33 hostile documents | raw PDF never served; previews and redacted previews are rendered in the sandbox and only stored/served as bytes by the API (C44) |
| T34 SQL injection | parameterised queries only; identifiers through `psycopg.sql` |
| T39 path traversal | content-addressed names re-validated on every access, `O_NOFOLLOW` |
| T41/T42 collusion, rubber-stamping | a payee change needs the uploader, two independent call-back confirmers and a checker who is none of them (F4); the corrector of payee/amount fields is not the checker (F5); planted signing keys do not verify (F2); mandatory acknowledgements (DB-10); step-up (password + fresh TOTP) for every signature |
| CSV injection (CWE-1236) | `neutralise` (leading `= + - @`, tab, CR, full-width `=`, bidi controls), references restricted to the bank's character set |

## 6. Measured performance

| Measurement | Result |
|---|---|
| Upload to decision through the real sandbox (`tests/workflow/test_ingest.py`, 3 uploads) | 1 462 / 1 344 / 1 337 ms (target < 3 s) |
| Replay of 40 corpus invoices with e-mail provenance (`tests/replay`, 25 Nov, lightly loaded host; redacted previews now rendered in the sandbox) | median 651 ms, p95 1 355 ms, max 1 455 ms (earlier runs the same day: 637 / 1 319 / 1 495 and 701 / 1 449 / 1 552 ms) |
| Same replay on the shared host under parallel load (earlier run) | median 1 130 ms, p95 2 591 ms, max 3 359 ms (above the 3 s target) |

`invoice.analysed` records `latency_ms` and `parser_ms` per invoice, so production latency is measurable from the audit
trail.

## 7. Tests

98 workflow-owned tests (66 marked `security`), real PostgreSQL (`@pytest.mark.db`) and the real sandbox:

| File | Tests | Covers |
|---|---|---|
| `tests/workflow/test_workflow_flows.py` | 8 | benign and held paths (two independent call-backs, signed activation, the follow-up held as `UNPROVEN_MANDATE` until the first payment), DENIED call-back, number on file, SoD errors, ML acknowledgement, corrections, F5 dedupe |
| `tests/workflow/test_review_regressions.py` | 11 | the security review's PoCs ported, each now failing to exploit: F1 bare activation UPDATE refused at commit, activation records append-only and imports owner-only, forged activation = no mandate at ingestion (+ event), tampered activation refuses the export; F2 planted (fake-certified) key - approval invalid, shown `uncertified`, export refused; F3 supplier-page mandate held as unproven; F4 uploader refused (Python + SQL), one confirmation leaves it HELD, direct HELD to VERIFIED refused; F5 corrector is the proposer and cannot be the checker (Python + SQL); F8 masked account name; F9 document not in the e-mail (3 cases) |
| `tests/workflow/test_workflow_security.py` | 5 | stage-2 race, double export, amount tampering, payee swap, forged signature |
| `tests/workflow/test_ledger.py` | 6 | row-bound encryption, matching order, lookalikes, history window, mule detection, directory |
| `tests/workflow/test_ingest.py` | 4 | latency through the real sandbox, sender-free e-mail evidence, failure + re-analysis, upload validation |
| `tests/workflow/test_retention.py` | 3 | files, previews (incl. redacted), call-back PII and sessions purged; payment files after 90 days with the signed batch kept, refused download audited, purge irreversible; owner-only rejected-mandate purge |
| `tests/workflow/test_workflow_units.py` | 15 | CSV neutralisation, statements, storage, masking, correction validation |
| `tests/workflow/test_redaction.py` | 8 | stored-bytes model: redacted previews 0600 next to originals, first analysis wins, one bounded PNG per page or nothing written, no fallback to the original (incl. planted symlink), deleted together |
| `tests/workflow/test_free_text_encryption.py` | 2 | reason/comment ciphertext bound to their rows, no plaintext columns or audit text; 0004 refuses to discard legacy plaintext without opt-in |
| `tests/api/test_invoices_api.py`, `_rbac.py`, `_pages.py`, `_model_startup.py` | 7 + 5 + 6 + 2 | upload validation, IDOR/404, reveal audit and limit, role matrix, exactly the stored sandbox bytes served (pixels black over fields and regions, nothing else changed, route CSP kept), `404` without a redacted preview, mismatched previews fail the analysis, reveal-window enforcement, settings-driven limits, no parser-stack import in a fresh API interpreter, model start-up modes |
| `tests/api/test_suppliers_api.py`, `test_exports_api.py`, `test_analytics_api.py` | 7 + 3 + 2 | onboarding refusals, dual control, export/download/signature (no plaintext file at rest, tampered ciphertext refused and audited, a hostile payee's two-call-back path), analytics |
| `tests/e2e/` | 3 | end-to-end HTTP journeys: benign payment, held change confirmed by two independent call-backs (the uploader's refused with `403 SEPARATION_OF_DUTIES`) and activated, fraud denied |
| `tests/replay/test_replay_subset.py` (`slow`) | 1 | seed + 40-invoice replay, outputs; no simulated step refused, every ACTIVE mandate's activation verifies, every paid payee change had two independent confirmers and an independent checker |

Results (25 Nov 2026, after the security-review round): `pytest tests/api tests/security tests/workflow tests/e2e
tests/db -m "not slow"` - **347 passed** (includes the other owners' suites in those directories); `pytest
tests/replay` - 1 passed (confusion at analysis TP 2, FN 0, FP 1, TN 37 - unchanged; final 38 BATCHED, 2 REJECTED;
5 batches; no simulated step refused). A one-off 130-row replay (not committed) exercised six genuine bank changes:
each paid only after two independent confirmations with an independent checker, all six INVOICE-sourced
activations verify, eleven fraudulent proposals rejected, no step refused. The five original PoCs in `/tmp/review`
(`test_unsigned_mandate_activation`, `test_single_clerk_callback`, `test_corrector_is_checker`,
`test_manual_mandate_single_clerk`, `test_planted_signing_key`) now all fail to exploit. `ruff check` and
`bandit -q -r` clean on every path above; `mypy` clean on them (the remaining mypy findings are in
`paycheck/provenance`).

## 8. Schema and API additions

Migration `0003_workflow.sql` (additive; 0001/0002 untouched; the security core owns 0010):

1. `risk_assessment.ml_score`, `hold_threshold_applied` (smallint 0..100) - the exact integers the engine used.
2. `assessment_acknowledgement (assessment_id, reason_code)` - required acknowledgements per assessment.
3. DB-10 deferred constraint trigger `approval_acknowledgement_guard`.
4. `invoice_rejection` - encrypted free-text reason + salted SHA-256 commitment (the audit event carries only ids).
5. `bank_mandate.evidence_ct` - encrypted verification evidence of a proposal.
6. `email_message.from_display_name` (purgeable with the address) so the immutable authentication evidence can omit the sender.
7. `callback_verification.pii_purged_at`; `spoke_to_ct` nullable only once purged (CHECK).
8. `extracted_field.visual_check` (contract `ExtractedField.visual_check`).
9. `supplier_sender_address` - verified full sender addresses (`SupplierDirectory.addresses`).
10. Least-privilege grants for the above (app: SELECT/INSERT; DELETE on sender addresses; auditor: SELECT).

Migration `0004_encrypted_free_text.sql`: `field_correction.public_id` (uuid, unique) and `reason_ct` replace
`reason`; `approval.comment_ct` replaces `comment` (AAD `FieldContext("field_correction", "reason_ct", <public_id>)` /
`FieldContext("approval", "comment_ct", <public_id>)`; the old/new value ciphertexts of a correction keep their
invoice/field/time contexts). Legacy plaintext cannot be encrypted inside SQL (the keys never reach the database), so
the migration stops if any exists unless the operator opts in to discarding it for that run
(`PGOPTIONS="-c paycheck.discard_legacy_free_text=on"`); a `NOT VALID` CHECK then requires a ciphertext on every new
row. API shapes are unchanged (neither text is exposed).

Migration `0005_payment_export_retention.sql`: retention rule `payment_export` (90 days, `PURGE_FILE`, legal basis
recorded), `payment_batch.file_purged_at` (+ `GRANT UPDATE (file_purged_at)` to the app), trigger `payment_batch_guard`
(every other column immutable, a purge cannot be undone or re-dated). Storage: `<n>.redacted.png` next to `<n>.png`
(sandbox-rendered, `DocumentAnalysis.redacted_page_images`).

Migration `0006_mandate_activation.sql` (F1): table `mandate_activation` (mandate PK/FK, `activator_id` +
`signing_key_id` for a user, or `import_key_id` for the owner-run import; canonical `statement`, `statement_sha256`,
Ed25519 `signature`, `activated_at`); `mandate_activation_guard` (no UPDATE/DELETE, hash matches, mandate PROPOSED /
ACTIVE / SUPERSEDED, imports only for HISTORICAL_IMPORT and only as `paycheck_owner`, user activations only with the
activator's own live key, FINANCE_APPROVER, proposer != activator); deferred constraint trigger
`mandate_activation_required` (a mandate becomes ACTIVE only with a record of the same `activated_at` and activator);
grants app SELECT/INSERT, auditor SELECT. Statement (canonical JSON, domain `PAYCHECK-MANDATE-ACTIVATION-V1`):
`{v, type, mandate, supplier, account_mac, version, source, proposer, activator | "ledger-import", evidence,
activated_at, nonce}`; evidence `{"invoice", "stage2_statement_sha256"}` (stage 2), `{"callbacks": [...]}` (supplier
page: live CONFIRMED call-backs recorded against the mandate, usually none) or `{"import": ...}` (`paycheck seed`,
signed with `keyring.signing_key("ledger-import-signing")`).

Migration `0007_callback_separation_of_duties.sql` (F3/F4/F5): `confirmed_callback_users`, `payee_changing`,
`invoice_callback_guard` (transitions to VERIFIED / STAGE1_APPROVED / AUTHORISED need 2 resp. 1 independent
confirmers; AUTHORISED: checker not a confirmer), `callback_sod_guard` (uploader / repeat confirmer),
`approval_sod_guard` (stage-2 APPROVE not by a corrector of `sort_code, account_number, iban, account_name,
total_amount, currency, supplier_name, vat_number, company_number`, nor by a confirmer). Every new function declares
`SET search_path = paycheck, pg_temp` (F7).

`InvoiceDetail.callbacks_required` / `callbacks_confirmed` (schema fields provided by the lead) are populated; reason
codes `UNPROVEN_MANDATE` and `DOCUMENT_NOT_IN_EMAIL` (contract) are produced.

Settings used (no constants): `reveal_limit`, `reveal_window_minutes`, `reveal_ttl_seconds`.

`docs/specs/API.md` (my routes): `view=redacted|revealed`, the `403` outside the window, `X-PayCheck-View`,
`RevealResponse.callback_contacts`, the reveal limits, the workflow's additional audit actions; this round: the
call-back requirement and its `403 SEPARATION_OF_DUTIES` refusals, the stage-2 SoD list, signed activation on both
activation paths, the export's re-verification and refusal, encrypted payment files, the masked account name,
`callbacks_required` / `callbacks_confirmed`, `callback.denied` and the `stage` of `security.signature_invalid`.

`paycheck/api/schemas.py` (additive, backward compatible): `RevealedContactView {id, label, phone}` and
`RevealResponse.callback_contacts: list[RevealedContactView] = []` (purpose `callback` only). The frontend manifest
already carries both.

Route-level additions: `GET /invoices/{id}/pages/{n}?view=redacted|revealed` (FastAPI `Literal`, other values `422`)
and the `X-PayCheck-View` response header; route-local `ReanalyseRequest {state_version}`.

New audit actions: `invoice.uploaded`, `invoice.analysed`, `invoice.analysis_failed`, `invoice.reanalysis_requested`,
`invoice.state.changed`, `invoice.field.corrected`, `invoice.rejected`, `approval.signed`, `approval.denied`,
`approval.invalidated`, `callback.recorded`, `bank_details.revealed`, `bank_details.reveal_refused`,
`bank_details.page_revealed`, `bank_details.page_reveal_refused`, `callback.denied`, `supplier.created`, `mandate.proposed`,
`mandate.activated`, `mandate.activation_denied`, `mandate.superseded`, `mandate.rejected`, `export.created`,
`export.downloaded`, `export.download_refused`, `retention.purged`, `ledger.seeded`, `ledger.historical_import`,
`security.callback_denied`,
`security.signature_invalid` (`stage`: `ingestion` | `export` | `download`; problem codes only), `security.model_rejected`.
`mandate.activated` carries `activation_sha256`; `callback.recorded` carries `confirmations` / `confirmations_required`.
All details pass the PII guard (ids, digests, codes, counts).

## 9. Seed, replay and the evaluation dataset

```
paycheck seed --ledger data/fixtures/ledger_seed.json --users-out var/seed-users.json   # owner connection (PAYCHECK_ADMIN_DSN)
paycheck replay --corpus data/corpus --users var/seed-users.json --out reports [--limit N]
```

* `seed` writes the ledger (historical imports through the owner role, DB-9; each imported ACTIVE/SUPERSEDED mandate
  gets its activation signed with the key ring's `ledger-import-signing` key in the same transaction), verified sender addresses from
  `profile.sender`, and development users with random passwords, TOTP secrets and signing keys
  (`must_change_password=False`) to a new 0600 file (`O_EXCL`; never overwritten).
* `replay` runs a discrete-event simulation on a `ManualClock`: uploads at their manifest times, call-backs (by a
  clerk other than the uploader; a payee change gets a second call-back by a third clerk 20 minutes later), stage 1,
  stage 2 and a weekly Friday 14:00 export. Before it starts, every finance user gets a fresh certified signing key
  dated at the simulated start (`rekey_users`): `verify_user_signature` accepts only a key that was valid when the
  signature was made, and the seed's keys are dated at real time. Outputs: `replay_invoice_map.csv` (`manifest_id,invoice_id`),
  `features.csv` (via `labels_for_invoices(manifest, invoice_map)` + `FeatureDataset.from_database(conn, labels,
  key="invoice_id")`, feature names and schema hash read from the contract, never hard-coded) and `replay_summary.json`.
* **Evaluation note:** human decisions are simulated by an oracle that knows the ground truth (call-back outcomes,
  rejections). Evaluate detection only on `decisions_at_analysis` / `confusion_at_analysis` (the system's own hold
  decision when each invoice was analysed); final states are oracle-driven. Replay audit timestamps are simulated time,
  so a replay database is never production evidence.

## 10. Limitations and residual risks

1. **Page redaction covers only regions the sandbox located.** The redacted preview covers every recorded sensitive
   region (candidates that lost extraction, every phone number and e-mail address, the bank-details block) and every
   confidential field box; details the sandbox never recognised (drawn as an image the OCR could not read, or printed
   in a format it does not parse) remain visible. The console must not present the redacted image as "fully
   redacted".
2. Documents analysed before the sandbox rendered redacted previews have none: their default view is `404` until the
   document is analysed again (a byte-identical re-upload or a re-analysis adds the missing file). Operators can still
   use the audited reveal to see such a page.
3. A compromised sandbox worker could return an unredacted image as the "redacted" preview, as it could misreport any
   value; the isolation layers (C44) contain the worker, and the parent walks both PNG sets structurally.
4. The reveal window is per user, not per session (audit events carry no session id): a second session of the same
   user can fetch the unredacted page during the window.
5. The app role can insert `approval_acknowledgement` rows after the fact; this is detected at export because the
   acknowledged list is inside the signed statement (rebuild mismatch refuses the batch).
6. Migration 0004 can only *discard* pre-existing plaintext reasons and comments (never encrypt them, as the keys stay
   outside the database), and only with the operator's explicit opt-in; such rows keep everything but the text.
7. Payment files: after 90 days a lost or disputed bank upload can no longer be re-downloaded from PayCheck (the
   manifest still proves each line); `ExportView` does not yet say that a file was purged, so the console learns it
   from the `404`. Copies made by downloaders are outside this control.
8. History "non-rejected" uses each prior invoice's *current* state, so a later rejection changes the baseline seen by a
   re-assessment (bounded: re-scoring always uses data strictly before submission).
9. In-flight invoices that pay a mandate superseded meanwhile cannot be exported (payee must be ACTIVE); they must be
   corrected or rejected. `DENIED` call-backs reject only PROPOSED mandates.
10. Retention racing a byte-identical re-upload: if a purge commits, the upload then dedupes onto the still-present
    file and the purge deletes it afterwards, the new invoice is analysed normally (from the uploaded bytes) but its
    previews and any later correction or re-analysis return `404` until the document is uploaded again. Requires a
    re-upload of a six-year-old document within milliseconds of the purge.
11. Without a verified model bundle the system runs explicitly rules-only (audited, visible in the model card);
    detection then rests on the rule floors (C53).
12. Synchronous analysis: under heavy parallel load an upload can exceed 3 s (observed max 3 359 ms) or hit the
    sandbox time-out (`ANALYSIS_FAILED`, re-analysable).
13. **Upgrade from before 0006.** ACTIVE mandates created before migration 0006 have no activation record, so they
    are unverified: their invoices are held (`security.signature_invalid`, stage `ingestion`) and AUTHORISED invoices
    paying them refuse the export. There is no production data yet - a development database from before 0006 must be
    re-seeded. Signing legacy mandates is a trust decision left to the lead (requested change 5).
14. **In-flight invoices from before 0007.** An invoice already VERIFIED or STAGE1_APPROVED with one call-back for a
    payee change cannot move on (the guard wants a second confirmer, and call-backs are recorded only for HELD
    invoices): reject and re-upload it, or correct a field (re-analysis puts it back to HELD).
15. **Availability against the app role.** Integrity holds against the application's database credentials (no
    payable mandate, approval or call-back can be forged), availability does not: the role can still activate a
    PROPOSED mandate with a forged record (or supersede the real one), which holds that supplier's invoices and
    refuses exports - loudly (`security.signature_invalid`). Recovery needs the owner role.
16. **Headcount.** A payee change needs at least four distinct finance users (uploader, two call-back confirmers, a
    checker who is none of them); a smaller team cannot pay new bank details. Deliberate (T41).
17. **Supplier-page activations** carry as evidence only the call-backs recorded against that mandate, usually none:
    the activator's signature attests the decision, and P-2 supplies the call-backs (the first invoice is held for
    two). Every invoice analysed before the first payment stays `UNPROVEN_MANDATE` (its assessment records it), so
    several early invoices each need two call-backs - conservative by design.
18. **Stage 2 of a payee change unwraps the checker's key twice** (approval and activation statement: two Argon2
    derivations inside the transaction, a few hundred milliseconds more lock time). Requested change 4.
19. Export and activation evidence count a confirmation if the number was the supplier's call-back number *when the
    call was made* (a number retired afterwards does not strand an authorised payment behind a false tampering
    alarm); a new call-back and the transition guards need a current number.
20. F9 relies on the provenance analyser's attachment digests: when it lists none (no attachment, or unknown), the
    e-mail's evidence is used as before.

Resolved in the follow-up rounds: recorded sensitive regions are redacted; redaction moved into the sandbox, so the
API process no longer decodes any image (C44) and the server-side renderer and its cache are gone; the middleware keeps
a route's own CSP; operator free text is encrypted (0004); payment files have a retention rule (0005); the reveal
policy comes from `Settings`; API.md documents my routes. Security review (this round): F1 signed mandate activation
(0006), F2 consumer (every user signature through `verify_user_signature`), F3/P-2 unproven mandates held, F4 two
independent call-backs (0007), F5 corrector is proposer and not checker (0007), F8 account name masked, F9 document
must be in the e-mail, payment files encrypted at rest; every new SQL function pins `search_path` (F7).

## 11. Requested contract changes (for their owners)

1. **THREAT_MODEL.md** (lead): C32 (T21) - sandbox-rendered redacted previews and audited unredacted views; C44 - the
   API process stores and serves preview bytes only; C21 - correction reasons and approval comments; retention of
   payment files (`payment_export`).
2. **schemas.py + console** (lead/frontend, additive): `ExportView.file_available: bool` so the console can disable the
   download of a purged batch instead of showing the `404` (limitation 7).
3. **Security core** (optional): put the session id into audit events so the reveal window can be bound to the session
   (limitation 4).
4. **Schema owner**: an `approval_acknowledgement` insert guard (only in the approval's own transaction) to complement
   DB-10 (limitation 5).
5. **Lead**: the upgrade path for ACTIVE mandates from before 0006 (limitation 13) - e.g. an owner-run, audited
   `paycheck mandates attest` that signs with `ledger-import-signing` after an offline check. Not built: it is a
   deliberate trust decision, and with the owner credentials and the key ring it would be exactly the power F1 removed
   from the application.
6. **Security core**: one password unwrap for several statements (e.g. `sign_statements(conn, ..., [(domain,
   statement), ...])`), so stage 2 of a payee change signs approval and activation with one Argon2 derivation
   (limitation 18).
7. **THREAT_MODEL.md** (lead): the controls of this round - signed activation (T03/T09/T35), two independent
   call-backs and checker independence (T41), P-2, corrector != checker, masked account name (C32), document-in-e-mail
   (provenance), payment files encrypted at rest (T14/T20).
8. **Frontend**: show `callbacks_confirmed` / `callbacks_required` on held invoices and hide "record call-back" for the
   uploader (`allowed_actions` already omits it); the account name now arrives masked.
