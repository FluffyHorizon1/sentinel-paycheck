# Handoff: workflow back end (ledger, ingestion, approval policy, export, retention, analytics, replay, routes)

Owner scope: `paycheck/{ledger,ingest,policy,export,retention,analytics,replay}/**`,
`paycheck/api/routes/{invoices,suppliers,exports,analytics}.py`, router registration in `paycheck/api/routes/__init__.py`,
`EXTENSION_MODULES` in `paycheck/cli.py`, migration `db/migrations/0003_workflow.sql`, additive models in
`paycheck/api/schemas.py`, and the tests in `tests/workflow/**`, `tests/api/test_{invoices,suppliers,exports,analytics}*.py`,
`tests/e2e/**` and `tests/replay/**`. Shared contracts (`paycheck/contracts.py`, `interfaces.py`, `config.py`) are used
unmodified; migration `db/migrations/0004_encrypted_free_text.sql` and my rows of `docs/specs/API.md` are also mine. Threat and control ids (`T..`, `C..`) refer to `docs/THREAT_MODEL.md`; invariants `DB-1`..`DB-9` to the header of
`0001_core.sql`, `DB-10` to `0003_workflow.sql`.

Ground rules applied everywhere: parameterised SQL only (`psycopg.sql` composition where identifiers vary, never string
building); one business operation per transaction with its audit events appended last *in* that transaction
(`policy/audit_events.py`); nothing slow (sandbox, step-up Argon2, DNS) inside a transaction; fail closed; no personal
data in logs, audit details or exception messages (bank and personal fields AES-256-GCM encrypted with row-bound AAD);
constant-time comparison of every digest and statement (`hmac.compare_digest`).

## 1. Module map and public API

| Module | Public API | Notes |
|---|---|---|
| `ledger/repository.py` | `insert_supplier`, `get_supplier(for_update=)`, `add_domain`, `add_sender_address`, `add_contact`, `contacts_for(callback_only=, as_of=)`, `decrypt_phone`, `insert_mandate`, `active_mandate`, `mandate_active_at`, `mandates_for`, `proposed_mandate_with_account`, `account_used_by_other_supplier`, `decrypt_mandate`, `supersede/activate/reject_mandate` | encrypted columns with AAD `FieldContext(table, column, <row public_id>)` (T11/C21); HMAC blind indexes for phone and account (C31) |
| `ledger/matching.py` | `match_supplier(conn, *, provenance, extraction, as_of) -> SupplierMatch` | provenance (verified sender address/domain) -> VAT -> company number -> conservative name (exact or ratio >= 0.92 with a 0.06 margin) -> none; a lookalike domain never matches |
| `ledger/history.py` | `supplier_directory(conn, *, as_of)`, `history_for(conn, keyring, supplier_id, *, as_of, incoming_payee, exclude_invoice_id)` | history strictly *before* the submission time: last 100 non-rejected invoices, mandate changes in 180 days, producers, callback numbers decrypted in memory, `payee_seen_with_other_supplier` over every other supplier's mandates of any status (mule detection, R7) |
| `ledger/owner.py` | `owner_connection()` | `PAYCHECK_ADMIN_DSN[_FILE]` + `SET ROLE paycheck_owner` - seed and the rejected-mandate purge only (DB-9) |
| `ingest/service.py` | `ingest_invoice(context, principal, *, document, email=None)`, `reanalyse(...)`, `quarantine_store`, `page_store` | two transactions with the sandbox outside (section 3.1); `replay_submitted_at` is reachable from the replay tool only |
| `ingest/analysis.py` | `resolve_payee`, `assess_invoice`, `apply_outcome`, `terms_from_extraction`, `operator_field` | shared by upload, re-analysis and field corrections; policy floor P-1 |
| `ingest/fields.py` | `write_field`, `replace_fields`, `load_fields`, `normalise_correction` | `ENCRYPTED_FIELDS` stored only as ciphertext, AAD `extracted_field/value_ct/<invoice>.<field>` |
| `ingest/storage.py` | `ContentStore`, `PageStore` (`load`, `load_redacted`, `save_redacted`, `delete`) | SHA-256 names, `O_CREAT\|O_EXCL\|O_NOFOLLOW`, 0600 files, 0700 dirs, bounded verified reads (T39/C52) |
| `ingest/redaction.py` | `redact_png`, `recorded_regions`, `canonical_boxes`, `redaction_key`, `pixel_rect`, `REDACTED_FIELDS` | server-side black-out of confidential regions in page previews (T21/C32, section 3.4) |
| `policy/context.py` | `WorkflowContext.from_core(core, **overrides)`, `workflow_for_app(app)`, `workflow_lifespan` | signed model loaded and verified once at start-up (`load_current_model`); on `IntegrityFailure` explicit rules-only mode + `security.model_rejected`; reveal policy from `Settings.reveal_limit`, `reveal_window_minutes`, `reveal_ttl_seconds` |
| `policy/callbacks.py` | `record_callback(...)` | DB-3; section 3.2 |
| `policy/approvals.py` | `approve(...)`, `reject(...)`, `comment_context` | DB-1/2/8/10; pre-check before step-up; stage-2 mandate activation; comment stored only encrypted (0004) |
| `policy/corrections.py` | `correct_field(...)`, `reason_context` | invalidates approvals and call-backs first (DB-4), re-runs the sandbox outside the transaction, re-scores as of submission; reason stored only encrypted (0004) |
| `policy/reveal.py` | `reveal(context, principal, invoice_id, *, purpose)` | purpose-bound, audited, `reveal_limit` per user per `reveal_window_minutes` (counted from the audit chain under an advisory lock) |
| `policy/pages.py` | `page_preview(context, principal, invoice_id, page, *, view)` | redacted by default (field boxes + recorded sensitive regions); unredacted only inside the user's audited reveal window |
| `policy/suppliers.py` | `create_supplier`, `propose_mandate`, `activate_mandate` | dual control (DB-8), step-up, mule and lookalike refusals |
| `policy/statement.py`, `policy/verification.py` | `build_statement`, `payment_problems`, `approval_valid` | canonical statement `PAYCHECK-APPROVAL-V1`; signatures re-verified and statements rebuilt from current rows and byte-compared |
| `policy/views.py`, `policy/masking.py`, `policy/actions.py` | `invoice_detail`, `list_invoices`, `supplier_detail`, `allowed_actions`, `required_acknowledgements` | masked by default; character-level mandate diff |
| `export/service.py`, `export/csvfile.py`, `export/manifest.py` | `create_batch`, `download`, `signature_document`, `render_csv`, `neutralise` | section 3.3 |
| `retention/service.py` | `run_retention(...)`, `purge_rejected_mandates(owner_conn, ...)` | CLI `paycheck retention run [--dry-run]`, `paycheck retention purge-rejected-mandates [--dry-run]` |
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
| `GET /invoices/{id}/pages/{n}` | `invoice.read` (+ `invoice.reveal` for `view=revealed`) | **new query parameter `view=redacted\|revealed`** (default `redacted`); response header `X-PayCheck-View: redacted\|revealed`; section 3.4 |
| `POST /invoices/{id}/reveal` | `invoice.reveal` | `RevealResponse.callback_contacts` (numbers on file) only for purpose `callback`; `expires_in_seconds` = `reveal_ttl_seconds`; `429` + `Retry-After` beyond the limit |
| `POST /invoices/{id}/fields/{field}` | `invoice.correct` | unknown field names are `404` |
| `POST /invoices/{id}/callback` | `callback.record` | |
| `POST /invoices/{id}/approvals` | `approval.stage1` or `approval.stage2`, re-checked per stage in the handler | SoD refusals `403 SEPARATION_OF_DUTIES` with a precise message, audited |
| `POST /invoices/{id}/reject`, `POST /invoices/{id}/reanalyse` | `invoice.reject`, `invoice.reanalyse` | reanalyse body is the route-local `ReanalyseRequest {state_version}` (as API.md) |
| `GET /invoices/{id}/audit` | `invoice.audit.read` | |
| `GET/POST /suppliers`, `GET /suppliers/{id}`, `POST .../mandates`, `POST .../mandates/{mandate_id}/activate` | `supplier.read/write`, `mandate.propose/activate` | duplicate VAT/company number `409`; webmail, already-registered or lookalike domains refused |
| `GET/POST /exports`, `GET /exports/{id}/file`, `GET /exports/{id}/signature` | `export.read/create/download` | signature document `{manifest, signature_b64, public_key_b64}`; verify with `Ed25519.verify(sig, b"PAYCHECK-PAYMENT-BATCH-V1" + b"\x00" + canonical(manifest))` |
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
    C->>API: POST /callback (contact_id, outcome, six checks, spoke_to, state_version)
    API->>DB: lock invoice, contact belongs to supplier, bind payee mandate + amount, encrypt spoke_to and notes, HELD to VERIFIED (DB-3)
    Note over API,DB: DENIED - PROPOSED payee mandate REJECTED, invoice REJECTED, security.callback_denied
    C->>API: POST /approvals (stage 1, password, TOTP, state_version)
    API->>API: pre-check state, version, SoD (no TOTP step consumed if it cannot succeed), then step-up
    API->>DB: lock, re-check, sign canonical statement (Ed25519), approval row, VERIFIED to STAGE1_APPROVED
    A->>API: POST /approvals (stage 2, acknowledged_reasons, password, TOTP)
    API->>API: SoD pre-check (not the stage-1 approver, uploader or call-back performer), else 403 + approval.denied
    API->>DB: lock invoice, supplier, mandates - acknowledgements cover required (DB-10), sign, STAGE1_APPROVED to AUTHORISED (DB-2), supersede ACTIVE and activate PROPOSED payee with activated_by = checker (DB-8), audit
```

A field correction at any point before AUTHORISED invalidates live approvals and call-backs in the same transaction
(`approval.invalidated`), then re-resolves the payee and re-scores as of submission (DB-4). Two checkers racing are
serialised by the row lock; the loser gets `409` (T16).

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
        API->>DB: payment_problems - both signatures, statements rebuilt and byte-compared, SoD, acknowledgements, call-back, mandate ACTIVE
    end
    alt any problem
        API->>DB: roll back, then a separate Tx appends security.signature_invalid per invoice
        API-->>A: 500 INTEGRITY_FAILURE (the whole batch is refused)
    else all valid
        API->>API: decrypt payees in memory, render UK bulk CSV (formula-neutralised, QUOTE_ALL, CRLF)
        API->>FS: write file named by its SHA-256 (O_EXCL, 0600)
        API->>API: canonical manifest signed with the export-signing key (PAYCHECK-PAYMENT-BATCH-V1)
        API->>DB: payment_batch + payment_batch_item (DB-5), AUTHORISED to BATCHED, export.created, commit
        API-->>A: 201 ExportView
    end
    A->>API: GET /exports/{id}/file
    API->>FS: read O_NOFOLLOW + bounded, SHA-256 equals manifest, signature verified, audit export.downloaded
```

A concurrent second export waits on the row locks and then finds nothing payable (`409`); `UNIQUE (invoice_id)` on
batch items is the database backstop against paying twice.

### 3.4 Page previews: redacted by default (C32, coordinator request for T21)

```mermaid
sequenceDiagram
    autonumber
    actor U as User (invoice.read)
    participant API as API (GET /pages/n)
    participant DB as PostgreSQL
    participant PS as Page store (0600)
    U->>API: GET /api/invoices/id/pages/n
    API->>DB: invoice, file, page in range, field boxes of every invoice of this file + recorded sensitive regions on page n
    API->>PS: original preview, cached rendering n.redacted-key.png (key binds boxes + version)
    API->>API: on a cache miss - check_png, bounded Pillow PNG decode, padded black boxes, bounded re-encode, cache 0600
    API-->>U: redacted PNG, X-PayCheck-View redacted
    U->>API: GET ...?view=revealed
    API->>API: invoice.reveal checked first (audited 403 if missing)
    API->>DB: same user's bank_details.revealed for this invoice within reveal_ttl_seconds
    alt found
        API->>DB: audit bank_details.page_revealed (page, reveal_seq), commit
        API-->>U: original PNG, X-PayCheck-View revealed
    else none
        API->>DB: audit bank_details.page_reveal_refused (page)
        API-->>U: 403 FORBIDDEN
    end
```

* Regions on page `n` are the union of (a) the stored `bbox` of every `REDACTED_FIELDS` (= `ENCRYPTED_FIELDS`: sort
  code, account number, IBAN, account name, phone, e-mail) row of every invoice that references the same file - dedupe
  shares the analysis, so this also covers a re-submitted duplicate that is still `RECEIVED` or whose analysis
  failed - and (b) the `ExtractionResult.sensitive_regions` persisted with the document analysis
  (`document_analysis.evidence -> 'sensitive_regions'`: every candidate of every confidential field, all phone
  numbers and e-mail addresses, the padded `bank_block`; page, box and kind only, no values).
* No regions recorded (a document analysed before the sandbox reported them) -> the field boxes alone, as before.
  Malformed evidence fails closed: an entry without a readable page blacks out every page, a malformed box (not
  four finite numbers) its whole page. Boxes are normalised (top-left origin, preview pixel frame) and padded by
  `max(4 px, 0.35 x box height)` on every side.
* Any decode/encode problem is `IntegrityFailure` - the unredacted image is never a fallback. Retention removes cached
  renderings with the originals (same folder).
* The window is `Settings.reveal_ttl_seconds` (default 120 s; the reveal's `expires_in_seconds`, the console's re-mask
  countdown) measured from the reveal's audit event; it is per user, read from the audit chain (index
  `audit_event_action_time`). The console requests `?view=revealed` only during its countdown and falls back to the
  redacted image on `403`. The route's own CSP (`default-src 'none'`) is kept; the middleware adds the global policy
  as a second header.
* Measured: first redaction of an A4 preview with five regions 13 ms median (58 ms max, 20 runs); cached 0.02 ms.

## 4. Invariants: where each is enforced

| Invariant | Python (first, precise error) | SQL (independent backstop) | Tests |
|---|---|---|---|
| DB-1 state machine, `state_version` + 1 | `policy/invoice_state.transition` (guarded `UPDATE ... WHERE state_version = expected`, `check_transition` against `INVOICE_TRANSITIONS`), `expect_version` -> `409` | `invoice_guard` (transition table, exact increment) | flows, security (stage-2 race) |
| DB-2 dual control, checker not uploader / stage-1 approver / call-back performer, holds FINANCE_APPROVER | `actions.stage2_blocker`, `approvals.approve` pre-check and re-check under lock, `verification.payment_problems` at export | `invoice_guard` (AUTHORISED), `approval_guard`, `approval_one_live_per_stage` | flows, RBAC, e2e |
| DB-3 call-back before VERIFIED / maker sign-off on held invoices, number on file, exact mandate and amount | `callbacks.record_callback`, `records.confirmed_callback` (mirror of `confirmed_callback_by`) | `callback_guard`, `confirmed_callback_by` in `invoice_guard` | flows (number on file, DENIED), e2e held path |
| DB-4 terms frozen with live approvals / after AUTHORISED | `corrections.correct_field` invalidates approvals and call-backs before rewriting terms; `CORRECTABLE_STATES` excludes AUTHORISED | `invoice_guard` (terms) | security (amount tampering, payee swap) |
| DB-5 one batch per invoice, items equal authorised terms, payee ACTIVE | `export.create_batch` (row locks, re-verification) | `UNIQUE (invoice_id)`, `batch_item_guard` | security (double export) |
| DB-6 audit append-only, hash-linked | `AuditEvents.flush` appends last inside the business transaction (security core's `ChainedAuditLog`) | `audit_append_guard`, `forbid_mutation` triggers | every flow checks its events |
| DB-7 toxic role pairs | security core (not touched here) | `user_role_guard` | - |
| DB-8 mandate ACTIVE only by dual control | `suppliers.activate_mandate` (activator != proposer, step-up, approver role, audited refusal), stage-2 activation with `activated_by` = checker | `mandate_guard`, `bank_mandate_one_active` | suppliers API, flows |
| DB-9 historical imports by owner only | `replay/seed.py` writes them only through `ledger/owner.owner_connection()`; the web app has no path | `historical_import_guard` | ledger |
| DB-10 (new) stage-2 APPROVE acknowledges every required reason | `approve` (`400` listing what is missing); export re-checks via the signed statement's `acknowledged` list | deferred constraint trigger `approval_acknowledgement_guard` (0003) | flows, units |
| P-1 a PROPOSED payee is always held for a call-back | `analysis.AssessmentOutcome.hold_required` (whatever the score) | DB-8 (activation needs the call-back-verified authorised invoice) + DB-5 (payee must be ACTIVE) | flows, replay |
| C32 bank details masked unless revealed (incl. page pixels) | `views` masking, `reveal` (audited, rate-limited), `pages` (redacted bytes, reveal window) | column grants; ciphertext only at rest | API reveal and pages tests, redaction units |
| C21 free text encrypted at rest (0004) | `corrections` / `approvals` write only `reason_ct` / `comment_ct` (AAD = row public id) | plaintext columns dropped; `field_correction_reason_encrypted` CHECK on every new row; migration refuses to drop legacy plaintext without an explicit opt-in | `test_free_text_encryption.py` |

## 5. Security controls in this scope (by threat)

| Threat | Control here |
|---|---|
| T03/T07 call-back to an attacker's number | only verified numbers on file are dialled or revealed; numbers printed on the invoice are never offered (`PHONE_MISMATCH` warns) |
| T09/T10 changed bank details or terms after sign-off | statements bind supplier, amount, payee mandate, payee MAC, assessment, acknowledgements; DB-4; rebuild + byte-compare at export |
| T11 ciphertext swapped | AAD binds table, column and row public id (fields additionally bind the field name) |
| T14 export file altered | SHA-256 named file, signed canonical manifest, re-verified on download |
| T16 races | `FOR UPDATE` + `state_version`; lock order invoice -> supplier -> mandates everywhere (analysis, stage 2, activation) |
| T18/T21 viewing bank details | masked views, purpose-bound audited reveals, per-user rate limit, server-side redaction of page previews, audited unredacted views |
| T20 database dump | encrypted fields, keyed blind indexes; rejection reasons, correction reasons, approval comments, mandate evidence, call-back names and notes encrypted |
| T22 leaks in errors and logs | public messages only; logs carry ids, exception types and SQLSTATEs |
| T26/T28/T33 hostile documents | raw PDF never served; previews re-walked with `check_png` and decoded with bounds before redaction |
| T34 SQL injection | parameterised queries only; identifiers through `psycopg.sql` |
| T39 path traversal | content-addressed names re-validated on every access, `O_NOFOLLOW` |
| T41/T42 collusion, rubber-stamping | call-back performer != checker; mandatory acknowledgements (DB-10); step-up (password + fresh TOTP) for every signature |
| CSV injection (CWE-1236) | `neutralise` (leading `= + - @`, tab, CR, full-width `=`, bidi controls), references restricted to the bank's character set |

## 6. Measured performance

| Measurement | Result |
|---|---|
| Upload to decision through the real sandbox (`tests/workflow/test_ingest.py`, 3 uploads) | 1 462 / 1 344 / 1 337 ms (target < 3 s) |
| Replay of 40 corpus invoices with e-mail provenance (`tests/replay`, 25 Nov, lightly loaded host) | median 637 ms, p95 1 319 ms, max 1 495 ms (earlier run the same day: 701 / 1 449 / 1 552 ms) |
| Same replay on the shared host under parallel load (earlier run) | median 1 130 ms, p95 2 591 ms, max 3 359 ms (above the 3 s target) |
| Page redaction, first rendering / cached | 13 ms median (58 ms max) / 0.02 ms |

`invoice.analysed` records `latency_ms` and `parser_ms` per invoice, so production latency is measurable from the audit
trail.

## 7. Tests

88 workflow-owned tests (56 marked `security`), real PostgreSQL (`@pytest.mark.db`) and the real sandbox:

| File | Tests | Covers |
|---|---|---|
| `tests/workflow/test_workflow_flows.py` | 8 | benign and held paths, DENIED call-back, number on file, SoD errors, ML acknowledgement, corrections, F5 dedupe |
| `tests/workflow/test_workflow_security.py` | 5 | stage-2 race, double export, amount tampering, payee swap, forged signature |
| `tests/workflow/test_ledger.py` | 6 | row-bound encryption, matching order, lookalikes, history window, mule detection, directory |
| `tests/workflow/test_ingest.py` | 4 | latency through the real sandbox, sender-free e-mail evidence, failure + re-analysis, upload validation |
| `tests/workflow/test_retention.py` | 2 | files, previews, call-back PII and sessions purged; owner-only rejected-mandate purge |
| `tests/workflow/test_workflow_units.py` | 15 | CSV neutralisation, statements, storage, masking, correction validation |
| `tests/workflow/test_redaction.py` | 12 | black pixels with padding, nothing else changes, fail-closed boxes, recorded-region parsing, hostile PNGs, private keyed cache |
| `tests/workflow/test_free_text_encryption.py` | 2 | reason/comment ciphertext bound to their rows, no plaintext columns or audit text; 0004 refuses to discard legacy plaintext without opt-in |
| `tests/api/test_invoices_api.py`, `_rbac.py`, `_pages.py`, `_model_startup.py` | 7 + 5 + 4 + 2 | upload validation, IDOR/404, reveal audit and limit, role matrix, redacted bytes (field boxes + recorded regions, corrupt evidence fails closed, route CSP kept), reveal-window enforcement, settings-driven limits, model start-up modes |
| `tests/api/test_suppliers_api.py`, `test_exports_api.py`, `test_analytics_api.py` | 7 + 3 + 2 | onboarding refusals, dual control, export/download/signature, analytics |
| `tests/e2e/` | 3 | end-to-end HTTP journeys: benign payment, held change confirmed and activated, fraud denied |
| `tests/replay/test_replay_subset.py` (`slow`) | 1 | seed + 40-invoice replay, outputs |

Results (25 Nov 2026, after the follow-up round): `pytest tests/api tests/security tests/workflow tests/e2e tests/db
-m "not slow"` - **314 passed** (includes the other owners' suites in those directories); `pytest tests/replay` -
1 passed (confusion at analysis TP 2, FN 0, FP 1, TN 37; final 38 BATCHED, 2 REJECTED; 5 batches). `ruff check` and `bandit -q -r` clean on every path above;
`mypy` clean on them (the remaining mypy findings are in `paycheck/provenance`).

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

Settings used (no constants): `reveal_limit`, `reveal_window_minutes`, `reveal_ttl_seconds`.

`docs/specs/API.md` (my routes): `view=redacted|revealed`, the `403` outside the window, `X-PayCheck-View`,
`RevealResponse.callback_contacts`, the reveal limits, and the workflow's additional audit actions.

`paycheck/api/schemas.py` (additive, backward compatible): `RevealedContactView {id, label, phone}` and
`RevealResponse.callback_contacts: list[RevealedContactView] = []` (purpose `callback` only). The frontend manifest
already carries both.

Route-level additions: `GET /invoices/{id}/pages/{n}?view=redacted|revealed` (FastAPI `Literal`, other values `422`)
and the `X-PayCheck-View` response header; route-local `ReanalyseRequest {state_version}`.

New audit actions: `invoice.uploaded`, `invoice.analysed`, `invoice.analysis_failed`, `invoice.reanalysis_requested`,
`invoice.state.changed`, `invoice.field.corrected`, `invoice.rejected`, `approval.signed`, `approval.denied`,
`approval.invalidated`, `callback.recorded`, `bank_details.revealed`, `bank_details.reveal_refused`,
`bank_details.page_revealed`, `bank_details.page_reveal_refused`, `supplier.created`, `mandate.proposed`,
`mandate.activated`, `mandate.activation_denied`, `mandate.superseded`, `mandate.rejected`, `export.created`,
`export.downloaded`, `retention.purged`, `ledger.seeded`, `ledger.historical_import`, `security.callback_denied`,
`security.signature_invalid`, `security.model_rejected`. All details pass the PII guard (ids, digests, codes, counts).

## 9. Seed, replay and the evaluation dataset

```
paycheck seed --ledger data/fixtures/ledger_seed.json --users-out var/seed-users.json   # owner connection (PAYCHECK_ADMIN_DSN)
paycheck replay --corpus data/corpus --users var/seed-users.json --out reports [--limit N]
```

* `seed` writes the ledger (historical imports through the owner role, DB-9), verified sender addresses from
  `profile.sender`, and development users with random passwords, TOTP secrets and signing keys
  (`must_change_password=False`) to a new 0600 file (`O_EXCL`; never overwritten).
* `replay` runs a discrete-event simulation on a `ManualClock`: uploads at their manifest times, call-backs, stage 1,
  stage 2 and a weekly Friday 14:00 export. Outputs: `replay_invoice_map.csv` (`manifest_id,invoice_id`),
  `features.csv` (via `labels_for_invoices(manifest, invoice_map)` + `FeatureDataset.from_database(conn, labels,
  key="invoice_id")`, feature names and schema hash read from the contract, never hard-coded) and `replay_summary.json`.
* **Evaluation note:** human decisions are simulated by an oracle that knows the ground truth (call-back outcomes,
  rejections). Evaluate detection only on `decisions_at_analysis` / `confusion_at_analysis` (the system's own hold
  decision when each invoice was analysed); final states are oracle-driven. Replay audit timestamps are simulated time,
  so a replay database is never production evidence.

## 10. Limitations and residual risks

1. **Page redaction covers only regions the sandbox located.** With the recorded `sensitive_regions` this includes
   candidates that lost extraction, every phone number and e-mail address and the bank-details block; still visible
   are details the sandbox never recognised (drawn as an image the OCR could not read, or printed in a format it does
   not parse). A document analysed before regions were recorded is redacted with its field boxes only, and because
   `document_analysis` is written once per file (first analysis wins), re-uploading such a document does not add
   regions. The console must not present the redacted image as "fully redacted".
2. Redaction decodes sandbox-produced PNGs in the API process (Pillow). Mitigated by `check_png`, the PNG-only decoder,
   pixel and size bounds and fail-closed errors; a decoder vulnerability reachable by a compromised sandbox remains.
3. The reveal window is per user, not per session (audit events carry no session id): a second session of the same
   user can fetch the unredacted page during the window.
4. The app role can insert `approval_acknowledgement` rows after the fact; this is detected at export because the
   acknowledged list is inside the signed statement (rebuild mismatch refuses the batch).
5. Migration 0004 can only *discard* pre-existing plaintext reasons and comments (never encrypt them, as the keys stay
   outside the database), and only with the operator's explicit opt-in; such rows keep everything but the text.
6. History "non-rejected" uses each prior invoice's *current* state, so a later rejection changes the baseline seen by a
   re-assessment (bounded: re-scoring always uses data strictly before submission).
7. In-flight invoices that pay a mandate superseded meanwhile cannot be exported (payee must be ACTIVE); they must be
   corrected or rejected. `DENIED` call-backs reject only PROPOSED mandates.
8. Retention racing a byte-identical re-upload: if a purge commits, the upload then dedupes onto the still-present
   file and the purge deletes it afterwards, the new invoice is analysed normally (from the uploaded bytes) but its
   previews and any later correction or re-analysis return `404` until the document is uploaded again. Requires a
   re-upload of a six-year-old document within milliseconds of the purge.
9. Without a verified model bundle the system runs explicitly rules-only (audited, visible in the model card);
   detection then rests on the rule floors (C53).
10. Synchronous analysis: under heavy parallel load an upload can exceed 3 s (observed max 3 359 ms) or hit the
    sandbox time-out (`ANALYSIS_FAILED`, re-analysable).

Resolved in the follow-up round: recorded sensitive regions are redacted (was: field boxes only), the middleware keeps
a route's own CSP (security core), operator free text is encrypted (0004), the reveal policy comes from `Settings`,
and API.md documents my routes.

## 11. Requested contract changes (for their owners)

1. **THREAT_MODEL.md** (lead): add "server-side redaction of page previews, audited unredacted views" to C32 (T21) and
   correction reasons / approval comments to C21.
2. **Security core** (optional): put the session id into audit events so the reveal window can be bound to the session
   (limitation 3).
3. **Schema owner**: an `approval_acknowledgement` insert guard (only in the approval's own transaction) to complement
   DB-10 (limitation 4).
4. **Document sandbox + schema** (optional): if regions should accumulate across re-analyses (parser upgrades), an
   append-only region table keyed by file instead of the first analysis' evidence JSON (limitation 1).
