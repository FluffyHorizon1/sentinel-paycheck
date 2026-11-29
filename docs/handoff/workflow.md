# Handoff: workflow back end (ledger, ingestion, approval policy, export, retention, analytics, replay, routes)

Owner scope: `paycheck/{ledger,ingest,policy,export,retention,analytics,replay}/**`,
`paycheck/api/routes/{invoices,suppliers,exports,analytics}.py`, router registration in `paycheck/api/routes/__init__.py`,
`EXTENSION_MODULES` in `paycheck/cli.py`, migration `db/migrations/0003_workflow.sql`, additive models in
`paycheck/api/schemas.py`, and the tests in `tests/workflow/**`, `tests/api/test_{invoices,suppliers,exports,analytics}*.py`,
`tests/e2e/**` and `tests/replay/**`. Shared contracts (`paycheck/contracts.py`, `interfaces.py`, `config.py`) are used
unmodified; migrations `db/migrations/0004_encrypted_free_text.sql`, `0005_payment_export_retention.sql`,
`0006_mandate_activation.sql`, `0007_callback_separation_of_duties.sql`, (security review round 2)
`0013_signed_callbacks.sql` / `0014_verified_callback_numbers.sql`, (round 3) `0016_two_person_callback_numbers.sql`
and my rows of `docs/specs/API.md` are also mine (0008/0009 were reserved for an earlier round and are unused); decision
record `docs/adr/ADR-011-signed-callbacks-and-verified-numbers.md`. Threat and control ids (`T..`, `C..`) and the
invariants `DB-1`..`DB-12` refer to `docs/THREAT_MODEL.md` (`DB-1`..`DB-9` are also listed in the header of
`0001_core.sql`, `DB-10` is `0003_workflow.sql`, `DB-11` the signing-key guards of 0011, `DB-12` the pinned
`search_path` of 0020); `N1`, `N3`, `N5`, "variant A", `B7` and the coordinator's items C/E/F/G to security review
round 2; `R3-1` (the lone verifier, threat T58), the stream-B "DMARC temperror" floor and residual `R26` to round 3.
The ghost supplier is T45 (its unverified first payment) and T58 (its call-back number) in the threat model; the
header comment of migration 0014 still says "T02" and is deliberately left as it is (an applied migration file is
checksummed, comments included - section 8).

Ground rules applied everywhere: parameterised SQL only (`psycopg.sql` composition where identifiers vary, never string
building); one business operation per transaction with its audit events appended last *in* that transaction
(`policy/audit_events.py`); nothing slow (sandbox, step-up Argon2, DNS) inside a transaction; fail closed; no personal
data in logs, audit details or exception messages (bank and personal fields AES-256-GCM encrypted with row-bound AAD);
constant-time comparison of every digest and statement (`hmac.compare_digest`).

## 1. Module map and public API

| Module | Public API | Notes |
|---|---|---|
| `ledger/repository.py` | `insert_supplier`, `get_supplier(for_update=)`, `add_domain`, `add_sender_address`, `insert_contact` (pending), `mark_contact_verified`, `retire_contact`, `contacts_for(callback_only=, as_of=)` (verified, unretired), `all_contacts`, `contacts_with_phone`, `contact_by_public_id(for_update=)`, `contact_verifiers` (every verifier of each number), `callback_numbers_changed(conn, supplier_id, *, since, until)` (R3-1), `decrypt_phone`, `insert_mandate`, `active_mandate`, `mandate_active_at`, `mandates_for`, `proposed_mandate_with_account`, `account_used_by_other_supplier`, `mandate_paid_before(conn, keyring, ...)` (P-2), `decrypt_mandate`, `supersede/activate/reject_mandate`, `reject_never_paid_mandate` (N5) | encrypted columns with AAD `FieldContext(table, column, <row public_id>)` (T11/C21); HMAC blind indexes for phone and account (C31); "paid before" = a BATCHED historical import or an item listed in a batch manifest whose export-key signature verifies (variant A); `ContactRow.status` PENDING_VERIFICATION / VERIFIED / RETIRED (N3) |
| `ledger/matching.py` | `match_supplier(conn, *, provenance, extraction, as_of) -> SupplierMatch` | provenance (verified sender address/domain) -> VAT -> company number -> conservative name (exact or ratio >= 0.92 with a 0.06 margin) -> none; a lookalike domain never matches |
| `ledger/history.py` | `supplier_directory(conn, *, as_of)`, `history_for(conn, keyring, supplier_id, *, as_of, incoming_payee, exclude_invoice_id, mandate_verified=, contact_verified=)` | history strictly *before* the submission time: last 100 non-rejected invoices, mandate changes in 180 days, producers, the call-back numbers verified before it (attestation re-verified, N3) decrypted in memory, `payee_seen_with_other_supplier` over every other supplier's mandates of any status (mule detection, R7); a mandate whose signed activation does not verify counts as no mandate (F1) |
| `ledger/owner.py` | `owner_connection()` | `PAYCHECK_ADMIN_DSN[_FILE]` + `SET ROLE paycheck_owner` - seed and the rejected-mandate purge only (DB-9) |
| `ingest/service.py` | `ingest_invoice(context, principal, *, document, email=None)`, `reanalyse(...)`, `quarantine_store`, `page_store` | two transactions with the sandbox outside (section 3.1); `replay_submitted_at` is reachable from the replay tool only |
| `ingest/analysis.py` | `resolve_payee`, `assess_invoice`, `apply_outcome`, `terms_from_extraction`, `operator_field` | shared by upload, re-analysis and field corrections; policy floors P-1, P-2, the number-change hold (`CALLBACK_NUMBER_RECENTLY_CHANGED`, R3-1) and the DMARC-temperror hold for known senders (stream B, round 3) - none of them a model feature; an ACTIVE mandate whose activation does not verify is no mandate (+ `security.signature_invalid`, F1); e-mail ignored for a document it did not carry (F9) |
| `ingest/fields.py` | `write_field`, `replace_fields`, `load_fields`, `normalise_correction` | `ENCRYPTED_FIELDS` stored only as ciphertext, AAD `extracted_field/value_ct/<invoice>.<field>` |
| `ingest/storage.py` | `ContentStore`, `PageStore` (`save(..., redacted=)`, `load`, `load_redacted`, `delete`) | SHA-256 names, `O_CREAT\|O_EXCL\|O_NOFOLLOW`, 0600 files, 0700 dirs, bounded verified reads (T39/C52); stores the sandbox's redacted previews, never decodes an image (C44) |
| `policy/context.py` | `WorkflowContext.from_core(core, **overrides)`, `workflow_for_app(app)`, `workflow_lifespan`, `load_model_once`, `model_required` | signed model loaded and verified once at start-up; absent / rejected -> rules-only + `security.model_absent` / `security.model_rejected` at every start, but a **strict** deployment (allow-list configured or `env=prod`) refuses to start unless `model_break_glass` (CRITICAL log + `security.model_break_glass`; B7); registers the revocation listener (C); reveal policy from `Settings.reveal_*` |
| `policy/callbacks.py` | `record_callback(..., password, totp_code)` | pre-check, step-up, then the performer **signs** the call-back statement (N1); DB-3; only a VERIFIED number whose attestation verifies may be dialled (a forged one: refused + `security.signature_invalid`, `stage: contact`); independent confirmers (F4, N3), refusals audited `callback.denied`; DENIED rejects a never-paid payee and pulls back its invoices (N5); section 3.2 |
| `policy/contact_statement.py`, `policy/contacts.py` | `ContactTerms`, `build_contact_statement`, `contact_problems`, `verification_problems`, `required_verifiers`, `contact_attested`, `contact_dialable`, `import_contact`; `propose_contact`, `verify_contact`, `retire_contact`, `first_contact` | independently verified call-back numbers (N3, R3-1, section 3.2): canonical statement `PAYCHECK-CONTACT-VERIFICATION-V1`, one signed verification per call by a FINANCE_APPROVER who is neither the proposer nor an earlier verifier, VERIFIED with the last of `callback_number_verifiers_required` (2), ledger-import attestation with the import key; retiring the last dialable number raises `security.callback_number_retired` |
| `policy/acknowledgements.py` | `number_change_hold`, `stage2_acknowledgements(conn, context, invoice, *, until=None)` | what stage 2 must acknowledge, **re-derived when it signs** (R3-1): the assessment's required reasons plus `CALLBACK_NUMBER_RECENTLY_CHANGED` when the supplier's numbers changed up to that moment; used by `approve`, the views, the replay and (as of the stage-2 signature) the export |
| `policy/invalidation.py`, `policy/revocation.py` | `restate`, `pull_back_payee_invoices`, `invalidate_approvals/callbacks`; `register_revocation_listener`, `on_signing_key_revoked`, `invalidate_signer_evidence` | moving unpaid invoices back to the state their remaining evidence supports (N5, C); the `paycheck.auth.hooks` listener (C2), registered by every `WorkflowContext` - the API's and, since round 3, the one `paycheck.cli.CliContext.workflow()` builds before a CLI command revokes a key (R26) |
| `policy/callback_statement.py` | `CallbackTerms`, `build_callback_statement`, `parse_callback_statement`, `ciphertext_digest`, `CHECK_CODES` | canonical call-back statement, domain `PAYCHECK-CALLBACK-V1` (section 3.2) |
| `policy/records.py` | `approvals_for`, `callbacks_for(conn, context, invoice_id)`, `callbacks_for_mandate`, `counts_towards`, `counted_callbacks`, `confirming_users(callbacks, invoice, valid_at=)`, `relied_on_callbacks`, `confirmer_exclusions`, `payee_changing(conn, keyring, ...)`, `callbacks_required(conn, keyring, ...)`, `term_correctors` | **the one call-back verification path**: every loaded `CallbackRow` carries `signature_valid` (signature + rebuilt statement), the number's attestation (`number_valid`: verified before the call, not retired then), the exclusion ids and the signer key's revocation (`trusted_at`), all re-computed on every load; only authentic, trusted call-backs by independent performers count; the call-back requirement (2 / 1 / 0) and its Python mirror of the 0007/0013/0014 SQL |
| `policy/approvals.py` | `approve(...)`, `reject(...)`, `comment_context` | DB-1/2/8/10; pre-check before step-up; stage-2 mandate activation signed by the checker (F1); comment stored only encrypted (0004) |
| `policy/activation.py`, `policy/signatures.py` | `build_statement`, `sign_user_activation`, `sign_import_activation`, `activation_problems`, `activation_verified`; `sign_as_user`, `user_signature_valid` | signed mandate activations (0006, F1); every user signature verified by the security core's `verify_user_signature` (certified key of that user, valid when signed - F2) |
| `policy/corrections.py` | `correct_field(...)`, `reason_context` | invalidates approvals and call-backs first (DB-4), re-runs the sandbox outside the transaction, re-scores as of submission; reason stored only encrypted (0004) |
| `policy/reveal.py` | `reveal(context, principal, invoice_id, *, purpose)` | purpose-bound, audited, `reveal_limit` per user per `reveal_window_minutes` (counted from the audit chain under an advisory lock) |
| `policy/pages.py` | `page_preview(context, principal, invoice_id, page, *, view)` | the stored sandbox-rendered redacted preview by default (`404` if none); unredacted only inside the user's audited reveal window |
| `policy/suppliers.py` | `create_supplier`, `propose_mandate`, `activate_mandate` | dual control (DB-8), step-up, signed activation (F1), mule and lookalike refusals; the first call-back number is proposed pending (N3) |
| `policy/statement.py`, `policy/verification.py` | `build_statement`, `committed_callbacks`, `payment_problems`, `committed_callback_problems`, `approval_valid(..., callbacks)`, `callback_evidence_problems`, `stage1_problems` | canonical statement `PAYCHECK-APPROVAL-V1`, **version 2** (commits to the call-backs relied on; v1 not accepted); signatures re-verified (certified keys) and statements rebuilt from current rows and byte-compared; committed call-backs, SoD and activation conditions re-checked; sign-offs by since-revoked keys do not count until paid (C); why a state is not supported by its evidence (E) |
| `policy/views.py`, `policy/masking.py`, `policy/actions.py` | `invoice_detail`, `list_invoices`, `supplier_detail`, `allowed_actions`, `required_acknowledgements` | masked by default, account name included (F8); character-level mandate diff; `callbacks_required` / `callbacks_confirmed`; `InvoiceDetail.required_acknowledgements` is the re-derived list (R3-1); `CallbackContactView.verifiers` / `verifications_required` |
| `export/service.py`, `export/csvfile.py`, `export/manifest.py` | `create_batch`, `download`, `signature_document`, `render_csv`, `neutralise` | section 3.3; first-payment cooling-off (G) |
| `retention/service.py` | `run_retention(...)`, `purge_rejected_mandates(owner_conn, ...)` | CLI `paycheck retention run [--dry-run]` (incl. payment files after 90 days), `paycheck retention purge-rejected-mandates [--dry-run]` |
| `analytics/__init__.py` | `analytics_summary`, `cluster_explorer`, `model_card` | PCA(2) + k-means + isolation forest on at most 2 000 assessments, fixed seed, 60 s cache keyed by the newest assessment |
| `replay/seed.py`, `replay/simulate.py` | `seed_ledger`, `run_replay`, `Simulator` | `paycheck seed`, `paycheck replay` (section 9) |

## 2. HTTP API (26 routes, exactly the permissions of `ROUTE_PERMISSIONS`)

The start-up route audit of the security core passes with all 26 routes; `tests/api/test_invoices_rbac.py` proves the
role matrix for every route and role. Malformed and unknown ids are both `404` (no existence oracle, T23/C34);
historical imports are never exposed. Handlers are thin; the rules live in `ingest`/`policy`/`export`.

| Route | Permission | Behaviour beyond API.md |
|---|---|---|
| `GET /invoices`, `GET /invoices/{id}` | `invoice.read` | search uses escaped `LIKE` (`_`/`%` literal); risk sort puts unscored invoices first |
| `POST /invoices` | `invoice.upload` | `201 UploadResponse`; `duplicate_of` lists same-file and same-supplier+number invoices |
| `GET /invoices/{id}/pages/{n}` | `invoice.read` (+ `invoice.reveal` for `view=revealed`) | **new query parameter `view=redacted\|revealed`** (default `redacted`: the stored sandbox-rendered redacted preview, `404` if the document has none); response header `X-PayCheck-View: redacted\|revealed`; section 3.4 |
| `POST /invoices/{id}/reveal` | `invoice.reveal` | `RevealResponse.callback_contacts` only for purpose `callback`, and only VERIFIED, unretired numbers whose attestation verifies (N3); `expires_in_seconds` = `reveal_ttl_seconds`; `429` + `Retry-After` beyond the limit |
| `POST /invoices/{id}/fields/{field}` | `invoice.correct` | unknown field names are `404` |
| `POST /invoices/{id}/callback` | `callback.record` | step-up (`password`, `totp_code`; `401`/`423` as for approvals), every outcome signed by the performer; a pending, retired or unverifiable number `400` (a forged VERIFIED one also alerts); a REJECTED payee `409`; CONFIRMED by the uploader, the supplier's creator, the number's proposer or verifier, the payee's proposer or a repeat confirmer `403 SEPARATION_OF_DUTIES` (audited `callback.denied` with `reason` `uploader`, `supplier_creator`, `number_proposer_or_verifier`, `mandate_proposer`, `repeat_confirmer`; checked before step-up: no TOTP step consumed) |
| `POST /invoices/{id}/approvals` | `approval.stage1` or `approval.stage2`, re-checked per stage in the handler | SoD refusals `403 SEPARATION_OF_DUTIES` with a precise message, audited; stage 2 must acknowledge the list re-derived at that moment (`400` naming what is missing - `CALLBACK_NUMBER_RECENTLY_CHANGED` can appear after the analysis, R3-1) |
| `POST /invoices/{id}/reject`, `POST /invoices/{id}/reanalyse` | `invoice.reject`, `invoice.reanalyse` | reanalyse body is the route-local `ReanalyseRequest {state_version}` (as API.md) |
| `GET /invoices/{id}/audit` | `invoice.audit.read` | |
| `GET/POST /suppliers`, `GET /suppliers/{id}`, `POST .../mandates`, `POST .../mandates/{mandate_id}/activate` | `supplier.read/write`, `mandate.propose/activate` | duplicate VAT/company number `409`; webmail, already-registered or lookalike domains refused; `SupplierCreateRequest.callback_source`/`callback_source_note` (the first number is pending) |
| `POST /suppliers/{id}/contacts`, `.../contacts/{contact_id}/verify`, `.../contacts/{contact_id}/retire` | `supplier.write`, `supplier.contact.verify` (A only), `supplier.write` | all return `SupplierDetail`; propose: a number already on file for the supplier `409`, on file for another supplier `400`; verify: step-up; **each call adds one verification** and the number stays `PENDING_VERIFICATION` until `verifications_required` distinct approvers have verified it (R3-1; same request and response shape as before); the proposer and a repeat verifier `403 SEPARATION_OF_DUTIES` (audited `supplier.contact.verification_denied` with `reason` `proposer` / `repeat_verifier`, before step-up), already VERIFIED or RETIRED `409`; retire: already RETIRED `409`, retiring the last dialable number is allowed and alerts (`security.callback_number_retired`); unknown supplier/contact or a contact of another supplier `404` (section 3.2, "Verified call-back numbers") |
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

**Policy floors** (`ingest/analysis.assess_invoice`; applied after the risk engine, whatever the score, and none of
them a model feature - the feature schema is unchanged):

| Floor | When | Effect |
|---|---|---|
| P-1 | the payee is a PROPOSED mandate | held for two independent call-backs |
| P-2 (F3) | the payee is an ACTIVE mandate never provably paid | held for two call-backs; `UNPROVEN_MANDATE` (critical), acknowledgement |
| Number change (round 3, R3-1) | a P-1/P-2 invoice whose supplier had any call-back number proposed, verified or retired within `callback_number_change_window_days` (30; 0 disables) before the upload | `CALLBACK_NUMBER_RECENTLY_CHANGED` (critical), acknowledgement; re-derived at stage 2 and at export, so a number changed *after* the analysis counts too (section 3.2) |
| DMARC temperror (round 3, stream B) | the e-mail's From matched a known supplier (the provenance match, R3's `sender_domain_known`) and DMARC could not be evaluated: the `_dmarc` lookup failed temporarily | held for one call-back (two if P-1/P-2 applies); `DMARC_TEMPERROR` appears among the assessment's reasons; no acknowledgement |

The last one closes a gap of rule R3 (DMARC fail + known sender): the feature vector cannot tell a temporary DNS
error from "no record" (`dmarc_fail = 0` for both), so a spoof sent from a supplier (sub)domain whose `_dmarc` lookup
fails - by accident or because the sender arranged it - matched the supplier, showed only `DKIM_MISSING` and
`DMARC_TEMPERROR`, and went straight to READY. **Availability trade-off:** while the resolver is failing, every
e-mailed invoice from a known sender is held until a colleague's call-back confirms it; uploads without an e-mail and
senders that match no supplier are unaffected, and an aligned SPF or DKIM pass does not exempt the message (DMARC's
alignment mode is unknown without the record). The hold is settled by the call-back, not by waiting: `reanalyse` exists
only for `ANALYSIS_FAILED`, and a later field correction re-uses the verdict recorded at arrival.

### 3.2 Held-invoice resolution (call-back, maker, checker, mandate activation)

```mermaid
sequenceDiagram
    autonumber
    actor C as Clerk (maker)
    actor A as Approver (checker)
    participant API
    participant DB as PostgreSQL (DB-1..DB-12)
    C->>API: POST /reveal (purpose callback)
    API->>DB: advisory lock per user, count reveals in window, decrypt, audit bank_details.revealed
    API-->>C: details + verified numbers ON FILE (never the invoice's), re-mask after reveal_ttl_seconds
    C->>API: GET /pages/0?view=revealed (inside the window, audited bank_details.page_revealed)
    C->>C: phone the supplier on a VERIFIED number on file (its attestation re-verified)
    C->>API: POST /callback (contact_id, outcome, six checks, spoke_to, state_version, password, TOTP) - caller is not the uploader
    API->>API: pre-check state, version, payee not REJECTED, number VERIFIED + attestation, checklist, SoD (no TOTP step consumed if it cannot succeed), then step-up
    API->>DB: lock, re-check, encrypt spoke_to and notes, sign the call-back statement (Ed25519, PAYCHECK-CALLBACK-V1: payee mandate + account MAC, amount + currency, number + phone MAC, six checks, text digests, performer, time), row + checks (0013 guard), re-verify the new record
    Note over API,DB: only authentic call-backs count - payee change (PROPOSED or never-paid mandate) - HELD to HELD after the first confirmation, HELD to VERIFIED after a second one by another user (F4); any other hold - HELD to VERIFIED (DB-3)
    Note over API,DB: DENIED - never-paid payee mandate (PROPOSED or unproven ACTIVE) REJECTED, its other unpaid invoices pulled back, invoice REJECTED, security.callback_denied
    C->>API: POST /approvals (stage 1, password, TOTP, state_version)
    API->>API: pre-check state, version, SoD, authentic call-backs (no TOTP step consumed if it cannot succeed), then step-up
    API->>DB: lock, re-check, sign canonical statement v2 (Ed25519; commits to the digests of the call-back statements relied on), approval row, VERIFIED to STAGE1_APPROVED
    A->>API: POST /approvals (stage 2, acknowledged_reasons, password, TOTP)
    API->>API: SoD pre-check (not the stage-1 approver, uploader, a call-back confirmer or a corrector of payee/amount fields), else 403 + approval.denied
    API->>DB: lock invoice, supplier, mandates - acknowledgements cover required, re-derived now incl. CALLBACK_NUMBER_RECENTLY_CHANGED (DB-10, R3-1), sign, STAGE1_APPROVED to AUTHORISED (DB-2), sign the PROPOSED payee's activation statement (F1), supersede ACTIVE and activate it with activated_by = checker (DB-8), audit
```

A field correction at any point before AUTHORISED invalidates live approvals and call-backs in the same transaction
(`approval.invalidated`), then re-resolves the payee and re-scores as of submission (DB-4); a mandate it proposes is the
corrector's, and the corrector of a payee, amount or supplier field cannot be the checker (F5). Two checkers racing
are serialised by the row lock; the loser gets `409` (T16). A payee change therefore involves at least four people,
five when the number dialled was added in the application (see "Minimum people" below).

**Signed call-backs (security review round 2, N1).** A call-back row on its own proves nothing - `paycheck_app` can
insert one "by" any finance user, and the database cannot verify Ed25519. Every outcome (CONFIRMED, DENIED,
NO_ANSWER) is therefore the performer's signed attestation, made after the same step-up as an approval (same
service, lockout and one-use TOTP semantics). The call-back statement (`policy/callback_statement.py`, canonical JSON,
domain `PAYCHECK-CALLBACK-V1`):

```
{v: 1, type: "paycheck.callback", callback, invoice, outcome, supplier, payee_mandate, payee_account_mac (hex),
 amount_pence, currency, contact, contact_phone_mac (hex), checks: {six codes: bool}, spoke_to_sha256,
 notes_sha256 | null, performer, performed_at (UTC, microseconds), nonce (128 bits)}
```

`records.callbacks_for(conn, context, invoice_id)` is the **one verification path**: each loaded call-back gets
`signature_valid` = hash ok + statement rebuilt from the current rows (call-back row, its `callback_check` rows,
mandate, number, users; only the nonce - and after the retention purge the two text digests - from the stored bytes)
byte-identical + `verify_user_signature` (performer's certified key, valid at `performed_at`). Only such call-backs
count (`counts_towards`: authentic, live, CONFIRMED, six checks, the invoice's payee mandate/amount/currency, number
on file, not the uploader) - after recording, at stage 1 and 2, in the views (`callbacks_confirmed`,
`CallbackView.signature_valid` / `key_fingerprint`, re-verified on every read), in activation evidence and at export.
An invoice forced into VERIFIED with forged rows is refused at stage 1 with `409 STATE_CONFLICT` (the required
verified call-backs are missing), before any step-up. Separation-of-duties *exclusions* (uploader, repeat confirmer,
confirmer as checker) look at every live CONFIRMED row, authentic or not, as the SQL guards do.

**Approval statement version 2** adds `callbacks`: the sorted SHA-256 (hex) of every call-back statement counted
towards the requirement when the approver signed (`relied_on_callbacks`). Re-verification rebuilds the list from the
call-backs that count now (numbers on file judged as of the approval's `signed_at`), so a call-back added,
invalidated or altered after a sign-off changes the rebuilt statement; export additionally checks that each committed
call-back exists, is live and authentic, and that the committed set on its own has the required number of distinct
eligible confirmers. Version 1 statements are not accepted (there is no production data). Stage-2 activation
evidence of an invoice-sourced mandate is the call-backs that stage-2 statement committed to (two authentic
confirmations, neither by the uploader nor the activator; liveness is not required there, so whoever can set
`invalidated_at` cannot revoke a mandate's activation - the invoice's own export still requires it); supplier-page
activations list only authentic call-backs as evidence.

**Verified call-back numbers (round 2, N3 - the ghost supplier, T45/T58; round 3, R3-1 - the lone verifier, T58).**
A call-back is only as independent as the number it dials. Before, a supplier's first number was whatever its creator
typed, recorded as "verified" by that same person: one malicious clerk could onboard a supplier (or add a "new accounts
line") ringing a phone they control, and every honest colleague's call-back reached the fraudster. Now (migrations
0014 and 0016, `policy/contacts.py`, `policy/contact_statement.py`):

* a number is **proposed** - at supplier creation (`callback_source`, `callback_source_note`) or with `POST
  /suppliers/{id}/contacts` - `PENDING_VERIFICATION`, with its proposer, time, `ContactSource` and an encrypted note
  (AAD `supplier_contact/source_note_ct/<contact>`) of where it was found; a number already on file for another
  supplier is refused;
* it becomes **VERIFIED** only when **two** FINANCE_APPROVERs - neither of them the proposer, and not the same person
  twice (`supplier.contact.verify`; the proposer and a repeat verifier `403`, audited
  `supplier.contact.verification_denied` with `reason` `proposer` / `repeat_verifier`, before step-up) - have each
  looked it up in an independent source of their own and, after step-up, each signed the canonical statement (domain
  `PAYCHECK-CONTACT-VERIFICATION-V1`; one `POST .../verify` adds one verification, the number stays
  `PENDING_VERIFICATION` until the last one; "two" is `callback_number_verifiers_required`, fixed on the row as
  `verifications_required` when the number is proposed; round 3, R3-1 - below):

  ```
  {v: 1, type: "paycheck.contact-verification", supplier, contact, contact_phone_mac (hex), label,
   proposed_source, proposed_note_sha256 | null, proposer | null, proposed_at, verified_source,
   verified_note_sha256 | null, verifier | "ledger-import", verified_at, nonce}
  ```

  (each verifier's own source and encrypted note go into their `contact_verification` row; the note's AAD is
  `contact_verification/source_note_ct/<contact>/<verifier>`). Numbers of the owner-run ledger import (`paycheck
  seed`, the test kit's `seed_supplier`) are `HISTORICAL_IMPORT`, attested with the key ring's `ledger-import-signing`
  key alone (`import_contact`, owner role only; they need no user verification and show `verifications_required: 0`);
  numbers written before 0014 became pending, and so did unretired numbers that a single approver had verified
  before 0016 (their record stays as the first of the two verifications);
* `contact_problems` re-verifies a number like an activation, **every verification record on every use**
  (`verification_problems`): hash, statement rebuilt from the current rows (only the nonce from the stored bytes)
  byte-identical, signature (that verifier's certified key valid at that record's `verified_at`, or the import
  key), rules (verifier is not the proposer; the import attests only imported numbers); then that the distinct
  verifiers other than the proposer are at least `required_verifiers` = max(setting, the row's
  `verifications_required`) - else `contact_verifications_missing` - that `verified_at`/`verified_by` are the last
  record's, and that the ciphertext still decrypts to the number its blind index names. It runs on every call-back,
  view (`CallbackContactView.signature_valid`), reveal and history build;
* a call-back may dial only a **VERIFIED, unretired number whose attestation verifies** (`400`; a VERIFIED number whose
  attestation fails also raises `security.signature_invalid`, `stage: contact`). **Retiring** (`.../retire`, reason
  encrypted, never audited) is final; confirmations made through a number *before* it was retired stay valid evidence
  (`CallbackRow.number_valid`: verified before the call, not retired then). One person may retire a number - also the
  supplier's last dialable one - but that case is a security event: `supplier.contact.retired` carries
  `last_verified: true` and `security.callback_number_retired` (`severity: critical`) is appended, because the
  supplier can then not be called back until two approvers have verified a replacement;
* **confirmer exclusions** (Python `counts_towards` / `record_callback`, SQL `callback_sod_guard` and the counting
  functions): the uploader, the supplier's creator, the proposer and **every verifier** of the number dialled, the
  proposer of the payee mandate, a repeat confirmer; the checker is never a confirmer (unchanged).

**Two-person verification and the number-change hold (round 3, R3-1 - the lone verifier, T58).** With one verifier
per number, one dishonest FINANCE_APPROVER and an outside fraudster were enough: an honest clerk proposes the
fraudster's "new direct line" (taken, as asked, from a compromised supplier mailbox); the approver "verifies" it alone
and retires the genuine number; honest colleagues dial the only verified number and the fraudster confirms the mule
account twice; honest stage 1; the approver gives stage 2. The number on file is the trust anchor of the out-of-band
check, so changing it now takes two decisive insiders:

1. *Two verifiers* (above). The ported PoC fails at the single verification: the number is still pending, nothing is
   revealed for the call-back, no call-back can be recorded and nothing can be signed
   (`test_r3_one_dishonest_approver_is_no_longer_enough`).
2. *The sequence is held and must be acknowledged.* An invoice that changes who is paid (P-1 or P-2) for a supplier
   whose call-back numbers changed - any number proposed, verified by anyone, or retired - within
   `callback_number_change_window_days` (30) before the upload carries `CALLBACK_NUMBER_RECENTLY_CHANGED` (critical;
   a policy floor of `assess_invoice`, section 3.1). `policy/acknowledgements.stage2_acknowledgements` re-derives it
   from the window's start **up to the moment of the stage-2 signature**, so "call our new number" *after* the
   analysis is caught as well: stage 2 refuses without the acknowledgement (`400`), `InvoiceDetail.
   required_acknowledgements` shows it, and export re-checks it as of the stage-2 `signed_at`
   (`acknowledgement_missing`). A new supplier's first payment inside the window carries it too - its only numbers
   are new. The acknowledged code is inside the signed approval statement.
3. *Retiring the last dialable number alerts* (above).
4. *The verifier is not excluded from stage 2* - a deliberate choice. A verifier confirms nothing and can never
   confirm through the number; with two verifiers a lone verifier-checker can no longer make a number dialable; and
   the checker of such an invoice signs an explicit acknowledgement of the number change. Excluding verifiers from
   stage 2 would raise the minimum to six people and would not remove the two-insider residual (two approvers verify,
   a third - shown two genuine, signed confirmations - signs).

What remains is stated honestly by a test: **two colluding approvers who both verify a number the fraudster answers
still succeed** through honest colleagues (`test_r3_two_colluding_approvers_still_succeed`) - with the sequence on the
record (two signed verifications, the retirement, the acknowledged reason).

**Minimum people.** Paying through a call-back number that was added in the application - every new supplier, and
every replacement number - needs at least **five** distinct people, with every permitted overlap: (1) the maker - a
clerk who creates the supplier, proposes its number and its mandate, uploads the invoice and gives stage 1; (2) an
approver who activates the mandate (proposer != activator), gives one of the two verifications and gives stage 2 (the
checker may be a verifier and the activator: neither confirms anything); (3) a second approver who gives the other
verification (a repeat verifier is refused); (4) and (5) two confirmers, distinct from each other (repeat confirmer)
and from (1) (uploader, creator, number and mandate proposer), (2) and (3) (number verifiers; the checker is no
confirmer). Pinned by `test_n3_minimum_people_is_five_for_a_new_number`, which tries every cheaper overlap. A payee
change confirmed through a number of the owner-run ledger import needs **four** (uploader and maker; checker; two
confirmers), as before. The ghost-supplier attack of one clerk with deceived colleagues fails at the very first
call-back: nobody can dial the clerk's number until two approvers have verified it independently
(`test_n3_one_clerk_cannot_pay_a_ghost_supplier_through_deceived_colleagues`). The cheapest collusions are two
insiders: two approvers who both verify a number the fraudster answers, or two confirmers who both lie.

**DENIED on a never-paid payee (round 2, N5).** A DENIED call-back rejects the payee mandate whenever it has never been
paid - PROPOSED, or ACTIVE but not proven paid by `mandate_paid_before` (the P-2 hold exists precisely because such a
mandate may be a mule activated from the supplier page). The previous mandate is **not** restored (the supplier has no
verified mandate until a new one is verified); every other unpaid invoice paying the rejected mandate is pulled back in
the same transaction - its call-backs and approvals invalidated, AUTHORISED -> REJECTED, every other open state -> HELD
(`cause: payee_mandate_rejected`) - and call-backs to a REJECTED payee are refused (`409`), so those invoices stay
blocked until their bank details are corrected or they are rejected. `mandate.rejected` carries `previous_status`;
`security.callback_denied` (critical) carries `mandate_rejected`, `mandate_status`, `invoices_held`,
`invoices_rejected`. The rejected mandate's blind index keeps feeding mule detection (R7). In SQL,
`mandate_rejection_guard` (0014) allows ACTIVE -> REJECTED only without any BATCHED invoice or batch item and only with
a signed DENIED call-back on it. A paid ACTIVE mandate is never rejected (the denial voids that invoice only).

**Sign-offs by a since-revoked key (round 2, C).** (1) Until an invoice is BATCHED, an approval or call-back whose
signer's key has been revoked since does not count: `CallbackRow.trusted_at`, `ApprovalRow.trusted`; the views show it
`signature_valid: false` and do not count it in `callbacks_confirmed`; stage 1/2 refuse; stage 2 also re-verifies the
stage-1 approval (`stage1_problems`); export refuses with `signature_key_revoked` / `callback_key_revoked`; the SQL
counting functions ignore call-backs whose key is revoked. Rebuilding which call-backs an approval relied on judges
keys as of its `signed_at`, so the statement still matches and the precise problem is reported. Mandate activations
are exempt (judged as of their stage 2). (2) `policy/revocation.py` is registered with `paycheck.auth.hooks` when a
`WorkflowContext` is built: inside the revoking transaction it invalidates every live call-back and approval signed
with the revoked key on unpaid invoices, every approval committing to such a call-back and the stage 2 standing on an
invalidated stage 1 (`approval.invalidated` / `callback.invalidated`, `cause: signer_key_revoked`), then restates each
invoice (`policy/invalidation.restate`: AUTHORISED -> REJECTED, STAGE1_APPROVED -> HELD [-> VERIFIED] or READY,
VERIFIED -> HELD, HELD refreshed). A listener exception rolls the revocation back. The hook registry is
process-wide; one dispatcher runs the context registered for the revoking connection's database only. The `paycheck`
CLI is such a process too (residual R26): `paycheck user reset-password` - the only CLI command that revokes a key;
`replay` re-keys its simulated users through its own context - calls `CliContext.workflow()` first, which builds a
`WorkflowContext` without loading the model and so registers the listener; a context that cannot be built fails the
command before anything is revoked. A tripwire test keeps future revoking commands to the same rule.

**Forced states (round 2, E).** Stage 1 of a VERIFIED invoice and stage 2 of a STAGE1_APPROVED one re-derive what the
state claims from authentic, counting evidence (`callback_evidence_problems`, `stage1_problems`); an invoice whose state
it does not support - forced with database credentials, or left behind by a revoked signer - is refused (`409`) and a
critical `security.signature_invalid` (`stage: approval`, `approval_stage`, PII-free `problems` such as
`callback_missing`, `callback_invalid`, `callback_key_revoked`, `callback_number_invalid`, `stage1_signature_invalid`,
`stage1_statement_mismatch`, `stage1_key_revoked`) is appended once per attempt in its own transaction. Export's
`security.signature_invalid` (`stage: export`) now carries `severity: critical` too.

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
        API->>DB: payment_problems - both signatures (certified keys), statements v2 rebuilt and byte-compared, SoD, acknowledgements, committed call-backs (exist, live, signed and unaltered, enough on their own), payee mandate's signed activation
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
batch items is the database backstop against paying twice. Not payable - skipped by a routine run, `409` when selected
explicitly - is an invoice whose payee is no longer the supplier's ACTIVE mandate, a non-GBP or non-UK payee and (round
2, G) a never-paid mandate activated less than `new_payee_cooling_off_hours` ago (first-payment cooling-off,
`PAYCHECK_NEW_PAYEE_COOLING_OFF_HOURS`, default 24; 0 in the test suite and the corpus replay).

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
    ING->>PS: n.png and n.redacted.png (exclusive create; a non-empty redacted set must be one per page, else bad_preview)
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
* **Fail closed.** A non-empty redacted set that is not exactly one bounded PNG per page fails the analysis
  (`bad_preview`) before anything is written; if the sandbox supplies no redacted set at all, only the originals are
  stored (`PageStore.save` accepts an empty set) and the page has no redacted preview. A document without a stored
  redacted preview (analysed before the sandbox produced them, or without a redacted set) is `404` "preview
  unavailable" - never the original - until it is analysed again (re-upload or re-analysis then adds the missing
  files; existing files are never overwritten). A symlink planted as `<n>.redacted.png` is refused (`O_NOFOLLOW`).
  Retention deletes both files with the document.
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
| DB-3 call-back before VERIFIED / maker sign-off on held invoices, number on file, exact mandate, amount and currency; **two** independent confirmers (neither the uploader) for a payee change, one (not the uploader) for any other hold (F4) | `callbacks.record_callback` (uploader / repeat confirmer refused, `callback.denied`), `records.callbacks_required` + `confirming_users` (authentic call-backs only, N1) | `callback_guard`, `confirmed_callback_by` in `invoice_guard`; 0007: `callback_sod_guard`, `invoice_callback_guard` with `confirmed_callback_users` / `payee_changing` (re-derived from mandate status, paid history and the assessment's reasons, not from a flag); 0013: both count only signed rows of the invoice's currency | flows (number on file, DENIED, two call-backs), e2e held path, review regressions, round 2 |
| N1 (new) every call-back outcome is its performer's signed attestation; only call-backs whose signature and rebuilt statement verify count; approvals (statement v2) commit to the call-backs relied on | **authoritative** (the database cannot verify Ed25519): `records.callbacks_for` (`signature_valid` on every load) + `counts_towards`, used by `record_callback`, `approve` (stage 1 and 2: `409` while verified call-backs are missing), `views`, `activation_problems` (evidence) and `payment_problems` (committed call-backs exist, are live, authentic and enough on their own; rebuilt statement catches added/invalidated/altered ones) | 0013 `callback_statement_guard` (statement + hash + signature + the performer's live key required; statement must describe the row; immutable except `invalidated_at` once and the retention purge; no delete), `callback_check_guard` (each check equals the signed value; immutable); `confirmed_callback_by` / `confirmed_callback_users` ignore unsigned rows | `test_review_round2.py` (forgeries, alterations, insertion/invalidation after sign-off, key binding, activation evidence), units, API step-up test |
| N3 (new) a call-back dials only an independently verified number on file; its confirmer is independent of the uploader, the supplier, the number and the payee | `contacts.verify_contact` (FINANCE_APPROVER, verifier != proposer, step-up, signed `PAYCHECK-CONTACT-VERIFICATION-V1`; two of them since round 3 - next row), `contact_statement.contact_problems` (on every call-back, view, reveal and history build), `record_callback` (`400` pending / retired / unverifiable + alert; `403` for each exclusion), `records.counts_towards` (`number_valid`, `excluded_confirmers`) | 0014 `supplier_contact_guard` (pending on insert, HISTORICAL_IMPORT owner-only, immutable but for one verification with its record and one final retirement, no delete), `contact_verification_guard` (hash, verifier's live key, FINANCE_APPROVER, verifier != proposer, statement describes the number, immutable), `callback_verified_number_guard`, `callback_sod_guard` (+ creator, number proposer/verifier, mandate proposer); `confirmed_callback_by` / `confirmed_callback_users` mirror `counts_towards` (uploader included, revoked keys excluded) | `test_review_round2_phase2.py` (ghost supplier, planted numbers, exclusions, minimum people), `tests/db/test_verified_numbers_db.py`, suppliers API |
| R3-1 (round 3) a number added in the application is VERIFIED only by two distinct FINANCE_APPROVERs, neither its proposer; every verifier is excluded from confirming through it | `contacts.verify_contact` (one verification per call; proposer / repeat verifier `403`; VERIFIED with the last required one; verify-after-write), `contact_statement.contact_problems` (every record re-verified on every use; `required_verifiers` = max(setting, row) distinct verifiers, else `contact_verifications_missing`), `records.excluded_confirmers` (all verifiers), `Settings.validate_for_production` (refuses fewer than 2) | 0016: `contact_verification` one row per verifier (unique `(contact_id, verifier_id)`, at most one import record), `supplier_contact.verifications_required` (1..5, default 2, immutable), `contact_verification_guard` (another user each time, never the proposer), `supplier_contact_guard` (VERIFIED only with the last record and at least `verifications_required` distinct verifiers), `contact_fully_verified` / `contact_verified_by_user` used by `callback_verified_number_guard`, `callback_sod_guard`, `confirmed_callback_by`, `confirmed_callback_users` | `test_review_round3.py`, `test_n3_...` (phase 2 file), `tests/db/test_verified_numbers_db.py` |
| R3-1 (round 3) a payee change right after a call-back-number change is held and acknowledged | `analysis.assess_invoice` (floor, reason first), `acknowledgements.stage2_acknowledgements` (re-derived at stage 2: `approve` refuses with `400`; views), `verification.payment_problems` (as of the stage-2 signature: `acknowledgement_missing`) | DB-10 for the codes the assessment recorded; the re-derived code is in the signed statement only (the database cannot evaluate the window) | `test_r3_a_recent_number_change_must_be_acknowledged_at_stage_2`, `test_r3_no_reason_without_a_payee_change_or_outside_the_window` |
| DMARC temperror (round 3, stream B) a known sender whose DMARC policy could not be fetched is held | `analysis.assess_invoice` (`hold_required` forced, reason `DMARC_TEMPERROR`, no acknowledgement); released by a call-back like any other hold (DB-3) | `invoice_guard` / `invoice_callback_guard` treat it as any held invoice | `test_r3_a_known_sender_whose_dmarc_policy_cannot_be_fetched_is_held` |
| N5 (new) a DENIED call-back rejects a never-paid payee and pulls back its other unpaid invoices; no automatic restoration | `callbacks._reject_unproven_payee` + `invalidation.pull_back_payee_invoices`; `record_callback` refuses a REJECTED payee | 0014 `mandate_rejection_guard` (ACTIVE -> REJECTED only unpaid and with a signed DENIED call-back) | `test_n5_...`, db test |
| C (new) until paid, a sign-off by a since-revoked key does not count; revocation restates the invoices it signed for | `records` (`trusted_at`, `ApprovalRow.trusted`), `verification` (`approval_valid`, `stage1_problems`, `committed_callback_problems`, `payment_problems`), `revocation.on_signing_key_revoked` via `paycheck.auth.hooks` - registered by the API's context and by `paycheck.cli.CliContext.workflow()` before a CLI command revokes (R26) | counting functions skip call-backs with a revoked key (0014); `approval_guard` / `callback_statement_guard` refuse new sign-offs with a revoked key | `test_c_...` (no hook: views, stage 1, export; hook: restatement, fail-closed abort; activation exempt); `test_r26_...` (CLI password reset restates; tripwire for new revoking commands) |
| E (new) stage 1/2 never act on a state its evidence does not support | `approvals._check` -> `EvidenceMissing` (`409`) + critical `security.signature_invalid` (`stage: approval`) | DB-3 / `invoice_callback_guard` (count only) | `test_e_...`, `test_c_...` |
| DB-4 terms frozen with live approvals / after AUTHORISED | `corrections.correct_field` invalidates approvals and call-backs before rewriting terms; `CORRECTABLE_STATES` excludes AUTHORISED | `invoice_guard` (terms) | security (amount tampering, payee swap) |
| DB-5 one batch per invoice, items equal authorised terms, payee ACTIVE | `export.create_batch` (row locks, re-verification) | `UNIQUE (invoice_id)`, `batch_item_guard` | security (double export) |
| DB-6 audit append-only, hash-linked | `AuditEvents.flush` appends last inside the business transaction (security core's `ChainedAuditLog`) | `audit_append_guard`, `forbid_mutation` triggers | every flow checks its events |
| DB-7 toxic role pairs | security core (not touched here) | `user_role_guard` | - |
| DB-8 mandate ACTIVE only by dual control **and a signed activation** (F1) | `suppliers.activate_mandate` (activator != proposer, step-up, approver role, audited refusal) and stage-2 activation with `activated_by` = checker both sign the activation statement (`policy/activation.py`); `activation_problems` re-verifies at ingestion (unverified = no mandate + `security.signature_invalid`), in views (never the trusted side of the diff) and at export (batch refused) | `mandate_guard`, `bank_mandate_one_active`; 0006: `mandate_activation` (append-only for the app role, `mandate_activation_guard`: hash, key of the activator, roles, proposer != activator, imports owner-only) and the deferred `mandate_activation_required` (becoming ACTIVE needs the matching record at commit) | suppliers API, flows, review regressions |
| DB-9 historical imports by owner only | `replay/seed.py` writes them only through `ledger/owner.owner_connection()`; the web app has no path | `historical_import_guard` | ledger |
| DB-10 (new) stage-2 APPROVE acknowledges every required reason | `approve` (`400` listing what is missing); export re-checks via the signed statement's `acknowledged` list | deferred constraint trigger `approval_acknowledgement_guard` (0003) | flows, units |
| DB-11 a live signing key is certified, its identity immutable, revocation final | security core (not touched here); every workflow signature - approvals, activations, call-backs, number verifications - is verified through `verify_user_signature` (certified key of that user, valid when signed) | 0011 (`user_signing_key_live_is_certified`, `signing_key_guard`) | security core; round-2 key-binding tests |
| DB-12 no function can be redirected by a temporary relation | - | 0020 pins `search_path` on every function; every function of 0013/0014/0016 declares `SET search_path = paycheck, pg_temp` itself | `tests/db/test_function_hardening.py` |
| P-1 a PROPOSED payee is always held for two independent call-backs | `analysis.AssessmentOutcome.hold_required` (whatever the score) | `invoice_callback_guard`; DB-8 (activation needs the call-back-verified authorised invoice) + DB-5 (payee must be ACTIVE) | flows, replay |
| P-2 the first payment to an ACTIVE mandate never paid before is held as `UNPROVEN_MANDATE` (acknowledgement required) for two independent call-backs, however the mandate was activated (F3). "Paid" = a BATCHED **historical import** (owner-only, DB-9) or an item listed in a **payment batch whose manifest signature verifies** under the export key (variant A) - never an uploaded invoice's state or a batch row as such | `analysis.resolve_payee` (`repository.mandate_paid_before(conn, keyring, ...)`) + `assess_invoice` (reason first, contribution 1.0); `records.payee_changing` (same rule) at call-back, stage 1/2, views and export - authoritative | `payee_changing` in `invoice_callback_guard` (0013: counts only historical imports and batch items - it cannot verify a manifest; also true while the assessment records `UNPROVEN_MANDATE`) | flows (follow-up of a bank change), review regressions, round 2 (fabricated batch proves nothing, genuine export does; DB-9 insert/relabel refused) |
| F9 an e-mail vouches only for a document it carried | `assess_invoice`: a non-empty `ProvenanceReport.attachment_sha256` without the document's SHA-256 adds `DOCUMENT_NOT_IN_EMAIL` and builds the features with no e-mail (empty list = unknown, unchanged) | - | review regressions |
| C32 bank details masked unless revealed (incl. page pixels; the account name shows only each word's first letter, F8) | `views` masking, `reveal` (audited, rate-limited), `pages` (stored sandbox-rendered redacted bytes, `404` if absent, reveal window) | column grants; ciphertext only at rest | API reveal and pages tests, page-store units |
| C44 no hostile-content decoder in the key-holding process | the API stores and serves preview bytes only; no Pillow/PDF import (fresh-interpreter test) | - (process boundary; Pillow absent from the API image) | `test_the_api_process_never_imports_an_image_decoder` |
| Storage limitation of payment files (0005) | `run_retention` purges CSVs after `payment_export` days; `download` refuses purged batches | `file_purged_at` column grant only; `payment_batch_guard` (immutable batch, irreversible purge) | `test_retention.py` |
| Payment files encrypted at rest | `create_batch` writes AES-256-GCM ciphertext (`FieldContext("payment_batch", "file", <batch public id>)`) named by its SHA-256; the manifest's `file_sha256` stays the plaintext digest; `download` checks name, tag and plaintext digest | - (keys never reach the database) | exports API (no plaintext at rest, tampered ciphertext refused and audited) |
| C21 free text encrypted at rest (0004) | `corrections` / `approvals` write only `reason_ct` / `comment_ct` (AAD = row public id) | plaintext columns dropped; `field_correction_reason_encrypted` CHECK on every new row; migration refuses to drop legacy plaintext without an explicit opt-in | `test_free_text_encryption.py` |

## 5. Security controls in this scope (by threat)

| Threat | Control here |
|---|---|
| T03/T07 call-back to an attacker's number | only numbers on file that two approvers other than the proposer independently verified (numbers of the ledger import: the import key) - signed attestations re-verified before every call-back, view and reveal (N3, R3-1) - are dialled or revealed; numbers printed on the invoice are never offered (`PHONE_MISMATCH` warns); one phone cannot be on file for two suppliers |
| T45/T58 ghost supplier (its first payment; its call-back number) | its creator, the proposer and every verifier of its number and the proposer of its mandate can never confirm its call-backs; its first payment is held for two independent confirmations (P-2); a DENIED call-back rejects its never-paid mandate (N5); first-payment cooling-off at export (G) |
| T58 lone verifier (R3-1): one dishonest approver makes the fraudster's number the one on file | two distinct verifying approvers per number; a payee change within 30 days of a number change carries `CALLBACK_NUMBER_RECENTLY_CHANGED` (acknowledged at stage 2, re-derived there and at export); retiring the last dialable number raises `security.callback_number_retired`; residual: two colluding approvers |
| T01 exact-domain spoof while the DMARC policy cannot be fetched | policy floor: a known sender with `DMARC_TEMPERROR` is held for a call-back (stream B, round 3); rule R3 covers the DMARC fail |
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
| T41/T42 collusion, rubber-stamping | a payee change needs at least four people, five through a number added in the application (section 3.2, "Minimum people"): the uploader, two independent call-back confirmers through a number two approvers verified (or the ledger import attested), and a checker who is none of the confirmers or the uploader (F4, N3, R3-1); residual: two colluding approvers or two lying confirmers; the corrector of payee/amount fields is not the checker (F5); planted signing keys do not verify (F2); mandatory acknowledgements (DB-10); step-up (password + fresh TOTP) for every signature - approvals, activations and, since round 2, every call-back |
| T03/T41 call-backs forged with the application's database credentials (N1) | each outcome signed by its performer (`PAYCHECK-CALLBACK-V1`, certified key, step-up); counted only after signature + rebuilt-statement verification on every load; approval statement v2 commits to the call-backs relied on, export re-checks them; 0013 binds each row to its performer's live key and makes it immutable |
| T03/T09 "paid before" faked with fabricated invoices and batches (variant A) | P-2 accepts only owner-written historical imports or items of a batch whose manifest signature verifies |
| T08/T17 a compromised or departed signer (C) | a sign-off by a since-revoked key stops counting until the invoice is paid; the revocation itself invalidates it and restates the invoices concerned, audited |
| T13 model silently removed or swapped (B7) | a strict deployment refuses to start without its allow-listed model; break-glass only explicitly, CRITICAL log + audit at every start |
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

162 workflow-owned tests (129 marked `security`), real PostgreSQL (`@pytest.mark.db`) and the real sandbox:

| File | Tests | Covers |
|---|---|---|
| `tests/workflow/test_workflow_flows.py` | 8 | benign and held paths (two independent signed call-backs, signed activation, the follow-up held as `UNPROVEN_MANDATE` until the first payment), DENIED call-back, number on file, SoD errors, ML acknowledgement, corrections, F5 dedupe |
| `tests/workflow/test_review_regressions.py` | 11 | the security review's PoCs ported, each now failing to exploit: F1 bare activation UPDATE refused at commit, activation records append-only and imports owner-only, forged activation = no mandate at ingestion (+ event), tampered activation refuses the export; F2 planted (fake-certified) key - approval invalid, shown `uncertified`, export refused; F3 supplier-page mandate held as unproven; F4 uploader refused (Python + SQL), one confirmation leaves it HELD, direct HELD to VERIFIED refused; F5 corrector is the proposer and cannot be the checker (Python + SQL); F8 masked account name; F9 document not in the e-mail (3 cases) |
| `tests/workflow/test_review_round2.py` | 17 | round 2, phase 1: N1 - the PoC's unsigned rows refused by the database; well-formed forgeries (perfect statement, real key id, made-up signature; every DB guard accepts them) show 0 confirmed and `signature_valid: false`, stage 1 `409`, export refused even with forged approvals, mule never activated; a genuine call-back altered afterwards stops counting (outcome, check, amount, contact, performer, time, free text: 7 cases); a genuine call-back added - or one invalidated - after stage 2 breaks export verification (activation unaffected by invalidation); activation evidence counts only authentic call-backs (stage-2 commitment and supplier page); the DB binds each row to its performer's live key, refuses mismatched statements and checks, keeps everything immutable, allows only the retention purge (attestation still verifies); legacy unsigned rows never count (Python + SQL); step-up and signature for every outcome; approval statements are v2. Variant A - a fabricated AUTHORISED to BATCHED invoice with a fabricated batch does not prove a payment (SQL mirror fooled, Python not), a genuine export does; the app role can neither insert nor relabel a historical import (DB-9) |
| `tests/workflow/test_workflow_security.py` | 5 | stage-2 race, double export, amount tampering, payee swap, forged signature |
| `tests/workflow/test_ledger.py` | 6 | row-bound encryption, matching order, lookalikes, history window, mule detection, directory |
| `tests/workflow/test_ingest.py` | 4 | latency through the real sandbox, sender-free e-mail evidence, failure + re-analysis, upload validation |
| `tests/workflow/test_retention.py` | 3 | files, previews (incl. redacted), call-back PII and sessions purged; payment files after 90 days with the signed batch kept, refused download audited, purge irreversible; owner-only rejected-mandate purge |
| `tests/workflow/test_workflow_units.py` | 16 | CSV neutralisation, approval statement v2 (call-back commitment, v1 refused), call-back statement (canonical, binds every attested fact), storage, masking, correction validation |
| `tests/workflow/test_redaction.py` | 8 | stored-bytes model: redacted previews 0600 next to originals, first analysis wins, one bounded PNG per page or nothing written, no fallback to the original (incl. planted symlink), deleted together |
| `tests/workflow/test_free_text_encryption.py` | 2 | reason/comment ciphertext bound to their rows, no plaintext columns or audit text; 0004 refuses to discard legacy plaintext without opt-in |
| `tests/api/test_invoices_api.py`, `_rbac.py`, `_pages.py`, `_model_startup.py` | 8 + 5 + 6 + 7 | upload validation, IDOR/404, reveal audit and limit, call-back step-up over HTTP (`422` without, `401` wrong password, TOTP replay refused, `signature_valid` + fingerprint shown), role matrix, exactly the stored sandbox bytes served (pixels black over fields and regions, nothing else changed, route CSP kept), `404` without a redacted preview, mismatched previews fail the analysis, reveal-window enforcement, settings-driven limits, no parser-stack import in a fresh API interpreter, model start-up modes (absent audited once per start; strict deployment refuses without its model - absent or garbage `CURRENT`; break-glass runs rules-only with CRITICAL log + audit; prod is strict) |
| `tests/workflow/test_review_round2_phase2.py` | 13 | round 2, phase 2 (updated for round 3): N3 ghost supplier with deceived colleagues (nothing dialable, proposer cannot verify, nothing to sign or pay), **minimum five people for a new number** (every cheaper overlap refused, a repeat verifier included), creator / number proposer and every verifier / payee proposer never confirm, a planted number (a forged pair of records, a single forged record on a row claiming to need one, or VERIFIED without any) shown invalid, not revealed, refused with an alert; N5 port of the reviewer's PoC (mule rejected, no restoration, AUTHORISED and HELD invoices pulled back, no call-back to a rejected payee, R7 keeps the account); C without the hook (views, stage-1 alert, export refusal), with the hook (restatement of VERIFIED, STAGE1_APPROVED, AUTHORISED; audited), fail-closed abort, activation exempt; E forced VERIFIED refused and alerted once; G cooling-off |
| `tests/workflow/test_review_round3.py` | 10 | round 3: R3-1 - the reviewer's PoC ported (one dishonest approver: the number stays pending, nothing revealed, no call-back, nothing signed; the last-number retirement alert); the two-verifier happy path (wire fields, audit details, repeat verifier refused); **two colluding approvers still succeed** (the residual, pinned); `CALLBACK_NUMBER_RECENTLY_CHANGED` at analysis and re-derived at stage 2 (refused without the acknowledgement) and export; no reason without a payee change or outside the window; imported numbers unaffected; production refuses a single verifier. Stream B - a known sender whose `_dmarc` lookup fails is held, one call-back settles it, DMARC fail and unknown senders behave as before. R26 - `paycheck user reset-password` restates what the revoked key signed (with no context registered beforehand); a tripwire for new revoking CLI commands |
| `tests/db/test_verified_numbers_db.py` | 15 | 0014/0016 in SQL alone: the counting functions mirror `counts_towards` (uploader, creator, proposer, either verifier, payee proposer, revoked key; numbers pending / with a single verification / without record / verified after the call / retired before or after), `supplier_contact_guard` (VERIFIED only with the last record and two different verifiers), `contact_verification_guard` (repeat verifier refused), `callback_verified_number_guard`, `mandate_rejection_guard` |
| `tests/replay/test_replay_simulator_batches.py` | 1 | corpus-B finding F: an invoice whose payee was superseded is not payable; the simulator no longer asks for an empty batch |
| `tests/api/test_suppliers_api.py`, `test_exports_api.py`, `test_analytics_api.py` | 8 + 3 + 2 | onboarding refusals, dual control, call-back numbers over HTTP (wire shape incl. `verifiers` / `verifications_required`, pending first number, clerk `403`, proposer `403` audited without burning the TOTP step, two verifications by two approvers, repeat verifier `403`, duplicates `409` / another supplier's number `400`, `HISTORICAL_IMPORT` `422`, retirement final, no free text in the audit), export/download/signature (no plaintext file at rest, tampered ciphertext refused and audited, a hostile payee's two-call-back path through a number verified by two other approvers), analytics |
| `tests/e2e/` | 3 | end-to-end HTTP journeys: benign payment, held change confirmed by two independent, signed call-backs with step-up (a call-back without step-up `422`; the uploader's refused with `403 SEPARATION_OF_DUTIES`) and activated, fraud denied |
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

Security review round 2, phase 1 (25 Nov 2026): `pytest tests/workflow` - 80 passed; `pytest tests/api tests/e2e
tests/db` - 124 passed (includes the other owners' suites there); `pytest tests/replay` - 1 passed, **identical outcome** (TP 2, FN 0, FP 1, TN 37; 38 BATCHED,
2 REJECTED; 5 batches; no simulated step refused - call-backs now step up with the simulated clock exactly as
approvals do, so the replay stays deterministic). One-off 130-row replay (not committed): six genuine payee changes
paid, each stage-2 statement committing to two signed, verifying call-backs; 25 call-backs recorded, none unsigned;
every ACTIVE mandate's activation verifies; no step refused. The reviewer's `/tmp/review/test_r2_forged_callbacks.py`
now fails at its first forged INSERT (`a call-back must carry its performer's signed statement`). Mutation check:
trusting every signed-looking call-back row fails 9 of the 17 round-2 tests; skipping only the Ed25519 check (or
only the manifest signature) fails the forgery, activation-evidence and variant-A tests.

Security review round 2, phase 2 (25 Nov 2026): `pytest tests/workflow tests/api tests/e2e tests/replay tests/db
tests/security/test_rbac_policy.py` - **326 passed** (includes the other owners' suites in tests/api and tests/db;
`test_rbac_policy.py` now passes - the three contact routes are mapped); `tests/traceability` (lead) 26 passed - its
call-back refusal order is unchanged because the new number guard sorts after 0013's. Replay of 40 rows: identical
outcome (TP 2, FN 0, FP 1, TN 37; 38 BATCHED, 2 REJECTED; 5 batches; no step refused). One-off 160-row replay (not
committed): TP 17, FN 2, FP 9, TN 132; 141 BATCHED, 19 REJECTED, 14 batches, **no step refused**, nothing left
AUTHORISED. The reviewer's `/tmp/review_b/poc_model_absent.py` now raises `ConfigurationError` at start-up (after
auditing `security.model_absent`); `/tmp/review/test_r2_p2_denied.py` is ported as
`test_n5_denied_rejects_the_never_paid_active_mandate_and_pulls_back_its_invoices`. `ruff` clean, `mypy` clean on every
changed module (remaining mypy findings in `paycheck/provenance`).

Security review round 3 (26 Nov 2026): `pytest tests/workflow tests/db tests/traceability` - **158 passed**; `pytest
tests/api tests/e2e tests/replay` - **161 passed** (both include the other owners' suites in those directories; nine of
the security core's `tests/api/test_auth_*` tests failed in one run while that owner's files were being edited and
passed, unchanged on my side, in the next). Replay of 40 rows: identical outcome (TP 2, FN 0, FP 1, TN 37; 38 BATCHED,
2 REJECTED; 5 batches; no step refused; median 639-656 ms). The reviewer's `/tmp/review/test_r3_lone_verifier.py`, run
as it is, now fails at its first call-back (`This number has not been independently verified yet`) - the single
verification left the number pending; it is ported as `test_r3_one_dishonest_approver_is_no_longer_enough`. Checked
that each new test fails without its fix: the DMARC test (the spoof from the supplier subdomain is READY), the R26
test (the invoice stays VERIFIED and the listener logs "without a workflow context"). `ruff` clean, `mypy` clean on
every changed module (remaining findings in `paycheck/provenance`).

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
activated_at, nonce}`; evidence `{"invoice", "stage2_statement_sha256"}` (stage 2; since round 2 the call-backs that
stage-2 statement commits to are the evidence), `{"callbacks": [...]}` (supplier page: live, authentic CONFIRMED
call-backs recorded against the mandate, usually none) or `{"import": ...}` (`paycheck seed`, signed with
`keyring.signing_key("ledger-import-signing")`).

Migration `0007_callback_separation_of_duties.sql` (F3/F4/F5): `confirmed_callback_users`, `payee_changing`,
`invoice_callback_guard` (transitions to VERIFIED / STAGE1_APPROVED / AUTHORISED need 2 resp. 1 independent
confirmers; AUTHORISED: checker not a confirmer), `callback_sod_guard` (uploader / repeat confirmer),
`approval_sod_guard` (stage-2 APPROVE not by a corrector of `sort_code, account_number, iban, account_name,
total_amount, currency, supplier_name, vat_number, company_number`, nor by a confirmer). Every new function declares
`SET search_path = paycheck, pg_temp` (F7).

Migration `0013_signed_callbacks.sql` (security review round 2: N1, variant A):

1. `callback_verification.currency` (char(3); completes the binding of `amount_pence`), `statement`,
   `statement_sha256`, `signature` (64 bytes), `signing_key_id` (FK `user_signing_key`); unique partial index on
   `statement_sha256` (approval statements v2 commit to call-backs by that digest). Rows from before 0013 keep NULLs.
2. `callback_statement_guard` (BEFORE INSERT/UPDATE/DELETE; sorts after `callback_guard` and `callback_sod_guard`,
   so their precise refusals come first): an INSERT needs all four attestation columns and the currency;
   `sha256(statement) = statement_sha256`; the key belongs to `performed_by`, is live and was created no later than
   `performed_at`; currency = the invoice's; the mandate's supplier = the number's supplier; the statement parses and
   describes this row (`v`, `type`, call-back, invoice, outcome, mandate + account MAC, number + phone MAC, amount,
   currency, performer, `performed_at`, six checks). UPDATE: every attested column and the attestation are
   immutable; `invalidated_at` set once; `pii_purged_at` set once, and `spoke_to_ct` / `notes_ct` may only become NULL
   together with it (the retention purge). DELETE refused (even for the owner).
3. `callback_check_guard`: a check row must equal `statement -> checks -> code`; UPDATE/DELETE refused.
4. `CREATE OR REPLACE` `confirmed_callback_by` (DB-3 in `invoice_guard`, `mandate_guard`) and
   `confirmed_callback_users` (`invoice_callback_guard`): only signed rows of the invoice's currency count. They
   still cannot verify a signature - Python is authoritative (section 3.2).
5. `CREATE OR REPLACE payee_changing`: "paid" only through a BATCHED **historical import** or a batch item (a BATCHED
   upload always has one); the manifest signature is verified in Python.

No new grants: the table-level SELECT/INSERT grants cover the new columns; the app role's UPDATE grants on
`callback_verification` remain `invalidated_at`, `spoke_to_ct`, `notes_ct`, `pii_purged_at` (now constrained by the
guard). Call-back statement: section 3.2; approval statement version 2: section 3.2 and `policy/statement.py`.

API (round 2, as `docs/specs/API.md`): `CallbackRequest` gains `password` and `totp_code` (required; `422` without);
`CallbackView` gains `signature_valid` (re-verified on every read) and `key_fingerprint` (of the performer's certified
key; `"uncertified"` / `"unsigned"` otherwise). `callback.recorded` now carries `statement_sha256` and
`key_fingerprint`; `approval.signed` carries `callbacks` (how many call-backs the statement commits to). New
`security.signature_invalid` problem code at export: `callback_invalid` (a committed call-back is missing, not live,
not authentic or no longer eligible); `callback_missing` now means "the committed set on its own is not enough".

Migration `0014_verified_callback_numbers.sql` (security review round 2, phase 2: N3, N5, C; every function pins
`search_path`):

1. `supplier_contact`: `source` (NOT NULL, default `OTHER`; the five `ContactSource` values or `HISTORICAL_IMPORT`),
   `source_note_ct`, `proposed_by`, `proposed_at` (NOT NULL), `retired_by`, `retire_reason_ct`; `verified_at` nullable
   (NULL = pending), CHECK `verified_by` only with `verified_at`; label limit 1..200 (the API's `ShortText`). Rows from
   before 0014 become PENDING_VERIFICATION (`verified_at`/`verified_by` move to `proposed_at`/`proposed_by`).
2. `contact_verification` (contact PK/FK, `verifier_id` + `signing_key_id` or `import_key_id`, the verifier's `source`
   and `source_note_ct`, `statement`, `statement_sha256`, `signature`, `verified_at`; CHECK user xor import).
3. `supplier_contact_guard`, `contact_verification_guard`, `callback_verified_number_guard` (BEFORE INSERT on
   `callback_verification`, sorts after 0013's guard), `CREATE OR REPLACE callback_sod_guard`,
   `confirmed_callback_by` and `confirmed_callback_users` (now exactly the exclusions of `counts_towards`, the uploader
   included - 0001's `confirmed_callback_by` used to count the uploader - and without call-backs whose signing key is
   revoked), `mandate_rejection_guard` (N5). Section 4 lists what each refuses.
4. Grants: app SELECT/INSERT on `contact_verification`, UPDATE (`verified_at`, `verified_by`, `retired_by`,
   `retire_reason_ct`) on `supplier_contact` (`retired_at` already); auditor SELECT.

API (phase 2, exactly as the coordinator's shapes; `docs/specs/API.md` "Call-back and call-back number models"):

* `ContactSource = Literal["SIGNED_CONTRACT", "OFFICIAL_WEBSITE", "PUBLIC_DIRECTORY", "PRIOR_VERIFIED_CORRESPONDENCE",
  "OTHER"]` (top level);
* `CallbackContactView {id, label, phone_masked, status: Literal["PENDING_VERIFICATION", "VERIFIED", "RETIRED"],
  source: ContactSource | Literal["HISTORICAL_IMPORT"], proposed_by: UserRef | None, proposed_at, verified_by: UserRef
  | None, verified_at: datetime | None, signature_valid: bool}` - `phone_masked` is `"unreadable"` for a row whose
  ciphertext does not decrypt (planted without the key ring);
* `SupplierCreateRequest` + `callback_source: ContactSource`, `callback_source_note` (1..500);
* `ContactProposalRequest {label, phone, source, source_note}`, `ContactVerificationRequest {source, source_note,
  password, totp_code}`, `ContactRetireRequest {reason}` (3..500);
* `InvoiceDetail.callback_contacts` and `SupplierDetail.contacts`: every call-back number of the supplier, any status,
  oldest first; `RevealResponse.callback_contacts`: verified, unretired, attestation verifies;
* permission `supplier.contact.verify` (FINANCE_APPROVER) and three `ROUTE_PERMISSIONS` rows.

New audit actions (phase 2): `supplier.contact.proposed` `{contact_id, source}`, `supplier.contact.verified`
`{contact_id, source, statement_sha256, key_fingerprint}`, `supplier.contact.verification_denied` `{contact_id,
reason}`, `supplier.contact.retired` `{contact_id, previous_status}`, `callback.invalidated` `{callback_id, cause}`,
`security.model_absent`, `security.model_break_glass`; `security.signature_invalid` gains `stage: approval` and
`stage: contact` and `severity`; `security.callback_denied` gains `mandate_status`, `invoices_held`,
`invoices_rejected`; `mandate.rejected` gains `previous_status`; `supplier.created` gains `contact_source`;
`ledger.historical_import` gains `contacts`. Settings (additive): `model_break_glass` (`PAYCHECK_MODEL_BREAK_GLASS`,
default false), `new_payee_cooling_off_hours` (`PAYCHECK_NEW_PAYEE_COOLING_OFF_HOURS`, default 24, 0 in
`settings_for_tests` and the replay).

Migration `0016_two_person_callback_numbers.sql` (security review round 3, R3-1; every function pins `search_path`):

1. `contact_verification`: the contact is no longer the primary key - `verification_id` (identity) is; unique
   `(contact_id, verifier_id)` for user verifications and at most one import record per number.
2. `supplier_contact.verifications_required` (smallint 1..5, default 2, immutable): how many distinct verifiers the
   proposal needs, written from `callback_number_verifiers_required` when the number is proposed. The workflow
   requires max(setting, row), so a row planted with `1` gains nothing.
3. Unretired numbers verified by a single approver under 0014 become pending again (the guard is disabled for that
   one statement); their record stays as the first of the two verifications.
4. `contact_fully_verified(contact)` (a record at `verified_at`, and the import record or enough distinct verifiers
   other than the proposer) and `contact_verified_by_user(contact, user)`.
5. `CREATE OR REPLACE`: `supplier_contact_guard` (as 0014; VERIFIED only together with its last signed record and
   with at least `verifications_required` different verifiers), `contact_verification_guard` (as 0014; each
   verification from another user), `callback_sod_guard`, `callback_verified_number_guard`, `confirmed_callback_by`,
   `confirmed_callback_users` (all through the two helpers: every verifier is excluded, a partly verified number is
   not dialable).

The header comment of 0014 names the ghost supplier "T02"; in `docs/THREAT_MODEL.md` it is T45 (first payment) and T58
(call-back number). Neither 0014 nor 0016 was edited for this: `paycheck.db.migrate.migrate` records the SHA-256 of
every applied migration file - comments included - and refuses to run when one has changed ("schema drift"), so
re-wording a comment would break `paycheck db migrate` on every database that already has the migration.

API and audit (round 3; `docs/specs/API.md` updated):

* `CallbackContactView` gains two fields, after `signature_valid`: `verifiers: list[UserRef]` (every approver who
  signed a verification of the number, oldest first; empty for an import) and `verifications_required: int` (0 for an
  import, otherwise max(setting, row) - 2 by default). `verified_by` is the verifier whose signature completed the
  verification; `status` stays `PENDING_VERIFICATION` until then. No other model changed; the verify route keeps its
  request and response.
* `supplier.contact.verified` gains `verifications`, `verifications_required`, `complete`;
  `supplier.contact.verification_denied.reason` is `proposer` or `repeat_verifier`; `supplier.contact.retired` gains
  `last_verified`; new action `security.callback_number_retired` `{contact_id, severity: "critical"}`.
* Reason codes produced (contract, lead): `CALLBACK_NUMBER_RECENTLY_CHANGED` (acknowledgement required) and
  `DMARC_TEMPERROR` as an assessment reason (`source: "rule"`, detail `policy: ...`) when its floor holds.
* Settings (additive): `callback_number_verifiers_required` (`PAYCHECK_CALLBACK_NUMBER_VERIFIERS_REQUIRED`, default 2,
  1..5; `validate_for_production` refuses less than 2) and `callback_number_change_window_days`
  (`PAYCHECK_CALLBACK_NUMBER_CHANGE_WINDOW_DAYS`, default 30, 0..365; 0 disables the hold).
* `paycheck/cli.py` (R26 only): `CliContext.workflow()`; `user reset-password` calls it before revoking.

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
  gets its activation signed with the key ring's `ledger-import-signing` key in the same transaction, and since round 2
  every call-back number is imported `HISTORICAL_IMPORT` and attested with the same key, N3), verified sender addresses
  from `profile.sender`, and development users with random passwords, TOTP secrets and signing keys
  (`must_change_password=False`) to a new 0600 file (`O_EXCL`; never overwritten).
* `replay` runs a discrete-event simulation on a `ManualClock`: uploads at their manifest times, call-backs (by a
  clerk other than the uploader; a payee change gets a second call-back by a third clerk 20 minutes later), stage 1,
  stage 2 and a weekly Friday 14:00 export of the payable AUTHORISED invoices (an invoice whose payee was superseded by a
  later genuine bank change is not payable - limitation 9 - and no longer triggers an empty batch: the corpus-B
  `batch:STATE_CONFLICT`, finding F). Callers skip the confirmer exclusions and dial only verified numbers; the replay
  runs without the first-payment cooling-off. The simulator onboards no call-back numbers - every number it dials is
  the seed's import-attested one - so two-person verification (R3-1) changes nothing in it; its stage 2 acknowledges
  the re-derived list (`stage2_acknowledgements`), and no corpus sender has a failing `_dmarc` lookup. Before it
  starts, every finance user gets a fresh certified signing key
  dated at the simulated start (`rekey_users`): `verify_user_signature` accepts only a key that was valid when the
  signature was made, and the seed's keys are dated at real time. Outputs: `replay_invoice_map.csv` (`manifest_id,invoice_id`),
  `features.csv` (via `labels_for_invoices(manifest, invoice_map)` + `FeatureDataset.from_database(conn, labels,
  key="invoice_id")`, feature names and schema hash read from the contract, never hard-coded) and `replay_summary.json`.
* **Evaluation note:** human decisions are simulated by an oracle that knows the ground truth (call-back outcomes,
  rejections). Evaluate detection only on `decisions_at_analysis` / `confusion_at_analysis` (the system's own hold
  decision when each invoice was analysed); final states are oracle-driven. Replay audit timestamps are simulated time,
  so a replay database is never production evidence.

## 10. Limitations and residual risks

1. **Page redaction covers what the sandbox located or could not read.** The redacted preview paints every recorded
   sensitive region and every confidential field box. On text-layer pages, pasted images and annotation appearances
   are OCR'd too; whatever cannot be read within the bounds, and any text OCR cannot vouch for, is painted whole
   (warning `drawn-content-not-read`). Still visible: details drawn as vector outlines or inside patterns/Type 3
   glyphs, content OCR neither reads nor recognises as text (isoluminant colours, handwriting, QR codes), turned text
   on pages OCR'd as a whole, and values in formats the sandbox does not parse. The console must not present the
   redacted image as "fully redacted".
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
   corrected or rejected - an AUTHORISED one can only be rejected (nothing pulls it back automatically; the corpus-B
   replay left one such invoice AUTHORISED, finding F). `DENIED` call-backs reject PROPOSED and never-paid ACTIVE
   mandates (N5), never a paid one.
10. Retention racing a byte-identical re-upload: if a purge commits, the upload then dedupes onto the still-present
    file and the purge deletes it afterwards, the new invoice is analysed normally (from the uploaded bytes) but its
    previews and any later correction or re-analysis return `404` until the document is uploaded again. Requires a
    re-upload of a six-year-old document within milliseconds of the purge.
11. Without a verified model bundle a non-strict deployment runs explicitly rules-only (audited
    `security.model_absent` / `security.model_rejected` at every start, visible in the model card); detection then
    rests on the rule floors (C53). A strict one (allow-list or `env=prod`) refuses to start unless break-glass (B7).
12. Synchronous analysis: under heavy parallel load an upload can exceed 3 s (observed max 3 359 ms) or hit the
    sandbox time-out (`ANALYSIS_FAILED`, re-analysable).
13. **Upgrade from before 0006.** ACTIVE mandates created before migration 0006 have no activation record, so they
    are unverified: their invoices are held (`security.signature_invalid`, stage `ingestion`) and AUTHORISED invoices
    paying them refuse the export. There is no production data yet - a development database from before 0006 must be
    re-seeded. Signing legacy mandates is a trust decision left to the lead (requested change 5).
14. **In-flight invoices from before 0007.** An invoice already VERIFIED or STAGE1_APPROVED with one call-back for a
    payee change cannot move on (the guard wants a second confirmer, and call-backs are recorded only for HELD
    invoices): reject and re-upload it, or correct a field (re-analysis puts it back to HELD).
15. **What the app role can and cannot do (corrected in round 2).** The earlier claim here - "no call-back can be
    forged" - was false: until migration 0013 a call-back was an unauthenticated row, and two forged CONFIRMED rows
    plus a forced VERIFIED state got a mule paid through honest colleagues' sign-offs (N1). Now: with the
    application's database credentials alone one can still **write** call-back rows that every database guard
    accepts (a well-formed statement naming the performer's real key, with a made-up signature - the database cannot
    verify Ed25519), approval rows, batch rows and invoice states; what one cannot produce is a signature that
    verifies - a performer's, an approver's, an activator's, a number's verifier's or the export key's - so none of those
    rows is **counted**: not as a confirmation (views, stage 1/2, activation evidence, export), not as a sign-off, not as
    proof of an earlier payment (P-2, variant A), not as a dialable number (N3: a planted "VERIFIED" number is shown
    `signature_valid: false`, never revealed, refused with an alert). Integrity therefore rests on the Python checks, which run on every load, at every
    sign-off and at export; the triggers are the second layer. Availability is not protected against the role: it can
    insert forged rows that block honest users through the separation-of-duties exclusions (a forged CONFIRMED "by"
    a clerk stops that clerk confirming the invoice, a forged one "by" an approver stops them giving stage 2, because
    the exclusions - like the SQL guards - look at every row), invalidate committed call-backs (the export of that
    invoice is refused), purge call-back free text early (the attestation still verifies), activate a PROPOSED mandate
    with a forged record or supersede the real one. All of these fail loudly (`signature_valid: false` in the view,
    `409`, `security.signature_invalid`); recovery needs the owner role. The call-back signature proves who attested
    the outcome, not that the phone call happened (ADR-009, ADR-011).
16. **Headcount.** A payee change needs at least four distinct finance users, and five - two of them approvers - when
    the number dialled was added in the application: every new supplier and every replacement number (section 3.2,
    "Minimum people"). A smaller team cannot pay new bank details or a new supplier, and a team with a single
    approver cannot make any new number dialable. Deliberate (T41, T58).
17. **Supplier-page activations** carry as evidence only the call-backs recorded against that mandate, usually none:
    the activator's signature attests the decision, and P-2 supplies the call-backs (the first invoice is held for
    two). Every invoice analysed before the first payment stays `UNPROVEN_MANDATE` (its assessment records it), so
    several early invoices each need two call-backs - conservative by design.
18. **Stage 2 of a payee change unwraps the checker's key twice** (approval and activation statement: two Argon2
    derivations inside the transaction, a few hundred milliseconds more lock time). Requested change 4.
19. A confirmation counts if the number had been verified before the call and was not yet retired *when the call was
    made* (API.md: confirmations made through a retired number stay valid evidence) - everywhere, in Python and SQL.
    Retiring a number therefore does **not** void what was confirmed through it; a number found to be fraudulent
    calls for rejecting the invoices concerned (or a DENIED call-back through a genuine number). Back-dating a
    retirement (the app role may set `retired_at` once) only voids confirmations and refuses their export.
20. F9 relies on the provenance analyser's attachment digests: when it lists none (no attachment, or unknown), the
    e-mail's evidence is used as before.
21. **Unsigned call-backs from before 0013** never count (Python: no attestation; SQL: `statement IS NULL`). An invoice
    in flight with such call-backs cannot move on: correct a field (its call-backs are invalidated and it is
    re-analysed to HELD) or reject and re-upload it. **Approval statements version 1** are no longer accepted, so a
    development database with v1 sign-offs must be re-seeded (there is no production data).
22. **Every call-back costs a step-up** (password + a fresh TOTP time-step, one Argon2 unwrap inside the
    transaction), also for NO_ANSWER and DENIED: a clerk who records a "no answer" and then the confirmation within the
    same 30-second step waits for the next code. Deliberate - every outcome is evidence the controls rely on.
23. **Activation evidence does not require the committed call-backs to be live** (after AUTHORISED nothing legitimate
    invalidates them, and whoever can set `invalidated_at` must not be able to revoke a mandate's activation); the
    authorised invoice's own export does require them live.
24. **P-2 examines at most 100 batch items per mandate** (`PAID_PROOF_CANDIDATES`, in batch order); a mandate whose
    only proof lies beyond them - only conceivable if the app role floods it with fabricated items - is treated as
    unproven (held for two call-backs: the fail-safe direction).
25. **Number verification is two people's judgement - and two colluding approvers defeat it** (round 3, R3-1). Each
    signature proves that a FINANCE_APPROVER who is neither the proposer nor the other verifier attested an
    independent source, not that the source was genuine or that the two did not agree beforehand. One dishonest
    approver is no longer enough; **two approvers who both verify a number the fraudster answers still get a mule paid
    through honest colleagues** (`test_r3_two_colluding_approvers_still_succeed`), as do two confirmers who both lie
    (T41). A ghost supplier with a convincing fake website can still deceive two honest verifiers; the confirmer
    exclusions and P-2 then still demand two more independent people (minimum five). What the workflow adds against
    the sequence is evidence, not prevention: two signed verifications, the audited retirement, and the checker's
    signed acknowledgement of `CALLBACK_NUMBER_RECENTLY_CHANGED`. The supplier's creator may verify a number someone
    else proposed (only the proposer is excluded, as API.md); the creator can never confirm through it. A verifier
    may give stage 2 (section 3.2, point 4 - a documented choice).
26. **Verifications by a since-revoked key stay valid** (judged as of `verified_at`, like activations): revoking a key
    does not make every number its holder verified undialable. If the key was compromised, retire those numbers
    (`supplier.contact.verified` names the verifier's key fingerprint).
27. **Proactive invalidation needs a workflow context in the revoking process.** The hook registry is process-wide.
    The API has one; the `paycheck` CLI now builds one before a command revokes a key (`CliContext.workflow()`,
    residual R26 closed for `user reset-password`, the only such command; a new one must do the same - a tripwire
    test names the rule). Any other process that uses the security core directly - a maintenance script - still
    leaves the invoices as they are (logged): rule (1) applies to them, and stage 2 / export refuse them with an
    alert. A revocation and a concurrent sign-off on the same invoice serialise on its row lock (a deadlock between
    them is detected by PostgreSQL and fails one of the two requests). The CLI's context costs the command the
    start-up of the DNS resolver and registry configured for the deployment (no model is loaded); if that fails, the
    reset is refused before anything is revoked.
28. **N5 pull-back is all or nothing per mandate**: every unpaid invoice paying the rejected mandate is pulled back,
    including ones whose evidence a colleague still believes in; AUTHORISED ones can only become REJECTED (DB-1).
    Two DENIED call-backs recorded at the same moment for two invoices of the same mandate can deadlock (one fails,
    the user retries).
29. **Strict model start-up (B7)** applies to the allow-list and `env=prod` only: a development deployment without an
    allow-list still falls back to rules-only (now audited `security.model_absent` at every start).
30. **First-payment cooling-off (G)** delays the first payment to new bank details by up to
    `new_payee_cooling_off_hours` after activation; a routine payment run skips such invoices silently (they stay
    AUTHORISED and are paid by the next run), an explicit selection gets `409`.
31. **The number-change hold is a warning the checker signs, not a block** (R3-1). It needs a payee change *and* a
    number change inside the window (30 days before the upload, up to the stage-2 signature); a fraudster who waits
    longer, or a dishonest checker, is not stopped by it - the two verifiers are the control, this is the evidence.
    It also fires for honest sequences (a supplier that really moved office and bank in the same month, every new
    supplier's first payment): one more acknowledgement, deliberately. A number changed after stage 2 does not reach
    back to an authorised invoice.
32. **One person can retire a supplier's last dialable number** (availability): the supplier's held invoices then
    wait until two approvers have verified a replacement. Audited `supplier.contact.retired` (`last_verified: true`)
    and alerted `security.callback_number_retired` (critical); retirement is final, so recovery is a new number.
33. **A DNS outage holds e-mailed invoices from known senders** (DMARC-temperror floor, section 3.1): each needs a
    call-back while the `_dmarc` lookups fail, and the hold does not lift by itself when DNS recovers (`reanalyse`
    is for `ANALYSIS_FAILED` only; a correction re-uses the verdict recorded at arrival). Accepted: a spoof from a
    supplier (sub)domain whose lookup fails otherwise reaches READY. Invoices uploaded without the e-mail are not
    affected - which is also why the floor is no substitute for P-1/P-2. A DMARC *permanent* error has its own
    floor, added at integration: `permerror` (a From with several mailboxes, no usable From domain, or the provenance
    analyser's fail-closed fallback; finding `DMARC_FAIL`) is not counted by the feature `dmarc_fail` (`fail` only),
    so a spoofer could step around R3 by adding a second mailbox to From - the invoice went to READY. It is now held
    with `DMARC_FAIL` to acknowledge, whichever mailbox the analyser took as the sender
    (`paycheck/ingest/analysis.py`, `tests/workflow/test_review_round3.py::
    test_r3_a_second_mailbox_in_from_no_longer_steps_around_the_dmarc_rule`). DNS cannot produce a permerror - lookup
    failures of every kind, budget exhaustion included, are temperrors - and neither corpus contains one. Still by
    design: mail from an unknown or unauthenticated sender that does not change who is paid is scored by the model
    only (no hard rule), because genuine suppliers legitimately send from third-party invoicing domains.
34. **Raising `callback_number_verifiers_required` strands numbers verified by fewer approvers**: they keep the
    status VERIFIED but no longer verify (`signature_valid: false`, `contact_verifications_missing`), cannot take
    another verification, and must be retired and proposed again. Lowering it changes nothing for existing numbers
    (each keeps the count fixed at its proposal).
35. **Upgrade across 0016.** Numbers that one approver verified under 0014 are pending again; confirmations made
    through them no longer count (the number is "verified after the call" once its second verification arrives), so
    an unpaid invoice relying on them needs fresh call-backs: correct a field (back to HELD) or reject and re-upload.
    There is no production data.

Resolved in the follow-up rounds: recorded sensitive regions are redacted; redaction moved into the sandbox, so the
API process no longer decodes any image (C44) and the server-side renderer and its cache are gone; the middleware keeps
a route's own CSP; operator free text is encrypted (0004); payment files have a retention rule (0005); the reveal
policy comes from `Settings`; API.md documents my routes. Security review (this round): F1 signed mandate activation
(0006), F2 consumer (every user signature through `verify_user_signature`), F3/P-2 unproven mandates held, F4 two
independent call-backs (0007), F5 corrector is proposer and not checker (0007), F8 account name masked, F9 document
must be in the e-mail, payment files encrypted at rest; every new SQL function pins `search_path` (F7). Security
review round 2, phase 1: N1 signed call-back attestations, counted only when they verify, and approval statements
v2 committing to them (0013); variant A "paid before" only through historical imports or signature-verified batch
manifests (0013). Phase 2: N3 independently verified, signed call-back numbers and independent confirmers (0014);
N5 DENIED rejects a never-paid ACTIVE payee and pulls back its invoices; C sign-offs by since-revoked keys do not count
and are invalidated at revocation; E forced states alerted; B7 strict model start-up; F the replay's empty-batch
`STATE_CONFLICT` (simulation); G first-payment cooling-off. Security review round 3: R3-1 two-person verification of
call-back numbers, every verifier excluded from confirming, the number-change hold and the last-number alert (0016);
stream B's DMARC-temperror hold for known senders; residual R26 (the CLI registers the revocation listener).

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
9. **THREAT_MODEL.md / TRACEABILITY.md** (lead, round 2): N1 - call-back outcomes are signed attestations
   (`PAYCHECK-CALLBACK-V1`), counted only when signature and rebuilt statement verify, approval statement v2 commits
   to them (T03/T41, C06/C55); variant A - "paid before" only through owner-written historical imports or
   signature-verified batch manifests (T03/T09); the corrected limitation 15.
10. **Frontend** (round 2, as API.md): `POST /callback` sends `password` + `totp_code` (step-up dialog, as for
    approvals; `401`/`423` handled the same way); show `CallbackView.signature_valid` (a call-back with `false` is
    never counted - flag it, do not hide it) and `key_fingerprint`. The contract drift test also expects the phase-2
    contact models (`CallbackContactView` status/source/proposer/verifier fields, `SupplierCreateRequest.callback_source`
    and `callback_source_note`, `ContactProposalRequest`, `ContactVerificationRequest`, `ContactRetireRequest`,
    `ContactSource`) - implemented in phase 2 exactly as specified.
11. **THREAT_MODEL.md / TRACEABILITY.md** (lead, round 2 phase 2): N3 (T45/T58, T03, T07: independently verified,
    signed call-back numbers; confirmer exclusions; minimum four people - five since round 3 for a number added in the
    application), N5 (T59: DENIED rejects a never-paid payee), C (revoked signer keys, T08/T17), E (forced-state alert),
    B7 (T13 strict start-up), G (cooling-off); the SQL counting functions now mirror `counts_towards` exactly (DB-3).
12. ~~**Security core**: an administration CLI that revokes keys could build a `WorkflowContext`.~~ Done in round 3
    (R26): `CliContext.workflow()` in `paycheck/cli.py`, called by `user reset-password` (limitation 27).
13. **THREAT_MODEL.md and the other documents that describe `DMARC_TEMPERROR` as "no hold floor"** (lead / provenance;
    round 3): T01 and its §8 residual, the C01 note, ADR-008 and ADR-010's amendment, `SECURITY_REVIEWS.md` I-6,
    `handoff/provenance.md` - a known sender with a temperror is now held (section 3.1); what stays accepted is
    "no hold for an unknown sender" and the availability cost (limitation 33). The catalogue text of the reason says
    "re-analyse it later or rely on the call-back"; only the call-back lifts the hold today.
14. **Console** (round 3): `CallbackContactView.verifiers` and `verifications_required` (schema manifest and types -
    the contract drift test fails until then); show "n of m verifications" on a pending number and hide "verify" for
    the proposer and for a user already in `verifiers`; `required_acknowledgements` may now contain
    `CALLBACK_NUMBER_RECENTLY_CHANGED` without the reason being among the assessment's reasons (re-derived at
    stage 2): the approval dialog already lists `required_acknowledgements`; its label must come from the reason
    catalogue, not from the invoice's reasons.
15. **Lead**: the "T02" in the header comment of migration 0014 (should read T45/T58) - changing it trips the
    migration drift check on every database that has 0014 (section 8); either leave it or re-stamp
    `schema_migration.sha256` on those databases as the owner.
16. ~~**docs/adr/README.md** (lead): add the index row for ADR-011.~~ Done; in round 3 its threats read T45, T58
    (not T02) and its status "Accepted, amended".
17. ~~**THREAT_MODEL.md, wording recommended for round 3**~~ (applied by the documentation owner in the round-3 pass; kept for the record):
    * §6, "What the tree establishes", first paragraph: end the bold sentence at "...whose "independent" sources the
      fraudster controls**. Precisely:" (drop "with round 3's first fix ... in the working tree" and the sentence
      about the round-2 design).
    * §6, the *Insiders* bullet, in full:

      > *Insiders.* No single insider suffices. Paying new bank details takes four distinct people (an uploader who
      > is also the maker, a checker, and two confirmers who are neither of them nor each other: C63, C64, C81), and
      > five when the call-back uses a number added in the application - every new supplier, every replacement
      > number - because such a number is dialable only after two FINANCE_APPROVERs other than its proposer have
      > each signed an independent verification, and none of the three may confirm through it (C80, C81;
      > `tests/workflow/test_review_round2_phase2.py::test_n3_minimum_people_is_five_for_a_new_number`,
      > `tests/workflow/test_review_round3.py::test_r3_one_dishonest_approver_is_no_longer_enough`). The cheapest
      > collusions are two insiders: two approvers who both verify a number the fraudster answers
      > (`tests/workflow/test_review_round3.py::test_r3_two_colluding_approvers_still_succeed`), or two confirmers
      > who both lie. The first leaves a trail the controls force: two signed verifications, the audited retirement
      > of the genuine number, and the checker's signed acknowledgement of `CALLBACK_NUMBER_RECENTLY_CHANGED`
      > (required for any payee change within 30 days of a change to the supplier's call-back numbers). "Distinct
      > people" means distinct identities: one administrator who mints two finance identities counts as two (T36).

    * §6 tree leaves: "Propose or plant a number the fraudster answers ... dialable only once two approvers other
      than its proposer have verified it: C80 (T58)"; "Creator, number proposer or verifier, or payee proposer
      confirms ... refused: C81 (T58)" (every verifier); under the ghost supplier "... pending until two approvers
      verify it, each from an independent source of their own: C80 (T58)"; a new leaf under "Defeat the out-of-band
      callback": "One approver verifies the fraudster's "new line" and retires the genuine number ... the number
      stays pending (two verifiers), the payee change carries CALLBACK_NUMBER_RECENTLY_CHANGED, a last-number
      retirement is alerted: C80 (T58, R3-1)"; a new leaf under "Deliver a convincing change request": "Spoof a
      supplier (sub)domain whose DMARC lookup fails ... held: known sender + DMARC temperror (T01)".
    * T58's residual and §8: "two colluding approvers (or two lying confirmers); a compromised supplier phone line; a
      fabricated supplier whose sources deceive two honest verifiers"; C81's "at least four distinct people" becomes
      "four, five through a number added in the application"; T01 and its §8 row: `DMARC_TEMPERROR` holds a *known*
      sender (policy floor), "no hold floor" remains true for unknown senders only, with the availability cost of
      limitation 33.
