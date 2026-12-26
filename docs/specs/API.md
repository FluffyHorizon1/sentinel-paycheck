# PayCheck HTTP API contract (v1)

Source of truth for shapes: `paycheck/api/schemas.py` (and `paycheck/api/schemas_auth.py` for `AdminRecoveryView` and
`SecurityNoticesView`). This document fixes the routes, roles and protocol.
All routes are under `/api`. The React console is served from `/` by the same origin.

## Session, CSRF and transport protocol

* **Session cookie** `__Host-paycheck_session` — opaque 256-bit random token, `Secure; HttpOnly; SameSite=Strict;
  Path=/`. The server stores only `HMAC-SHA-256(k, token)` with a key-ring key, so neither a database reader nor
  a database writer can produce a working session. Idle timeout 15 min, absolute 8 h; sessions that are not yet
  `mfa_verified` (including `password_change_required` after MFA) die `session_pre_mfa_minutes` (15) after login.
  The token is **rotated** on every stage change and on every password change to prevent session fixation; a login
  always starts a new session.
* **Stages**: `anonymous` → (`POST /auth/login`) → `password_verified` (authenticator enrolled) *or*
  `mfa_enrolment` (none yet) → (`POST /auth/mfa/verify` or `POST /auth/mfa/enrolment/confirm`) → `mfa_verified`;
  an administrator-set password adds `password_change_required` (next bullet). Every non-auth route requires
  `mfa_verified`; clients should simply follow `stage`.
* **Forced password change**: an account that signs in with an *administrator-issued credential* must pass
  `password_change_required`, in which only `GET /auth/session`, `POST /auth/logout` and `POST /auth/password` are
  available (everything else → `403 PASSWORD_CHANGE_REQUIRED`). Administrator-issued credentials are the initial
  password of an account created via `POST /admin/users` or `paycheck user create`, and the one-time **recovery
  code** that `POST /admin/users/{id}/reset-mfa` and `paycheck user reset-password` put *in place of* the password -
  after a reset the old password opens nothing. Every such credential expires `temporary_credential_ttl_hours` (24)
  after it was issued; a recovery code (`XXXXX-XXXXX-XXXXX-XXXXX`; case and the separators between the four groups
  are ignored) also works for **one sign-in only** - the first successful login redeems it, and only that session
  can then complete the change. An
  expired or reused credential is a plain `401 INVALID_CREDENTIALS`; an administrator must reset again. Where the
  change comes depends on the account's authenticator (every step rotates the session):
  * **confirmed TOTP** (`paycheck user reset-password`): `password_verified` → `mfa/verify` → `password_change_required` →
    `POST /auth/password` (`current_password` = the recovery code) → `mfa_verified`. The second factor comes first, so
    the issued credential alone never reaches the password change (`POST /auth/password` in `password_verified` →
    `403 MFA_REQUIRED`).
  * **no confirmed TOTP** (new account, after an MFA reset): `password_change_required` → `POST /auth/password`
    (`current_password` = the initial password or the recovery code) → `mfa_enrolment` → `mfa/enrolment/confirm` →
    `mfa_verified`.
* **CSRF**: every unsafe request (POST/PUT/PATCH/DELETE) except `POST /auth/login` must send header
  `X-CSRF-Token: <csrf_token from SessionInfo>`; the server compares against a per-session hash in constant time.
  The token changes whenever the session token rotates: `mfa/verify` and `mfa/enrolment/confirm` return the new
  one; after `POST /auth/password` (204) fetch it from `GET /auth/session`, which always returns the current token.
  The server also rejects unsafe requests whose `Origin` is missing or not allow-listed, or that carry
  `Sec-Fetch-Site: cross-site` - including `POST /auth/login`.
* **Sign-in throttling** (security review round 2): failed logins are counted per *(account, client)* (IPv4 address
  / IPv6 /64), by all clients without a device cookie together per account, and per *trusted device* - never against
  the budget that MFA, step-up and password changes spend, so failed logins can never lock anyone out of an existing
  session. A block (after 5 failures - 20 for the account-wide budget of untrusted clients - for 15 min, doubling up
  to 24 h) answers `423 ACCOUNT_LOCKED` with `Retry-After` and the message "Sign-in is temporarily blocked after
  repeated failed attempts. Try again later." - for unknown usernames exactly as for real ones - and refuses even the
  right password. The **device cookie** `__Host-paycheck_device` (`Secure; HttpOnly; SameSite=Strict; Path=/`,
  `Max-Age` 90 days), set whenever a session becomes `mfa_verified`, marks a browser that has completed a sign-in of
  that account: its sign-ins are never blocked by failures from elsewhere. It is not a credential and any password
  change or administrator reset voids it. A sign-in attempt whose password has the **form of a recovery code** is
  counted per client only, never in the account-wide budget (review round 3): guessing at an account cannot keep a
  reset user from redeeming the code. In turn no password may have that form - `POST /auth/password`,
  `POST /admin/users` and the CLI answer `400 VALIDATION_ERROR` ("must not have the form of a recovery code") for a
  password of exactly four groups of five letters/digits (with or without separators between the groups).
* **Bodies are authenticated before they are read**: an unsafe request (except login and logout) without a live
  session gets `401 UNAUTHENTICATED` (`403 CSRF_FAILED` when the CSRF header does not match the session's stored MAC)
  before any byte of its body is read. The upload - `multipart/form-data` on `POST /invoices`, the only route that
  takes it - is also **authorised before its body** (review round 3): stage `mfa_verified`
  (`403 MFA_REQUIRED` / `PASSWORD_CHANGE_REQUIRED`), permission `invoice.upload` (`403 FORBIDDEN`, audited as
  `access.denied`) and a free upload slot (`429 RATE_LIMITED` while the user already has **one** upload in flight,
  `503 SERVICE_BUSY` while the server has `upload_max_concurrent` (4), both with `Retry-After`).
  `multipart/form-data` on any other unsafe request - login and logout included - is `415 UNSUPPORTED_MEDIA_TYPE`,
  unread. Every body must arrive within `request_body_timeout_seconds` (120) of the request head, otherwise
  `408 REQUEST_TIMEOUT`. At the edge proxy uploads are streamed and must declare `Content-Length` (no
  `Transfer-Encoding`; else `411`), and every other body is limited to 128 KiB.
* **Credential checks are memory-bounded**: when the server's Argon2 budget stays exhausted, login, password change
  and step-up answer `503 SERVICE_BUSY` with `Retry-After` at once; a refused attempt counts against no budget.
  Sign-ins from a browser without a valid device cookie share at most `argon2_anonymous_share_percent` (50 %) of
  that budget and a short queue (`argon2_anonymous_max_waiting`, 4): a flood of them gets `503` before any work is
  done and cannot delay step-up, signing or password changes, which keep the rest (review round 3). A sign-off asks
  once: when step-up has succeeded (and the TOTP step is spent) the signature that follows is never refused `503`.
* **Optimistic concurrency**: state-changing invoice requests carry `state_version`; a stale value → `409 STATE_CONFLICT`.
* **Step-up**: approvals, call-backs, mandate activation, call-back number verification and payment-batch
  creation require `password` + a fresh `totp_code` in the body (a TOTP time-step can be used once only). Each of
  these except the batch is a **signed attestation** by the person: an Ed25519 signature with their own
  server-certified key over a canonical statement, under its own domain (`PAYCHECK-APPROVAL-V1`,
  `PAYCHECK-CALLBACK-V1`, `PAYCHECK-MANDATE-ACTIVATION-V1`, `PAYCHECK-CONTACT-VERIFICATION-V1`). The database
  role alone cannot produce any of them, and none counts unless its signature re-verifies (security review round
  2, N1/N3).
* Responses carry `Cache-Control: no-store`, a strict CSP enforcing Trusted Types
  (`require-trusted-types-for 'script'; trusted-types 'none'`), HSTS, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `X-Request-ID`. The request id is
  generated by the server; a value sent by a trusted reverse proxy (`trusted_proxies`) is adopted only if it
  matches `^[A-Za-z0-9-]{8,64}$`. Behind trusted proxies the client address is the rightmost untrusted
  `X-Forwarded-For` hop (rate limits); audit records store only its /24 (IPv4) or /48 (IPv6) network.
* Request bodies: `multipart/form-data` on `POST /invoices` ≤ max upload + max email + 1 MiB; everything else ≤ 1 MiB
  (`413`), whatever `Content-Type` it declares; the edge proxy allows 128 KiB for every body except uploads.
* **Edge limits** (`deploy/nginx/nginx.conf`, all `429 RATE_LIMITED`): per client - one IPv4 address or one IPv6
  /64 - 6 credential checks/min, 10 step-ups/min on each of the five step-up routes (approvals, call-backs, mandate
  activation, call-back number verification, exports), 2 concurrent credential checks, 2 concurrent uploads,
  6 page previews in flight (32 for all clients together).

## Errors

`{"error": {"code": "...", "message": "...", "request_id": "..."}}` — codes from `paycheck/errors.py`:
`VALIDATION_ERROR` 400/422, `UNAUTHENTICATED`/`INVALID_CREDENTIALS` 401, `MFA_REQUIRED`/`PASSWORD_CHANGE_REQUIRED`/
`FORBIDDEN`/`CSRF_FAILED`/`SEPARATION_OF_DUTIES` 403, `NOT_FOUND` 404, `METHOD_NOT_ALLOWED` 405, `STATE_CONFLICT` 409,
`REQUEST_TIMEOUT` 408, `VALIDATION_ERROR` 411 (edge: upload without `Content-Length`), `PAYLOAD_TOO_LARGE` 413,
`UNSUPPORTED_MEDIA_TYPE` 415, `DOCUMENT_ANALYSIS_FAILED` 422, `ACCOUNT_LOCKED` 423 (sign-in blocks carry `Retry-After`),
`RATE_LIMITED` 429 (with `Retry-After`), `INTERNAL_ERROR`/`INTEGRITY_FAILURE` 500, `SERVICE_BUSY` 503 (with
`Retry-After`: retry shortly; nothing was attempted), `FEATURE_UNAVAILABLE` 503 (an optional feature this deployment does not ship; retrying will not help). Messages never contain personal
data or internals; validation errors name field locations and error types, never submitted values.
Unknown resources and resources the caller may not see both return `404` (no existence oracle). `423` is returned
for unknown usernames exactly as for real ones, so lockout reveals nothing about which accounts exist. A `423` from
`POST /auth/login` blocks sign-in from *this* client (or, for clients without a device cookie, the account) for the
`Retry-After` seconds - show "try again later", not a fixed wait; a `423` from MFA, step-up or a password change means
the account's in-session budget is spent (all its sessions were revoked).

## Routes

Roles: **C** FINANCE_CLERK, **A** FINANCE_APPROVER, **S** SECURITY_AUDITOR, **X** SYSTEM_ADMIN, *any* = any
`mfa_verified` user.

| Method | Path | Roles | Request | Response | Notes |
|---|---|---|---|---|---|
| GET | `/api/health` | public | – | `{"status":"ok"}` | liveness only: never touches the database (container `HEALTHCHECK`) |
| GET | `/api/ready` | public | – | `{"status":"ready"}` | readiness: `SELECT 1` and the audit-chain head (newest event's hash and link; not a chain walk), each bounded at 2 s; `503` with `{"status":"not_ready"}` - no check names, error text, DSN or hash (per-check states are in the server log); single-flight per process, own edge limit (zone `ready`, 2 r/s per client); `Cache-Control: no-store` |
| GET | `/api/auth/session` | public | – | `SessionInfo` | `stage: anonymous` when no session |
| POST | `/api/auth/login` | public | `LoginRequest` | `SessionInfo` | sets cookie; stage `password_verified` (authenticator enrolled, also with an administrator-set password), `mfa_enrolment` or `password_change_required` (administrator-set password, no authenticator); creates the user's approval signing key at the first password login (deferred to the password change when the password was set by an administrator); uniform error + timing for unknown users; per-IP rate limit; sign-in throttling per client, per trusted device and account-wide for untrusted clients (`423` + `Retry-After`, unknown usernames identical, existing sessions never affected); an administrator-issued credential expires after 24 h and a recovery code opens one sign-in only |
| GET | `/api/auth/mfa/enrolment` | stage `mfa_enrolment` | – | `MfaEnrolment` | creates (unconfirmed) secret once |
| POST | `/api/auth/mfa/enrolment/confirm` | stage `mfa_enrolment` | `MfaCodeRequest` | `SessionInfo` | confirms TOTP, rotates session → `mfa_verified` (sets the device cookie), or → `password_change_required` while an administrator-issued credential is pending (the signing key already exists: see login) |
| POST | `/api/auth/mfa/verify` | stage `password_verified` | `MfaCodeRequest` | `SessionInfo` | rotates session → `mfa_verified` (sets the device cookie), or → `password_change_required` while an administrator-issued credential is pending |
| POST | `/api/auth/logout` | any stage | – | 204 | revokes session, expires the session cookie; `Clear-Site-Data: "cache", "storage"` (the device cookie is kept) |
| POST | `/api/auth/password` | any; stage `password_change_required` | `PasswordChangeRequest` | 204 | re-wraps (or creates) the signing key; revokes other sessions; rotates this session (fetch `GET /auth/session` for the new CSRF token); from `password_change_required` continues to `mfa_verified` (second factor already passed in this session) or `mfa_enrolment` (no authenticator yet); refused (`403 MFA_REQUIRED`) for an enrolled account whose session has not passed the second factor; after a reset `current_password` is the recovery code; a fresh device cookie when the session continues to `mfa_verified` |
| GET | `/api/auth/notices` | any | – | `SecurityNoticesView` | security events about the caller's own account, last 30 days, newest first, ≤ 20 - administrator resets, recovery-code redemption, password changes, enrolments, lockouts, signing-key revocations, role changes, unlocks: `{notices: [{action, occurred_at, client_net}], previous_sign_in_at}`; show after sign-in |
| GET | `/api/invoices` | C A S | query: `state`, `band`, `q` (invoice no./supplier), `held` (bool), `page`, `page_size`≤100, `sort` (`risk`\|`submitted`) | `Page[InvoiceSummary]` | default sort: risk desc |
| POST | `/api/invoices` | C | multipart: `document` (PDF/PNG/JPEG ≤10 MiB), optional `email` (.eml ≤2 MiB) | `UploadResponse` (201) | synchronous analysis (target < 3 s); magic-byte sniffing, never trusts client MIME/filename; refused before the body is read without `invoice.upload` (`403`) or while another upload of the same user is in flight (`429` + `Retry-After`) |
| GET | `/api/invoices/{id}` | C A S | – | `InvoiceDetail` | bank details masked, the account name too (first letter of each word); `callbacks_required` (2 for a payee change or the first payment to a mandate, 1 for any other hold, else 0) and `callbacks_confirmed` (independent confirmers so far); `mandate_diff.ledger` shows only a mandate whose signed activation verifies |
| GET | `/api/invoices/{id}/pages/{n}` | C A S | query: `view` (`redacted` (default)\|`revealed`) | `image/png` | sandbox-rendered preview, 0-based `n`; raw PDF is never served; the redacted rendering unless `view=revealed`; `404` if the document has no redacted preview (see *Page previews and reveals*) |
| POST | `/api/invoices/{id}/reveal` | C A | `RevealRequest` | `RevealResponse` | audited read (`bank_details.revealed`), rate-limited (`429` + `Retry-After`); `callback_contacts` only for purpose `callback` |
| POST | `/api/invoices/{id}/fields/{field}` | C | `FieldCorrectionRequest` | `InvoiceDetail` | invalidates approvals/callbacks, re-scores; a mandate proposed by the correction is the corrector's (`proposed_by`, `mandate.proposed` actor); whoever corrected a payee, amount or supplier field cannot give stage 2 |
| POST | `/api/invoices/{id}/callback` | C A | `CallbackRequest` | `InvoiceDetail` | step-up; the performer signs the call-back statement (`PAYCHECK-CALLBACK-V1`: invoice, call-back id, outcome, supplier, payee mandate and its account MAC, amount, currency, contact id and phone MAC, the six checks, performer, `performed_at`, nonce) - every outcome, not only `CONFIRMED`; only call-backs whose signature and rebuilt statement verify are counted, shown as confirmed or accepted at export; `contact_id` must be a **verified** number on file (its independent verification attestation verifies); `CONFIRMED` needs every checklist item; `CONFIRMED` by the uploader, the supplier's creator, the proposer or verifier of the number dialled, the proposer of the payee mandate, or a second `CONFIRMED` by the same user for the same payee → `403 SEPARATION_OF_DUTIES` (audited `callback.denied`); a payee change or first payment to a mandate needs two `CONFIRMED` by different users - the invoice stays HELD after the first and moves to VERIFIED after the second; any other hold needs one; `DENIED` → REJECTED + security event, and a never-paid payee mandate (PROPOSED, or ACTIVE but unproven) is rejected with it |
| POST | `/api/invoices/{id}/approvals` | stage 1: C A; stage 2: A | `ApprovalRequest` | `InvoiceDetail` | step-up; Ed25519 signature over the canonical statement (version 2), which also commits to the SHA-256 of every call-back statement the approval relies on; SoD enforced in API and DB (`403 SEPARATION_OF_DUTIES`): the stage-2 approver is not the stage-1 approver, the uploader, a call-back confirmer or a corrector of payee/amount/supplier fields; `409 STATE_CONFLICT` while the required (verified) call-backs are missing; stage 2 must list in `acknowledged_reasons` every code of `InvoiceDetail.required_acknowledgements`, which is re-derived at that moment (round 3: `CALLBACK_NUMBER_RECENTLY_CHANGED` appears there when the supplier's call-back numbers changed up to 30 days before the upload or since - also after the analysis), else `400 VALIDATION_ERROR`; the stage-2 approval of an invoice with a PROPOSED payee also signs that mandate's activation (same step-up) |
| POST | `/api/invoices/{id}/reject` | C A | `RejectRequest` | `InvoiceDetail` | |
| POST | `/api/invoices/{id}/reanalyse` | C | `{"state_version": int}` | `InvoiceDetail` | only from ANALYSIS_FAILED |
| GET | `/api/invoices/{id}/audit` | C A S | – | `list[AuditEventView]` | events for this invoice; permission `invoice.audit.read` |
| GET | `/api/suppliers` | C A S | query: `q`, `page`, `page_size` | `Page[SupplierSummary]` | |
| GET | `/api/suppliers/{id}` | C A S | – | `SupplierDetail` | |
| POST | `/api/suppliers` | C A | `SupplierCreateRequest` | `SupplierDetail` (201) | the first call-back number is created `PENDING_VERIFICATION` with the creator's stated source; no call-back can use it until two approvers other than the creator have verified it |
| POST | `/api/suppliers/{id}/contacts` | C A | `ContactProposalRequest` | `SupplierDetail` | proposes an additional or replacement call-back number (`PENDING_VERIFICATION`) |
| POST | `/api/suppliers/{id}/contacts/{contact_id}/verify` | A | `ContactVerificationRequest` | `SupplierDetail` | step-up; the verifier looked the number up in an independent source and signs the verification statement (`PAYCHECK-CONTACT-VERIFICATION-V1`: supplier, contact id, phone MAC, label, source, proposer, verifier, `verified_at`, nonce); verifier ≠ the number's proposer (`403 SEPARATION_OF_DUTIES`, audited `supplier.contact.verification_denied`). **Each call adds one verification** (round 3, R3-1): the number stays `PENDING_VERIFICATION` until `verifications_required` distinct approvers (2 by default) have verified it; a user who already verified it is refused like the proposer (`403`, `reason: repeat_verifier`); already `VERIFIED` or `RETIRED` → `409` |
| POST | `/api/suppliers/{id}/contacts/{contact_id}/retire` | C A | `ContactRetireRequest` | `SupplierDetail` | a retired number can no longer be dialled; confirmations already made through it stay valid evidence; retiring the supplier's last dialable number is allowed and recorded as `security.callback_number_retired` (critical) |
| POST | `/api/suppliers/{id}/mandates` | C A | `MandateProposalRequest` | `SupplierDetail` | creates PROPOSED (MANUAL/ONBOARDING) mandate |
| POST | `/api/suppliers/{id}/mandates/{mandate_id}/activate` | A | `MandateActivationRequest` | `SupplierDetail` | step-up; activator ≠ proposer (DB-8); the activator signs the activation statement (Ed25519, own certified key); the mandate's first invoice is held (`UNPROVEN_MANDATE`) for two independent call-backs |
| GET | `/api/exports` | A S | – | `list[ExportView]` | |
| POST | `/api/exports` | A | `ExportCreateRequest` | `ExportView` (201) | step-up; re-verifies, per invoice, both approval signatures (certified key of the approver, valid when signed, not revoked since) and statements, dual control and SoD, the call-backs the approvals committed to (signatures, statements, eligibility) and the payee mandate's signed activation; until an invoice is paid an approval or committed call-back whose signer's key has been revoked since does not count; any failure refuses the whole batch with `500 INTEGRITY_FAILURE` and `security.signature_invalid` (`stage: export`) per invoice; not payable - skipped, or `409` when listed in `invoice_ids` - is an invoice whose payee is no longer the supplier's ACTIVE mandate, a non-GBP / non-UK payee, or a never-paid mandate activated less than `new_payee_cooling_off_hours` ago (default 24); the file is AES-256-GCM encrypted at rest |
| GET | `/api/exports/{id}/file` | A | – | `text/csv` attachment | formula-injection-safe CSV, decrypted and re-verified (ciphertext digest, GCM tag bound to the batch, plaintext SHA-256, manifest signature) before serving - otherwise `500 INTEGRITY_FAILURE` + `security.signature_invalid` (`stage: download`); `404` once retention (`payment_export`, 90 days) deleted the file - batch, manifest and signature remain |
| GET | `/api/exports/{id}/signature` | A S | – | `application/json` `{manifest, signature_b64, public_key_b64}` | |
| GET | `/api/audit/events` | S | query: `action`, `object_type`, `object_id`, `actor`, `since`, `until`, `page`, `page_size` | `Page[AuditEventView]` | |
| GET | `/api/audit/verify` | S | – | `ChainVerificationView` | full chain + checkpoint verification |
| GET | `/api/audit/checkpoints` | S | – | `list[CheckpointView]` | |
| POST | `/api/audit/checkpoints` | S | – | `CheckpointView` (201) | signs current head |
| GET | `/api/analytics/summary` | C A S | – | `AnalyticsSummary` | |
| GET | `/api/analytics/clusters` | A S | – | `ClusterExplorerView` | CITY2161 cluster explorer; `503 FEATURE_UNAVAILABLE` when scikit-learn (optional, not in the API image) is not installed - the other analytics routes are unaffected |
| GET | `/api/analytics/model` | A S | – | `ModelCardView` | |
| GET | `/api/admin/users` | X | – | `list[AdminUserView]` | `locked_until`: the later of the in-session block and any sign-in block of the account (in this server process) |
| POST | `/api/admin/users` | X | `UserCreateRequest` | `AdminUserView` (201) | toxic role pairs rejected; the user must change the initial password at first login |
| PUT | `/api/admin/users/{id}/roles` | X | `RoleChangeRequest` | `AdminUserView` | admin cannot change own roles |
| POST | `/api/admin/users/{id}/deactivate` | X | – | `AdminUserView` | revokes sessions |
| POST | `/api/admin/users/{id}/reset-mfa` | X | – | `AdminRecoveryView` | every `AdminUserView` field plus `recovery_code` and `recovery_code_expires_at`: the authenticator is deleted and the **password replaced by the one-time recovery code** - show it once, deliver it out of band (never stored, logged or audited); the user signs in with it, sets a new password and enrols; revokes sessions and the signing key, clears failure budgets, notifies the user |
| POST | `/api/admin/users/{id}/unlock` | X | – | `AdminUserView` | clears the in-session block and the account's sign-in blocks (this server process) |

## Page previews and reveals

* `GET /api/invoices/{id}/pages/{n}` (default `view=redacted`): the preview with every confidential region painted
  black **in the image bytes** - the boxes of the extracted sort code, account number, IBAN, account name, phone and
  e-mail fields plus the sensitive regions recorded by the document analysis (every candidate value, all phone
  numbers and e-mail addresses, the bank-details block), padded. It is rendered inside the document sandbox and stored
  at ingestion; the API serves the stored bytes and never decodes an image. A document without a stored redacted
  preview gives `404 NOT_FOUND` ("preview unavailable"), never the original. Only regions the analysis located are
  redacted. Response header `X-PayCheck-View: redacted`.
* `view=revealed`: the unredacted preview, only for a holder of `invoice.reveal` whose own `bank_details.revealed`
  event for this invoice is at most `reveal_ttl_seconds` old (setting, default 120 - the same `expires_in_seconds`
  the reveal returned). Each view is audited (`bank_details.page_revealed`) and carries
  `X-PayCheck-View: revealed`; outside the window → `403 FORBIDDEN`, audited as `bank_details.page_reveal_refused`.
  The console asks for it only during its re-mask countdown and falls back to the redacted image on `403`. Any other
  `view` value → `422`.
* `POST /api/invoices/{id}/reveal` (`RevealRequest {purpose}`) → `RevealResponse`: decrypted incoming and ledger bank
  details, `expires_in_seconds` (= `reveal_ttl_seconds`), and `callback_contacts: [{id, label, phone}]` - the
  supplier's **verified** call-back numbers on file (status `VERIFIED` and a verification attestation that
  verifies), populated only for purpose `callback` (empty otherwise). At most
  `reveal_limit` reveals per user per `reveal_window_minutes` (settings, defaults 10 per 10 min) → `429` with
  `Retry-After`, audited as `bank_details.reveal_refused`.

## Call-back and call-back number models (security review round 2)

`paycheck/api/schemas.py` is authoritative; these are the fields the console relies on.

* `CallbackRequest {contact_id, outcome, spoke_to, checklist, notes?, state_version, password, totp_code}` - step-up
  added; the signature covers every outcome.
* `CallbackView {id, outcome, performed_by, performed_at, contact, checks, invalidated, signature_valid,
  key_fingerprint}` - `signature_valid` is re-verified server-side on every read (certified key of the performer,
  valid when signed, rebuilt statement byte-identical); a call-back with `signature_valid: false` is never counted.
* `ContactSource` = `SIGNED_CONTRACT` | `OFFICIAL_WEBSITE` | `PUBLIC_DIRECTORY` | `PRIOR_VERIFIED_CORRESPONDENCE` |
  `OTHER` - where the number was found. Never the invoice or the e-mail being verified.
* `CallbackContactView {id, label, phone_masked, status, source, proposed_by, proposed_at, verified_by?,
  verified_at?, signature_valid, verifiers, verifications_required}` with `status` = `PENDING_VERIFICATION` |
  `VERIFIED` | `RETIRED`; `verified_by`/`verified_at` are `null` until the last required verification (`verified_by`
  is the verifier who completed it); `signature_valid` refers to the verification attestations, all of them
  (`false` while pending). Round 3 (R3-1): `verifiers: list[UserRef]` - every approver who has signed a verification
  of the number, oldest first (none of them may verify it again or confirm a call-back through it) - and
  `verifications_required: int` - how many distinct ones it needs (2 by default). Historical-import numbers show
  `source: "HISTORICAL_IMPORT"`, `proposed_by: null`, `verifiers: []` and `verifications_required: 0`.
* `SupplierCreateRequest` adds `callback_source: ContactSource` and `callback_source_note` (1..500 chars,
  encrypted at rest, never audited).
* `ContactProposalRequest {label, phone, source: ContactSource, source_note}` (`source_note` 1..500 chars, encrypted).
* `ContactVerificationRequest {source: ContactSource, source_note, password, totp_code}` - the verifier's own
  independent source, encrypted like the proposer's.
* `ContactRetireRequest {reason}` (3..500 chars, encrypted, never audited).
* Permission `supplier.contact.verify` (FINANCE_APPROVER) guards the verify route; `supplier.write` the others.

## Audit actions (non-exhaustive, `details` must be PII-free: ids, enums, counts, hashes only)

`auth.login.succeeded`, `auth.login.failed`, `auth.lockout`, `auth.mfa.enrolled`, `auth.mfa.verified`,
`auth.mfa.failed`, `auth.logout`, `auth.password.changed`, `admin.user.created`, `admin.role.granted`,
`admin.role.revoked`, `admin.user.deactivated`, `admin.mfa.reset`, `invoice.uploaded`, `invoice.analysed`,
`invoice.analysis_failed`, `invoice.field.corrected`, `invoice.state.changed`, `bank_details.revealed`,
`callback.recorded`, `approval.signed`, `approval.invalidated`, `invoice.rejected`, `mandate.proposed`,
`mandate.activated`, `mandate.superseded`, `mandate.rejected`, `export.created`, `export.downloaded`,
`audit.checkpoint.created`, `audit.verified`, `retention.purged`, `security.callback_denied`,
`security.signature_invalid` (`stage`: `ingestion` - an ACTIVE mandate whose signed activation does not
verify, treated as no mandate -, `export`, `download`, `approval` - stage 1 or 2 met a state its authentic evidence
does not support, `approval_stage` 1|2 - or `contact` - a call-back attempted through a VERIFIED number whose
verification attestation does not verify; `severity: critical` at `approval`, `contact` and `export`); workflow
additionally: `invoice.reanalysis_requested`,
`approval.denied`, `callback.denied`, `export.download_refused`,
`mandate.activation_denied`, `bank_details.reveal_refused`, `bank_details.page_revealed`,
`bank_details.page_reveal_refused`, `supplier.created`, `supplier.contact.proposed`, `supplier.contact.verified`,
`supplier.contact.verification_denied`, `supplier.contact.retired`, `security.callback_number_retired` (the
supplier's last dialable call-back number was retired; critical), `callback.invalidated`, `ledger.seeded`,
`ledger.historical_import`,
`security.model_rejected`, `security.model_absent` (every start without a model), `security.model_break_glass`
(every start of a deployment that requires the model - allow-list configured or `env` `prod` - running rules-only
because `PAYCHECK_MODEL_BREAK_GLASS` is set; without it such a deployment refuses to start); security core additionally: `access.denied`, `admin.sod.denied`, `admin.user.unlocked`,
`admin.password.reset` (both resets: `method` `recovery_code`, `expires_at`), `auth.recovery_code.redeemed`,
`auth.stepup.succeeded`, `auth.stepup.failed`, `auth.mfa.enrolment_started`,
`auth.password.change_failed`, `auth.signing_key.created`, `auth.signing_key.rewrapped`,
`auth.signing_key.revoked`. Authentication events carry `client_net` (the client's /24 or /48 network, never the
address). Refused sign-ins (`auth.login.failed`, `reason: throttled`) are **aggregated**: one event when the refusals
of an account start, then at most one per account per minute carrying `refused` (how many it stands for), and at most
30 such events a minute overall; refusals not yet reported appear as `refused_before` on the account's next
`auth.login.failed` / `auth.login.succeeded`. `code_shaped: true` marks a failed attempt of the form of a recovery
code (counted per client only). `paycheck.audit.pii` rejects anything else that looks like personal data (see docs/handoff/security-core.md).
