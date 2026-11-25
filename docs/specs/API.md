# PayCheck HTTP API contract (v1)

Source of truth for shapes: `paycheck/api/schemas.py`. This document fixes the routes, roles and protocol.
All routes are under `/api`. The React console is served from `/` by the same origin.

## Session, CSRF and transport protocol

* **Session cookie** `__Host-paycheck_session` — opaque 256-bit random token, `Secure; HttpOnly; SameSite=Strict;
  Path=/`. The server stores only `SHA-256(token)`. Idle timeout 15 min, absolute 8 h. The token is **rotated**
  on every privilege change (password verified → MFA verified) to prevent session fixation.
* **Stages**: `anonymous` → (`POST /auth/login`) → `password_verified` *or* `mfa_enrolment` → (`POST /auth/mfa/verify`
  or `POST /auth/mfa/enrolment/confirm`) → `mfa_verified`. Every non-auth route requires `mfa_verified`.
* **CSRF**: every unsafe request (POST/PUT/PATCH/DELETE) except `POST /auth/login` must send header
  `X-CSRF-Token: <csrf_token from SessionInfo>`; the server compares against a per-session hash in constant time.
  The server also rejects unsafe requests whose `Origin` (or `Sec-Fetch-Site: cross-site`) is not allow-listed.
* **Optimistic concurrency**: state-changing invoice requests carry `state_version`; a stale value → `409 STATE_CONFLICT`.
* **Step-up**: approvals, mandate activation and payment-batch creation require `password` + a fresh `totp_code`
  in the body (a TOTP time-step can be used once only).
* Responses carry `Cache-Control: no-store`, a strict CSP, HSTS, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `X-Request-ID`.

## Errors

`{"error": {"code": "...", "message": "...", "request_id": "..."}}` — codes from `paycheck/errors.py`:
`VALIDATION_ERROR` 400/422, `UNAUTHENTICATED`/`INVALID_CREDENTIALS` 401, `MFA_REQUIRED`/`FORBIDDEN`/
`CSRF_FAILED`/`SEPARATION_OF_DUTIES` 403, `NOT_FOUND` 404, `STATE_CONFLICT` 409, `PAYLOAD_TOO_LARGE` 413,
`UNSUPPORTED_MEDIA_TYPE` 415, `DOCUMENT_ANALYSIS_FAILED` 422, `ACCOUNT_LOCKED` 423, `RATE_LIMITED` 429,
`INTERNAL_ERROR`/`INTEGRITY_FAILURE` 500. Messages never contain personal data or internals.
Unknown resources and resources the caller may not see both return `404` (no existence oracle).

## Routes

Roles: **C** FINANCE_CLERK, **A** FINANCE_APPROVER, **S** SECURITY_AUDITOR, **X** SYSTEM_ADMIN, *any* = any
`mfa_verified` user.

| Method | Path | Roles | Request | Response | Notes |
|---|---|---|---|---|---|
| GET | `/api/health` | public | – | `{"status":"ok"}` | no DB details |
| GET | `/api/auth/session` | public | – | `SessionInfo` | `stage: anonymous` when no session |
| POST | `/api/auth/login` | public | `LoginRequest` | `SessionInfo` | sets cookie; stage `password_verified` or `mfa_enrolment`; uniform error + timing for unknown users; per-IP rate limit; lockout after 5 failures |
| GET | `/api/auth/mfa/enrolment` | stage `mfa_enrolment` | – | `MfaEnrolment` | creates (unconfirmed) secret once |
| POST | `/api/auth/mfa/enrolment/confirm` | stage `mfa_enrolment` | `MfaCodeRequest` | `SessionInfo` | confirms TOTP, creates the user's approval signing key if absent, rotates session → `mfa_verified` |
| POST | `/api/auth/mfa/verify` | stage `password_verified` | `MfaCodeRequest` | `SessionInfo` | rotates session → `mfa_verified` |
| POST | `/api/auth/logout` | any stage | – | 204 | revokes session, clears cookie |
| POST | `/api/auth/password` | any | `PasswordChangeRequest` | 204 | re-wraps signing key; revokes other sessions |
| GET | `/api/invoices` | C A S | query: `state`, `band`, `q` (invoice no./supplier), `held` (bool), `page`, `page_size`≤100, `sort` (`risk`\|`submitted`) | `Page[InvoiceSummary]` | default sort: risk desc |
| POST | `/api/invoices` | C | multipart: `document` (PDF/PNG/JPEG ≤10 MiB), optional `email` (.eml ≤2 MiB) | `UploadResponse` (201) | synchronous analysis (target < 3 s); magic-byte sniffing, never trusts client MIME/filename |
| GET | `/api/invoices/{id}` | C A S | – | `InvoiceDetail` | bank details masked |
| GET | `/api/invoices/{id}/pages/{n}` | C A S | – | `image/png` | sandbox-rendered preview; raw PDF is never served |
| POST | `/api/invoices/{id}/reveal` | C A | `RevealRequest` | `RevealResponse` | audited read (`bank_details.revealed`), rate-limited |
| POST | `/api/invoices/{id}/fields/{field}` | C | `FieldCorrectionRequest` | `InvoiceDetail` | invalidates approvals/callbacks, re-scores |
| POST | `/api/invoices/{id}/callback` | C A | `CallbackRequest` | `InvoiceDetail` | `contact_id` must be a number on file; `CONFIRMED` needs every checklist item; `DENIED` → REJECTED + security event |
| POST | `/api/invoices/{id}/approvals` | stage 1: C A; stage 2: A | `ApprovalRequest` | `InvoiceDetail` | step-up; Ed25519 signature over the canonical statement; SoD enforced in API and DB |
| POST | `/api/invoices/{id}/reject` | C A | `RejectRequest` | `InvoiceDetail` | |
| POST | `/api/invoices/{id}/reanalyse` | C | `{"state_version": int}` | `InvoiceDetail` | only from ANALYSIS_FAILED |
| GET | `/api/invoices/{id}/audit` | C A S | – | `list[AuditEventView]` | events for this invoice |
| GET | `/api/suppliers` | C A S | query: `q`, `page`, `page_size` | `Page[SupplierSummary]` | |
| GET | `/api/suppliers/{id}` | C A S | – | `SupplierDetail` | |
| POST | `/api/suppliers` | C A | `SupplierCreateRequest` | `SupplierDetail` (201) | |
| POST | `/api/suppliers/{id}/mandates` | C A | `MandateProposalRequest` | `SupplierDetail` | creates PROPOSED (MANUAL/ONBOARDING) mandate |
| POST | `/api/suppliers/{id}/mandates/{mandate_id}/activate` | A | `MandateActivationRequest` | `SupplierDetail` | step-up; activator ≠ proposer (DB-8) |
| GET | `/api/exports` | A S | – | `list[ExportView]` | |
| POST | `/api/exports` | A | `ExportCreateRequest` | `ExportView` (201) | step-up; re-verifies every approval signature and mandate before writing the file |
| GET | `/api/exports/{id}/file` | A | – | `text/csv` attachment | formula-injection-safe CSV |
| GET | `/api/exports/{id}/signature` | A S | – | `application/json` `{manifest, signature_b64, public_key_b64}` | |
| GET | `/api/audit/events` | S | query: `action`, `object_type`, `object_id`, `actor`, `since`, `until`, `page`, `page_size` | `Page[AuditEventView]` | |
| GET | `/api/audit/verify` | S | – | `ChainVerificationView` | full chain + checkpoint verification |
| GET | `/api/audit/checkpoints` | S | – | `list[CheckpointView]` | |
| POST | `/api/audit/checkpoints` | S | – | `CheckpointView` (201) | signs current head |
| GET | `/api/analytics/summary` | C A S | – | `AnalyticsSummary` | |
| GET | `/api/analytics/clusters` | A S | – | `ClusterExplorerView` | CITY2161 cluster explorer |
| GET | `/api/analytics/model` | A S | – | `ModelCardView` | |
| GET | `/api/admin/users` | X | – | `list[AdminUserView]` | |
| POST | `/api/admin/users` | X | `UserCreateRequest` | `AdminUserView` (201) | toxic role pairs rejected |
| PUT | `/api/admin/users/{id}/roles` | X | `RoleChangeRequest` | `AdminUserView` | admin cannot change own roles |
| POST | `/api/admin/users/{id}/deactivate` | X | – | `AdminUserView` | revokes sessions |
| POST | `/api/admin/users/{id}/reset-mfa` | X | – | `AdminUserView` | forces re-enrolment; revokes sessions |
| POST | `/api/admin/users/{id}/unlock` | X | – | `AdminUserView` | |

## Audit actions (non-exhaustive, `details` must be PII-free: ids, enums, counts, hashes only)

`auth.login.succeeded`, `auth.login.failed`, `auth.lockout`, `auth.mfa.enrolled`, `auth.mfa.verified`,
`auth.mfa.failed`, `auth.logout`, `auth.password.changed`, `admin.user.created`, `admin.role.granted`,
`admin.role.revoked`, `admin.user.deactivated`, `admin.mfa.reset`, `invoice.uploaded`, `invoice.analysed`,
`invoice.analysis_failed`, `invoice.field.corrected`, `invoice.state.changed`, `bank_details.revealed`,
`callback.recorded`, `approval.signed`, `approval.invalidated`, `invoice.rejected`, `mandate.proposed`,
`mandate.activated`, `mandate.superseded`, `mandate.rejected`, `export.created`, `export.downloaded`,
`audit.checkpoint.created`, `audit.verified`, `retention.purged`, `security.callback_denied`,
`security.signature_invalid`.
