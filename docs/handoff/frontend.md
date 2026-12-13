# Handoff: PayCheck Web Console (frontend)

Owner: frontend. Scope: everything under `frontend/` (React 19 + TypeScript strict + Vite 8 + react-router 7). Status:
complete for review. Accessibility conformance notes, criterion by criterion: [`frontend/ACCESSIBILITY.md`](../../frontend/ACCESSIBILITY.md).

## 1. Module map

| Path (`frontend/`) | What it is |
|---|---|
| `src/api/client.ts` | The only network code: `Transport` seam (browser `fetch`/XHR, or the mock), in-memory CSRF token, `ApiError`, API events (`unauthenticated`, `mfa-required`, `activity`), JSON/void/file/upload requests, `uuidSegment`/`apiPath` (no path traversal through ids), `safeFilename`. |
| `src/api/endpoints.ts` | One typed function per route in `docs/specs/API.md`. |
| `src/api/types.ts`, `contracts.ts`, `features.ts`, `schemaManifest.ts` | Mirrors of `paycheck/api/schemas.py` and `paycheck/contracts.py` (enums, reason catalogue, toxic role pairs, bands, feature catalogue), with exhaustive key lists so drift is a test failure (§7). |
| `src/auth/` | `SessionProvider` (stages, CSRF, idle/absolute deadlines, cross-tab sign-out), route guards, idle-warning dialog. |
| `src/app/` | Routes (lazy chunks per view), role-adaptive layout and navigation (`access.ts` is the single role → view table), preferences provider. |
| `src/features/` | `auth` (sign-in, forced password change, MFA verify/enrol), `queue`, `upload`, `invoice` (overview, mandate diff + reveal, e-mail, forensics, audit tab, callback/approval/reject dialogs, extraction review, page-check alerts), `suppliers`, `payments`, `analytics`, `audit`, `admin`, `account`, `help`. |
| `src/components/` | Accessible primitives (forms with error summary, native `<dialog>`, ARIA tabs, badges, announcer) and hand-built SVG charts (score gauge, bar list, diverging contribution bars, keyboard-operable cluster scatter). |
| `src/lib/` | Formatting (Europe/London), labels, safe lookups, diff, confusables, password policy mirror, hooks, preferences (the only storage user). |
| `src/mocks/` | Development-only in-memory API (§3). Never in a production bundle (§5, proven by `tests/dist`). |
| `src/styles/` | Hand-written CSS with design tokens; standard and high-contrast themes. |
| `tests/contract`, `tests/design`, `tests/dist`, `tests/e2e` | Contract drift, token contrast, production-bundle checks, real-Chrome smoke tests. |

## 2. Running it

```
cd frontend
npm ci --ignore-scripts      # exact versions from package-lock.json
npm run dev                  # http://localhost:5173, /api proxied to http://127.0.0.1:8000
npm run dev:mock             # same, with the in-browser mock API (VITE_USE_MOCKS=1 via .env.mock)
npm run verify               # lint + typecheck + tests + build (+ dist checks) + npm audit
npm run test:e2e             # real Chrome via playwright-core (PAYCHECK_CHROME, default /usr/bin/google-chrome)
                             # CI job frontend-e2e also sets PAYCHECK_E2E_ORIGIN and PAYCHECK_E2E_USERS and runs
                             # tests/e2e/stack.test.ts against an ephemeral compose stack (synthetic ledger only)
```

`frontend/.env.mock` is tracked so mock mode works on a clean checkout. It holds `VITE_*MOCK*` flags only
(`VITE_USE_MOCKS=1`) and must never hold credentials (`tests/ops/test_frontend_env_mock.py`). The root
`.gitignore` re-includes that path alone; every other `.env` file stays ignored. `.dockerignore` still
excludes `**/.env*`, so the file does not enter an image.

Mock accounts (password `paycheck-demo`, any fresh 6-digit code, `000000` always fails): `clerk.amy`, `clerk.dan`,
`approver.ben`, `approver.cara`, `auditor.sam`, `admin.eve`, `new.starter` (admin-created: change password, then
enrol), `reset.rita` (admin reset, authenticator kept: code, then change password), `locked.lee`, `former.fay`.
The dev server binds `localhost` (loopback) because the API's default `allowed_origins` is `http://localhost:5173`.

## 3. API client and mock mode

- `credentials: 'same-origin'`, `mode: 'same-origin'`, `cache: 'no-store'`, `redirect: 'error'`, `referrerPolicy:
  'no-referrer'` on every request; `X-CSRF-Token` (held in a module variable, never stored) on POST/PUT/PATCH/DELETE.
- Errors are parsed from `{"error": {...}}` (bounded, rendered as text) or mapped from the status exactly as
  `_HTTP_CODES` in `paycheck/api/errors.py` (including 405 `METHOD_NOT_ALLOWED`). Every server error code has a
  user-facing message (contract-tested). A 401 other than `INVALID_CREDENTIALS` ends the console session;
  403 `MFA_REQUIRED`/`PASSWORD_CHANGE_REQUIRED` re-reads the session and the guards route to the right step.
- Uploads use XHR for progress; page images use `resourceUrl()` so the mock can serve them.
- Mock mode: `__PAYCHECK_MOCKS__` is a compile-time constant that is `true` only for `vite serve` with
  `VITE_USE_MOCKS=1`; the mock is a dynamic import behind it, so every `vite build` drops it. The mock is
  deliberately strict (stages, CSRF, roles, `state_version`, one-time TOTP, separation of duties, reveal rate
  limit) and mirrors the server's forced-change ordering, so the console's security behaviour is exercised.

## 4. Session and sign-in

- Stages as the server reports them: `anonymous` → `password_verified` | `mfa_enrolment` | `password_change_required`
  → `mfa_verified`. The forced change comes first for an account without an authenticator (then enrolment) and
  after the code for an account that has one (then signed in); `ChangePasswordPage` routes from the reported stage
  only. After any password change the console re-reads `GET /auth/session` for the rotated CSRF token.
- Idle timeout mirrors the server's 15 minutes from the last API activity, with an `alertdialog` 2 minutes before
  ("Stay signed in" calls `GET /auth/session`, which slides the server timer); the 8-hour absolute limit is
  announced 10 minutes ahead. Sign-out in one tab signs out all tabs (BroadcastChannel carries only event names
  and timestamps). Logout answers `Clear-Site-Data: "cache", "storage"` - not `"cookies"`, so the device cookie
  survives; the server expires the session cookie itself, and nothing in the console relies on cookies being
  cleared (it never reads them). Display preferences are written back after the `"storage"` wipe.
- After an authenticator reset the user signs in with the one-time recovery code as the password (case, spaces
  and dashes ignored), lands on `password_change_required`, enters the code again as the current credential,
  then enrols; an account that kept its authenticator does the TOTP first. The session does not say which kind
  of administrator-issued credential was used, so the change page names both ("Temporary password or recovery
  code"). A used or expired code is the plain 401, worded so it covers both cases without saying which.
- After a sign-in completed in this tab (not after a reload), `SignInNotices` shows `GET /auth/notices`: the
  previous sign-in and every change since it; the Account page lists the last 30 days (section 12, batch 3).
- Sign-in steps before MFA completes (`password_change_required`, `mfa_enrolment`, `password_verified`) have the
  server's fixed pre-MFA lifetime (`session_pre_mfa_minutes`, 15 by default, not extended by activity).
  `SignInTimeLimit` (src/auth/) takes the deadline from `idle_expires_at`/`absolute_expires_at`, states it as a clock
  time, warns with a countdown 2 minutes before, and on expiry replaces the step with "Signing in timed out" and a
  "Start again" button. All server instants are converted to the local clock with an offset measured from the
  response `Date` header (biased so warnings come slightly early), so device clock skew cannot move a deadline.

## 5. Security measures

| Control | Implementation | Enforced / proven by |
|---|---|---|
| No token or personal data in browser storage | Session cookie only; CSRF token in memory; `preferences.ts` stores two enumerated fields, rebuilt on read and write | ESLint `no-restricted-globals/properties` (storage, `document.cookie`) with one file exempt; tests |
| No HTML injection | No `dangerouslySetInnerHTML`, `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, `javascript:` URLs, inline `style` | ESLint `no-restricted-syntax`; `tests/dist` scans the bundle for eval/`new Function` |
| Strict CSP + Trusted Types | Build injects a `default-src 'self'` CSP meta tag (no `unsafe-inline`); no inline scripts or style attributes | `tests/dist`; e2e loads the production build under the CSP **and** `require-trusted-types-for 'script'` with zero violations |
| Server SVG never parsed into the DOM | MFA QR shown only as `<img src="data:image/svg+xml;base64,…">` after a bounded shape check | test with a script-bearing QR |
| Bank details masked by default | Reveal needs a stated purpose (audited server-side), re-masks at `expires_in_seconds` (capped at 300 s) against the wall clock, "Mask now", cleared on invoice change | mandate tests with fake timers |
| Page previews redacted | Default `GET …/pages/{n}` is the server-redacted image; `?view=revealed` is requested only while the reveal countdown runs and dropped when it ends (a refused/403 revealed image falls back to the redacted one); the on-screen covers over bank and contact regions stay as defence in depth. The preview is never called fully redacted (N4): "Redacted preview: bank and contact details that the analysis sandbox located on the page are blacked out. Masking covers only what was located, so do not treat the page as fully redacted; review the original only through an audited reveal." | page-preview tests (URL switching, fallback, no account digits in the default image, wording) |
| One-time recovery code (auth round 2) | `reset-mfa` answers the user view plus `recovery_code`: shown once in `RecoveryCodeDialog` (hand-over steps, expiry time, "old password no longer works", copy on request); the code lives only in the dialog's state and is dropped on close and unmount; the list stores `withoutRecoveryCode()` (an allow-list); never in a URL, router state, notice, announcement or log; Escape cannot discard it | admin tests (shown once, copy, not in DOM/live regions/history after close, focus return, allow-list), axe |
| Security notices (auth round 2) | `GET /auth/notices` after each sign-in in this tab: previous sign-in, every change since, time and network; dismissible (memory only); full list on the Account page with "New since your previous sign-in" | notices tests, axe |
| Callback integrity | Callback dialog lists only `callback_contacts` that are `VERIFIED` with a verification signature that verifies (never pending or retired numbers, whatever the server includes); full numbers only from a `purpose="callback"` reveal and only for ids among those verified numbers, in E.164 form; the invoice's own phone is never shown; with no verified number the action is unavailable and links to the supplier record | callback tests |
| Signed call-backs (round 2) | Every outcome needs step-up (password + fresh TOTP, cleared before the request is sent; uniform wording for wrong password / reused code, lockout says the account was signed out everywhere); the dialog says in one sentence what is being signed; the history shows each record's signature status and key fingerprint, and a record whose signature does not verify (or was never signed) is marked "Not counted", explained in a danger alert and listed as not counted in the progress panel | callback tests (step-up, error mapping, cleared secrets, invalid and unsigned records) |
| Verified call-back numbers (round 2; two-person since round 3) | Supplier page lists every number (status, masked number, source, proposer, every verifier, verification signature); a pending number shows "n of m verifications recorded - another approver must verify independently" from `verifiers` / `verifications_required`; add (independent source + note), verify (approvers only, own source + note + step-up, never one's own proposal and never twice - `aria-disabled` with the reason; the server's 403 message is shown as sent), retire (reason; a danger warning before the supplier's last verified number: held invoices stop and a security alert is raised); source notes and reasons are write-only | supplier contact tests (role gating, proposer and repeat verifier cannot verify, first verification leaves it pending, validation, step-up, 409 reload, last-number retirement, API refusals) |
| Audit integrity view (round 2) | Verification status `intact` / `known_anomalies` (amber, never an all-clear: forged events exist but signed checkpoints recorded them) / `integrity_problem`; per-class totals; each problem's class and "Recorded by checkpoint #N"; each checkpoint's version, re-verified segment and signed anomaly runs - shown only when its own signature verifies | audit tests, axe on both non-intact states |
| Dual control UX | Only `allowed_actions` are offered; `state_version` on every mutation; 409 reloads and explains; step-up secrets cleared after every attempt | approval/conflict tests |
| Independent call-backs | Progress from `callbacks_required`/`callbacks_confirmed` ("1 of 2 independent call-backs confirmed – a different colleague must make the second call", naming only confirmers whose signature verifies); call-back greyed out (`aria-disabled` + reason) for the uploader and anyone with a confirmation in their name, also when the server left the action out; a number the user added or verified is flagged in the dialog and a confirmation through it is not sent; a number's proposer and every one of its verifiers (`verifiers`, round 3) are barred the same way; rules the console cannot see (the supplier's creator, the payee mandate's proposer) show the server's 403 message; the stage-2 signature greyed out, with the server's wording, for the stage-1 maker, the uploader and any confirmer (a confirmer may sign stage 1); the server enforces the same rules | call-back tests (UI and API refusals) |
| Document tampering visible | `visual_check` override/hidden-candidate → danger alert naming fields, header flag, broken outline on the page image; `unconfirmed` → eyes-on prompt | evidence tests |
| Supply chain | 3 runtime dependencies; exact versions; lockfile; `.npmrc` `ignore-scripts`, `engine-strict`, `save-exact` | `npm audit`: 0 vulnerabilities |
| No source maps or mock code shipped | `sourcemap: false`; mock behind compile-time constant | `tests/dist` (also with `VITE_USE_MOCKS=1` forced on) |
| Safe navigation | Return paths must be same-site absolute paths (no `//`, no sign-in pages); ids must be UUIDs before use in a path; external links `noopener noreferrer` | unit tests, ESLint |

## 6. Accessibility (summary)

Target WCAG 2.2 AA; see `frontend/ACCESSIBILITY.md`. axe-core: 0 serious/critical violations on 45 views and
dialogs (46 states); design-token contrast proven for 55 pairs in both themes; reflow at 320 px and visible focus checked in
Chrome. Key features: skip link, landmarks, focus management on navigation and in dialogs, error summaries,
live-region announcements, idle warning with extension, scoped/disableable shortcuts, consistent help, paste
and password managers everywhere, high-contrast theme, reduced motion, charts with text equivalents and tables.

## 7. Contract mirroring (drift tests)

`tests/contract` parses the Python source and fails when the mirrors drift: enums and `REASON_CATALOG`
(`contracts.py`), every schema class and field and every `Literal` (`api/schemas.py` and `api/schemas_auth.py`,
inheritance resolved across both), `FEATURE_SPECS`, status → error-code fallbacks and a message for every server
error code (including those the request middleware writes directly, e.g. `REQUEST_TIMEOUT`, and the edge
proxy's JSON bodies), a label for every `DOCUMENT_RISK_FLAGS` value and for every audit action the server
appends, and a sentence for every `NOTICE_ACTIONS` entry (`auth/notifications.py`). `policy-drift` (round 3) pins
three small rules the console mirrors or recognises: the form of a recovery code (`auth/recovery.py`), the
"The password ..." opening of every password-policy sentence, and the middleware's one-upload-per-user refusal. These tests turn red when the back end adds vocabulary; the fix
is to add the mirror or label. At run time unknown reason codes, flags, actions and enum values still render
safely (shown as their identifier, with a generic explanation where an acknowledgement is required).

## 8. Results (this checkout, 2026-11-26, after round 3)

| Command | Result |
|---|---|
| `npm run lint` | 0 problems (`--max-warnings=0`; typescript-eslint strict-type-checked, jsx-a11y strict, react-hooks) |
| `npm run typecheck` | 0 errors (strict, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`) |
| `npm test` | 475 tests in 28 files passed (includes 45 axe tests covering 46 states, 113 contract-drift checks, 112 token-contrast checks) |
| `npm run build` | passes; then `tests/dist` 7/7 (no mock code or source maps, CSP present, no eval, forced-mocks build clean) |
| `npm run test:e2e` | 7/7 in Chrome 153 (main journeys - now with the security notices after sign-in - forced password change, tampered PDF, 320 px reflow, focus, CSP + Trusted Types) |
| `npm audit --audit-level=high` | 0 vulnerabilities (not re-run in round 2: no dependency changed) |
| Bundle | 26 JS chunks, 565.0 KiB raw / 185.3 KiB gzip in total; first load (entry + React + router) about 110 KiB gzip; CSS about 43 KiB / 9 KiB gzip |

## 9. Back-end must-match items and requests

Verified against the current back-end code (keep as is): `GET /auth/session` returns the current CSRF token and
slides the idle timer; step-up failures are a uniform 401 `INVALID_CREDENTIALS`; `PASSWORD_CHANGE_REQUIRED`
is a 403; `POST /auth/password` rotates the session (the console re-reads it); `/pages/{n}` is 0-based like
`ExtractedFieldView.page` and `bbox` is normalised with a top-left origin; `mandate_history` carries `id`,
`version`, `status`, `source`, `proposed_at`, `proposed_by(_id)`, `activated_at/by`, `superseded_at`;
`RevealResponse.callback_contacts` is empty unless the purpose is `callback`.

Round 2, relied on (all present in `schemas.py` now): `CallbackContactView.proposed_by`/`verified_by` are `UserRef | null`
(their ids drive "you added/verified this number" and "the proposer cannot verify"); an imported number is `VERIFIED`
with `verified_by: null` and `source: "HISTORICAL_IMPORT"`; `CallbackView.key_fingerprint` is `"unsigned"` or
`"uncertified"` when there is no certified key (worded, not shown as a hash); `InvoiceDetail.callback_contacts` may
contain any status (the console filters); verify/retire of a number that is no longer pending / already retired is a
409 (reload + explain); separation-of-duties refusals carry a specific, PII-free message (shown as sent);
`SERVICE_BUSY` (503 + `Retry-After`) is worded with the wait.

Authentication round 2, relied on: `POST /admin/users/{id}/reset-mfa` returns `AdminRecoveryView` (the only
console path that returns a code; the break-glass `paycheck user reset-password` prints its code in the terminal);
the code is accepted at login whatever its case and separators, once, until `recovery_code_expires_at`, and again
as `current_password` only from the session that redeemed it; an expired or used code is the plain 401;
`GET /auth/notices` is available to every fully signed-in user and `previous_sign_in_at` is the completed sign-in
before the current session; a login `423` carries `Retry-After` (the console words the wait from it); `408
REQUEST_TIMEOUT` and the edge's `411` carry the JSON error body (a body-less 408 or 411 still maps to the same
code); `locked_until` covers every sign-in block of the account and `unlock` clears them all.

Round 3, relied on: `CallbackContactView.verifiers` (every approver who signed a verification, oldest first; empty
for an import) and `verifications_required` (2 by default, 0 for an import); `verified_by`/`verified_at` stay null
until the last required verification; a repeat verifier gets `403 SEPARATION_OF_DUTIES` with a specific message;
retiring the last dialable number appends `security.callback_number_retired`; a password of the form of a recovery
code is a `400 VALIDATION_ERROR` whose message begins "The password" (as every policy sentence does); a second
concurrent upload is a `429` whose message says "Another upload of yours is still in progress"; multipart on any
other route is `415`; a busy sign-in is `503 SERVICE_BUSY` with `Retry-After` and counts against no budget.

Also relied on: page previews are redacted by default (`paycheck.policy.pages`: every `ENCRYPTED_FIELDS` region
blacked out) and `?view=revealed` is served only within the user's audited reveal window (else 403, audited as
`bank_details.page_reveal_refused`); the console's own covers use the same field set. The API sends a `Date`
header (uvicorn default; keep it if a proxy rewrites headers) – it is how the console measures the server clock.

Requests:
1. **CSP:** add `require-trusted-types-for 'script'; trusted-types 'none'` to the API's policy (the console runs with
   zero violations under it); `img-src blob:` is not needed by the console (it needs `data:` for the QR code).
2. Resolved in the follow-up round: server-side page redaction (was request 1), `http://localhost:4173` in the default
   `allowed_origins` (was 3) and a visible sign-in time limit (was 4).
3. DevSecOps item 10 is resolved: `npm run build` runs `vite build && vitest run --config vitest.dist.config.ts`
   explicitly (the `postbuild` hook could never run under `ignore-scripts`); the explicit `npm run test:dist` in CI
   and the Dockerfile now repeats it (harmless, about 1 s).

## 10. Limitations

- No manual screen-reader pass yet (NVDA/JAWS/VoiceOver); 200 % zoom and text-spacing reviewed by design only.
- The password strength meter mirrors the server's structural rules but not its breached-password list (not shipped
  to the browser); the server's answer is authoritative.
- ESLint is pinned to 9.39.5 and TypeScript to 6.0.3. eslint-plugin-react-hooks 7.1.1 and typescript-eslint 8.74 accept ESLint 10, but eslint-plugin-jsx-a11y 6.10.2 (latest) peers only through ESLint 9, and typescript-eslint peers `typescript` `<6.1.0` (so TypeScript 7 is out). Dependabot ignores those ranges in `.github/dependabot.yml` until the plugins publish support.
- The idle timer is driven by API activity in this tab and others (not by key presses), matching the server.
- `SessionInfo` does not say whether the forced password change follows a recovery code or a temporary password,
  so the copy covers both; a field such as `credential: "recovery_code" | "temporary_password"` would let the page
  tailor it. Security notices are dismissed per tab, in memory; a reload of a running session does not show them
  again (the Account page always does). The console has one polite live region, so the notices announcement waits
  1.2 s for the page's own "loaded" announcement instead of replacing it.

## 11. Changes for the lead's additive API round

1. `password_change_required`: new stage handled by guards, sign-in and MFA pages; new `/change-password` page and a
   shared password form (policy mirror, strength meter, secrets cleared on submit); session re-read for the rotated
   CSRF token; both server orderings tested (new account and administrator reset).
2. `visual_check`: page-check column and badges, danger alert for `override`/`hidden-candidate`, eyes-on prompt for
   `unconfirmed`, header flag, distinct outline on the page image; `PDF_VISUAL_MISMATCH` explained in forensics.
3. `boundary_trust`: "SPF verified from sealed headers" / "SPF evaluated from uploaded headers (unverifiable)" /
   "SPF could not be evaluated (no boundary headers)", with explanations; unknown values shown verbatim.
4. `ml_score` / `hold_threshold_applied`: "Model score 72 / hold threshold 55 – at or above the threshold, so the
   model alone requires a hold", or "rules only".
5. `PDF_VISUAL_MISMATCH`, `BANK_DETAILS_INVALID` and the regenerated reason/feature catalogues; unknown codes render
   safely everywhere, including the acknowledgement list.
6. `METHOD_NOT_ALLOWED` (405) and `PASSWORD_CHANGE_REQUIRED` mapped and worded.
7. Also mirrored: `RevealedContactView` / `RevealResponse.callback_contacts` (dial on-file numbers after an audited
   reveal) and labels for the new audit actions.

Follow-up round: (a) sign-in time limit on the password-change, enrolment and code pages (§4); (b) page previews use
the server's redacted image and `?view=revealed` only during a reveal, with fallback and on-screen covers kept (§5);
(c) `vite preview` origin now in the API default allow-list (comment updated). The mock mirrors all three (pre-MFA
lifetime, `Date` header with optional clock skew, redacted/revealed page variants gated by the reveal window).

Security-review round: (a) `callbacks_required`/`callbacks_confirmed` – progress panel on the invoice, the invoice stays
in the call-back flow until enough independent confirmations exist, call-back action greyed out for the uploader and
for anyone who already confirmed, the stage-2 signature greyed out (with the reason) for a confirmer, the uploader
or the stage-1 maker - a confirmer may sign stage 1, as the corrected schema comment says - and the call-back
dialog says which independent call-back this is; (b) `UNPROVEN_MANDATE` and
`DOCUMENT_NOT_IN_EMAIL` mirrored – the e-mail tab opens with "The invoice document was not attached to this email"
(authentication ignored for this document), its tab badge reads "Ignored" and the results table says it was not
applied; (c) `ChainProblem.kind` `mac_invalid` labelled as tampering, with an explicit sentence in the audit result;
(d) account holder names are shown exactly as sent (masked by default; the mock masks them as `A*** O*****`). The
contract parser now reads Python annotations that wrap over several lines. The mock implements the two-person rule,
the uploader/confirmer refusals and the stage-2 confirmer exclusion (with the server's messages).

## 12. Round 2 (security review round 2)

Contract: `docs/specs/API.md` ("Step-up", the call-back, approvals, supplier-contact and export rows, the reveal
section, "Call-back and call-back number models"), the audit models in `paycheck/api/schemas.py` and the
authentication round-2 models in `paycheck/api/schemas_auth.py`. All mirrors
are in `src/api/types.ts` / `schemaManifest.ts`; the drift tests are green against the current `schemas.py` and `schemas_auth.py`.

**Batch 1 - signed call-backs and verified call-back numbers**

- *Call-back dialog* (`features/invoice/CallbackDialog.tsx`): step-up for every outcome (the approval dialog's
  `StepUpFields`; secrets copied into the request and cleared before it is sent; focus back on the password after a
  failure; other inputs kept). One sentence says what is signed. Shared step-up wording (`STEP_UP_ERRORS` in
  `components/StepUp.tsx`, now used by every step-up dialog): a wrong password and a reused code get the same message
  (the server does not say which failed); a lockout says the account was signed out everywhere. Only verified
  numbers are offered (`isDialable`: `VERIFIED` and `signature_valid`); each option names its verifier and source.
- *Separation of duties* (`callbackRules.ts`, UX only): the uploader and anyone with a confirmation in their name
  see "Record callback" greyed out with the reason (also when the server omitted the action); a number the user
  added or verified is flagged on its option and a CONFIRMED through it is refused before sending (no code used);
  the supplier's creator and the payee mandate's proposer are not in any view, so the server's 403 message is shown
  as sent ("A colleague must make this call-back"). The console is never stricter than the server for an offered
  action: per-invoice rules for CONFIRMED are checked inside the dialog.
- *Records*: the callback history is a table like the approvals (signature badge, key fingerprint); a record whose
  signature does not verify is red, "Not counted", explained in a danger alert, and listed as not counted in the
  progress panel, which names only verified confirmations. `"unsigned"` reads "Not signed" / "it was never signed".
- *No verified number*: "Record callback" is unavailable with a warning note (pending count) and a link to the
  supplier's call-back numbers.
- *Supplier page* (`features/suppliers/CallbackNumbers.tsx`, `contactInput.ts`): table of every number with status,
  masked number, source, proposed/verified by and at (imports read "by the ledger import"), verification signature
  ("Signature INVALID - Cannot be used for call-backs"); Add (label, phone, source select, note; the independence
  rule is stated), Verify (approvers; own source + note + step-up; `aria-disabled` with the reason for the
  proposer), Retire (reason; warns when it is the last verified number). Focus moves to the section heading when
  the opener disappears; outcomes are announced; a 409 reloads and explains.
- *Supplier creation*: source and note for the first number; afterwards the supplier page explains (and announces)
  that an approver who did not add the number must verify it before any call-back can use it.
- *Also*: approval dialog says the signature covers the signed call-backs it relies on (and, at stage 2, activates a
  proposed payee); batch creation words `INTEGRITY_FAILURE` as a refused batch; labels for the new audit actions.

**Batch 2 - audit integrity view** (`features/audit/AuditPage.tsx`)

- Verification status is the banner: `intact` (green), `known_anomalies` (amber, never an all-clear: "the chain's
  structure is intact, but it contains forged or altered events (N in total): a signed checkpoint recorded each of
  them, and raised a security alert, when it was found, so none is new - but none of them can be trusted"),
  `integrity_problem` (red: structural count and "PayCheck refuses to sign new checkpoints until the chain is
  restored", count of anomalies no checkpoint recorded yet, the MAC sentence). An unknown status falls back to `ok`.
- Totals: problems, structural, authenticity (`problems_total - structural_total`), not recorded by any checkpoint;
  a short definition of both classes; the problems table adds Class and "Recorded by checkpoint #N" and says when
  the server capped the list.
- Checkpoints table (now full width): version ("1 (legacy)"), re-verified segment (`#since+1–#seq`), recorded anomaly
  runs; for a row whose signature fails both read "Not trusted" / "Not shown: anomalies are listed only when the
  checkpoint's own signature verifies". Rows are keyed by position (a forged row may share a seq).
- Labels: `security.audit_event_forged`, `audit.witness.rotated`; also `auth.recovery_code.redeemed` (it appeared
  in the back end during this batch) and a message for `SERVICE_BUSY` (503 + `Retry-After`, Argon2 gate).

**Mock** (`npm run dev:mock`): Kestrel IT shows every number state (verified, pending by Amy - Ben can verify,
pending by Ben - greyed out for him, retired, invalid verification signature); Acme has imported, verified, pending
and retired numbers; HCC-554 and BWC-0309 carry signed call-backs; NWL-2291 carries a confirmation whose signature
does not verify; signed in as `approver.ben`, confirming NWL-2291 through "Credit control" gets the server-only
refusal (he created the supplier). The mock enforces step-up lockout (5 failures lock the account and end its
sessions), verified-number dialling, every CONFIRMED rule, and refuses approvals while verified call-backs are
missing. The banner has an "Audit chain demo" selector (intact / known anomalies / integrity problem; in the last,
signing a checkpoint is refused as on the server); tests use `server.setChainState(...)`.

**Tests**: `features/invoice/callback.test.tsx` (step-up, error mapping, cleared secrets, SoD hints and refusals,
invalid/unsigned records, no verified number), `features/suppliers/contacts.test.tsx` (role gating, proposer
cannot verify, validation, step-up, conflict, API refusals, creation), `features/audit/audit.test.tsx` (three
statuses, totals, classes, recorded-by, checkpoint formats, refused signing), axe on 11 new states, 5 new contrast
pairs. `ACCESSIBILITY.md` updated (1.4.1, 2.4.3, 3.3.4, 3.3.7, 4.1.2, 4.1.3).

**Batch 3 - authentication round 2** (wire: `paycheck/api/schemas_auth.py`, `routes/auth.py`, `routes/admin.py`)

- *Recovery code* (`features/admin/RecoveryCodeDialog.tsx`, `AdminUsersPage.tsx`): the reset confirmation says the
  password is replaced by a one-time code shown once; the code then replaces the confirmation in a dialog built
  for out-of-band hand-over - large monospaced code (`translate="no"`, breaks only at dashes), "Copy code" (the
  announcement never contains the code; a hint says the clipboard keeps it), expiry as a clock time plus "in about
  24 hours", one sign-in only, three hand-over steps (confirm identity on a known number or in person; capitals and
  dashes do not matter; username + code, new password, new authenticator), what changed (old password void,
  authenticator removed, signed out everywhere, signing key revoked) and what to do if it is lost or expires. Not
  dismissible by Escape; "Done - hide the code" drops it and returns focus to the row's button; the page notice
  and announcement say "Authenticator reset for X. The recovery code is no longer shown anywhere." The list stores
  only `withoutRecoveryCode(response)` (an explicit allow-list of `AdminUserView` fields).
- *Sign-in copy*: the password field's hint says a recovery code goes there; the 401 text adds that a code works
  once and until it expires (same for every 401, so nothing is revealed); the forced-change page names "Temporary
  password or recovery code" with a hint, tells the user to finish now (a code cannot be used again), and words a
  wrong code and a lockout (which voids a redeemed code) for both cases. `features/help` explains the reset.
- *Errors*: login `423` reads "Try again later - in about N minutes - or ask your administrator to lift the
  block" from `Retry-After` (or "Try again later" without it; no fixed wait); `Retry-After` is now kept up to
  24 h (was capped at 1 h) and worded "N seconds" / "about N minutes" / "about N hours" (also for 429 and 503).
  `REQUEST_TIMEOUT` (408) has a message ("not processed and nothing was changed"); a body-less 408 maps to it via
  `EDGE_ERRORS` (kept apart from the `_HTTP_CODES` mirror); a `411` from the edge always shows a generic message,
  never the proxy's text. Admin: `locked_until` reads "Sign-in blocked until ..." with "After repeated failed
  attempts, perhaps by someone else"; "Unlock sign-in" explains the block may come from someone else.
- *Security notices* (`features/account/SecurityNotices.tsx`): after a sign-in completed in this tab
  (`signInCompleted` in the session provider; not after a reload), a labelled region before the page heading:
  "Your previous sign-in was on ...", then each change since then (icon + sentence per `NOTICE_ACTIONS` entry, time,
  network) and "If you do not recognise one of these, tell ..."; announced once (politely, after the page's own
  announcement); "Dismiss" moves focus to the page heading. The Account page has a "Security events" table
  (last 30 days, new ones marked in words).
- *Clear-Site-Data*: the console never relied on cookies being cleared (the session cookie is HttpOnly and expired
  by the server; script never reads cookies); the comment and section 4 now say `"cache", "storage"`.
- *Fixes from the docs audit*: the mock's `PHONE_MISMATCH` (and `DMARC_WEAK_POLICY`, `PDF_INCREMENTAL_UPDATE`,
  `RECENT_MANDATE_CHANGE`) are model explanations with model-shaped details (`phone_mismatch=1 (+0.2)`), not
  rules. That exposed a real reflow bug: a long unbroken detail token widened the reason list past 320 px; the list
  now wraps it. N4: the page preview never claims full redaction (section 5). `DMARC_TEMPERROR` renders with its
  catalogue title and severity like every other finding (test).
- *Round 3 addendum*: `CALLBACK_NUMBER_RECENTLY_CHANGED` mirrored verbatim after `UNPROVEN_MANDATE` (critical); the
  interim "number stays pending after one verification" logic of this batch was replaced by the view's data in
  round 3 (section 13).
- *Drift*: `schemas_auth.py` is parsed with `schemas.py` (`AdminRecoveryView`, `SecurityNoticeView`,
  `SecurityNoticesView` mirrored and compile-checked); middleware/edge error codes and `NOTICE_ACTIONS` are
  covered too.
- *Mock*: reset-mfa issues a Crockford code (24 h, single use, bound to the redeeming session), replaces the
  password and revokes the target's session; login accepts it in any case/format once; the password change
  accepts it only from that session; `GET /api/auth/notices` derives notices and the previous sign-in from the
  mock audit log; login `423` sends `Retry-After`; logout sends `Clear-Site-Data`. `reset.rita` has a seeded
  password reset, so signing in as her shows notices with changes.

**Tests**: `features/admin/admin.test.tsx` (code shown once, copy, nothing left after close, allow-list, refused
reset, sign-in block wording), `features/suppliers/contacts.test.tsx` (number pending after one verification),
`features/auth/auth.test.tsx` (recovery sign-in end to end, old password void, used
and expired codes, wrong code at the change, 423 wording), `features/account/notices.test.tsx` (panel, dismissal,
not after reload, changes with network, Account page), `api/client.test.ts` (408, 411, long Retry-After), evidence
(`DMARC_TEMPERROR`, `CALLBACK_NUMBER_RECENTLY_CHANGED`), page previews (wording), drift as above, axe on 3 new
states.

## 13. Round 3 (two-person call-back numbers, authentication round-3 behaviour)

Contract: `paycheck/api/schemas.py` (`CallbackContactView.verifiers`, `verifications_required`), `docs/specs/API.md`
(sign-in throttling, "Bodies are authenticated before they are read", the upload row, the audit actions).

**Two-person verification of call-back numbers (R3-1)** - the interim page-memory logic (`firstOfTwo`,
`FIRST_OF_TWO_VERIFICATIONS`) is gone; everything comes from the view.

- *Mirrors*: `verifiers: UserRef[]`, `verifications_required: number` in `types.ts` / `schemaManifest.ts`; helpers in
  `features/invoice/callbackRules.ts` (`contactVerifiers`, `isVerifierOf`, `verificationProgress`,
  `verifiedByText`, `approversNeeded`, `DEFAULT_VERIFICATIONS_REQUIRED`).
- *Supplier page* (`features/suppliers/CallbackNumbers.tsx`): a pending number's Status cell reads "n of m
  verifications recorded - another approver must verify independently" (0 of m and several-missing variants are
  worded too); the Verified column names every verifier ("by Rita Reset and Cara Singh"; "Not yet - so far by Cara
  Singh" while pending; "by the ledger import"); the signature cell reads "1 of 2 signed" while pending (validity
  is reported only once complete). "Verify number" is `aria-disabled`, with the reason beside it and as its
  description, for the proposer and for anyone in `verifiers`; a repeat attempt that reaches the server anyway
  shows its 403 message ("You have already verified this number; ..."). The verify dialog shows "Verifications so
  far" and says what this signature will do ("Yours is the last of the 2 ..." / "after yours, one more approver
  must verify it ..."). After a verification that leaves the number pending the notice reads "Your verification
  is signed: 1 of 2 verifications recorded - another approver must verify independently. X cannot be used for
  call-backs until then." and focus stays on the (now unavailable) button. Copy that said "a finance approver who
  did not add it" now says two (from the view where there is one, else the default): the section hint, the add
  dialog, the supplier-created notice, the create-supplier form, the invoice's "no verified number" note (which
  also shows "1 of 2 recorded" for a single pending number), the callback dialog and Help.
- *Invoice side*: unchanged in who may dial - only `VERIFIED` numbers whose `signature_valid` is true - and the
  proposer and every verifier of a number (not only `verified_by`) are warned on its option and stopped before a
  CONFIRMED is sent; the server refuses the same. Each option names all verifiers.
- *Retiring the last verified number*: the dialog adds a danger alert ("This is the supplier's last verified
  call-back number": its held invoices cannot proceed until two approvers have verified a replacement, and the
  retirement raises a security alert in your name), the button reads "Retire the last verified number", and the
  notice afterwards is a warning that says the alert was raised. Label for `security.callback_number_retired`;
  `supplier.contact.verified` now reads "Call-back number verification signed" (one event per verifier).
- *`CALLBACK_NUMBER_RECENTLY_CHANGED`*: offered for acknowledgement at stage 2 from `required_acknowledgements`;
  the checkbox reads "I acknowledge: Call-back number recently changed" with the catalogue's plain-language
  description as its hint (what happened, why it matters, what to do). Help explains the rule in one paragraph.

**Authentication round-3 behaviour**

- *Uploads*: a `429` that the server words as another upload in progress reads "Another upload of yours is still
  in progress - wait for it to finish, then upload this invoice again. Nothing from this attempt was saved."
  (recognised by the middleware's message, pinned by a drift test; an edge rate limit keeps the general wording
  with its wait). The chosen file is kept. `403` before the body keeps the general permission wording (the page
  is offered to clerks only). `415` is worded as a file problem on the upload page only; elsewhere it is now
  generic ("PayCheck does not accept this kind of content here ...") - the console never sends multipart to
  another route.
- *Passwords*: `hasRecoveryCodeForm()` (`lib/passwordStrength.ts`) mirrors the server's definition exactly
  (cross-checked against the Python rule on 28 edge cases; pinned by `policy-drift`): the strength meter says
  "Looks like a recovery code" and the form refuses it before sending; the hint mentions the rule. A `400` from
  `POST /auth/password` is the policy speaking about the new password (e.g. the breached-password list, which the
  browser never has), so its sentence is shown on that field through the error summary, not as a general alert.
  **Bug found and fixed**: the administrator's "Generate a strong password" produced 20 letters and digits -
  the exact form the server now refuses - so about half of all generated initial passwords would have been turned
  down; it now generates 24 characters and discards any result of that form, and user creation shows a policy
  `400` on the password field.
- *Sign-in*: `503 SERVICE_BUSY` on the login page reads "PayCheck is busy with other sign-ins right now, so yours
  was not checked and does not count as a failed attempt. Try again shortly - in N seconds." Hints now say the
  dashes *between the groups* of a recovery code are optional (the server no longer ignores separators anywhere
  else).

**Mock**: numbers carry `verifier_ids` / `verifications_required` (2; 0 for imports); seeded verified numbers have
two verifiers (Rita plus the former one, so no seeded call-back changes); Kestrel's "Accounts receivable" is at 1 of
2 (Cara) and "Billing manager (mobile)" at 0 of 2; verify adds one verification per approver and refuses proposer
and repeat verifier before step-up; retiring the last dialable number appends the security event; password change
and user creation refuse the recovery-code form (and one "breached" phrase) with `400`; `setUploadInFlight()`
answers the next upload `429`; recovery codes are canonicalised by the new rule.

**Tests**: contacts (17: view-driven progress and names, repeat verifier disabled and refused, first verification
leaves it pending, last-number retirement with the security event, ordinary retirement), call-back rules and
dialog (every verifier barred, progress wording, dialable only when VERIFIED and valid), upload (429 in flight,
other refusals), passwords (form rule, local refusal, server refusal on the field), admin (generator, creation),
login (503 wording), `tests/contract/policy-drift.test.ts`. Existing axe states cover the changed views (supplier
page as approver and clerk, verify and retire dialogs, the no-verified-number note).