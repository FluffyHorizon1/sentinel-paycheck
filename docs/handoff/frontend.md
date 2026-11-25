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
npm run test:e2e             # optional: real Chrome via playwright-core (PAYCHECK_CHROME, default /usr/bin/google-chrome)
```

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
  and timestamps). Display preferences survive the logout's `Clear-Site-Data: "storage"`.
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
| Page previews redacted | Default `GET …/pages/{n}` is the server-redacted image; `?view=revealed` is requested only while the reveal countdown runs and dropped when it ends (a refused/403 revealed image falls back to the redacted one); the on-screen covers over bank and contact regions stay as defence in depth | page-preview tests (URL switching, fallback, no account digits in the default image) |
| Callback integrity | Callback dialog lists only `callback_contacts`; full numbers only from a `purpose="callback"` reveal and only for ids already on file in E.164 form; the invoice's own phone is never shown | callback tests |
| Dual control UX | Only `allowed_actions` are offered; `state_version` on every mutation; 409 reloads and explains; step-up secrets cleared after every attempt | approval/conflict tests |
| Independent call-backs | Progress from `callbacks_required`/`callbacks_confirmed` ("1 of 2 independent call-backs confirmed – a different colleague must make the second call", with who confirmed each); call-back greyed out (`aria-disabled` + reason) for the uploader and anyone who already confirmed; the stage-2 signature greyed out, with the server's wording, for the stage-1 maker, the uploader and any confirmer (a confirmer may sign stage 1); the server enforces the same rules | call-back tests (UI and API refusals) |
| Document tampering visible | `visual_check` override/hidden-candidate → danger alert naming fields, header flag, broken outline on the page image; `unconfirmed` → eyes-on prompt | evidence tests |
| Supply chain | 3 runtime dependencies; exact versions; lockfile; `.npmrc` `ignore-scripts`, `engine-strict`, `save-exact` | `npm audit`: 0 vulnerabilities |
| No source maps or mock code shipped | `sourcemap: false`; mock behind compile-time constant | `tests/dist` (also with `VITE_USE_MOCKS=1` forced on) |
| Safe navigation | Return paths must be same-site absolute paths (no `//`, no sign-in pages); ids must be UUIDs before use in a path; external links `noopener noreferrer` | unit tests, ESLint |

## 6. Accessibility (summary)

Target WCAG 2.2 AA; see `frontend/ACCESSIBILITY.md`. axe-core: 0 serious/critical violations on 32 views and
dialogs; design-token contrast proven for 51 pairs in both themes; reflow at 320 px and visible focus checked in
Chrome. Key features: skip link, landmarks, focus management on navigation and in dialogs, error summaries,
live-region announcements, idle warning with extension, scoped/disableable shortcuts, consistent help, paste
and password managers everywhere, high-contrast theme, reduced motion, charts with text equivalents and tables.

## 7. Contract mirroring (drift tests)

`tests/contract` parses the Python source and fails when the mirrors drift: enums and `REASON_CATALOG`
(`contracts.py`), every schema class and field and every `Literal` (`api/schemas.py`), `FEATURE_SPECS`, status →
error-code fallbacks and a message for every server error code, a label for every `DOCUMENT_RISK_FLAGS` value
and for every audit action the server appends. These tests turn red when the back end adds vocabulary; the fix
is to add the mirror or label. At run time unknown reason codes, flags, actions and enum values still render
safely (shown as their identifier, with a generic explanation where an acknowledgement is required).

## 8. Results (this checkout, 2026-11-25)

| Command | Result |
|---|---|
| `npm run lint` | 0 problems (`--max-warnings=0`; typescript-eslint strict-type-checked, jsx-a11y strict, react-hooks) |
| `npm run typecheck` | 0 errors (strict, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`) |
| `npm test` | 350 tests in 23 files passed (includes 32 axe checks, 92 contract-drift checks, 102 token-contrast checks) |
| `npm run build` | passes; then `tests/dist` 7/7 (no mock code or source maps, CSP present, no eval, forced-mocks build clean) |
| `npm run test:e2e` | 7/7 in Chrome 153 (main journeys, forced password change, tampered PDF, 320 px reflow, focus, CSP + Trusted Types) |
| `npm audit --audit-level=high` | 0 vulnerabilities |
| Bundle | 25 JS chunks, 511.5 KiB raw / 168.9 KiB gzip in total; first load (entry + React + router) about 103 KiB gzip; CSS about 40 KiB / 8 KiB gzip |

## 9. Back-end must-match items and requests

Verified against the current back-end code (keep as is): `GET /auth/session` returns the current CSRF token and
slides the idle timer; step-up failures are a uniform 401 `INVALID_CREDENTIALS`; `PASSWORD_CHANGE_REQUIRED`
is a 403; `POST /auth/password` rotates the session (the console re-reads it); `/pages/{n}` is 0-based like
`ExtractedFieldView.page` and `bbox` is normalised with a top-left origin; `mandate_history` carries `id`,
`version`, `status`, `source`, `proposed_at`, `proposed_by(_id)`, `activated_at/by`, `superseded_at`;
`RevealResponse.callback_contacts` is empty unless the purpose is `callback`.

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
- ESLint is pinned to 9.39 (eslint-plugin-react-hooks 5.2 and jsx-a11y peer ranges); plan the move to ESLint 10.
- The idle timer is driven by API activity in this tab and others (not by key presses), matching the server.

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
