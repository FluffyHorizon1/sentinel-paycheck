# Handoff: security core (identity, MFA, sessions, RBAC, step-up, approval signing, audit chain, API shell, CLI)

Owner scope: `paycheck/auth/**`, `paycheck/audit/**`, `paycheck/db/repositories/**`, `paycheck/api/{app,deps,errors,
middleware,__init__}.py`, `paycheck/api/routes/{__init__,auth,admin,audit}.py`, `paycheck/cli.py`, `tests/api/conftest.py`,
`tests/api/test_{auth,admin,audit}*.py`, `tests/security/**`, `tests/audit/**`. Shared contracts (`schemas.py`,
`interfaces.py`, `config.py`, `crypto/*`, `0001_core.sql`, root `conftest.py`, `pyproject.toml`) are used unmodified;
the changes I need in them are listed in section 8.

Reference standard: OWASP ASVS 4.0.3 Level 2 (mapping in section 5); requirement ids are cited in module docstrings.

## 1. Module map

| Module | Responsibility |
|---|---|
| `auth/passwords.py` | Argon2id (`Settings.password_hash`), rehash-on-verify, dummy-hash verification, NIST SP 800-63B rev. 4 policy, bundled blocklist `auth/data/common_passwords.txt` |
| `auth/totp.py` | RFC 6238 (HMAC-SHA-1, 6 digits, 30 s, +/-1 step); secret AES-GCM-encrypted with `FieldContext("mfa_totp","secret_ct",<public_id>)`; atomic single-use steps; `otpauth://` URI + local `segno` SVG QR |
| `auth/sessions.py` | staged sessions, SHA-256-only token storage, rotation (compare-and-swap), idle/absolute/pre-MFA expiry, User-Agent binding, CSRF derivation |
| `auth/lockout.py` | per-account failure budget (reserve-before-check), phantom counters for unknown usernames |
| `auth/ratelimit.py` | bounded-memory LRU token buckets per client address |
| `auth/rbac.py` | `Permission`, `ROLE_PERMISSIONS`, `ROUTE_PERMISSIONS` (every API.md route), `PUBLIC_ROUTES`, `STAGE_ROUTES` |
| `auth/signing.py` | `ApprovalSigningService` = `SigningService` (per-user Ed25519 keys over `user_signing_key`) |
| `auth/stepup.py` | `StepUpService` = `StepUpVerifier` (password + fresh TOTP) |
| `auth/authentication.py` | login / MFA enrolment + verification / logout / password change flows |
| `auth/provisioning.py` | user administration (shared by admin API, CLI and test helpers) |
| `auth/core.py` | `SecurityCore.build(settings, database, clock=None)` - wires everything |
| `auth/clock.py` | `Clock`, `SystemClock`, `ManualClock` (tests / replay simulation) |
| `audit/chain.py` | `ChainedAuditLog` = `AuditLog` (append contract, chain lock, auto-checkpoints) |
| `audit/checkpoints.py` | Ed25519 checkpoint signing/verification, witness file |
| `audit/verify.py` | `verify_chain(conn, keyring, *, witness_path=None)` -> `ChainReport` (`.to_view()` -> `ChainVerificationView`) |
| `audit/pii.py` | PII guard for `details` and `object_id` |
| `audit/queries.py` | `list_events(conn, EventFilter, page=, page_size=)`, `events_for_object(conn, type, id)`, `event_view(row)` |
| `db/repositories/{users,sessions,mfa,signing_keys}.py` | all SQL of the security core (parameterised, `psycopg.sql` composition only) |
| `api/app.py` | `create_app(settings=None, *, database=None, clock=None, frontend_dist=None)` |
| `api/middleware.py` | `SecurityMiddleware` (request id, body limits, Origin/Fetch-Metadata/CSRF, headers, last-resort 500) |
| `api/deps.py` | guards (`require_permission`, `check_permission`, `require_stage`), service accessors, cookies, start-up route audit |
| `api/errors.py` | uniform `ErrorResponse` handlers (no input echo) |
| `api/routes/__init__.py` | `ROUTERS` registry |
| `cli.py` | `paycheck` CLI with extensible `CommandRegistry` |

## 2. Public API for other components

### 2.1 Application shell

* `paycheck.api.app.create_app(settings=None, *, database=None, clock=None, frontend_dist=None) -> FastAPI`
  (`uvicorn --factory paycheck.api.app:create_app`). State: `app.state.security` (`SecurityCore`) plus aliases
  `settings`, `database`, `keyring`, `audit` (`AuditLog`), `signing` (`SigningService`), `step_up`
  (`StepUpVerifier`), `clock`.
* **Adding a router is one line** in `paycheck/api/routes/__init__.py`:
  `ROUTERS = (..., "paycheck.api.routes.invoices")`. The module must define `router = APIRouter(prefix="/invoices")`;
  it is mounted under `/api` and imported lazily (no import cycles with `schemas`/`deps`).
* **Start-up route audit (fail closed).** `create_app` ends with `verify_route_guards`: every `/api` route that is
  not public must carry a guard from `paycheck.api.deps`, and a route listed in `paycheck.auth.rbac.ROUTE_PERMISSIONS`
  must be guarded by *exactly* that permission set - otherwise the app refuses to start with a
  `ConfigurationError` naming the route. Router-level `APIRouter(dependencies=[Depends(require_permission(...))])`
  counts. (Implementation note: FastAPI 0.16x no longer flattens included routers into `app.routes`; the audit walks
  them through the public `fastapi.routing.iter_route_contexts` and refuses to pass vacuously - test
  `test_the_audit_refuses_to_pass_vacuously`.)

### 2.2 Guards and the principal

```python
from typing import Annotated
from fastapi import APIRouter, Depends, Request
from paycheck.api.deps import check_permission, core_of, require_permission
from paycheck.auth.rbac import Permission
from paycheck.interfaces import Principal

router = APIRouter(prefix="/invoices", tags=["invoices"])
Reader = Annotated[Principal, Depends(require_permission(Permission.INVOICE_READ))]   # module level (PEP 563)
Signer = Annotated[Principal, Depends(require_permission(Permission.APPROVAL_STAGE1, Permission.APPROVAL_STAGE2))]

@router.get("/{invoice_id}")
def get_invoice(invoice_id: str, request: Request, principal: Reader) -> InvoiceDetail:
    core = core_of(request)                     # SecurityCore: database, audit, signing, step_up, clock, ...
    with core.database.transaction() as conn: ...
```

* `require_permission(*perms)` (any-of) requires stage `mfa_verified` (`401 UNAUTHENTICATED` without a session,
  `403 MFA_REQUIRED` before MFA), re-reads roles every request, audits refusals as `access.denied`
  `{permission, method, route}` and returns the `Principal`. Unsafe methods additionally have their CSRF header
  compared in constant time with the session's stored hash.
* `check_permission(request, principal, *perms)` - in-handler variant for decisions that depend on the body
  (approval **stage 1 vs 2**: guard the route with `STAGE1|STAGE2`, then
  `check_permission(request, principal, APPROVAL_STAGE2 if body.stage == 2 else APPROVAL_STAGE1)`). Audited.
* `paycheck.auth.rbac.has_permission(principal, *perms)` - pure check (e.g. to compute `allowed_actions`).
* Permissions the routes of API.md must use (enforced by the start-up audit):

| Route | Permission |
|---|---|
| `GET /invoices`, `GET /invoices/{id}`, `GET /invoices/{id}/pages/{n}` | `INVOICE_READ` |
| `POST /invoices` | `INVOICE_UPLOAD` |
| `POST /invoices/{id}/reveal` | `INVOICE_REVEAL` |
| `POST /invoices/{id}/fields/{field}` | `INVOICE_CORRECT` |
| `POST /invoices/{id}/callback` | `CALLBACK_RECORD` |
| `POST /invoices/{id}/approvals` | `APPROVAL_STAGE1` or `APPROVAL_STAGE2` (+ `check_permission` for the stage) |
| `POST /invoices/{id}/reject` / `reanalyse` | `INVOICE_REJECT` / `INVOICE_REANALYSE` |
| `GET /invoices/{id}/audit` | `INVOICE_AUDIT_READ` |
| `GET /suppliers`, `GET /suppliers/{id}` / `POST /suppliers` | `SUPPLIER_READ` / `SUPPLIER_WRITE` |
| `POST /suppliers/{id}/mandates` / `.../activate` | `MANDATE_PROPOSE` / `MANDATE_ACTIVATE` |
| `GET /exports`, `GET /exports/{id}/signature` / `POST /exports` / `GET /exports/{id}/file` | `EXPORT_READ` / `EXPORT_CREATE` / `EXPORT_DOWNLOAD` |
| `GET /analytics/summary` / `clusters` / `model` | `ANALYTICS_READ` / `ANALYTICS_CLUSTERS` / `MODEL_READ` |

  `tests/security/test_rbac_policy.py` parses the route table of `docs/specs/API.md` and proves that the roles
  granted by these permissions equal the documented role column for every route.
* Object-level authorisation (may *this* user see *this* invoice), SoD between maker/checker and state checks remain
  the owning component's job (and the database triggers').

### 2.3 Audit log (`app.state.audit`, `paycheck.interfaces.AuditLog`)

```python
with core.database.transaction() as conn:        # READ COMMITTED (the default)
    ...                                           # the business change first
    core.audit.append(conn, action="approval.signed", actor_user_id=principal.user_id,
                      object_type="invoice", object_id=invoice_public_id,
                      details={"stage": 2, "decision": "APPROVE", "approval_id": approval_public_id,
                               "statement_sha256": digest_hex, "assessment_id": 42})
```

* **Append last.** The chain lock (`pg_advisory_xact_lock(0x5043415544495431)` = `b"PCAUDIT1"`) is held until the
  transaction ends, serialising all auditing transactions from the append onwards. Several appends per transaction
  are fine; a rollback removes them without a gap. Under REPEATABLE READ/SERIALIZABLE a race fails closed
  (`serialization_failure`), it never forks the chain.
* **Always append through `AuditLog`**, never by raw `INSERT`: the committed-head bookkeeping that keeps witness
  lines truthful lives there.
* **PII guard** - `ValueError` (a programming error -> 500) unless `details` is identifiers only:
  keys `^[a-z0-9_]{1,40}$` and not deny-listed (fragments `password secret token totp csrf cookie iban sort_code
  account_number account_name phone mobile email address postcode birth username display_name ...` and words
  `name pin otp acct bic tel mail ip dob note(s) comment(s) ...` - so use `field`, not `field_name`); values
  `str|int|bool|None`, lists of those (<= 64), one nested object level; <= 32 keys; strings <= 200 chars of
  printable ASCII **without whitespace**, rejected if they contain a sort code (6 digits or `12-34-56`), an 8-digit
  account number (calendar dates `YYYYMMDD` exempt), an IBAN, a Luhn-valid card number, an e-mail address or a phone
  number. UUIDs, lower-case hex digests and ISO-8601 timestamps are always accepted. No floats (use integer pence /
  basis points). `object_id` gets the same value checks. Free text (reasons, comments, names) never goes into the
  audit chain - store it encrypted in the business table and audit its id or SHA-256.
* `events_for_object(conn, "invoice", public_id)` implements the read side of `GET /api/invoices/{id}/audit`.

### 2.4 Approval signing (`app.state.signing`, `paycheck.interfaces.SigningService`)

* `sign_approval(conn, *, user_id, user_public_id, password, statement) -> SignedStatement` signs
  `b"PAYCHECK-APPROVAL-V1\x00" + statement` (16..8192 bytes, canonical JSON chosen by the workflow) with the user's
  live key; returns `signing_key_id` and `public_key` for the `approval` row. Wrong password -> `InvalidCredentials`;
  tampered / foreign envelope -> `IntegrityFailure`. It does **not** count failures - run step-up first.
* `verify_approval(*, public_key, statement, signature) -> bool`; `public_key(conn, signing_key_id)` returns the
  public key of any key, revoked or not, for re-verification on read and before export.
* Every user gets a key at their first successful password login; password change re-wraps it (same key pair);
  admin MFA reset and deactivation revoke it (a new pair is created at the next login).

### 2.5 Step-up (`app.state.step_up`, `paycheck.interfaces.StepUpVerifier`)

```python
with core.database.connection() as conn:                       # idle autocommit connection
    core.step_up(conn, principal, password=body.password, totp_code=body.totp_code)
    with conn.transaction():                                    # then the business transaction
        signed = core.signing.sign_approval(conn, user_id=principal.user_id, user_public_id=principal.public_id,
                                            password=body.password, statement=statement)
        ...
```

`step_up(conn, principal, *, password, totp_code)` raises `InvalidCredentials` (`AccountLocked` once locked) and
**requires an idle connection** (`RuntimeError` otherwise): it commits its own bookkeeping so that a failed attempt
is counted and a used TOTP step stays consumed even when the business transaction later rolls back. Reaching the
failure limit locks the account and revokes all its sessions.

### 2.6 HTTP behaviour other routers inherit

* Errors: any `PayCheckError` -> `{"error": {"code","message","request_id"}}` with its status; validation ->
  `422 VALIDATION_ERROR` naming locations and error types only; unknown route `404 NOT_FOUND`; wrong method
  `405 METHOD_NOT_ALLOWED` (new code); body too large `413 PAYLOAD_TOO_LARGE`; anything else `500 INTERNAL_ERROR`
  (traceback in the `paycheck.api` log, never in the response). Rate limits add `Retry-After`.
* Bodies: `multipart/form-data` <= `max_upload_bytes + max_eml_bytes + 1 MiB`; every other content type <= 1 MiB.
* All `/api` responses get `Cache-Control: no-store` (overrides route values - fine for invoice page images).

### 2.7 Test helpers (`tests/api/conftest.py`)

Fixtures `clock` (`ManualClock`), `app`, `make_app(**overrides)`, `client_for(app)`, `core`, `client`, `make_client`,
`users` (`UserFactory.create(username, *roles, password=..., enrol_mfa=True, signing_key=True) -> ApiUser`),
`login(user[, client]) -> TestClient` (stage `mfa_verified`, `X-CSRF-Token` set) and ready-made `clerk`, `clerk2`,
`approver`, `approver2`, `auditor`, `admin`, `admin2`. `ApiUser.next_totp(clock)` always yields an unused time-step
(use it for step-up codes). Clients use `https://testserver` and `Origin: https://testserver`; the login rate limit
is raised to 10 000/min (rate-limit tests opt in via `make_app`). A `500` in a test: the traceback is in the
captured `paycheck.api` log.

### 2.8 CLI

`paycheck db bootstrap-roles | db migrate | db set-role-password --role ...` (admin DSN from `PAYCHECK_ADMIN_DSN` /
`PAYCHECK_ADMIN_DSN_FILE`), `paycheck user create --username --display-name --role R [--role R] [--password-file F]`
(getpass otherwise), `paycheck audit verify` (exit 3 on any problem), `paycheck audit checkpoint`,
`paycheck keys generate-root [--key-id] [--out]`, `paycheck keys generate-model-signing --out PATH` (PKCS#8 PEM,
mode 0600, `O_EXCL`; prints base64 raw public key for `PAYCHECK_MODEL_PUBLIC_KEY`).
**Adding `seed`, `replay`, `retention run`:** add the module to `paycheck.cli.EXTENSION_MODULES` (one line) and give
it `register(registry)` using `registry.command("retention", "run", help=..., configure=...)` - see the
`paycheck/cli.py` docstring; handlers receive `(args, ctx)` with `ctx.settings()` / `ctx.core()`.

### 2.9 Notes for the frontend

* `POST /auth/login` -> `SessionInfo` with `csrf_token`; send it as `X-CSRF-Token` on every unsafe request. The token
  changes after `mfa/verify`, `mfa/enrolment/confirm` (both return the new one) and after `POST /auth/password`
  (204: call `GET /auth/session` for the new token). `GET /auth/session` always returns the current token.
* `401` responses for dead sessions also expire the cookie; logout sends `Clear-Site-Data`.
* Render `qr_svg` as an image (`<img src={"data:image/svg+xml;base64," + btoa(qr_svg)}>`; CSP allows `data:`
  images) - not via `dangerouslySetInnerHTML` (blocked by the project's Semgrep rules).
* `423 ACCOUNT_LOCKED` is returned for unknown usernames too (uniformity); show a neutral message.

## 3. Design decisions

1. **Derived CSRF token.** The schema stores only `SHA-256(csrf)`, yet `GET /auth/session` must hand the token to a
   reloaded SPA. `csrf = base64url(HMAC-SHA-256(key=session_token, "paycheck-csrf-v1"))`: unpredictable without the
   HttpOnly cookie, re-derivable without storage, rotates with the session token, and lets the middleware reject
   forged requests before routing; the dependency still compares against the stored hash (defence in depth).
2. **Reserve-before-check lockout.** The failure counter is incremented atomically *before* Argon2 runs and reset on
   success, so N parallel guesses consume N attempts (test: 12 concurrent attempts, exactly 5 allowed) and no
   database connection is held during hashing. Unknown usernames get the same policy in bounded memory, so `423`
   is no account oracle.
3. **One Argon2 per login attempt on every path** (real hash only when the account is known, active and unlocked;
   otherwise the dummy hash) - verified by a counting hasher in the tests.
4. **Signing key created at first password login**, not at enrolment confirmation as API.md says, because the
   password (needed to wrap the key) is only available at login.
5. **Step-up commits its own bookkeeping** on an idle connection (see 2.5).
6. **Checkpoints cover only committed events.** The first append of a transaction records its `seq` in the
   transaction-local setting `paycheck.audit_tx_first_seq` (`set_config(..., true)`; reverts on (savepoint)
   rollback). Under the chain lock, "head before this transaction's first append" is committed, so automatic
   and explicit checkpoints - and therefore witness lines - can never describe an event that is later rolled back
   and its `seq` reused (which would produce false tampering alarms). Test:
   `test_rolled_back_auto_checkpoint_leaves_a_truthful_witness`.
7. **Verifier compares checkpoints with the chained hash** recomputed from payloads alone (genesis -> seq), not
   with the stored hash, so rewriting a tail *with* recomputed hashes and links is still caught.
8. **Witness write failures**: explicit checkpoints (API/CLI) fail closed; automatic ones inside business
   transactions log an error and continue (the signed database checkpoint exists; NIST SP 800-53 AU-5 trade-off).
9. **Password change keeps the current session** (rotated) and revokes all others, as API.md specifies; role change,
   deactivation, MFA reset and in-session lockouts revoke *all* sessions. Anonymous login failures never revoke
   existing sessions (otherwise anyone could log a known user out).
10. **No self-administration** for admins (roles, deactivate, reset-MFA, unlock) - another admin must act; toxic
    pairs are refused before the trigger, and role changes lock the target row to close the trigger's race.
11. **Strict PII guard** (no whitespace in strings, bank-detail patterns) makes "the immutable log never conflicts
    with GDPR erasure" a mechanical property rather than a convention; actor display names are joined at read time.
12. **Security headers in our own ASGI middleware**, which also catches unhandled exceptions: Starlette's outermost
    `ServerErrorMiddleware` would otherwise send 500s without the security headers.

## 4. Audit-chain integrity and the window of vulnerability

| Attack (database superuser, triggers disabled) | Detected as | Test |
|---|---|---|
| edit a payload | `hash_mismatch` | `test_a_payload_edited_with_triggers_disabled_is_a_hash_mismatch` |
| edit an indexed column (hide an event from filters) | `hash_mismatch` | `test_indexed_column_edit_is_detected` |
| delete an event | `gap` | `test_b_deleted_event_is_a_gap` |
| rewrite the tail recomputing every hash and link | `checkpoint_mismatch` | `test_c_tail_rewritten_with_recomputed_hashes_breaks_the_checkpoint` |
| forge / alter a checkpoint signature, or sign with an own key | `checkpoint_invalid` | `test_d_*` |
| truncate below a checkpoint, deleting checkpoint rows too | `truncated` (witness) | `test_e_truncation_below_a_checkpoint_is_detected_even_without_checkpoint_rows` |
| truncate without rewinding the head / rewind the head only | `truncated` / `link_broken` | `test_e_truncated_tail_without_rewinding_the_head_is_detected`, `test_head_rewound_but_events_kept_is_detected` |
| tamper with the witness file | `checkpoint_invalid` | `test_tampered_or_malformed_witness_lines_are_reported` |

**Window of vulnerability.** Events after the newest checkpoint - at most `audit_checkpoint_every` committed events
plus those of transactions in flight, or everything since the last explicit checkpoint in quiet periods - are
protected by privileges and triggers only. A database superuser can delete that tail and rewind
`audit_chain_head` without detection (characterised, deliberately, by
`test_window_of_vulnerability_tail_after_last_checkpoint_is_not_detectable`). Everything at or before a checkpoint is
protected cryptographically as long as the checkpoint key (derived from the key ring) and the witness are outside
the attacker's reach. Mitigations: lower `audit_checkpoint_every`; run `paycheck audit checkpoint` from a timer
(e.g. every 5 minutes) so quiet periods are bounded in time; ship `witness.jsonl` to genuinely external WORM storage
(S3 Object Lock / a transparency log) - on the application host it is only a stand-in; keep the key ring away from
database administrators (separation between DBA and application operators).

## 5. OWASP ASVS 4.0.3 Level 2 mapping (security-core scope)

| ASVS | Status | Where |
|---|---|---|
| 2.1.1, 2.1.4, 2.1.9, 2.1.10 | met | `PasswordPolicy` (min 12 code points after NFKC, Unicode accepted, no composition/rotation rules) |
| 2.1.2 | deviation | 64+ characters accepted; maximum 1024 (project contract) instead of 128 - the cap only bounds Argon2 input |
| 2.1.3 | met | no truncation (NFKC normalisation only) |
| 2.1.5, 2.1.6 | met | `POST /api/auth/password` requires current + new password |
| 2.1.7 | met (offline) | bundled blocklist + "core" matching + context words; HIBP k-anonymity recommended in production |
| 2.1.8, 2.1.11, 2.1.12 | frontend | strength meter, paste, show-password |
| 2.2.1 | met | per-IP token bucket + per-account lockout + uniform responses/timing |
| 2.2.2 | met | no SMS/e-mail authenticators |
| 2.2.3 | not met | no notification channel (residual risk 9) |
| 2.3.1 | partial | admin-set initial passwords obey the policy; no forced change at first use (contract change 3) |
| 2.4.1, 2.4.2 | met | Argon2id, 128-bit random salt, parameters from settings, rehash-on-verify |
| 2.4.5 | not met | no pepper on password hashes (contract change 2) |
| 2.8.1-2.8.4, 2.8.6 | met | `TotpService`: 30 s steps, encrypted secret, RFC 6238, single use, admin reset |
| 2.8.5 | met (log) | replays rejected and audited (`auth.mfa.failed`/`auth.stepup.failed` reason `replay`) |
| 3.1.1, 3.2.1-3.2.4 | met | cookie-only 256-bit CSPRNG tokens, hashed at rest, new session at login, rotation at MFA/password change |
| 3.3.1, 3.3.2 | met | server-side revocation; 15 min idle / 8 h absolute; pre-MFA 15 min |
| 3.3.3 | met | other sessions revoked on password change |
| 3.3.4 | not met | no session listing endpoint in the contract (residual risk 10) |
| 3.4.1-3.4.5 | met | `__Host-` cookie, Secure, HttpOnly, SameSite=Strict, Path=/ (test `test_session_cookie_flags`) |
| 3.7.1 | met | step-up for approvals, mandate activation, payment batches |
| 4.1.1-4.1.3, 4.1.5 | met | server-side deny-by-default RBAC; roles re-read per request; start-up route audit |
| 4.2.2, 13.2.3 | met | Origin allow-list + Fetch Metadata + per-session CSRF token |
| 4.3.1 | met | admin routes need `mfa_verified` |
| 6.2.1, 6.2.2, 6.3.1 | met | fail-closed crypto errors, Ed25519/AES-GCM/Argon2id/SHA-256, `secrets` everywhere |
| 7.1.1, 7.1.2 | met | tokens/passwords never logged; PII guard on the audit chain; query strings not logged |
| 7.1.3, 7.1.4, 7.2.1, 7.2.2 | met | every authentication decision and every refused access-control decision audited |
| 7.3.1 | met | access-log path escaping; canonical JSON payloads |
| 7.3.3 | met | hash chain + signed checkpoints + witness + append-only triggers |
| 7.4.1-7.4.3 | met | generic errors with request id, last-resort handler in the middleware |
| 8.1.1, 8.2.1 | met | `Cache-Control: no-store` on `/api` |
| 8.2.3 | met | `Clear-Site-Data` on logout |
| 8.3.1 | met | credentials only in bodies |
| 12.1.1 | met | early `Content-Length` and streamed body limits |
| 13.2.1, 14.5.1 | met | 405 for unsupported methods |
| 14.3.2 | met | OpenAPI/Swagger only when `env != "prod"` |
| 14.3.3 | deployment | run uvicorn with `--no-server-header` |
| 14.4.3-14.4.7 | met | CSP, nosniff, HSTS (2 years, includeSubDomains), Referrer-Policy, frame-ancestors/XFO |
| 14.5.3 | met | no CORS headers at all (same-origin console) |

## 6. How to run and results (this checkout, 2026-11-25)

```
python -m pytest tests/api tests/audit tests/security tests/db      # PostgreSQL 16 via PAYCHECK_TEST_ADMIN_DSN
ruff check <security-core paths>; bandit -q -r <security-core paths>; mypy <security-core paths>
semgrep scan --config .semgrep/paycheck.yml <security-core paths>
```

* **282 passed** (64 API, 102 audit, 112 security, 4 db) in about 50-130 s on the shared 2-CPU box (time is
  dominated by the per-test database copy of the root fixture); the CI split is 131 (`-m "not security"`) + 151
  (`-m security`). The full tree (all components) collects 1,773 tests without basename collisions.
* `ruff check` (code and tests), `bandit` (default and CI's `-c pyproject.toml` medium/medium), `mypy` (34 source
  files) and the project's Semgrep rules (34 files, 0 findings): clean on every security-core path.
* gitleaks (CI supply-chain job): the fictional test passwords and the public RFC 6238 test-vector secret in
  `tests/api` / `tests/security` carry inline `# gitleaks:allow` justifications (gitleaks itself was not available
  in this sandbox; the lines were found by emulating its `generic-api-key` rule).
* Highlights: concurrency test with 8 threads x 12 transactions (both single- and multi-event) yields a gapless,
  verifiable chain with valid witnessed auto-checkpoints; 6 concurrent uses of one TOTP code -> exactly one success;
  12 concurrent login attempts against a budget of 5 -> exactly 5 reserved; Hypothesis properties for the PII guard
  (every dashed sort code, every non-date 8-digit number and every valid GB IBAN rejected; UUIDs and digests never
  flagged). Two genuine defects were found by these tests and fixed: all-hex IBANs (`DE89 3704 ...`) slipping
  through the digest exemption, and the start-up route audit silently skipping included routers on FastAPI 0.16x.

## 7. Residual risks

1. **Window of vulnerability** of the audit tail (section 4).
2. **Witness and checkpoint key on the application host**: an attacker with both the application host (key ring,
   witness file) and database superuser rights can rewrite history and re-sign it. Production: HSM/KMS-held
   checkpoint key or an external signer, and an external WORM witness.
3. **Server-side signing** (ADR-005): a fully compromised application server sees passwords during sign-off and could
   sign as the user at that moment; FIDO2/WebAuthn transaction confirmation is the upgrade.
4. **Trust-on-first-use MFA enrolment**: whoever first logs in with an admin-set password binds the authenticator.
   Deliver initial passwords out of band and short-lived; verify enrolment with the user; see contract change 3.
5. **Administrator collusion**: a SYSTEM_ADMIN cannot approve, but can create two finance accounts. The audit trail
   (`admin.user.created`, `admin.role.granted` with actor) is visible to the SECURITY_AUDITOR; dual control for finance
   role grants is recommended.
6. **Lockout as denial of service**: knowing a username lets an attacker block that user's logins for 15 minutes
   (non-extending lock, admin unlock, per-IP limits bound it).
7. **Per-process throttling state**: rate-limit buckets and phantom counters are per instance and reset on restart;
   multi-instance deployments need a shared store (Redis) or proxy limits (nginx `limit_req`). Behind a proxy the
   limiter keys on the proxy address until `trusted_proxies` exists (contract change 1).
8. **Timing**: known and unknown usernames differ by a few database round trips (Argon2 work is identical).
9. **No user notification** of security events (password changed, lockout) - ASVS 2.2.3.
10. **No self-service session management** (ASVS 3.3.4); User-Agent binding is a weak, spoofable signal.
11. **PII guard heuristics** cannot recognise a single-token name under an innocuous key; contract + review cover it.
12. **Synchronous verification** in `GET /api/audit/verify` - for very large chains use `paycheck audit verify`.
13. A login attempt revokes any session presented with it, even if the attempt fails (fixation-safe, slightly
    surprising UX).

## 8. Requested contract changes and integration notes

1. `Settings.trusted_proxies: tuple[str, ...] = ()` - honour `X-Forwarded-For` only from these peers (rate limiting).
2. `paycheck.crypto.keys.PURPOSES += {"password-pepper"}` - HMAC pre-hash for Argon2 (ASVS 2.4.5), key id recorded
   in the stored hash for rotation.
3. `app_user.must_change_password boolean NOT NULL DEFAULT false` + `GRANT UPDATE (must_change_password)` - force a
   change of admin-set initial passwords (ASVS 2.3.1) via a new stage `password_change_required`.
4. `user_role_guard` race: begin the trigger with `PERFORM 1 FROM app_user WHERE user_id = NEW.user_id FOR UPDATE;`
   so concurrent grants of the two halves of a toxic pair serialise in the database too (the API already locks).
5. `pyproject.toml`: `[tool.setuptools.package-data] "paycheck.auth" = ["data/*.txt"]` so the blocklist ships in
   wheels (the service fails closed with `ConfigurationError` if the file is missing).
6. `docs/specs/API.md`: (a) the signing key is created at the first password login, not at enrolment confirmation;
   (b) `POST /auth/password` rotates the current session - fetch `GET /auth/session` for the new CSRF token;
   (c) new error code `METHOD_NOT_ALLOWED` (405); (d) `423` is also returned for unknown usernames; (e) additional audit
   actions: `access.denied`, `admin.sod.denied`, `admin.user.unlocked`, `auth.stepup.succeeded|failed`,
   `auth.mfa.enrolment_started`, `auth.password.change_failed`, `auth.signing_key.created|rewrapped|revoked`;
   (f) `GET /invoices/{id}/audit` uses permission `invoice.audit.read`.
7. Optional: `Settings.session_pre_mfa_minutes` (currently the constant `PRE_MFA_LIFETIME` = 15 min).
8. Deployment: schedule `paycheck audit checkpoint`; run uvicorn with `--no-server-header`; set `PAYCHECK_ENV=prod`
   (enables `validate_for_production`, disables docs; `create_app` also refuses a cookie name without `__Host-`).
