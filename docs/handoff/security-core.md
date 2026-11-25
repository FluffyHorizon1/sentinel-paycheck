# Handoff: security core (identity, MFA, sessions, RBAC, step-up, approval signing, audit chain, API shell, CLI)

Owner scope: `paycheck/auth/**`, `paycheck/audit/**`, `paycheck/db/repositories/**`, `paycheck/api/{app,deps,errors,
middleware,__init__}.py`, `paycheck/api/routes/{__init__,auth,admin,audit}.py`, `paycheck/cli.py`, `tests/api/conftest.py`,
`tests/api/test_{auth,admin,audit}*.py`, `tests/security/**`, `tests/audit/**`, migrations
`db/migrations/0010_password_change_stage.sql` and `0015_audit_checkpoint_anomalies.sql`. Shared contracts are used unmodified; the lead applied my first
round of requested changes (migration `0002_hardening.sql`, `Settings.trusted_proxies` /
`session_pre_mfa_minutes`, package data, the `password_change_required` stage in `schemas.py`) and they are
implemented here (section 9); round 3 (forced change after MFA for enrolled accounts) is section 10; round 4 (the
independent security review: F2, F6, session minting, SCRAM) is section 11. Remaining requests: section 8.

Reference standard: OWASP ASVS 4.0.3 Level 2 (mapping in section 5); requirement ids are cited in module docstrings.

## 1. Module map

| Module | Responsibility |
|---|---|
| `auth/passwords.py` | Argon2id (`Settings.password_hash`), rehash-on-verify, dummy-hash verification, NIST SP 800-63B rev. 4 policy, bundled blocklist `auth/data/common_passwords.txt` |
| `auth/totp.py` | RFC 6238 (HMAC-SHA-1, 6 digits, 30 s, +/-1 step); secret AES-GCM-encrypted with `FieldContext("mfa_totp","secret_ct",<public_id>)`; atomic single-use steps; `otpauth://` URI + local `segno` SVG QR |
| `auth/sessions.py` | staged sessions, tokens and CSRF tokens stored only as HMACs under a key-ring key, rotation (compare-and-swap), idle/absolute/pre-MFA expiry, User-Agent binding, CSRF derivation |
| `auth/lockout.py` | per-account failure budget (reserve-before-check), phantom counters for unknown usernames |
| `auth/ratelimit.py` | bounded-memory LRU token buckets per client address |
| `auth/rbac.py` | `Permission`, `ROLE_PERMISSIONS`, `ROUTE_PERMISSIONS` (every API.md route), `PUBLIC_ROUTES`, `STAGE_ROUTES` |
| `auth/signing.py` | `ApprovalSigningService` = `SigningService`: per-user Ed25519 keys over `user_signing_key`, each certified by the server; `sign_statement` (approval / mandate-activation domains) and `verify_user_signature` |
| `auth/stepup.py` | `StepUpService` = `StepUpVerifier` (password + fresh TOTP) |
| `auth/authentication.py` | login / MFA enrolment + verification / logout / password change flows |
| `auth/provisioning.py` | user administration (shared by admin API, CLI and test helpers) |
| `auth/core.py` | `SecurityCore.build(settings, database, clock=None)` - wires everything |
| `auth/clock.py` | `Clock`, `SystemClock`, `ManualClock` (tests / replay simulation) |
| `auth/network.py` | `TrustedProxies` (rightmost untrusted `X-Forwarded-For` hop), `network_label` (/24, /48), `rate_limit_key` (IPv6 per /64) |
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
  `403 MFA_REQUIRED` before MFA, `403 PASSWORD_CHANGE_REQUIRED` in the forced-change stage), re-reads roles every
  request, audits refusals as `access.denied` `{permission, method, route, client_net}` and returns the
  `Principal`. Unsafe methods additionally have their CSRF header compared in constant time with the session's
  stored hash. `route` is the full template (`/api/...`), resolved through an index because FastAPI 0.16x puts the
  un-prefixed route object in the scope.
* `client_address(request)` - the client resolved by the middleware (trusted-proxy aware). Use it for any
  per-client limit; never write it to the audit chain (use `paycheck.auth.network.network_label`, or nothing:
  the PII guard rejects full IP addresses).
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
  lines truthful lives there, and so does the **payload MAC** (`"mac"`: HMAC-SHA-256 under
  `keyring.subkey("audit-event-mac")` over the canonical payload without it). A row inserted any other way - even
  with a correct seq, link and hash, which the trigger accepts - is reported by `verify_chain` as `mac_invalid`.
* **Checkpoints** (`create_checkpoint`, auto-checkpoints) only trust `audit_checkpoint` rows whose signature verifies
  under the key ring; other rows are ignored and logged at ERROR (`audit checkpoint row N at seq S is not authentic`
  - wire this into alerting). The anchor (newest authentic checkpoint) is seeded from the witness file, so forged rows
  cannot push it back. Before signing a head, the segment since the anchor is re-verified - outside the chain lock,
  then extended under it by the events committed meanwhile. **Chain-structural** damage (gap, broken link, stored
  hash, rewritten or truncated certified prefix, a head the chain does not reach) refuses signing: explicit
  checkpoints raise `IntegrityFailure`, auto-checkpoints log `audit auto-checkpoint skipped` and back off for
  `audit_checkpoint_every` events, leaving the business transaction alone. **Event-authenticity** anomalies (MAC,
  payload structure, indexed columns - the app role alone can produce them) never refuse it: the v2 checkpoint
  records them (signed `since` + anomaly runs) and the same transaction appends `security.audit_event_forged`
  (`object_type="audit_checkpoint"`, details `seq`, `last_seq`, `problem`, `checkpoint_seq`, `since_seq`) - wire this
  into alerting too. Auto-checkpoints may therefore append that alert *before* your own first event; `append` returns
  your event's record as always.
* **PII guard** - `ValueError` (a programming error -> 500) unless `details` is identifiers only:
  keys `^[a-z0-9_]{1,40}$` and not deny-listed (fragments `password secret token totp csrf cookie iban sort_code
  account_number account_name phone mobile email address postcode birth username display_name ...` and words
  `name pin otp acct bic tel mail ip dob note(s) comment(s) ...` - so use `field`, not `field_name`); values
  `str|int|bool|None`, lists of those (<= 64), one nested object level; <= 32 keys; strings <= 200 chars of
  printable ASCII **without whitespace**, rejected if they contain a sort code (6 digits or `12-34-56`), an 8-digit
  account number (calendar dates `YYYYMMDD` exempt), an IBAN, a Luhn-valid card number, an e-mail address, a phone
  number or a full IP address (networks of at most /24 or /64, e.g. `client_net`, are fine). UUIDs, lower-case hex digests and ISO-8601 timestamps are always accepted. No floats (use integer pence /
  basis points). `object_id` gets the same value checks. Free text (reasons, comments, names) never goes into the
  audit chain - store it encrypted in the business table and audit its id or SHA-256.
* `events_for_object(conn, "invoice", public_id)` implements the read side of `GET /api/invoices/{id}/audit`.

### 2.4 Signing (`app.state.signing`, `paycheck.interfaces.SigningService`)

* `sign_statement(conn, *, user_id, user_public_id, password, domain, statement) -> SignedStatement` signs
  `domain + b"\x00" + statement` (16..8192 bytes, canonical JSON chosen by the workflow) with the user's live,
  **server-certified** key; `domain` is `APPROVAL_DOMAIN` (`b"PAYCHECK-APPROVAL-V1"`) or `MANDATE_ACTIVATION_DOMAIN`
  (`b"PAYCHECK-MANDATE-ACTIVATION-V1"`) from `paycheck.auth.signing` - anything else is `ValueError`. Returns
  `signing_key_id` and `public_key` for the stored row. Wrong password or no live key -> `InvalidCredentials`;
  uncertified key or tampered / foreign envelope -> `IntegrityFailure`. It does **not** count failures - run step-up
  first. `sign_approval(...)` is `sign_statement(domain=APPROVAL_DOMAIN)`. A user still in the forced-change stage has
  no key yet; they cannot reach approval routes anyway.
* **`verify_user_signature(conn, *, user_id, signing_key_id, signed_at, domain, statement, signature) -> bool`** is
  the verifier to use (the workflow's `policy/signatures.py` does): the key belongs to `user_id`, its certificate
  verifies under the key ring and names that user, `created_at <= signed_at` and `revoked_at IS NULL OR signed_at <
  revoked_at`, and the signature verifies under `domain`. Never raises for bad input. `public_key(conn, id)` returns
  a public key only for a certified key (revoked or not); `verify_approval(...)` is the bare Ed25519 check and does
  not establish whose key it is.
* `store_new_key(conn, user_id, wrapped, *, now=None)` certifies the key (`created_at` = `now` or the service clock,
  which the certificate covers - seed tools that backdate history may pass `now`) and inserts it. The
  `signing_key_guard` trigger keeps owner, public key, creation time and certificate immutable, makes revocation
  final and refuses keys inserted already revoked.
* Every user gets a key at their first successful password login - or, if an administrator set the password, at the
  forced password change, so a key is never wrapped with a password someone else knew; password change re-wraps
  it (same key pair); admin MFA reset, password reset and deactivation revoke it (a new pair is created when the user
  next sets/proves their own password).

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
  `405 METHOD_NOT_ALLOWED`; forced-change stage `403 PASSWORD_CHANGE_REQUIRED`; body too large
  `413 PAYLOAD_TOO_LARGE`; anything else `500 INTERNAL_ERROR` (traceback in the `paycheck.api` log, never in the
  response). Rate limits add `Retry-After`.
* The SPA fallback (when `frontend/dist/index.html` exists) is a route that never matches `/api` paths, so API
  routes always win - including routes registered later - and unknown `/api` paths stay JSON `404`.
* Bodies: `multipart/form-data` <= `max_upload_bytes + max_eml_bytes + 1 MiB`; every other content type <= 1 MiB.
* All `/api` responses get `Cache-Control: no-store` (overrides route values - fine for invoice page images).
* Every response (API and SPA, except the non-production Swagger UI page) carries the strict CSP with Trusted Types
  enforced (`require-trusted-types-for 'script'; trusted-types 'none'`). A route that sets its own
  `Content-Security-Policy` (the invoice page images' `default-src 'none'`) keeps it, and the global policy is added
  as a second header - browsers enforce both, so neither can weaken the other (until round 3 the global policy
  silently replaced the route's).

### 2.7 Test helpers (`tests/api/conftest.py`)

Fixtures `clock` (`ManualClock`), `app`, `make_app(**overrides)`, `client_for(app, peer=None)` (`peer=("10.0.0.5", 443)`
plays a trusted proxy), `core`, `client`, `make_client`, `users` (`UserFactory.create(username, *roles, password=...,
enrol_mfa=True, signing_key=True, must_change_password=False) -> ApiUser`; fixture users are established accounts),
`login(user[, client]) -> TestClient` (stage `mfa_verified`, `X-CSRF-Token` set) and ready-made `clerk`, `clerk2`,
`approver`, `approver2`, `auditor`, `admin`, `admin2`. `ApiUser.next_totp(clock)` always yields an unused time-step
(use it for step-up codes). Clients use `https://testserver` and `Origin: https://testserver`; the login rate limit
is raised to 10 000/min (rate-limit tests opt in via `make_app`). A `500` in a test: the traceback is in the
captured `paycheck.api` log. Creating a fully authenticated session directly (tools, tests) needs
`SessionManager.issue(..., stage="mfa_verified", mfa_verified_at=<when the second factor was checked>)`; without it
`MfaRequired` is raised (and the database refuses it too).

### 2.8 CLI

`paycheck db bootstrap-roles | db migrate | db set-role-password --role ...` (admin DSN from `PAYCHECK_ADMIN_DSN` /
`PAYCHECK_ADMIN_DSN_FILE`), `paycheck user create --username --display-name --role R [--role R] [--password-file F]`
(getpass otherwise), `paycheck audit verify` (exit 0 intact, 4 known anomalies only, 3 any structural or unrecorded
problem), `paycheck audit checkpoint`, `paycheck audit witness-rotate` (section 2.10),
`paycheck keys generate-root [--key-id] [--out]`, `paycheck keys generate-model-signing --out PATH` (PKCS#8 PEM,
mode 0600, `O_EXCL`; prints base64 raw public key for `PAYCHECK_MODEL_PUBLIC_KEY`).
**Adding `seed`, `replay`, `retention run`:** add the module to `paycheck.cli.EXTENSION_MODULES` (one line) and give
it `register(registry)` using `registry.command("retention", "run", help=..., configure=...)` - see the
`paycheck/cli.py` docstring; handlers receive `(args, ctx)` with `ctx.settings()` / `ctx.core()`.
`paycheck user reset-password --username U [--password-file F]` is the break-glass reset (temporary password,
forced change at next login, sessions and signing key revoked, authenticator kept). **Seed tools:**
`UserAdministration.create_user(..., must_change_password=True)` is the default (an administrator chose the
password); demo/seed users that must be usable immediately pass `must_change_password=False` explicitly.

### 2.9 Notes for the frontend

* `POST /auth/login` -> `SessionInfo` with `csrf_token`; send it as `X-CSRF-Token` on every unsafe request. The token
  changes after `mfa/verify`, `mfa/enrolment/confirm` (both return the new one) and after `POST /auth/password`
  (204: call `GET /auth/session` for the new token). `GET /auth/session` always returns the current token.
* Stage `password_change_required`: show only a "choose a new password" form (`current_password` = the temporary
  one), then `GET /auth/session` -> `mfa_verified` (an account with an authenticator already gave its code: it
  reaches this stage from `mfa/verify`, which then returns `password_change_required` instead of `mfa_verified`) or
  `mfa_enrolment` (no authenticator yet: show the QR). Route by `stage` alone - the order differs per account.
* `401` responses for dead sessions also expire the cookie; logout sends `Clear-Site-Data`.
* Render `qr_svg` as an image (`<img src={"data:image/svg+xml;base64," + btoa(qr_svg)}>`; CSP allows `data:`
  images) - not via `dangerouslySetInnerHTML` (blocked by the project's Semgrep rules).
* `423 ACCOUNT_LOCKED` is returned for unknown usernames too (uniformity); show a neutral message.

### 2.10 Development and test: a reset database needs a rotated witness

Since round 2 the checkpoint anchor is seeded from the witness file (`<data_dir>/checkpoints/witness.jsonl`), so the
witness now influences *signing*, not only verification. A database that is dropped and recreated, restored from an
older dump or re-seeded while its data directory keeps the old witness makes every checkpoint refuse - correctly: the
witness proves that checkpointed events vanished (`an authentic checkpoint at seq N lies beyond the committed head`,
or `event N no longer matches its authentic checkpoint`), and `verify` reports `truncated` / `checkpoint_mismatch`.
Business transactions continue; only signing stops. Tests are unaffected (each test's `settings` has its own
`tmp_path`); seed scripts and local stacks are not.

Rotate with `paycheck audit witness-rotate` (same environment as the API), then restart every API process (each
caches the newest checkpoint it has seen) and run `paycheck audit checkpoint`. Why a command rather than `mv`: it
refuses unless the newest authentic witness line contradicts the database (beyond the head, or another hash at its
seq), so it cannot discard the evidence of a healthy chain; it archives the file next to itself as
`witness-<UTC time>-<sha256 prefix>.jsonl` through a hard link (an existing archive is never overwritten; rename
fallback after an existence check), fsyncs the directory and deletes nothing; and it records the archive's SHA-256
and its last line's SHA-256 on stdout and in `audit.witness.rotated` (`archive_sha256`, `last_line_sha256`, `lines`,
`witnessed_seq`, `head_seq`, `via`), so the rotation is itself evidence and the archive can be matched with off-host
copies - exactly what a hurried `mv` or `rm` gets wrong. Production uses the same step only inside a recorded restore
(OPERATIONS 6.3 B6; an unplanned `audit.witness.rotated` is alerted on, section 9 there). Without the CLI (a throwaway
development volume) the manual equivalent is: stop the API, `mv witness.jsonl witness-$(date -u +%Y%m%dT%H%M%SZ).jsonl`
(never `rm`), keep its `sha256sum`, start the API - or delete the development data directory together with the
database. Tests: `tests/audit/test_audit_cli.py`.

## 3. Design decisions

1. **Derived CSRF token.** The schema stores only a MAC of the CSRF token, yet `GET /auth/session` must hand the
   token to a reloaded SPA. `csrf = base64url(HMAC-SHA-256(key=session_token, "paycheck-csrf-v1"))`: unpredictable
   without the HttpOnly cookie, re-derivable without storage, rotates with the session token, and lets the middleware
   reject forged requests before routing; the dependency still compares against the stored MAC (defence in depth).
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
13. **Trusted proxies.** `X-Forwarded-For` is read only when the TCP peer is in `trusted_proxies`, with the rightmost
    untrusted hop rule (prepended spoofed entries are ignored; garbage behind a proxy stops the walk; at most 32 hops;
    IPv4-mapped IPv6 normalised). The list is parsed eagerly in `SecurityCore.build` - Starlette instantiates
    middleware lazily, so an invalid entry would otherwise surface only at the first request. IPv6 clients share a
    rate-limit bucket per /64.
14. **Network, not address, in audit and logs.** The immutable chain and the access log record `client_net`
    (/24 or /48). A full IP is personal data (CJEU *Breyer*) that could never be erased from the chain; the network
    keeps investigations possible. The PII guard now rejects full IPv4/IPv6 addresses (networks <= /24 or <= /64
    pass), so no component can put one there by accident.
15. **Request id adoption** only from a trusted proxy and only when it matches `^[A-Za-z0-9-]{8,64}$`; a client
    talking to us directly can neither inject log syntax nor reuse another request's id.
16. **Forced password change** (`must_change_password`, stage `password_change_required`): set for every
    administrator-created account (API and CLI) and every administrator reset (MFA reset, CLI password reset). The
    stage can reach only session/logout/password change; the change clears the flag, revokes other sessions and
    rotates the token. Signing-key creation is deferred to that change. An MFA reset also forces the change: it
    returns the account to provisioning, and rotating the password defeats an attacker who had obtained the old
    password together with the lost authenticator. **Order (round 3):** an account with a *confirmed* TOTP verifies
    it first (`password_verified` -> TOTP -> `password_change_required` -> change -> `mfa_verified`), so the
    temporary password alone - known to the administrator, exposed in transit - never sets the account's password;
    only an account without one (new, after an MFA reset) changes first and then enrols. MFA completion is an
    explicit, set-once fact of the session row (`user_session.mfa_verified_at`, migration `0010`), not inferred
    from the stage or from enrolment state: `SessionManager.issue/rotate` refuse `mfa_verified` without it
    (`MfaRequired`), a CHECK constraint (`user_session_mfa_before_verified`) refuses it in the database, and
    `Authenticator.change_password` refuses a forced change before MFA whenever the account has a confirmed
    authenticator - at the start, before any attempt is reserved, and again under the user-row lock. The MFA step
    re-reads the flag inside its transaction, so a reset racing with a login still ends in the forced change.

17. **Server-certified signing keys** (review F2). A stored public key proves nothing when the application role can
    INSERT keys, so the server certifies every key it creates (Ed25519 by the key ring's `signing-key-certification`
    key over `{"v":1,"user","public_key","created_at"}`, domain `PAYCHECK-SIGNING-KEY-CERT-V1`) and
    `verify_user_signature` accepts only certified keys of the stated user within `[created_at, revoked_at)`. The
    database cannot check Ed25519, so it enforces what it can: immutable identity columns, final revocation, no
    pre-revoked inserts, "a live key is certified" (migration 0011). Legacy live keys are revoked by the migration;
    an uncertified live key is never used to sign and is replaced at the next password login
    (`auth.signing_key.revoked`, reason `certificate_invalid`), so a planted key cannot lock its victim out for long.
18. **Event MAC inside the payload** (review F6). The hash chain makes rows tamper-evident only relative to a
    checkpoint; the MAC (key ring purpose `audit-event-mac`) authenticates each event on its own, so forgery by
    anyone without the key ring is visible immediately (`mac_invalid`) instead of only at the next checkpoint. It
    lives *inside* the hashed payload, so the trigger contract, the hash chain and the checkpoints are unchanged;
    MACs are verified under every key id in the ring (rotation-safe).
19. **Only authentic checkpoints count; none certifies structural damage; forged events are recorded, not a veto**
    (review F6, round 2 N2/N6). Rows whose signature fails are ignored for "already checkpointed", for the
    auto-checkpoint interval and as anchors, logged at ERROR once per row (and not re-verified while remembered), and
    reported by the verifier; migration 0012 drops `UNIQUE (seq)` so a forged row cannot occupy the authentic
    checkpoint's slot. The anchor is the highest of the per-process floor, the last authentic witness line and the
    first authentic row among the 64 rows *above* that floor, so no number of forged rows pushes it below the
    witnessed checkpoint. Problems are classified (`paycheck/audit/chain.py`, "Problem classes"): only
    *chain-structural* ones - which `audit_append_guard` makes impossible without disabling triggers - block signing
    (explicit checkpoints fail closed, automatic ones skip, alert and back off: decision 8's trade-off). A checkpoint
    certifies the hash chain, not that each event is genuine, so *event-authenticity* anomalies - producible with the
    app role's credentials alone, and indistinguishable from a superuser's rewrite of an uncheckpointed event with
    recomputed hashes - are signed into the v2 checkpoint (migration 0015) and alerted on once per run; refusing on
    them let one forged row stop checkpointing for good (N2). The v2 message keeps the registered checkpoint domain
    and carries `"v": 2`: canonical JSON is injective and the verifier rebuilds the claimed version's message, so
    neither format verifies as the other (no anomaly-stripping downgrade).
20. **Session tokens stored as keyed MACs** (review, informational). `HMAC(k, token)` / `HMAC(k, "csrf|" + csrf)` with
    `k = keyring.subkey("session-token-mac")`: with a bare SHA-256 a database writer could insert a session row for a
    token of their choosing. Rotating the active root key ends all sessions (users sign in again).
21. **Client-side SCRAM verifier for role passwords** (review). `set_role_password` computes the SCRAM-SHA-256 secret
    itself (RFC 5802/7677, SASLprep as PostgreSQL applies it, 16-byte random salt, 4096 iterations) and sends only
    `ALTER ROLE ... PASSWORD 'SCRAM-SHA-256$...'`, so `log_statement = 'ddl'` never records a password. Verified
    against the RFC 7677 vector and byte-for-byte against libpq's `PQencryptPasswordConn`.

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
| *app-role credentials only:* append a forged event through the trigger (correct seq, link, hash; bad MAC, non-canonical payload, or a timestamp only PostgreSQL parses) | `mac_invalid` / `hash_mismatch` (authenticity), recorded by the next checkpoint, one `security.audit_event_forged`; checkpointing continues | `test_forged_approval_audit_event_is_reported`, `test_an_event_forged_through_the_trigger_is_recorded_and_alerted`, `test_one_forged_event_no_longer_stops_checkpointing`, `test_event_authenticity_anomalies_are_recorded_and_never_block[*]` |
| rewrite an event *after* the newest checkpoint, recomputing hash, later links and head (or edit an indexed column) | `mac_invalid` (`hash_mismatch`), recorded - indistinguishable from a forged append | `test_a_rewritten_uncheckpointed_event_is_recorded_not_certified`, same parametrised test |
| edit a payload without re-hashing, break a link, delete an event, rewrite the certified prefix, truncate below a checkpoint, rewind the head hash | structural kinds; signing refused (explicit and automatic, any process) | `test_chain_structural_damage_still_blocks_signing[*]` |
| delete the genuine events after a forged one (the N2 follow-up) | `truncated` (checkpoints resumed past the forged event) | `test_one_forged_event_no_longer_stops_checkpointing` |
| terminate the recording transaction, plant a forged "already alerted" event | alert re-raised from the surviving witness line; the marker is itself recorded | `test_the_alert_cannot_be_suppressed_by_a_rollback_or_a_forged_marker` |
| *app-role credentials only:* insert unsigned checkpoint rows to suppress real ones or push the anchor back | ignored + ERROR log; `checkpoint_invalid`; a fresh process anchors at the witnessed checkpoint, bounded work | `test_bogus_checkpoint_no_longer_suppresses_the_real_one`, `test_forged_rows_do_not_count_for_auto_checkpoints`, `test_a_flood_of_forged_rows_cannot_hide_the_last_authentic_checkpoint`, `test_a_fresh_process_anchors_at_the_witnessed_checkpoint_behind_a_flood` |
| delete events covered by a checkpoint (FKs off) and rewind the head | `truncated`; no new checkpoint is signed | `test_no_checkpoint_is_signed_over_a_truncated_chain` |
| delete the checkpoint row of the newest witness line | anchor stays at the witnessed checkpoint (ERROR log), never genesis | `test_a_witnessed_checkpoint_whose_row_was_deleted_still_anchors` |

**Window of vulnerability.** Events after the newest checkpoint - at most `audit_checkpoint_every` committed events
plus those of the transactions in flight (and whatever an attacker inserts between two business transactions), or
everything since the last explicit checkpoint in quiet periods - are protected by privileges, triggers and their MACs.
The bound holds because forged or altered events no longer stop checkpointing (round 2, N2: before, one forged row made
the window unbounded), under these assumptions: business transactions keep auditing or `paycheck audit checkpoint` runs
on its timer *without* being gated on `verify` (OPERATIONS 5.2); the chain is not structurally damaged (then signing
stops by design - a superuser has already rewritten history, OPERATIONS 6.3 B). A missing or unreadable witness does
not widen the window - an anchor pushed back by forged rows only makes a checkpoint due sooner - it only costs
verification work (residual 17). Within the window, editing or forging them is detected (`mac_invalid`) unless the
attacker also holds the key ring, but a database superuser can still *delete* that tail and rewind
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
| 2.3.1 | met | admin-set passwords obey the policy and must be changed at first use (stage `password_change_required`, after the existing second factor where the account has one) |
| 2.4.1, 2.4.2 | met | Argon2id, 128-bit random salt, parameters from settings, rehash-on-verify |
| 2.4.5 | not met | no pepper on password hashes (contract change 1) |
| 2.8.1-2.8.4, 2.8.6 | met | `TotpService`: 30 s steps, encrypted secret, RFC 6238, single use, admin reset |
| 2.8.5 | met (log) | replays rejected and audited (`auth.mfa.failed`/`auth.stepup.failed` reason `replay`) |
| 3.1.1, 3.2.1-3.2.4 | met | cookie-only 256-bit CSPRNG tokens, stored only as HMACs under a key-ring key (a database writer cannot mint a session), new session at login, rotation at MFA/password change |
| 3.3.1, 3.3.2 | met | server-side revocation; 15 min idle / 8 h absolute; pre-MFA 15 min |
| 3.3.3 | met | other sessions revoked on password change |
| 3.3.4 | not met | no session listing endpoint in the contract (residual risk 10) |
| 3.4.1-3.4.5 | met | `__Host-` cookie, Secure, HttpOnly, SameSite=Strict, Path=/ (test `test_session_cookie_flags`) |
| 3.7.1 | met | step-up for approvals, mandate activation, payment batches |
| 4.1.1-4.1.3, 4.1.5 | met | server-side deny-by-default RBAC; roles re-read per request; start-up route audit |
| 4.2.2, 13.2.3 | met | Origin allow-list + Fetch Metadata + per-session CSRF token |
| 4.3.1 | met | admin routes need `mfa_verified` |
| 6.2.1, 6.2.2, 6.3.1 | met | fail-closed crypto errors, Ed25519/AES-GCM/Argon2id/SHA-256, `secrets` everywhere |
| 1.6.1, 6.4.2 | met | user signing keys certified by a key-ring key (planted keys never verify); key material derived per purpose from the key ring, never stored in the database |
| 7.1.1, 7.1.2 | met | tokens/passwords never logged (database role passwords are sent only as SCRAM verifiers, so DDL logging cannot record them); PII guard on the audit chain; query strings not logged |
| 7.1.3, 7.1.4, 7.2.1, 7.2.2 | met | every authentication decision and every refused access-control decision audited, with the client network |
| 7.3.1 | met | access-log path escaping; canonical JSON payloads |
| 7.3.3 | met | hash chain + per-event MAC + signed checkpoints (forged rows ignored, tails re-verified before signing) + witness + append-only triggers |
| 7.4.1-7.4.3 | met | generic errors with request id, last-resort handler in the middleware |
| 8.1.1, 8.2.1 | met | `Cache-Control: no-store` on `/api` |
| 8.2.3 | met | `Clear-Site-Data` on logout |
| 8.3.1 | met | credentials only in bodies |
| 12.1.1 | met | early `Content-Length` and streamed body limits |
| 13.2.1, 14.5.1 | met | 405 for unsupported methods |
| 14.3.2 | met | OpenAPI/Swagger only when `env != "prod"` |
| 14.3.3 | deployment | run uvicorn with `--no-server-header` |
| 14.4.3-14.4.7 | met | CSP with Trusted Types (`require-trusted-types-for 'script'; trusted-types 'none'`), nosniff, HSTS (2 years, includeSubDomains), Referrer-Policy, frame-ancestors/XFO |
| 14.5.3 | met | no CORS headers at all (same-origin console) |

## 6. How to run and results (this checkout, 2026-11-25)

```
python -m pytest tests/security tests/audit tests/api/test_auth* tests/api/test_admin* tests/api/test_audit* -q
python -m pytest tests/db -q                                         # PostgreSQL 16 via PAYCHECK_TEST_ADMIN_DSN
ruff check <security-core paths>; bandit -q -r <security-core paths>; mypy <security-core paths>
semgrep scan --config .semgrep/paycheck.yml <security-core paths>
```

* **367 passed** for the command above (80 API, 124 audit, 163 security) plus 7 db, in about 50 s on the shared
  2-CPU box (time is dominated by the per-test database copy of the root fixture). The whole tree (`tests`, every
  component, e2e included) passes too: 2387 passed, 2 skipped.
* `ruff check` (code and tests), `bandit` (default and CI's `-c pyproject.toml` medium/medium), `mypy` (36 source
  files) and the project's Semgrep rules (1.187: 0 findings, 0 scan errors): clean on every security-core path.
  Semgrep had silently failed to evaluate `middleware.py` (a parenthesised expression as a log-call argument trips
  its `sensitive-value-logged` evaluation); the argument is now a plain name.
* gitleaks (CI supply-chain job): the fictional test passwords and the public RFC 6238 test-vector secret carry
  inline `# gitleaks:allow` justifications (gitleaks itself is not available in this sandbox; the lines were found
  by emulating its `generic-api-key` rule).
* Highlights: concurrency test with 8 threads x 12 transactions yields a gapless, verifiable chain with valid
  witnessed auto-checkpoints; 6 concurrent uses of one TOTP code -> exactly one success; 12 concurrent login attempts
  against a budget of 5 -> exactly 5 reserved; Hypothesis properties for the PII guard; 15 resolution cases for the
  trusted-proxy walk; the forced-change flow end to end in both orders (admin create / MFA reset -> forced change ->
  enrolment; password reset of an enrolled user -> TOTP -> forced change, token rotated at every step), the
  temporary password alone refused at `POST /auth/password`, and mutation checks (reverting each round-3 rule makes
  at least one test fail). Genuine defects found by these tests and fixed: all-hex IBANs slipping
  through the digest exemption; the start-up route audit skipping included routers on FastAPI 0.16x; lazily
  instantiated middleware deferring the `trusted_proxies` check; the SPA fallback shadowing API routes registered
  after it once `frontend/dist` appeared.

## 7. Residual risks

1. **Window of vulnerability** of the audit tail (section 4): deletion of the uncheckpointed tail by a superuser.
2. **The key ring is the root of trust**: an attacker with the application host (key ring, witness file) *and*
   database rights can MAC and re-sign rewritten history, certify planted signing keys and mint sessions - the round-4
   controls move the boundary from "database credentials" to "key ring", they do not remove it. Production:
   HSM/KMS-held checkpoint and certification keys (or an external signer), an external WORM witness, and key-ring
   access separated from database administration.
3. **Server-side signing** (ADR-005): a fully compromised application server sees passwords during sign-off and could
   sign as the user at that moment; FIDO2/WebAuthn transaction confirmation is the upgrade.
4. **Trust-on-first-use MFA enrolment**: whoever first logs in with an admin-set password binds the authenticator.
   Deliver initial passwords out of band and short-lived (no sign-in completes without replacing them, but until
   then they stay valid); verify enrolment with the user.
5. **Administrator collusion**: a SYSTEM_ADMIN cannot approve, but can create two finance accounts. The audit trail
   (`admin.user.created`, `admin.role.granted` with actor) is visible to the SECURITY_AUDITOR; dual control for finance
   role grants is recommended.
6. **Lockout as denial of service**: knowing a username lets an attacker block that user's logins for 15 minutes
   (non-extending lock, admin unlock, per-IP limits bound it).
7. **Per-process throttling state**: rate-limit buckets and phantom counters are per instance and reset on restart;
   multi-instance deployments need a shared store (Redis) or proxy limits (nginx `limit_req`). Behind a proxy the
   client is resolved only if the proxy is listed in `trusted_proxies`; otherwise every client shares the proxy's
   bucket (safe, but coarse).
8. **Timing**: known and unknown usernames differ by a few database round trips (Argon2 work is identical).
9. **No user notification** of security events (password changed, lockout) - ASVS 2.2.3.
10. **No self-service session management** (ASVS 3.3.4); User-Agent binding is a weak, spoofable signal.
11. **PII guard heuristics** cannot recognise a single-token name under an innocuous key; contract + review cover it.
12. **Synchronous verification** in `GET /api/audit/verify` - for very large chains use `paycheck audit verify`.
13. A login attempt revokes any session presented with it, even if the attempt fails (fixation-safe, slightly
    surprising UX).
14. **Forced change before MFA** - *closed in round 3 for enrolled accounts*: an account with a confirmed
    authenticator must pass TOTP before the forced change (temporary password alone -> `403 MFA_REQUIRED` on
    `POST /auth/password`; decision 16). It remains, by nature, for accounts without one (new account, after an MFA
    reset): whoever holds the temporary password chooses the password and enrols - the trust-on-first-use risk of
    item 4. Temporary passwords have no expiry of their own (contract change 5).
15. `client_net` granularity: /24 and /48 can mix several organisations behind carrier-grade NAT, and cannot
    single out one attacker inside a large network; full addresses exist only transiently (rate limiting).
16. **Revocation time is the application's word**: `paycheck_app` may set `revoked_at` (to revoke), so with its
    credentials one can revoke a key with a backdated time - invalidating that user's signatures made after it (a
    denial of service that the export's re-verification turns into refusals), never validating one. Revocation is
    final, and audited (`auth.signing_key.revoked`) when the application does it.
17. **Forged checkpoint rows remain in the table** (append-only): they are ignored, logged once and reported. Round 2
    (N6) showed the old claim - "a flood costs each lookup at most 64 signature checks" - was true but beside the
    point: a fresh process behind >= 64 forged rows found no authentic one and anchored at *genesis*, re-verifying the
    whole chain inside the global lock. Now the anchor is seeded from the last authentic witness line (outside the
    database), only rows above it are scanned (one indexed query, <= 64 rows), rows already found forged are not
    re-verified, and the segment is verified before the lock is taken - so a lookup costs <= 64 signature checks
    once per new forged row, and the re-verified segment is bounded by the checkpoint interval regardless of the flood
    (`test_a_fresh_process_anchors_at_the_witnessed_checkpoint_behind_a_flood`: anchor 30 behind 100 rows, 1 event
    verified, none under the lock). Remaining: with *no* readable witness (fresh installation, broken volume) the
    anchor falls back to database rows and a flood can still push a fresh process back to an older floor or genesis
    (bounded scan, ERROR logged) - keep the witness on a healthy volume and alert on witness read/write failures.
18. **Approvals signed with keys created before migration 0011** no longer verify (no certificate). There are no
    deployed databases yet; a deployment with history would need an owner-run re-certification against an
    independently verified key list.
19. **Forged events remain in the chain** (append-only evidence): checkpointing past them records them and never
    launders them, and `paycheck audit verify` reports them for ever - with exit status 4 (`status: known_anomalies`)
    once signed checkpoints record all of them, so monitoring alerts on exit 3 (new or structural problems) only.
    Forged checkpoint *rows* (`checkpoint_invalid`) are not recorded by checkpoints, so one keeps exit 3; after
    handling it, alert on increases of `unrecorded_total` (a future v2 extension could record forged row ids too).

## 8. Requested contract changes and integration notes

1. `paycheck.crypto.keys.PURPOSES += {"password-pepper"}` - HMAC pre-hash for Argon2 (ASVS 2.4.5), key id recorded
   in the stored hash for rotation.
2. `AdminUserView` (schemas) could expose `must_change_password` so the admin console can show pending first logins.
3. Optional API: `POST /admin/users/{id}/reset-password` (today the password reset is CLI-only, deliberately).
4. Deployment: schedule `paycheck audit checkpoint`; run uvicorn with `--no-server-header`; set
   `PAYCHECK_TRUSTED_PROXIES` to the load balancer's addresses (never `/0` - production validation refuses it);
   set `PAYCHECK_ENV=prod` (enables `validate_for_production`, disables docs; `create_app` also refuses a cookie name
   without `__Host-`).
5. Optional: an expiry for administrator-set passwords (e.g. `Settings.temporary_password_hours` checked against
   `password_changed_at` while `must_change_password` is set), so an unused temporary password dies on its own.
6. Frontend (owner of `frontend/src`): the SPA routes by `stage`, and its mock server already follows the round-3
   order; at the time of writing only the `SessionStage` comment in `frontend/src/api/types.ts` still says the
   password "must be changed before MFA".

## 9. Change log - second round (lead's requests)

| Request | Implementation | Tests |
|---|---|---|
| `trusted_proxies` | `auth/network.py` (`TrustedProxies`, rightmost untrusted hop), resolved once in the middleware (`scope["state"]["client_address"]`), parsed eagerly in `SecurityCore.build`; rate limits key on it (IPv6 per /64); audit/logs record `client_net` only | `tests/security/test_network.py`, `tests/api/test_auth_proxies.py` |
| `X-Request-ID` adoption | middleware `identify()`: trusted peer + `^[A-Za-z0-9-]{8,64}$`, else `token_hex(8)` | `test_request_id_is_adopted_only_from_trusted_proxies_and_only_if_well_formed` |
| Forced password change | `must_change_password` set by admin create (API/CLI), MFA reset, CLI `user reset-password`; login -> `password_change_required` (migration `0010`); only session/logout/password; change clears the flag, rotates to `password_verified`/`mfa_enrolment`; `require_account_holder` guard, `STAGE_ROUTES` entry, `PASSWORD_CHANGE_REQUIRED` error | `tests/api/test_auth_password_change.py`, admin and CLI tests, start-up audit test |
| `session_pre_mfa_minutes` | `SessionManager(pre_mfa=...)` (required), stored idle deadline capped for pre-MFA stages | `tests/security/test_session_manager.py` |
| API.md | items (a)-(f), the new stage, `PASSWORD_CHANGE_REQUIRED`, request-id/proxy rules, body limits | `tests/security/test_rbac_policy.py` parses the updated table |

The round-2 order (forced change first, then the second factor) was superseded in round 3 (section 10).

## 10. Change log - third round (lead's request: forced change after MFA for enrolled accounts)

| Change | Implementation | Tests |
|---|---|---|
| Order by authenticator | `Authenticator._login_stage`: confirmed TOTP -> `password_verified` (also with `must_change_password`), otherwise `password_change_required` / `mfa_enrolment`; `_second_factor` re-reads the flag in its transaction and rotates to `password_change_required` (pending forced change) or `mfa_verified`; `change_password` continues to `mfa_verified` when the session has passed MFA, else `mfa_enrolment` | `tests/api/test_auth_password_change.py` (both orders, rotation at every step), `tests/api/test_admin_users.py` (MFA reset -> change -> enrolment -> `mfa_verified`) |
| MFA completion as an explicit fact | migration `0010`: `user_session.mfa_verified_at` (+ `GRANT UPDATE`), CHECK `user_session_mfa_before_verified`; `SessionRow.mfa_verified_at`, `SessionContext.mfa_completed`; `SessionManager.rotate(..., mfa_completed=True)` sets it once (`COALESCE`), `issue`/`rotate` refuse `mfa_verified` without it (`MfaRequired`) | `tests/security/test_session_manager.py` (three new tests, incl. the database CHECK) |
| Temporary password alone cannot reach the change | route guard (`password_verified` -> `403 MFA_REQUIRED`); `change_password` accepts only `mfa_verified` / `password_change_required` and refuses a forced change before MFA for an enrolled account, before reserving an attempt and again under the user-row lock | `test_temporary_password_alone_never_reaches_the_password_change`, `test_authenticator_refuses_a_forced_change_before_mfa_for_an_enrolled_account` |
| Audit | `auth.login.succeeded` gains `forced_change`; `auth.mfa.verified` / `auth.mfa.enrolled` gain `next_stage` | asserted in the flow tests |
| Docs | API.md (stages, forced-change bullet, login / MFA / password rows), module docstrings, residual risk 14 closed for enrolled accounts, design decision 16 | `tests/security/test_rbac_policy.py` still parses the table |
| Trusted Types (lead's follow-up) | `CONTENT_SECURITY_POLICY` += `require-trusted-types-for 'script'; trusted-types 'none'`, other directives unchanged; the non-production Swagger UI policy stays without it; a route's own CSP is now kept with ours added as a second policy instead of being replaced | `tests/api/test_auth_transport.py`: every header assertion compares with the spelled-out policy (success, 401-500, SPA), `test_content_security_policy_enforces_trusted_types`, `test_a_route_policy_is_kept_and_ours_is_added` |
| Semgrep coverage | `middleware.py` access-log argument made a plain name (Semgrep 1.187 could not evaluate the file) | 0 findings, 0 scan errors |

## 11. Change log - fourth round (independent security review)

| Finding | Fix | Regression tests (PoC ports in `tests/security`, `tests/audit`) |
|---|---|---|
| **F2 (critical) planted signing keys** | migration `0011_signing_key_certification.sql`: `certificate`, `cert_key_id`; CHECK "a live key is certified"; trigger `signing_key_guard` (owner, public key, creation time, certificate immutable; revocation final; no pre-revoked inserts; `SET search_path = paycheck, pg_temp`); legacy live keys revoked. `ApprovalSigningService`: `certify` / `certificate_valid` (Ed25519 by `keyring.signing_key("signing-key-certification")`, domain `PAYCHECK-SIGNING-KEY-CERT-V1`, canonical `{"v":1,"user","public_key"(base64),"created_at"}`), `store_new_key(..., now=None)` certifies, `sign_statement(domain=...)` for approvals and mandate activations (refuses uncertified keys), `verify_user_signature(...)` (owner, certificate, `created_at <= signed_at < revoked_at`, domain), `public_key()` returns certified keys only; login replaces an uncertified live key | `test_signing_key_certification.py`: the PoC's forgery steps with the app-role credentials (plant without certificate refused, with a fake or copied certificate never verifies, un-revoking refused, planted key never used to sign); identity immutability for app role and owner; owner/period/domain/certificate checks of the verifier; replacement at next login |
| **F6 (medium) unauthenticated events** | every payload carries `"mac"` = HMAC-SHA-256(`keyring.subkey("audit-event-mac")`, canonical payload without it); `verify_chain` reports `mac_invalid` (checked under every key id in the ring) | `test_forged_approval_audit_event_is_reported`, `test_events_carry_a_mac_that_only_the_key_ring_produces`, `test_macs_survive_a_key_rotation` |
| **F6 checkpoint suppression** | migration `0012_audit_checkpoint_slots.sql` drops `UNIQUE (seq)`; `_lock_and_read` and the early-return path use only checkpoints whose signature verifies (bounded scan of 64 rows, per-process floor), forged rows are logged at ERROR once each; the segment since the newest authentic checkpoint is re-verified (links, hashes, structure, columns, MACs) before any head is signed - explicit checkpoints raise `IntegrityFailure`, auto-checkpoints skip with an ERROR | `test_audit_authenticity.py`: `test_bogus_checkpoint_no_longer_suppresses_the_real_one` (the PoC: now `created` and a witness line), auto-checkpoint counting, flood, tampered tail, event forged through the trigger, truncated chain |
| **Session minting by a DB writer** | `user_session.token_hash` = HMAC(`keyring.subkey("session-token-mac")`, token), `csrf_token_hash` = HMAC(k, `"csrf|"` + csrf); `SessionManager(token_key=...)`, `SessionManager.csrf_matches(context, presented)`; docstrings (sessions, repository, API.md) no longer claim SHA-256 storage | `test_a_database_writer_cannot_mint_a_session`, `test_tokens_are_256_bit_and_only_keyed_macs_are_stored` |
| **SCRAM** | `paycheck.db.migrate.set_role_password` sends only `ALTER ROLE ... PASSWORD 'SCRAM-SHA-256$4096:<salt>$<StoredKey>:<ServerKey>'` computed client-side (`scram_sha256_verifier`, `saslprep`) | `test_role_password_scram.py`: RFC 7677 vector, byte equality with libpq for ASCII/SASLprep edge cases, the role logs in (pg_hba `scram-sha-256` over TCP), the statement never contains the password, the stored secret is the sent verifier |

PoCs from `/tmp/review` rerun: `test_checkpoint_suppression.py` now fails to exploit (`created` is `True`, a witness
line is written, the forged row is logged and reported as `checkpoint_invalid`). `test_planted_signing_key.py` now
stops at the workflow's own new call-back separation-of-duties check before it reaches the security core; its
database forgery steps are ported above and each fails. The workflow's `policy/signatures.py` already calls
`sign_statement` / `verify_user_signature`. Every new SQL function sets `search_path = paycheck, pg_temp` (F7).

## 12. Change log - fifth round (independent review, round 2: N2, N6)

| Finding | Fix | Regression tests (`tests/audit/test_audit_review_round2.py` unless noted) |
|---|---|---|
| **N2 (medium) one forged event stops checkpointing for good** | `chain.py`: explicit problem classes - *chain-structural* (seq, link, stored hash, anchor event, anchor beyond head, head hash) stop the walk and refuse signing; *event-authenticity* (MAC, payload structure, indexed columns) are collected as runs and never block. `verify_segment` returns a `SegmentResult` (resumable prefix: a refused segment is re-checked from where it broke). Checkpoint format v2 (`checkpoints.py`, migration `0015_audit_checkpoint_anomalies.sql`: `format_version`, `since_seq`, `anomalies` jsonb): the signed message and the witness line carry `since` and the anomaly runs; v1 rows/lines still verify. One `security.audit_event_forged` per recorded run in the signing transaction (ERROR log too); re-raised from a surviving witness line if that transaction was rolled back; MAC-verified dedup. Structural refusals of auto-checkpoints back off for `audit_checkpoint_every` events. `verify.py`: `Problem.category`, `Problem.recorded_by`, `ChainReport.structural_total` / `authenticity_total` / `unrecorded_total` / `structural_ok`; output capped *per category*, structural first. | `test_one_forged_event_no_longer_stops_checkpointing` (the PoC: checkpoints 15..160 instead of [5, 10], 0 skips, one alert, 0 events verified under the lock, the later deletion of 150 genuine events detected as `truncated`), `test_event_authenticity_anomalies_are_recorded_and_never_block[5 cases x explicit/automatic]`, `test_chain_structural_damage_still_blocks_signing[6 cases]`, `test_the_alert_cannot_be_suppressed_by_a_rollback_or_a_forged_marker`, `test_a_run_of_forged_events_is_recorded_as_one_run_with_one_alert`, `test_the_anomaly_list_is_bounded`, `test_a_flood_of_forged_events_cannot_push_structural_damage_out_of_the_report`; updated: `test_audit_authenticity.py` (two tests now assert recording instead of refusal), `test_audit_chain.py` (v2 message, no downgrade, `test_v1_checkpoints_remain_verifiable`) |
| **N6 (low) fresh process anchors at genesis behind >= 64 forged rows** | anchor = max(per-process floor, last authentic witness line - read backwards, cached on `(dev, inode, size, mtime)` -, first authentic row among 64 rows *above* it); witness line without an authentic row: anchored anyway, ERROR logged; missing witness: database rows; unreadable witness: explicit checkpoints raise `ConfigurationError`, automatic ones log. Forged row ids are remembered and skipped. Segment verification runs before the chain lock; under the lock only the events committed meanwhile. `ChainedAuditLog.stats` (`AuditWorkStats`) exposes the work done. | `test_a_fresh_process_anchors_at_the_witnessed_checkpoint_behind_a_flood` (100 forged rows: anchor 30, <= 65 rows examined, 1 event verified, repeated flood after the next checkpoint: anchor 31), `test_a_witnessed_checkpoint_whose_row_was_deleted_still_anchors`, `test_a_missing_witness_means_database_rows_and_an_unreadable_one_fails_explicit_checkpoints` |

PoCs from `/tmp/review` rerun: `test_r2_audit_availability.py` now fails to exploit both ways (checkpoints continue past
the forged seq 13 with 0 skipped auto-checkpoints; a fresh process anchors at 30, not 0). Operations: `OPERATIONS.md`
5.1-5.3 and 6.3 rewritten (schedule `checkpoint` without `verify &&`; classify, then keep checkpointing and rotate the
app password for event-authenticity anomalies, restore only for chain-structural damage).

Follow-up (lead's requests after round 2): `paycheck audit verify` exits **4** when the only problems are event
anomalies recorded by authentic checkpoints (`ChainReport.status`: `intact` / `known_anomalies` /
`integrity_problem` -> 0 / 4 / 3; `EXIT_KNOWN_ANOMALIES`); `audit.verified` gains `structural` and `unrecorded`.
Wire fields: `ChainProblem.category`, `ChainProblem.recorded_by`; `ChainVerificationView.status`, `problems_total`,
`structural_total`, `unrecorded_total`; `CheckpointView.version`, `since`, `anomalies` (`CheckpointAnomaly`:
`first_seq`, `last_seq`, `kind`) - shown only for rows whose signature verifies, so a forged row can neither inject
claims nor break the listing. `paycheck audit witness-rotate` (section 2.10). OPERATIONS 5.2/5.3/6.3/9 updated
(exit 4; monitoring rows for `security.audit_event_forged`, refused checkpoints, forged rows, witness failures and
rotations). Tests: `tests/audit/test_audit_cli.py`,
`tests/api/test_audit_api.py::test_a_recorded_forged_event_and_a_malicious_checkpoint_row_on_the_wire`.
