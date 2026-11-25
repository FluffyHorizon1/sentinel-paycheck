# Handoff: security core (identity, MFA, sessions, RBAC, step-up, approval signing, audit chain, API shell, CLI)

Owner scope: `paycheck/auth/**`, `paycheck/audit/**`, `paycheck/db/repositories/**`, `paycheck/api/{app,deps,errors,
middleware,__init__}.py`, `paycheck/api/routes/{__init__,auth,admin,audit}.py`, `paycheck/cli.py`, `tests/api/conftest.py`,
`tests/api/test_{auth,admin,audit}*.py`, `tests/security/**`, `tests/audit/**`, migration
`db/migrations/0010_password_change_stage.sql`. Shared contracts are used unmodified; the lead applied my first
round of requested changes (migration `0002_hardening.sql`, `Settings.trusted_proxies` /
`session_pre_mfa_minutes`, package data, the `password_change_required` stage in `schemas.py`) and they are
implemented here (section 9); round 3 (forced change after MFA for enrolled accounts) is section 10. Remaining
requests: section 8.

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
  lines truthful lives there.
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

### 2.4 Approval signing (`app.state.signing`, `paycheck.interfaces.SigningService`)

* `sign_approval(conn, *, user_id, user_public_id, password, statement) -> SignedStatement` signs
  `b"PAYCHECK-APPROVAL-V1\x00" + statement` (16..8192 bytes, canonical JSON chosen by the workflow) with the user's
  live key; returns `signing_key_id` and `public_key` for the `approval` row. Wrong password -> `InvalidCredentials`;
  tampered / foreign envelope -> `IntegrityFailure`. It does **not** count failures - run step-up first. A user
  still in the forced-change stage has no key yet; they cannot reach approval routes anyway.
* `verify_approval(*, public_key, statement, signature) -> bool`; `public_key(conn, signing_key_id)` returns the
  public key of any key, revoked or not, for re-verification on read and before export.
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
(getpass otherwise), `paycheck audit verify` (exit 3 on any problem), `paycheck audit checkpoint`,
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
| 2.3.1 | met | admin-set passwords obey the policy and must be changed at first use (stage `password_change_required`, after the existing second factor where the account has one) |
| 2.4.1, 2.4.2 | met | Argon2id, 128-bit random salt, parameters from settings, rehash-on-verify |
| 2.4.5 | not met | no pepper on password hashes (contract change 1) |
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
| 7.1.3, 7.1.4, 7.2.1, 7.2.2 | met | every authentication decision and every refused access-control decision audited, with the client network |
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
| 14.4.3-14.4.7 | met | CSP with Trusted Types (`require-trusted-types-for 'script'; trusted-types 'none'`), nosniff, HSTS (2 years, includeSubDomains), Referrer-Policy, frame-ancestors/XFO |
| 14.5.3 | met | no CORS headers at all (same-origin console) |

## 6. How to run and results (this checkout, 2026-11-25)

```
python -m pytest tests/security tests/audit tests/api/test_auth* tests/api/test_admin* tests/api/test_audit* -q
python -m pytest tests/db -q                                         # PostgreSQL 16 via PAYCHECK_TEST_ADMIN_DSN
ruff check <security-core paths>; bandit -q -r <security-core paths>; mypy <security-core paths>
semgrep scan --config .semgrep/paycheck.yml <security-core paths>
```

* **339 passed** for the command above (80 API, 116 audit, 143 security) plus 4 db, in about 60 s on the shared
  2-CPU box (time is dominated by the per-test database copy of the root fixture). The other components' suites
  that log in through the security core (`tests/workflow`, `tests/e2e`, all of `tests/api`) pass too (149).
* `ruff check` (code and tests), `bandit` (default and CI's `-c pyproject.toml` medium/medium), `mypy` (35 source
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

1. **Window of vulnerability** of the audit tail (section 4).
2. **Witness and checkpoint key on the application host**: an attacker with both the application host (key ring,
   witness file) and database superuser rights can rewrite history and re-sign it. Production: HSM/KMS-held
   checkpoint key or an external signer, and an external WORM witness.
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
