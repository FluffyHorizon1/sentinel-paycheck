# Handoff: authentication / edge security, review round 2 (stream B: B1, B2, B3, B6, INFO, revocation hook)

Owner scope this round: `paycheck/auth/**`, `paycheck/api/{middleware,deps,app,schemas_auth}.py`,
`paycheck/api/routes/{auth,admin}.py`, `paycheck/config.py` (additive), `deploy/nginx/nginx.conf`,
`deploy/docker-compose.yml` (`api`/`proxy`), `tests/security/**`, `tests/api/test_auth_round2*.py`; follow-ups:
`paycheck/cli.py` (`user reset-password`), `paycheck/crypto/keys.py` (`PURPOSES`), `paycheck/db/repositories/users.py`,
the auth sections of `docs/specs/API.md`, and the three tests listed in section 5.
Merges into `docs/handoff/security-core.md` (sections 2.5, 2.6, 2.9, 3, 5, 7, 8) are the integrator's.

## 1. Findings and design decisions

### B1 - anonymous login failures no longer lock anyone out of step-up
* **Two budgets that never touch each other** (`paycheck/auth/lockout.py`):
  * *in-session* - `app_user.failed_login_count`/`locked_until`, spent only by the second factor after a correct
    password (`mfa/verify`, `mfa/enrolment/confirm`), step-up and the password change. Anonymous failures never
    write it, so the PoC's five wrong logins leave the approver's step-up working (`test_anonymous_failures_never_
    block_step_up_inside_a_live_session`) and an administrator's unlock is no longer undone.
  * *anonymous* - `LoginThrottle`, in process memory, keyed by `HMAC(k, submitted username)`: a **trusted device**
    (valid device cookie for that account) is counted per device only; any other client per *(account, client)*
    (IPv4 address / IPv6 /64) **and** in one account-wide counter for untrusted clients.
* **Progressive blocks**, one `BackoffPolicy` for every counter: `login_max_failures` (5) free, then 15 min doubling
  to `login_backoff_cap_minutes` (24 h), one attempt after each block; blocked attempts are refused unchecked and do
  not count; a counter quiet for a whole cap is forgotten. The in-session budget is progressive too (round 1 restarted
  it after each 15-minute lock: ~480 TOTP guesses/day for a holder of the password).
* **Login no longer resets the in-session budget** (round 1 did, at every correct password: a holder of the password
  could alternate logins and TOTP guesses without ever being locked - found while fixing B1;
  `test_a_password_login_does_not_refill_the_second_factor_budget`).
* Reaching the in-session limit blocks MFA/step-up/password change **and revokes all of the account's sessions**
  (whoever is guessing holds a session, not the credentials) - kept from round 1, now progressive.
* **Device cookie** `__Host-paycheck_device` (`paycheck/auth/devices.py`, OWASP device-cookie pattern): issued when a
  session reaches `mfa_verified`; `d1.<128-bit id>.<issued>.<HMAC over user public id, id, issued,
  password_changed_at>`; Secure, HttpOnly, SameSite=Strict, Path=/, Max-Age 90 days; not a credential (it only
  selects the budget); any password change or administrator reset voids all of an account's cookies. Logout keeps it:
  `Clear-Site-Data` is now `"cache", "storage"` (the session cookie is still expired explicitly).
* Guessing bound per account: untrusted clients together ~`login_account_max_failures` + 7 in the first day, then one
  per 24 h, however many networks; a trusted device the same with 5. NIST SP 800-63B s3.2.2 caps *consecutive*
  failures at 100; this is a rate (about one a day at steady state) - documented equivalence.
* Responses: a block is `423 ACCOUNT_LOCKED` **with `Retry-After`** (`LoginThrottled`), identical for real and unknown
  usernames, with **no Argon2 work**; the failure that starts a block answers 423 (as before), so the console's
  existing handling and the round-1 tests still hold for a single client.

### B2 - a reset invalidates the password: single-use, short-lived recovery codes
* `UserAdministration.reset_mfa` (API) and `reset_password_with_code` (CLI `paycheck user reset-password`, which no
  longer accepts an administrator-chosen password and prints the code once on stdout) replace the password hash with
  Argon2id(**recovery code**) - 20 Crockford base32 symbols, 100 bits, `XXXXX-XXXXX-XXXXX-XXXXX`, canonicalised on
  input (case, separators, I/L->1, O->0). Returned once, never stored, logged or audited in clear
  (`test_the_recovery_code_reprovisions_the_account_once` checks audit payloads and captured logs).
* **Expiry** `temporary_credential_ttl_hours` (24) for *every* administrator-issued credential - codes and
  administrator-set passwords (new accounts, CLI resets) - anchored on `password_changed_at`; afterwards an
  administrator must reset again (ASVS 2.3.1; closes contract change 5 / residual risk 14's "no expiry").
* **Single use**: the first successful sign-in redeems the code - under the user-row lock, compare-and-swap on the
  hash, the hash becomes `Argon2id(code + "\0" + binding(session created_at))`, so only the redeeming session (which
  presents the code again as `current_password`) can complete the change; four concurrent redemptions admit exactly
  one. A code-shaped string is recognised only for accounts with `must_change_password` (one Argon2 either way).
* Resets also clear the account's failure budgets (both kinds) so the holder can sign in at once.
* **Notification**: the audit events (`admin.mfa.reset` with `method`, `expires_at`; `auth.recovery_code.redeemed`;
  ...) appear under the new `GET /api/auth/notices` at the next sign-in; the e-mail hook is
  `SecurityCore.notifier` (`NotificationDispatcher`, default `LoggingNotifier` stub; `set_sender(...)`), called
  **after commit** and never able to undo or block the reset.

### B3 - bounded Argon2 memory; no enumeration across restarts
* Keys: the throttle's username HMAC and the device-cookie MAC use their own key-ring purposes (`login-throttle`,
  `device-cookie` in `paycheck.crypto.keys.PURPOSES`); `session-token-mac` serves session tokens only.
* `paycheck/auth/argon2gate.py`: one **process-wide weighted FIFO gate** around every Argon2id computation (login,
  dummy `burn`, step-up, password change, rehash, signing-key wrap/unwrap/rewrap, recovery codes). Budget
  `argon2_memory_budget_mib` (256 = 4 x 64 MiB); at most `argon2_max_waiting` (16) waiters for at most
  `argon2_wait_seconds` (2) - else `503 SERVICE_BUSY` + `Retry-After` (fail fast, never unbounded). Re-entrant per
  thread: each flow admits its largest cost once, so no request ever holds part of the budget while waiting for more.
  A busy refusal costs the user nothing (login releases its throttle reservation; step-up and the password change
  admit *before* reserving).
* Parameters read from the database (stored hashes, envelope `kdf_params`) are checked against a ceiling (memory
  within the budget, t <= 10, p <= 16) **before** computing: a planted `m=4 GiB` hash costs one dummy verification,
  a planted envelope is an `IntegrityFailure` (and is replaced at the next login).
* Sizing: production `m=64 MiB, t=3, p=4` (RFC 9106 option 2, above OWASP's minimum classes) is **kept**. Not lowered
  to 46 MiB: below glibc's mmap threshold freed blocks stay resident in per-thread malloc arenas, so RSS would follow
  the thread count, not the gate (measured on this host, whose environment sets `MALLOC_MMAP_THRESHOLD_=64 MiB`:
  8 threads x 48 MiB, two admitted at a time -> +384 MiB never returned; 64 MiB blocks back to baseline each time).
  `allocator_warnings` logs this for risky costs; compose sets `MALLOC_ARENA_MAX=2` for the API as defence in depth. Reviewer PoC rerun: 12 threads, production parameters ->
  +193 MiB peak (was +705 MiB). Throughput: one production verification takes 0.26 s on this 2-vCPU host (p=4 lanes
  share the cores), so an API instance with `cpus: 1.0` sustains roughly 2-4 credential checks per second; beyond
  that the gate answers 503 at once instead of queueing (nginx's 6 r/min per client sits far below).
* Start-up (`create_app`): Argon2 budget + upload spool (4 x 13 MiB) must fit in half the cgroup memory limit, and the
  temp dir must hold the spool - refused in production, warned elsewhere. Compose: 256 + 52 + baseline in 1 GiB.
* **Enumeration**: both real and unknown usernames now live only in the in-memory throttle (same store, same key
  derivation, same lifetime): a restart resets both, so `423` vs `401` reveals nothing (PoC now `401/401`). Chosen over
  a database table because (a) a table needs a migration outside this round's ownership, (b) persisting
  attacker-chosen usernames turns every failed guess into a database write and a spray of random usernames into
  table growth needing its own GC, and (c) the persistent bounds survive elsewhere: nginx `limit_req`/`limit_conn`
  live at the edge across API restarts, the gate removes the OOM lever that forced restarts, and the in-session
  budget stays in the database. Residual: a deliberate restart resets anonymous counters (section 6).

### B6 - nothing is read or stored before authentication
* **API** (`SecurityMiddleware`, step 5): for unsafe `/api` requests except login/logout, the session is resolved
  and the CSRF header compared with the **stored** MAC before a body byte is read (401 + stale cookie cleared / 403
  `CSRF_FAILED`); multipart bodies also need `mfa_verified` (403 `MFA_REQUIRED` / `PASSWORD_CHANGE_REQUIRED`) and an
  upload slot (2 per user -> 429, `upload_max_concurrent` per process -> 503, `Retry-After`). The resolved context is
  handed to `optional_session` (one lookup per request, as before). The multipart limit applies only to such
  pre-authenticated requests (login/logout keep 1 MiB whatever `Content-Type` says). Every body must arrive within
  `request_body_timeout_seconds` (120) of the request head -> `408 REQUEST_TIMEOUT` (the middleware answers it
  itself, even when FastAPI would have mapped the exception to 500). PoC: `bytes parsed before auth = 0`.
* **Edge**: the upload location **streams** (`proxy_request_buffering off`, `Content-Length` required, no
  `Transfer-Encoding` -> 411) - the API authenticates first and enforces the overall deadline nginx cannot
  (`client_body_timeout`, now 10 s, is per read). JSON bodies are capped at `128k` = `client_body_buffer_size`, so they
  are buffered in memory and never spill; `proxy_max_temp_file_size 0` keeps responses off disk too. Nothing a
  client sends can fill the proxy's `/tmp` (now 16m: pid file only); the API's `/tmp` is 96m for the spool.
  `limit_conn` 2 per client on uploads and on login/password/MFA/step-up (each holds an Argon2 or upload slot).
  `auth_request` was not needed: streaming plus API-side authentication rejects before any byte is stored, with the
  API's precise error codes.

### INFO
* `verify_route_guards`: an `/api` route in none of `ROUTE_PERMISSIONS`, `STAGE_ROUTES`, `PUBLIC_ROUTES` aborts start-up,
  whatever guard it carries. The three supplier-contact rows are present and the real application passes.
* nginx validates both `$host` and the forwarded `$http_host` (`^(localhost|127.0.0.1|[::1])(:port)?$`) and forwards
  exactly the validated `$http_host` (port kept for correct absolute URLs).

## 2. Signing-key revocation hook (for the workflow)
`paycheck/auth/hooks.py`: `register_signing_key_revocation_listener(fn) -> unregister`; `fn(conn, *, user_id,
signing_key_id, reason, revoked_at)` runs on the revoking connection **inside its transaction**, right after the
`UPDATE`, only when a live key was revoked; listeners in registration order, idempotent registration, thread-safe,
process-wide (`signing_key_revocation_listener(fn)` context manager for tests). **Fail closed**: an exception
propagates and the caller's transaction (revocation, deactivation, reset, login...) rolls back. Do not
commit/rollback inside; use a savepoint to handle your own errors. Reasons: `deactivated`, `mfa_reset`,
`password_reset`, `certificate_invalid`, `unwrap_failed`, `integrity_failure`, `unspecified`. Single path:
`ApprovalSigningService.revoke(conn, user_id, *, now, reason="unspecified")`; a static test fails if anything else
calls `revoke_active` or writes `user_signing_key.revoked_at`.

## 3. New settings (all additive; env `PAYCHECK_<NAME>`)
| Setting | Default | Tests | Production check |
|---|---|---|---|
| `login_account_max_failures` | 20 (1..100) | default | - |
| `login_backoff_cap_minutes` | 1440 | default | >= `lockout_minutes` |
| `device_cookie_name` / `device_cookie_days` | `__Host-paycheck_device` / 90 | default | `__Host-` prefix (also at start-up, any env) |
| `temporary_credential_ttl_hours` | 24 (1..168) | default | <= 72 |
| `argon2_memory_budget_mib` / `argon2_max_waiting` / `argon2_wait_seconds` | 256 / 16 / 2.0 | 64 / 16 / 10.0 | budget >= one computation; with uploads <= half cgroup limit (start-up) |
| `upload_max_concurrent` | 4 | default | spool fits temp dir and memory (start-up) |
| `request_body_timeout_seconds` | 120 (1..900) | 60 | - |

## 4. Wire changes (console, API.md)
* `POST /api/admin/users/{id}/reset-mfa` -> 200 `AdminRecoveryView` = every `AdminUserView` field (`id, username,
  display_name, roles, is_active, mfa_enrolled, locked_until, created_at`) **plus** `recovery_code` (string,
  `XXXXX-XXXXX-XXXXX-XXXXX`) and `recovery_code_expires_at` (ISO 8601). Show once, with copy and "deliver by phone /
  in person"; never store it.
* Sign-in after a reset (no authenticator): username + **code as the password** -> `password_change_required` ->
  `POST /api/auth/password {current_password: <code>, new_password}` -> `mfa_enrolment` -> confirm -> `mfa_verified`.
  After a code reset that keeps the authenticator: code -> `password_verified` -> TOTP -> change -> `mfa_verified`.
  An expired, reused or old credential is a plain `401 INVALID_CREDENTIALS` (ask an administrator).
* `GET /api/auth/notices` (any `mfa_verified` user; `account.self`) -> `{notices: [{action, occurred_at, client_net}],
  previous_sign_in_at}` - last 30 days, newest first, max 20; show after sign-in.
* `AdminUserView.locked_until` now also reflects anonymous sign-in blocks of the account in this process; unlock
  clears them.
* Errors: `423 ACCOUNT_LOCKED` now carries `Retry-After` (per client: "try again later", not "wait 15 minutes");
  new `503 SERVICE_BUSY` (+ `Retry-After`), `408 REQUEST_TIMEOUT`, `411` at the edge for uploads without
  `Content-Length`; unauthenticated unsafe requests get 401/403 before their body is read; edge JSON bodies <= 128 KiB.

## 5. Tests
New: `tests/api/test_auth_round2_{lockout,recovery,uploads,argon2,guards}.py`, `tests/security/
{test_argon2_gate,test_signing_key_hooks}.py`, rewritten `tests/security/test_lockout_policy.py` (PoC ports for B1, B2,
B3 + chain, B6, the guard gap; plus concurrency, device cookies, expiry, single use, notices, 408, slots, memory
probes in subprocesses). `pytest tests/security tests/api` -> **345 passed**, 3 deselected (below); workflow, e2e,
replay, traceability, db, foundation and audit suites pass. ruff, mypy (27 files), bandit clean. All five reviewer
PoCs now fail to exploit. nginx not installed here (and could not be installed): config checked by reasoning and a
brace/statement scan.

Updated for the new behaviour (follow-up): `tests/api/test_admin_users.py` (MFA reset -> sign in with the returned
`recovery_code`, the old password refused), `tests/api/test_auth_sessions.py` (`Clear-Site-Data: "cache", "storage"`,
device cookie kept), `tests/api/test_auth_rbac_matrix.py` (the unlisted route removed; unlisted routes are covered by
`test_auth_round2_guards.py`), `tests/security/test_cli_commands.py` (code printed once, never on stderr / in logs /
in the audit chain; `--password-file` refused) and `tests/foundation/test_crypto_canonical.py` (purpose separation).

## 6. Requests and residual risks
* Done in the follow-up: API.md auth sections, CLI reset with recovery codes, the two key-ring purposes, the in-session
  SQL moved to `db/repositories/users.py` (`lock_failure_state`, `store_failure_state`, `release_reserved_failure`;
  the obsolete `reserve_attempt`/`lock_until` removed), `MALLOC_ARENA_MAX=2`. Still open for others: the frontend
  (reset dialog showing the code once, notices after sign-in, 423/503/408 messages); `paycheck/replay/simulate.py`
  could pass `reason=` to `revoke`.
* Residual: anonymous counters are per process and reset on restart (multi-instance needs a shared store behind
  `LoginThrottle`); a genuine user on a *new* device can be blocked during a distributed attack (administrator unlock
  clears this process's state); an authenticated insider can hold up to 2 upload slots for the body deadline; a TOTP
  attacker who already has the password can block the account's step-up (deliberate: it also revokes their session
  and is audited); device cookies are per browser profile and one account at a time.
