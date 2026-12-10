# PayCheck operations runbook

*Team Sentinel, CITY2165. Audience: the system administrator and the security auditor of a deployment. Every command
below exists in this repository (`paycheck` CLI in `paycheck/cli.py` and its extensions `paycheck/retention/cli.py`,
`paycheck/replay/cli.py`; scripts in `scripts/`); where the code does not yet support a procedure, this runbook says
so instead of inventing a tool. Container hardening is documented in [`deploy/README.md`](../deploy/README.md), the
security design in [`SECURITY.md`](SECURITY.md), the schema in [`DATA_MODEL.md`](DATA_MODEL.md) and the retention
schedule's legal basis in [`governance/RETENTION_SCHEDULE.md`](governance/RETENTION_SCHEDULE.md). Updated for the
fixes F1–F9 of the first security review (commit `fb6a7a9`) and for round 2 and stream B of the second
([`SECURITY_REVIEWS.md`](SECURITY_REVIEWS.md)), and on 26 November 2026 for the third round (R3-1, R3-2, B3-1–B3-8:
two-person call-back numbers, the DMARC holds, `PAYCHECK_REINJECTION_CLIENTS`, the Argon2 lanes, the restore test);
§5.1–§5.3, §6.3 and the audit rows of §9 come from the audit-chain workstream (N2, N6).*

Contents: [1 Environments and pre-flight](#1-environments-and-pre-flight) ·
[2 Deployment](#2-deployment) · [3 Keys](#3-keys) · [4 Migrations, seeding and users](#4-migrations-seeding-and-users) ·
[5 Audit checkpoints and verification](#5-audit-checkpoints-and-verification) ·
[6 Incident response](#6-incident-response) · [7 Retention](#7-retention) ·
[8 Backups and restore test](#8-backups-and-restore-test) · [9 Monitoring](#9-monitoring)

## 1. Environments and pre-flight

| Environment | How it runs | `PAYCHECK_ENV` | Purpose |
|---|---|---|---|
| Development | `make run-dev` (uvicorn with reload on 127.0.0.1:8000), Vite dev server on :5173, local PostgreSQL; sandbox in `subprocess` mode | `dev` | coding, unit and database tests |
| Container stack | `deploy/docker-compose.yml`: proxy, API, parser, PostgreSQL, one-shot migrate; loopback-bound on 8443 | `dev` (fixture DNS) | integration, staging target of the CITY2164 penetration test under the [Rules of Engagement](governance/RULES_OF_ENGAGEMENT.md) |
| Production | not provided by this project; the container stack plus the changes in the pre-flight list below | `prod` | — |

`PAYCHECK_ENV=prod` makes `paycheck/config.py:Settings.validate_for_production` refuse to start with: the development
root key, no model-signing public key, an Argon2id memory cost below 19 MiB, fixture DNS, any `http://` origin,
`0.0.0.0/0` / `::/0` as a trusted proxy, a device-cookie name without `__Host-`, an Argon2 budget smaller than one
computation, `PAYCHECK_TEMPORARY_CREDENTIAL_TTL_HOURS` above 72 or a back-off cap shorter than the lockout. In
production `create_app` also refuses an Argon2 budget plus upload spool larger than half the container's memory
limit (warned elsewhere), and the API refuses to start without its verified model unless break-glass is set (§6.4).
The compose stack runs as `dev` because it uses fixture DNS; with no `PAYCHECK_MODEL_ALLOWED_SHA256` it may run
rules-only, audited at every start.

**Configuration surface.** `paycheck/config.py:settings_from_env` reads only these variables: `PAYCHECK_ENV`,
`PAYCHECK_DATABASE_URL[_FILE]`, `PAYCHECK_ROOT_KEYS[_FILE]`, `PAYCHECK_ACTIVE_KEY_ID`, `PAYCHECK_BLIND_INDEX_KEY_ID`,
`PAYCHECK_MODEL_PUBLIC_KEY[_FILE]`, `PAYCHECK_MODEL_DIR`, `PAYCHECK_MODEL_ALLOWED_SHA256`, `PAYCHECK_PREFER_NATIVE_SCORER`,
`PAYCHECK_DATA_DIR`, `PAYCHECK_SANDBOX_MODE`, `PAYCHECK_PARSER_SOCKET`, `PAYCHECK_PARSER_CONCURRENCY`,
`PAYCHECK_PARSER_SERVICE_ALLOWED_UIDS`, `PAYCHECK_DNS_MODE`, `PAYCHECK_DNS_FIXTURE_PATH`, `PAYCHECK_DNS_NAMESERVERS`,
`PAYCHECK_REGISTRY_MODE`, `PAYCHECK_DOMAIN_REGISTRY_PATH`, `PAYCHECK_TRUSTED_AUTHSERV_IDS`,
`PAYCHECK_BOUNDARY_MTA_HOSTS`, `PAYCHECK_INTERNAL_MTA_HOSTS` (B4), `PAYCHECK_REINJECTION_CLIENTS` (B3-2),
`PAYCHECK_PROVENANCE_TRUST_MODE`,
`PAYCHECK_ARC_TRUSTED_SEALERS`, `PAYCHECK_ALLOWED_ORIGINS`, `PAYCHECK_TRUSTED_PROXIES`, `PAYCHECK_TIMEZONE`,
`PAYCHECK_HOLD_SCORE_THRESHOLD`, and the round-2 and round-3 settings in the table below. The native library path comes from
`PAYCHECK_NATIVE_LIB` (`paycheck/ml/native.py`) and the CLI's owner connection from `PAYCHECK_ADMIN_DSN[_FILE]`.
**Every other setting is a code default** that cannot be changed from the environment: session idle/absolute lifetime
(15 min / 8 h), the free login failures and first block (`login_max_failures` 5, `lockout_minutes` 15), the device
cookie's name (`__Host-paycheck_device`), login rate (10 per minute per client), reveal limit, window and
time-to-live (10 per 10 min, 120 s), `audit_checkpoint_every` (100), upload and page limits, sandbox time and memory
limits, DNS time-out and query budget, the high-value threshold. Changing one is a code change and goes through review.

**Settings added by the second and third reviews** (all additive, `paycheck/config.py`; tests use
`settings_for_tests`):

| Setting (environment variable) | Default | Bounds | Effect | Production check |
|---|---|---|---|---|
| `login_account_max_failures` (`PAYCHECK_LOGIN_ACCOUNT_MAX_FAILURES`) | 20 | 1–100 | account-wide budget shared by all clients without a device cookie before progressive blocks (B1, [`SECURITY.md`](SECURITY.md) §3.5) | — |
| `login_backoff_cap_minutes` (`PAYCHECK_LOGIN_BACKOFF_CAP_MINUTES`) | 1440 | 1–10080 | longest block; a counter quiet for this long is forgotten | ≥ `lockout_minutes` |
| `device_cookie_days` (`PAYCHECK_DEVICE_COOKIE_DAYS`) | 90 | 1–400 | lifetime of the device cookie that selects a trusted device's budget | the name must carry `__Host-` (any environment) |
| `temporary_credential_ttl_hours` (`PAYCHECK_TEMPORARY_CREDENTIAL_TTL_HOURS`) | 24 | 1–168 | lifetime of every administrator-issued credential: recovery codes and a new account's initial password (B2) | ≤ 72 |
| `argon2_memory_budget_mib`, `argon2_max_waiting`, `argon2_wait_seconds` (`PAYCHECK_ARGON2_MEMORY_BUDGET_MIB`, `…_MAX_WAITING`, `…_WAIT_SECONDS`) | 256, 16, 2.0 (tests: 64, 16, 10.0) | 1–65536, 0–1024, > 0–30 | the process-wide Argon2 gate (B3); full → `503 SERVICE_BUSY` | budget ≥ one computation; budget + upload spool ≤ half the container memory limit (start-up) |
| `argon2_anonymous_share_percent`, `argon2_anonymous_max_waiting` (`PAYCHECK_ARGON2_ANONYMOUS_SHARE_PERCENT`, `PAYCHECK_ARGON2_ANONYMOUS_MAX_WAITING`) | 50, 4 | 10–90, 0–256 | the gate's anonymous lane (B3-1): logins without a valid device cookie may use at most this share of the budget and this many waiting places; when they are full such a login gets `503` before any lookup. Step-up, signing, password change and trusted devices use the session lane (whole budget, served first) | the anonymous share ≥ one computation (refused in every environment) and the remainder ≥ one computation |
| `upload_max_concurrent` (`PAYCHECK_UPLOAD_MAX_CONCURRENT`) | 4 | 1–64 | multipart bodies in flight per process (one per user, fixed: `UPLOADS_PER_USER`; only holders of `invoice.upload` take a slot — B6, B3-7) | spool fits the temp directory and memory (start-up) |
| `request_body_timeout_seconds` (`PAYCHECK_REQUEST_BODY_TIMEOUT_SECONDS`) | 120 (tests: 60) | 1–900 | total time for a request body (`408`) (B6) | — |
| `model_break_glass` (`PAYCHECK_MODEL_BREAK_GLASS`) | false | — | lets a strict deployment run rules-only without its model, loudly (B7, §6.4) | — |
| `new_payee_cooling_off_hours` (`PAYCHECK_NEW_PAYEE_COOLING_OFF_HOURS`) | 24 (tests and replay: 0) | 0–720 | first-payment cooling-off at export; 0 disables (G, §6.1) | — |
| `callback_number_verifiers_required` (`PAYCHECK_CALLBACK_NUMBER_VERIFIERS_REQUIRED`) | 2 | 1–5 | distinct approvers, none of them the proposer, who must each verify a call-back number added in the application before it can be dialled (R3-1); the value is fixed on each number when it is proposed and a lower value on a row never lowers this floor | ≥ 2 |
| `callback_number_change_window_days` (`PAYCHECK_CALLBACK_NUMBER_CHANGE_WINDOW_DAYS`) | 30 | 0–365 | a payee change uploaded within this many days of a proposal, verification or retirement of the supplier's call-back numbers carries `CALLBACK_NUMBER_RECENTLY_CHANGED`, which the checker must acknowledge at stage 2; 0 disables (R3-1) | — |
| `reinjection_clients` (`PAYCHECK_REINJECTION_CLIENTS`, comma-separated addresses or CIDRs) | `127.0.0.0/8, ::1/128` | empty disables; `/0` and unparseable entries are ignored | client addresses from which the organisation's own MX re-injects mail (content filter): only for these does the boundary walk look below a boundary field that records an internal client; any other internal client means *boundary absent* (B3-2, [`SECURITY.md`](SECURITY.md) §8) | — (see pre-flight 4) |

### Pre-flight checklist for a production-like deployment

| # | Check | Why |
|---|---|---|
| 1 | Root key ring generated for this deployment, held only in the secret store; `PAYCHECK_ACTIVE_KEY_ID` and `PAYCHECK_BLIND_INDEX_KEY_ID` set (§3) | T11, T20; the start-up check refuses the development key |
| 2 | `PAYCHECK_MODEL_PUBLIC_KEY_FILE` set to the release key; `PAYCHECK_MODEL_ALLOWED_SHA256` lists the deployed manifest digest (§3.4) | T13; rollback protection |
| 3 | `PAYCHECK_DNS_MODE=live` with `PAYCHECK_DNS_NAMESERVERS` pointing at a local caching, validating resolver; `PAYCHECK_REGISTRY_MODE=rdap` (or `off`) | T01, T31; latency budget ([`ARCHITECTURE.md`](ARCHITECTURE.md) §7) |
| 4 | **Mail boundary** (B4). `PAYCHECK_BOUNDARY_MTA_HOSTS` lists **every** MX and internet-facing front-end of the organisation (backup and renamed MXs included); `PAYCHECK_INTERNAL_MTA_HOSTS` lists every host that writes a `Received` field above them (final delivery/LMTP, filters, internal relays); `PAYCHECK_TRUSTED_AUTHSERV_IDS` names the boundary MTA's authserv-id (the defaults are the fictitious `mx.harbourside-accounts.example`). The `Received` fields are walked from the top: an unlisted host above the boundary makes the boundary *absent* — SPF `none`, a header anomaly, DMARC only through aligned DKIM — so check one genuine message from each MX after configuring. Front-ends whose names change per message cannot be listed (residual). **A load balancer or proxy in front of the MX must pass the real client address to it** — PROXY protocol (Postfix `smtpd_upstream_proxy_protocol = haproxy`, Exim `hosts_proxy`) or XCLIENT: an MX that records an internal address for every sender makes the boundary absent for all mail (B3-2, fail closed). List an address in `PAYCHECK_REINJECTION_CLIENTS` only if nothing but the organisation's own re-injection can connect from it; set it empty if inbound mail reaches the MX through a local proxy on loopback | T04, T54, C08, C75 |
| 5 | Decide the e-mail trust mode: `arc-required` with `PAYCHECK_ARC_TRUSTED_SEALERS` set to the boundary MTA's ARC signing domain, once that MTA seals inbound mail; otherwise accept the documented residual of `uploaded-headers` ([ADR-010](adr/ADR-010-independent-email-authentication-arc.md)) | T43, C57 |
| 6 | `PAYCHECK_ALLOWED_ORIGINS` is the single public `https://` origin; `PAYCHECK_TRUSTED_PROXIES` (and uvicorn's `FORWARDED_ALLOW_IPS`) is the proxy's fixed address only | T15, T30 |
| 7 | **Parser peer allow-list.** The parser service must accept the API's uid and nothing else: the shipped `deploy/docker-compose.yml` passes `--allowed-uid 10001` on the `parser` command line. If you run the API under another uid, change it there (or set `PAYCHECK_PARSER_SERVICE_ALLOWED_UIDS`); without it the service accepts only its own uid (10002) and every upload fails closed as `ANALYSIS_FAILED`. Confirm with one upload on the first start (`scripts/compose-smoke.sh` has not been run in the project's environment) | C44 |
| 8 | TLS certificates from the organisation's CA for the proxy and PostgreSQL (the scripts make self-signed development certificates) | TB1, TB4 |
| 9 | Host clock synchronised (NTP/chrony) | TOTP (RFC 6238) and audit timestamps |
| 10 | Host prerequisites of [`deploy/README.md`](../deploy/README.md) §8: user-namespace remapping, AppArmor/SELinux, egress filtering, ideally gVisor for the parser; encrypted volumes for `appdata` and `quarantine`: uploaded documents and their previews are stored in plaintext (payment CSVs are encrypted by the application, C68; [`ARCHITECTURE.md`](ARCHITECTURE.md) §6) | T33, T49, R5 |
| 11 | Schedules installed: checkpoint and verification (§5), retention (§7), backups (§8); log shipping to the SIEM (§9) | T12, storage limitation |
| 12 | All three role passwords (`paycheck_app`, `paycheck_auditor`, `paycheck_migrator`) rotated with `paycheck db set-role-password` after the container's first start (§4.1): it sends only a SCRAM-SHA-256 verifier, while the first-start script (`deploy/postgres/initdb/10-paycheck.sh`) sends plaintext `ALTER ROLE … PASSWORD` with statement logging switched off for its session (accepted residual) | T48, C67 |
| 13 | The key ring of this deployment is the one every later restore and verification will use: back it up (escrow) before the first login — key certificates, import activations, audit MACs and encrypted payment files can only be verified or read with the key ids they were made under (§3.3) | C58–C60, C68 |
| 14 | `PAYCHECK_MODEL_BREAK_GLASS` is **unset** (false); with `PAYCHECK_ENV=prod` the API then refuses to start without its allow-listed, verified model (§3.4, §6.4) | T61, C86 |
| 15 | Every call-back number on file is VERIFIED by **two** approvers other than its proposer, each from an independent source of their own, before the first payment run; `PAYCHECK_CALLBACK_NUMBER_VERIFIERS_REQUIRED` is unset or ≥ 2 (production refuses less). After an upgrade across migration 0014 every existing number is pending, and migration 0016 returns numbers that one approver verified to pending: no call-back can be recorded through them until the second verification (§2.3 step 5, §4.4). Have at least three approvers, or two approvers and confirmers who verify nothing: nobody who verified a number can confirm through it | T58, C80, C81 |
| 16 | Memory sizing: `mem_limit` of the API ≥ 2 × (Argon2 budget + upload spool) — the shipped 1 GiB holds 256 MiB + 52 MiB — and `MALLOC_ARENA_MAX=2` kept; the login throttle's own worst case is about 31 MiB since round 3 (its ceilings are fixed in code; it was about 2.8 GiB); the proxy keeps its 48 MiB tmpfs and `mem_limit` 512 MiB ([`deploy/README.md`](../deploy/README.md) §4); run **one** API instance, or accept that the anonymous login counters are per instance (§4.3) | T62, T64, C87, C89 |
| 17 | Decide how recovery codes reach users (phone or in person, never e-mail to the account) and that `SecurityCore.notifier` has no e-mail sender yet: users see reset notices in the console only (§4.3) | T63, C88 |
| 18 | **Run `nginx -t` in the proxy image before the first start and after every change of `deploy/nginx/nginx.conf`.** The file has never been parsed by an nginx binary in the project's environment; it is checked as text by tests only, and round 3 added directives a text check cannot validate (`map` with named captures, `proxy_cache_path`, `proxy_buffers`, `limit_conn_zone $server_name`). Then run `scripts/compose-smoke.sh` | T29, T65, C40, C90; [`SECURITY.md`](SECURITY.md) §14 R29 |

## 2. Deployment

### 2.1 Container stack (`deploy/`)

```bash
scripts/gen-dev-secrets.sh        # deploy/secrets/: root key ring, DB passwords and DSNs, model-signing key pair
scripts/gen-dev-cert.sh           # deploy/secrets/: self-signed P-256 certificates (proxy, database)
docker compose -f deploy/docker-compose.yml up -d --build --wait          # or: make compose-up
curl --cacert deploy/secrets/proxy_tls_cert https://localhost:8443/api/health
scripts/compose-smoke.sh          # asserts the run-time hardening (or: make compose-smoke)
```

The `migrate` service runs `paycheck db migrate` once with the migrator DSN, then the API starts. Create the first
administrator inside the API container — the password comes from a file or standard input, never an argument:

```bash
docker compose -f deploy/docker-compose.yml exec -T api \
  paycheck user create --username admin --display-name "Administrator" --role SYSTEM_ADMIN \
  --password-file /dev/stdin < my-password-file
```

The initial password is an administrator-issued credential: it must be changed at the first sign-in and expires
`PAYCHECK_TEMPORARY_CREDENTIAL_TTL_HOURS` (24) after it was set; if it has expired, issue a recovery code with
`paycheck user reset-password --username admin` (§3.5).

The staging host adds the noexec evidence volume (`sudo scripts/provision-staging-storage.sh`, then the staging
override file; [`deploy/README.md`](../deploy/README.md) §5). `scripts/compose-smoke.sh` has not been executed in the
project's own environment (no Docker daemon), so treat its first run on a new host as part of acceptance.

### 2.2 Development without containers

```bash
make install                                     # .venv with the hash-pinned dev lock, app shim, `paycheck` CLI
export PAYCHECK_ADMIN_DSN=postgresql://postgres@127.0.0.1:5432/postgres   # a superuser of a local cluster
paycheck db bootstrap-roles                      # paycheck_owner (NOLOGIN), paycheck_app, paycheck_auditor
psql "$PAYCHECK_ADMIN_DSN" -c "CREATE DATABASE paycheck OWNER paycheck_owner"
export PAYCHECK_ADMIN_DSN=postgresql://postgres@127.0.0.1:5432/paycheck
paycheck db migrate                              # applies db/migrations/*.sql as paycheck_owner, syncs reference data
paycheck db set-role-password --role paycheck_app --password-file app-password.txt
export PAYCHECK_DATABASE_URL=postgresql://paycheck_app:...@127.0.0.1:5432/paycheck
make corpus                                      # synthetic corpus into data/corpus (deterministic)
paycheck seed --ledger data/fixtures/ledger_seed.json --users-out var/seed-users.json
paycheck replay --corpus data/corpus --users var/seed-users.json --out reports
make run-dev                                     # API on 127.0.0.1:8000
npm --prefix frontend ci --ignore-scripts && npm --prefix frontend run dev    # console on localhost:5173
```

`seed` and `replay` are development tools: they create users with generated passwords (written to the `--users-out`
file) and drive the workflow with simulated humans. Never run them against a production database.

### 2.3 Upgrades

1. Take a backup (§8) and run `paycheck audit verify` (§5); do not upgrade on a failing chain.
2. Build the new images; CI must have passed the lock, SBOM and vulnerability gates ([`handoff/devsecops.md`](handoff/devsecops.md)).
3. Run the `migrate` one-shot. `paycheck/db/migrate.py` applies pending files in lexical order in one transaction
   as `paycheck_owner`, records each file's SHA-256 and **refuses to run if an already-applied file has changed**
   (drift or tampering); it then re-applies the database hardening (`harden_database`: `TEMPORARY` revoked from
   `PUBLIC`, every function pinned to `search_path = paycheck, pg_temp`) on every run.
4. Restart the API; check `/api/health`, the start-up log line for the model (§6.4) and the console's model card.
5. **Upgrading a deployment that predates the security-review fixes** (migrations 0006–0020) has two visible effects,
   both by design:
   * migration 0011 revokes every live signing key, because none has a certificate: each user gets a new, certified
     key pair at their next password login (§3.6). Nothing signed with the old, uncertified keys verifies any more:
     those approvals are shown as `uncertified` and refused at export (`signature_invalid`). **Export every
     `AUTHORISED` invoice before upgrading**; an invoice still in `STAGE1_APPROVED` or `AUTHORISED` afterwards cannot
     be re-signed in place (one live approval per stage) and must be rejected and uploaded and approved again (§6.2,
     step 5). Batches already exported are unaffected (their manifests are signed with the server's export key);
   * ACTIVE mandates created before migration 0006 have no signed activation record, so they are treated as *no
     mandate* (`security.signature_invalid`, stage `ingestion`): the next invoice of each such supplier is held, its
     bank details become a new proposal, and it is paid only after the call-backs and dual control of any payee
     change — whose stage-2 approval then signs the activation (F1). There is no command that back-signs existing
     mandates, deliberately: a bulk signature would vouch for details nobody re-verified. Plan the first payment run
     after the upgrade accordingly.
   * migration 0013 makes every new call-back a signed attestation (§6.1, N1). Call-backs recorded before it are
     unsigned and never count, and approval statements version 1 are no longer accepted: an invoice in flight with
     them cannot move on — correct a field (its call-backs and approvals are invalidated and it is re-analysed to
     HELD) or reject and re-upload it. There is no production data yet; a development database is re-seeded.
   * migration 0014 turns every existing call-back number into one **pending verification** (its former
     `verified_at`/`verified_by` become `proposed_at`/`proposed_by`, source `OTHER`): until approvers other than
     its proposer verify it (two since migration 0016, below; §4.4), no call-back can be recorded, so held invoices wait. Verify the numbers of the
     suppliers with open invoices first. A development database is re-seeded instead: the seed imports every number
     as `HISTORICAL_IMPORT`, attested with the ring's import key.
   * migration 0016 (round 3, R3-1) requires **two** verifying approvers per number added in the application.
     Unretired numbers that a single approver verified under 0014 become pending again; that verification stays on
     file as the first of the two, so one more approver — not the proposer, not the first verifier — must verify each
     of them before it can be dialled. Imported numbers (`HISTORICAL_IMPORT`) are unaffected. Call-backs already
     confirmed through a number stay valid evidence.

## 3. Keys

### 3.1 Inventory

| Key | Where it lives | Created by | Protects | Rotation |
|---|---|---|---|---|
| Root key ring (`<id>:<base64 32 bytes>`, comma-separated) | secret file `PAYCHECK_ROOT_KEYS_FILE`, API container only | `paycheck keys generate-root` | HKDF-SHA-256 parent of every server key (`paycheck/crypto/keys.py:PURPOSES`): field and payment-file encryption, blind indexes, TOTP secrets, signing-key wrap, checkpoint and export signing, **signing-key certification** (F2), **ledger-import signing** (F1), **audit-event MACs** (F6), **session-token MACs**, and since round 2 the **login-throttle** HMAC of usernames and the **device-cookie** MAC (B1) ([`SECURITY.md`](SECURITY.md) §2) | add an id, switch `PAYCHECK_ACTIVE_KEY_ID` (§3.2); old ids can be partly retired with `paycheck rekey` (§3.3) |
| Blind-index key id | `PAYCHECK_BLIND_INDEX_KEY_ID` (an id in the ring) | — | equality look-ups of accounts and phone numbers | **do not change** (§3.3) |
| Model-signing private key (Ed25519, PKCS#8 PEM) | **offline**: release officer's encrypted medium; optionally passphrase-protected (`PAYCHECK_MODEL_KEY_PASSPHRASE`) | `paycheck keys generate-model-signing --out FILE` or `python -m paycheck.ml.export keygen --out FILE` | model bundle manifests (`PAYCHECK-MODEL-MANIFEST-V1`) | new key pair → re-sign the bundles in service, update the public key |
| Model-signing public key | `PAYCHECK_MODEL_PUBLIC_KEY_FILE` | printed by the generator, or `python -m paycheck.ml.export pubkey --key FILE` | verification before parsing | with the private key |
| Per-user approval keys (Ed25519) | `user_signing_key`, wrapped by Argon2id(password) and the ring; public key **certified** by the ring (`certificate`, `cert_key_id`, migration 0011) | the user's first own password login | approval, mandate-activation, call-back and call-back-number-verification statements ([ADR-005](adr/ADR-005-password-bound-approval-keys.md), [ADR-011](adr/ADR-011-signed-callbacks-and-verified-numbers.md)) | re-wrapped automatically; key pair replaced after revocation (§3.5) or when its certificate does not verify (§3.6); a revocation also restates the unpaid invoices the key signed for (§3.5) |
| DB role passwords and DSNs | secret files (`db_app_url`, migrator DSN) | `scripts/gen-dev-secrets.sh` (development) / platform | TB4 | `paycheck db set-role-password` (§4.1) |
| TLS keys (proxy, PostgreSQL) | deployment secrets | `scripts/gen-dev-cert.sh` (development) / organisation CA | TB1, TB4 | before expiry (§9) |
| Backup recipient certificate / private key | certificate on the backup host; **private key offline** | organisation CA | backup confidentiality (§8) | new certificate; keep old private keys while their backups are retained |
| Backup signing key (ECDSA P-384) / certificate | key on the backup host (`0600`, owned by the backup user); the certificate **pinned** on the restore host, obtained out of band | organisation CA | authenticity of backup sets (§8) | new key and certificate: add the new certificate to the pinned bundle (`PAYCHECK_BACKUP_SIGNER_CERT`, a PEM bundle) and **keep the retired certificate in the bundle for as long as its backups are retained, then remove it** — the restore test judges a signer certificate at the backup set's own time stamp (B3-5), so a set signed while the certificate was valid stays restorable after the certificate expires, and a certificate left in the bundle keeps vouching for sets stamped inside its validity |

The `make dev-secrets` path writes a model-signing private key into `deploy/secrets/` so that `make train` works on
a laptop. That key is for development bundles only; a production deployment pins the public key of a key that never
touches the application host (TB6).

### 3.2 Generating and rotating the root ring

```bash
paycheck keys generate-root --key-id k20261125 --out /secure/new-root-entry     # 0600, never overwrites
# Append the entry to the secret: "k20261101:<old>,k20261125:<new>"
# Set PAYCHECK_ACTIVE_KEY_ID=k20261125 (leave PAYCHECK_BLIND_INDEX_KEY_ID unchanged), restart the API.
```

The key id is alphanumeric, at most 16 characters. Without `--out` the entry goes to standard output with a warning;
prefer `--out`. After the restart, everything new uses the new id: ciphertexts (fields and payment files), approval-key
wraps and key certificates, import activations, audit-event MACs, checkpoints and payment manifests. Existing approval
keys are re-wrapped under the new server key the next time each user signs in (`auth.signing_key.rewrapped`); their
certificates keep verifying under the `cert_key_id` they name. Old ciphertexts stay readable because each `PCE1` value
names its key id, and old MACs, certificates, activations and signatures verify because each records its key id.

**Every session ends** at the switch: stored session tokens are `HMAC(session-token-mac key of the active id, token)`
(`paycheck/auth/sessions.py`), so no stored token matches any more and every user signs in again. Device cookies are
MAC'd under the active id too, so they are all voided (browsers fall back to the per-client login budget until their
next completed sign-in), and the in-memory login throttle starts afresh. Plan the switch for a quiet period.

### 3.3 What cannot be rotated yet

* **Retiring an old key id is only partly supported (`paycheck rekey`, issue #45).** `paycheck rekey plan|run|check
  --retire <id>` moves what it can to the active id: every field ciphertext (`paycheck/rekey/registry.py` lists each
  column), encrypted payment files, and the server (outer) layer of every approval-key envelope, revoked ones included. The remaining
  artefacts are **signed or MAC'd under the old id and cannot be moved yet**, and `plan`/`check` report them as
  blockers: key **certificates** (`user_signing_key.cert_key_id`), ledger-import **activations** and
  **number verifications** (`import_key_id`), payment **manifests** (`payment_batch.signing_key_id`), audit
  **checkpoints** (`audit_checkpoint.key_id`) and audit-event **MACs** (`audit_event.mac`; the chain is append-only, so
  these can never be rewritten). Removing an id that still has blockers makes them fail verification as described
  next, so until re-certification and re-signing are designed (follow-up to #45) do **not** remove the id from
  `PAYCHECK_ROOT_KEYS` unless you accept that: checkpoint and manifest verification fail (`checkpoint_invalid`),
  audit events fail (`mac_invalid`), every key **certificate** stops verifying so those users' keys are replaced at
  their next login (§3.6) and everything they signed fails (`signature_invalid`, `activation_signature`), and imported
  ACTIVE mandates count as *no mandate* (§2.3 step 5). Keep every id that has ever been active, and escrow the ring
  (pre-flight item 13). The tool is the prerequisite for answering a suspected ring compromise
  ([`SECURITY.md`](SECURITY.md) §14, R16): it removes the *confidentiality* dependence on the old id (field data,
  payment files, approval-key envelopes).
* **Running it** (owner role; quiet period: each batch takes an exclusive table lock).
  1. Rotate first (§3.2): add the new id, make it active, restart. Keep the old id in the ring; the blind-index id stays.
  2. `paycheck rekey plan --retire OLD` - counts per column, file and envelope, and the blockers.
  3. `paycheck rekey run --retire OLD --dry-run` - decrypts everything and writes nothing; then `paycheck rekey run
     --retire OLD`. It is idempotent and resumable: a failed batch rolls back (triggers included) and the next run
     continues. A value that fails authentication stops the run - investigate it as a possible integrity incident.
     Each payment file is re-encrypted by writing the new file, committing the row that names it, then deleting the
     old file; `run` ends by removing old-id files that no row names any more (left by an earlier interrupted run) and
     exits 3 if an old file could not be removed.
  4. `paycheck rekey cleanup --retire OLD [--dry-run] [--min-age-seconds 3600]` - removes stored payment files that no
     batch names: at once if their header names OLD, otherwise only once older than the minimum age (an export writes
     its file just before its row commits). It holds a share lock on `payment_batch` while it re-reads the references,
     never touches a referenced file, treats an already-missing file as removed, and is safe to repeat after any
     interruption. Exit 3 while a file was kept for age or could not be removed.
  5. `paycheck rekey check --retire OLD` - opens everything with the ring *minus* OLD; exit 3 while anything still
     needs it. Besides the blockers above it reports `retiring_key.columns`, `retiring_key.signing_key_wraps` and
     `retiring_key.payment_files` (ciphertext anywhere, revoked envelopes and unreferenced files included, whose key
     id is still OLD) and `payment_files.unreferenced` (stored files no batch names); each must be 0 - if not, rerun
     step 3 or 4. `paycheck audit verify` must still pass with the full ring. Record the output in the change ticket.
  Each batch locks its table, disables that table's user triggers (the guards forbid in-place rewrites even for the
  owner), rewrites only the ciphertext column with a re-encryption of the same plaintext under the same associated data
  (verified by decrypting the new value, compare-and-swap on the old value), re-enables the triggers and commits, all in
  one transaction. One `keys.rekey.completed` audit event records counts only. Tests: `tests/workflow/test_rekey.py`,
  `tests/security/test_rekey_unit.py`.
* **The blind-index key id must not change** while the database holds data: indexes made under the old key would
  never match new look-ups, silently disabling mule detection (R7) and the number-on-file check. `mandate_guard`
  forbids changing `account_bidx` on ACTIVE or PROPOSED mandates even for the owner role, so a re-index would have to
  be a dedicated, reviewed migration.

### 3.4 Model release, switch and rollback

1. On the offline release machine: `make train` (= `python -m paycheck.ml.train --csv … --models-root models
   --signing-key <offline key>`). The trainer writes `models/<model-id>/{classifier.pctree, anomaly.pctree,
   manifest.json, manifest.sig}`; a bundle is never overwritten and `models/CURRENT` is switched atomically
   (format: [`specs/MODEL_FORMAT.md`](specs/MODEL_FORMAT.md)).
2. Record the manifest digest: `sha256sum models/<model-id>/manifest.json`.
3. Copy the bundle directory into the read-only model mount of the API.
4. Update **together**: `models/CURRENT` (the model id, one line) and `PAYCHECK_MODEL_ALLOWED_SHA256` (the digest; list
   the previous digest as well only while a rollback must remain possible). Restart the API.
5. Check the start-up log (`model <id> loaded (scorer=native|python, hold threshold N)`) and `GET /api/analytics/model`.

`CURRENT` is deliberately unsigned; the allow-list is what stops an attacker who can write it from selecting an older,
weaker but validly signed bundle. An empty allow-list disables that protection. A bundle whose models could produce
non-finite scores — output bound *W* above 1e30 (B8; [`specs/MODEL_FORMAT.md`](specs/MODEL_FORMAT.md), "Output
bound") — is refused like any other integrity failure (§6.4); the exporter refuses to write one. The native scorer is
used only if `libpaycheck_scorer.so` passes the descriptor-based loading policy (B9: absolute path; every directory up
to `/` owned by root or the service user and not group- or world-writable; the file checked on its descriptor and
loaded through it) and the parity probe; otherwise the Python scorer serves the same bundle (`scorer=python` in the
log, with the refusal reason at INFO). A developer build directory created under `umask 002` is group-writable and
therefore refused — `chmod g-w` it. The container image's `/app/native/build` is root-owned and satisfies the policy.

### 3.5 Suspected compromise of a user's credentials or approval key

1. **Revoke.** Deactivate a leaver (`POST /api/admin/users/{id}/deactivate`); for a lost or compromised
   authenticator reset it (`POST /api/admin/users/{id}/reset-mfa`); for a compromised password run
   `paycheck user reset-password --username <name>`. Each revokes every session of the user and the approval signing
   key and clears both login-failure budgets. A reset replaces the password with a **recovery code** (20 symbols,
   `XXXXX-XXXXX-XXXXX-XXXXX`), returned once — in the console's reset dialog, or once on the CLI's standard output (never
   on stderr, in a log or in the audit chain; `--password-file` is no longer accepted). Deliver it by phone or in
   person, never by e-mail to the account. It expires after `PAYCHECK_TEMPORARY_CREDENTIAL_TTL_HOURS` (24) and is
   redeemed by the first successful sign-in: the user signs in with the code as the password, passes TOTP if the
   authenticator was kept, sets a new password (presenting the code again as the current password) and, after an MFA
   reset, enrols a new authenticator. An expired, reused or old credential is a plain `401`: issue a new code. A new
   **key pair** is created when the user sets their own password (`paycheck/auth/provisioning.py`).
2. **What the revocation does to unpaid invoices** (round 2, C; [`SECURITY.md`](SECURITY.md) §5.9). Until an invoice is
   BATCHED, an approval or call-back signed with a key revoked since no longer counts. Whether the revocation happens
   in the API (deactivation, MFA reset in the console) or — since round 3 — in the CLI (`paycheck user
   reset-password`), the workflow's revocation listener also invalidates, in the same transaction, everything the key
   signed on unpaid invoices and restates them: AUTHORISED → REJECTED (re-upload the
   genuine invoice), STAGE1_APPROVED → HELD/VERIFIED/READY, VERIFIED → HELD (`approval.invalidated` /
   `callback.invalidated` with `cause: signer_key_revoked`). If that listener fails, the revocation is rolled back —
   retry; the key stays live until it succeeds.
3. **Revoke through the API or the CLI only.** Both register the listener before they revoke (the CLI since round 3:
   `tests/workflow/test_review_round3.py::test_r26_cli_commands_that_revoke_a_key_register_the_listener_first`). A
   maintenance script that calls the security core directly without a workflow context restates nothing: after such a
   revocation list the user's unpaid invoices (`STAGE1_APPROVED`, `AUTHORISED`, and `HELD`/`VERIFIED` with their
   call-backs) and reject or re-process them deliberately; stage 2 and the export refuse them anyway
   (`stage1_key_revoked`, `signature_key_revoked`, `callback_key_revoked`) with a `security.signature_invalid` alert.
4. **What stays valid.** A mandate activation that already happened stays valid (judged as of its stage 2), and so do
   call-back-number **verifications** made with the key (judged as of `verified_at`). If the key may have been
   misused, list the mandates whose activation it signed (`mandate_activation.signing_key_id`) and have their bank
   details re-confirmed, and retire and re-verify the numbers it verified (`contact_verification.signing_key_id`;
   `supplier.contact.verified` names the key fingerprint) (§4.4).

### 3.6 Key certification (F2)

Every per-user key the server creates carries a **certificate**: an Ed25519 signature by the ring's
`signing-key-certification` key (domain `PAYCHECK-SIGNING-KEY-CERT-V1`) over owner, public key and creation time
(`paycheck/auth/signing.py:ApprovalSigningService.certify`). `verify_user_signature` — the only verifier the workflow
uses for approvals and activations — accepts a signature only from a key whose certificate verifies under the ring.
A key row written with the database credentials alone (a "planted" key) therefore signs nothing that counts.

* **At login** (`paycheck/auth/authentication.py:_plan_key`): a live key whose certificate does not verify — planted,
  created before migration 0011, or certified under a key id no longer in the ring — is never re-wrapped. It is
  revoked and replaced by a new, certified pair in the same transaction: audit events `auth.signing_key.revoked`
  with `reason: certificate_invalid`, then `auth.signing_key.created` with the new key's fingerprint. A key that
  cannot be unwrapped with the correct password is replaced the same way (`unwrap_failed`, `integrity_failure`).
* **What an operator sees**: approvals made with an uncertified key show as `uncertified` in the console
  (`paycheck/policy/views.py`) and are refused at export (`signature_invalid`); a mandate activation made with one
  fails as `activation_signature` (§6.2). The user's next login gives them a certified key, but a signed approval
  cannot be replaced in place: reject the affected invoice and have it uploaded and approved again (§6.2, step 5).
* **Alert** on `auth.signing_key.revoked` with `reason: certificate_invalid` *outside* an upgrade: a key row was
  written without the server — someone used the database credentials directly (ADV10, T44).
* `signing_key_guard` (migration 0011) makes owner, public key, creation time and certificate immutable and
  revocation final, so a revoked key cannot be revived and a back-dated revocation can only invalidate signatures.
  Tests: `tests/security/test_signing_key_certification.py` (planted key, immutability, verifier window, login
  replacement).

## 4. Migrations, seeding and users

### 4.1 Database roles and migrations

| Step | Command | Notes |
|---|---|---|
| Cluster roles (once per cluster) | `paycheck db bootstrap-roles` | idempotent; runs `db/bootstrap_roles.sql` with `PAYCHECK_ADMIN_DSN` |
| Database | `CREATE DATABASE paycheck OWNER paycheck_owner` | the container init script does this (`deploy/postgres/initdb/10-paycheck.sh`) |
| Schema | `paycheck db migrate` | one transaction, `SET ROLE paycheck_owner`, checksum drift check, reference data synchronised from `paycheck/contracts.py`, then `harden_database` (below) |
| Login passwords | `paycheck db set-role-password --role paycheck_app\|paycheck_auditor\|paycheck_migrator [--password-file F]` | computes the SCRAM-SHA-256 verifier on the client (`paycheck/db/migrate.py:scram_sha256_verifier`: RFC 5802/7677, SASLprep, 4,096 iterations, 16-byte random salt) and sends only `ALTER ROLE … PASSWORD 'SCRAM-SHA-256$…'`, so the password never reaches the server or its log (C67; `tests/security/test_role_password_scram.py`, `tests/ops/test_role_passwords.py`). The container's first-start script sets the initial passwords in plaintext with statement logging switched off for that session — rotate all three afterwards (pre-flight item 12) |

**Database hardening on every run.** `paycheck/db/migrate.py:harden_database` runs at the end of every `migrate`:
it revokes `TEMPORARY` on the database from `PUBLIC` and pins `search_path = paycheck, pg_temp` on every function of
the schema that does not have it yet. Both are re-applied each time because database ACLs do not survive
`CREATE DATABASE … TEMPLATE` or a logical restore, and a function added by a later migration would otherwise be
unpinned (F7, C65; `tests/db/test_function_hardening.py`). **Run `paycheck db migrate` after every restore** (§8.2).

Migration `0004_encrypted_free_text.sql` refuses to run while plaintext correction reasons or approval comments
exist, because they cannot be encrypted inside SQL. To discard them deliberately for that one run:
`PGOPTIONS="-c paycheck.discard_legacy_free_text=on" paycheck db migrate`. Migration `0005` adds the payment-file
retention rule and `payment_batch.file_purged_at` (§7). The security-review migrations need no options, but have
effects an operator sees (§2.3 step 5; [`DATA_MODEL.md`](DATA_MODEL.md) lists their schema changes):

| Migration | Effect on an existing database |
|---|---|
| `0006_mandate_activation.sql` (F1) | new `mandate_activation` table; an ACTIVE mandate is payable only with a signed, verifying activation; mandates activated earlier have none and are treated as *no mandate* until re-activated through the workflow |
| `0007_callback_separation_of_duties.sql` (F3–F5) | stricter call-back and checker rules in the triggers; invoices already approved under the old rules may be refused at export (`callback_missing`, `verifier_is_checker`, `corrector_is_checker`, §6.2) |
| `0010_password_change_stage.sql` | stage `password_change_required`; administrator-set passwords must be changed |
| `0011_signing_key_certification.sql` (F2) | revokes every live signing key (none is certified); new certified keys at each user's next login (§3.6) |
| `0012_audit_checkpoint_slots.sql` (F6) | drops `UNIQUE (seq)` on `audit_checkpoint`, so a forged row cannot block the authentic checkpoint for its seq |
| `0013_signed_callbacks.sql` (N1, variant A) | every new call-back must carry its performer's signed statement; call-back records and checks become immutable; unsigned (older) call-backs never count; "paid before" in SQL ignores BATCHED uploads (§2.3 step 5) |
| `0014_verified_callback_numbers.sql` (N3, N5) | new `contact_verification` table and life-cycle columns on `supplier_contact`; every existing number becomes pending verification until an approver other than its proposer verifies it (§4.4); stricter call-back rules (verified, unretired number; the supplier's creator and the number's proposer and verifier never confirm; the uploader excluded from the database's own counts; revoked keys ignored); an ACTIVE mandate can be rejected only unpaid and with a signed DENIED call-back |
| `0015_audit_checkpoint_anomalies.sql` (N2) | checkpoint format v2 (`format_version`, `since_seq`, `anomalies`); version-1 rows keep verifying |
| `0016_two_person_callback_numbers.sql` (R3-1) | several verification records per number (one per verifier, at most one import record) and `supplier_contact.verifications_required` (1–5, default 2, immutable); unretired numbers verified by one approver become pending until a second approver verifies them (§2.3 step 5, §4.4); every verifier is excluded from confirming through the number |
| `0020_pin_function_search_path.sql` (F7) | pins every function's `search_path`; `TEMPORARY` revoked (re-applied by every run, above) |

Fifteen files are applied in lexical order: `0001`–`0007`, `0010`–`0016` and `0020` (the gaps are deliberate). The
header comments of `0014` and `0016` name threat ids as their authors used them (`0014`: T02 for the ghost supplier;
`0016`: T03, T07, T41), where the threat model files both under T45 and T58. They are left as they are on purpose:
the drift check hashes every applied file, comments included, so editing a comment would make `paycheck db migrate`
refuse every database that already has the migration.

### 4.2 Seeding (development and staging only)

`paycheck seed --ledger data/fixtures/ledger_seed.json --users-out var/seed-users.json` loads the synthetic supplier
ledger through the owner connection (historical imports are owner-only, DB-9) and creates one development user per
role. It needs both `PAYCHECK_ADMIN_DSN` and `PAYCHECK_DATABASE_URL`, and the **key ring of the deployment it seeds**:
every imported ACTIVE or SUPERSEDED mandate gets an activation record signed with the ring's `ledger-import-signing`
key (`paycheck/policy/activation.py:sign_import_activation`, F1), and an ACTIVE mandate without a verifying activation
is never trusted or paid; likewise every imported call-back number is `HISTORICAL_IMPORT`, attested with the same
key (`paycheck/policy/contact_statement.py:import_contact`). Seeding with one ring and running the API with another
therefore leaves every imported supplier without a usable mandate (`activation_signature`) and without a dialable
number. The users file holds generated passwords: keep it out of
version control and delete it after the session.

* **Re-seeding** is not supported in place: `seed` refuses a ledger that already has suppliers ("seed a fresh
  database") and a users file that already exists. Drop and re-create the database (§2.2), migrate, then seed.
* **Historical import in production**: there is no production import command. `seed` is the only code path that
  writes `HISTORICAL_IMPORT` mandates, and it also creates development users. A real migration from a legacy ledger
  needs a reviewed, owner-run tool that calls `sign_import_activation` for every mandate it activates — mandates
  imported any other way are *no mandate* to the application, which is the intended fail-safe.

### 4.3 Users and roles

* **First administrator:** `paycheck user create --username … --display-name … --role SYSTEM_ADMIN
  [--password-file F]` (prompted when no file is given). Up to two roles per user; the toxic pairs of DB-7 are refused.
* **Everyone else:** through the console's administration page (`/api/admin/users`, role `SYSTEM_ADMIN`). An
  administrator cannot change their own roles; every grant and revocation is audited (`admin.role.granted`,
  `admin.role.revoked`, refusals `admin.sod.denied`).
* **First login:** a new account's administrator-set password must be changed, within
  `PAYCHECK_TEMPORARY_CREDENTIAL_TTL_HOURS` (24) of being set. Not yet enrolled: password → change → TOTP enrolment →
  `mfa_verified`. Enrolled (after a password reset): code → TOTP → change. The holder of only the temporary
  credential can therefore never set the password of an enrolled account.
* **Resets and unlocks:** `POST /api/admin/users/{id}/reset-mfa` for a lost authenticator and `paycheck user
  reset-password` for a lost or compromised password both issue a single-use recovery code (§3.5);
  `POST /api/admin/users/{id}/unlock` ends a block early — both budgets, in this API process;
  `POST /api/admin/users/{id}/deactivate` for leavers (sessions and the approval key are revoked). A user sees the
  security events of their account (`admin.mfa.reset`, `auth.recovery_code.redeemed`, …; last 30 days, at most 20)
  in the console after signing in (`GET /api/auth/notices`); no e-mail is sent (the notifier is a logging stub).
* **Login blocks** (B1; [`SECURITY.md`](SECURITY.md) §3.5): anonymous failures are counted per trusted device, per
  (account, client network) and account-wide for clients without a device cookie; after 5 free failures a block of
  15 minutes doubles up to 24 hours and is answered `423 ACCOUNT_LOCKED` with `Retry-After`. They never block a
  signed-in user's second factor, step-up or password change; those have their own budget, whose limit revokes the
  account's sessions. A genuine user locked out during a distributed attack can be unlocked by an administrator, or
  signs in from a browser that already holds a device cookie. The anonymous counters live in each API process and
  reset when it restarts.
* **`503 SERVICE_BUSY`** on sign-in, step-up or password change means the Argon2 memory budget was full for 2 s
  (B3); the attempt cost the user nothing. Sustained, it means too many credential checks for one instance (about 2–4
  per second with `cpus: 1.0`): add instances or investigate a flood. Since round 3 (B3-1) a flood of anonymous logins
  can no longer starve step-up or signed-in users: logins without a device cookie share at most half the budget and
  four waiting places and are refused at once beyond that. The cost falls on newcomers: during such a flood a genuine
  user signing in from a browser **without a device cookie** (a new machine, cleared cookies) can get `503` — ask them
  to use a browser they have signed in from before, and thin the flood at the edge.
* **A recovery code always works** (B3-3): attempts in the form of a recovery code are throttled per client only, so
  an attacker who keeps an account's account-wide counter blocked cannot stop the user redeeming a code. An
  administrator-set *initial password* has no such exemption: for an account under attack issue a code
  (`reset-password`, `reset-mfa`) instead. A user cannot choose a new password in the form of a recovery code
  (`400`).
* **Revoking FINANCE_APPROVER** from a user who checked an invoice that is not yet paid makes the export refuse that
  invoice (`checker_role`, §6.2): re-approve it with another checker first.
* Review the user list and role assignments monthly (security auditor); one administrator can create two colluding
  identities (T36), which only this review and HR-driven provisioning catch.

### 4.4 Call-back numbers (N3, R3-1)

A call-back is only as independent as the number it dials ([`SECURITY.md`](SECURITY.md) §5.7):

* **Propose** — a clerk or approver adds a number when creating a supplier (with `callback_source` and a note of
  where it was found) or on the supplier page (`POST /api/suppliers/{id}/contacts`). It is *pending*: it cannot be
  dialled or revealed. A number already on file for another supplier is refused — investigate it like a shared bank
  account.
* **Verify — twice.** **Two** FINANCE_APPROVERs, **neither of them the proposer**, each look the number up in a
  source of their own that the supplier's correspondence did not supply (a signed contract, the supplier's official
  website reached by typing its address, a public directory, earlier verified correspondence), record that source and
  a note, and sign with password and TOTP (`POST /api/suppliers/{id}/contacts/{contact}/verify`). The number stays
  pending after the first verification (the answer lists the `verifiers` so far and `verifications_required`) and
  becomes dialable with the second. The proposer and a repeat verifier are refused (`403`, audited
  `supplier.contact.verification_denied`) before any TOTP step is consumed. The two verifiers must not simply repeat
  each other: each consults a source independently — the second signature is the control. Whoever verified a number,
  proposed it, or created the supplier can never confirm a call-back through it, so plan who verifies: a payment to
  new bank details through a new number takes five people (a maker, two verifying approvers — one of whom may be the
  checker — and two confirmers). Numbers of the owner-run import need no user verification.
* **A changed number followed by changed bank details** is the pattern of business e-mail compromise ("please call
  our new number", then a new account). Any proposal, verification or retirement of a supplier's call-back numbers
  within `PAYCHECK_CALLBACK_NUMBER_CHANGE_WINDOW_DAYS` (30) before a payee-changing invoice puts
  `CALLBACK_NUMBER_RECENTLY_CHANGED` (critical) on that invoice; the checker must acknowledge it at stage 2 and should
  first ask why the number changed and confirm through a number that was on file before the change, if one is left.
* **Retire** — a changed or doubtful number is retired (`.../retire`, with a reason; final). Confirmations made through
  it earlier stay valid; a number suspected of being fraudulent calls for rejecting the invoices it confirmed.
  Retiring a supplier's **last** verified number raises the critical alert `security.callback_number_retired`: the
  supplier cannot be called back until a new number has two verifications. Treat the alert as a question to the
  person who retired it (§9).
* **Monitor** — `security.signature_invalid` with `stage: contact` means a VERIFIED number's attestation does not
  verify (a row written with the database credentials, ADV10): treat like §6.2. The security auditor samples
  verifications monthly (source and note against the supplier's records) — a verification is only as good as the
  source the verifier chose; a fabricated supplier can fabricate its sources too (Confirmation of Payee and supplier
  due diligence are the external answers).

## 5. Audit checkpoints and verification

§5.1–§5.3 and §6.3 describe the final design of the second review (N2: forged events are recorded by checkpoints and
never block them; N6: the anchor comes from the witness), maintained by the audit-chain workstream; the controls are
C60, C61, C72 and C73 ([`THREAT_MODEL.md`](THREAT_MODEL.md)).

### 5.1 How the evidence is kept

Every audit event is chained, `hash_n = SHA-256("PCAUDIT1" ‖ hash_{n−1} ‖ payload_n)`, under a transaction-scoped
advisory lock, and the database itself checks each link (`audit_append_guard`). A **checkpoint** is an Ed25519
signature, with the ring's checkpoint key, over `(seq, head_hash, created_at, key_id)` of the committed head. It is
stored in `audit_checkpoint` and appended to the witness file `<data_dir>/checkpoints/witness.jsonl` (in the container
stack `/var/lib/paycheck/checkpoints/witness.jsonl` on the `appdata` volume). The application creates one automatically
whenever the committed head is 100 events (`audit_checkpoint_every`) past the last one.

Events after the newest checkpoint are protected by the database's triggers and privileges and by their MACs: forging
or rewriting one without the key ring is detected at once (`mac_invalid`), but a superuser can still *delete* that tail
and rewind the head undetected, because no signed statement covers it yet. Before it signs, a checkpoint re-verifies
every event since the newest authentic checkpoint (`ChainedAuditLog.create_checkpoint`; the newest authentic checkpoint
is taken from the witness file, so forged `audit_checkpoint` rows cannot push it back). It **refuses** when the hash
chain itself is damaged (*chain-structural* problems, §5.3: only possible with triggers disabled), and it **signs and
records** forged or altered events (*event-authenticity* problems, §5.3) inside the signed checkpoint and raises
`security.audit_event_forged` (§6.3). So one forged row no longer stops checkpointing (review round 2, N2), and the
unsigned tail stays at most `audit_checkpoint_every` events plus the transactions in flight, as long as the schedule
below runs and the chain is not structurally damaged.

### 5.2 Schedule

```cron
# /etc/cron.d/paycheck-audit  (container stack; for a bare install drop the "docker compose … exec -T api" prefix)
*/5 * * * *  paycheck  docker compose -f /opt/paycheck/deploy/docker-compose.yml exec -T api paycheck audit checkpoint
17 2 * * *   paycheck  docker compose -f /opt/paycheck/deploy/docker-compose.yml exec -T api paycheck audit verify > /var/log/paycheck/audit-verify-$(date +\%F).json
```

* Every five minutes bounds the unsigned window to five minutes of events (or 100 events, whichever comes first).
  `checkpoint` re-verifies the events since the newest authentic checkpoint itself and exits 1 (`INTEGRITY_FAILURE`)
  instead of signing a structurally damaged chain, so it needs no `verify` in front of it — and must not be gated on
  one: a recorded forged event stays reported, so `verify` never exits 0 again (it exits 4), and
  `verify && checkpoint` would stop checkpointing for good (review round 2, N2). Alert on `checkpoint` failures. The
  daily full `verify` (O(n), streamed in batches) re-checks everything from genesis; alert on its exit 3, not 4 (§9).
* Copy each new witness line off the host (append-only object storage with Object Lock, or a log service the
  application cannot delete from). The witness file on the same volume is a local stand-in for an external witness:
  it defeats a database-only attacker, not one who also controls the host.
* Both commands append their own audit events (`audit.checkpoint.created`, `audit.verified`); the security auditor
  can do the same from the console (`POST /api/audit/checkpoints`, `GET /api/audit/verify`).

### 5.3 Reading a verification report

`paycheck audit verify` prints a JSON report and exits **0** (chain intact), **4** (known anomalies only: every
problem is a forged or altered event that an authentic checkpoint recorded, see below), **3** (integrity problem: any
chain-structural problem, or any problem no checkpoint has recorded) or **1** (operational error, e.g. database
unreachable). The report carries the same verdict as `status` (`intact`, `known_anomalies`, `integrity_problem`) with
`problems_total`, `structural_total` and `unrecorded_total`, and each problem its `category` and `recorded_by`
(`GET /api/audit/verify` returns the same document). Problem kinds (`paycheck/audit/verify.py`):

| Kind | Meaning | Typical cause |
|---|---|---|
| `hash_mismatch` | stored hash ≠ recomputed hash (*structural*); or the payload is not the canonical audit structure, or an indexed column disagrees with it (*event-authenticity*) | payload edited with triggers disabled; a row forged through the trigger, or a column edited with triggers disabled |
| `mac_invalid` | the payload's MAC does not verify under the key ring | event written without the key ring (the application role's credentials used directly, or an uncheckpointed event rewritten and re-hashed by a superuser); **or a key id removed from the ring** (§3.3) |
| `link_broken` | `prev_hash` ≠ hash of the preceding event | event inserted or replaced |
| `gap` | sequence number missing | event deleted |
| `checkpoint_invalid` | signature does not verify under the ring's checkpoint key for its key id, or a malformed witness line | forged checkpoint; **or a key id removed from the ring** (§3.3) |
| `checkpoint_mismatch` | checkpoint head ≠ chained hash recomputed from payloads | tail rewritten after the checkpoint |
| `truncated` | a checkpoint or the recorded head is beyond the last event | tail deleted |

Every problem belongs to one of two classes (`paycheck/audit/chain.py`, "Problem classes"), and the two need opposite
responses:

* **Chain-structural** — `gap`, `link_broken`, `truncated`, `checkpoint_mismatch`, and a `hash_mismatch` whose
  message names the *stored hash*. The hash chain itself was altered, which the triggers make impossible without
  disabling them (database superuser or owner). Checkpointing refuses until recovery (§6.3 B).
* **Event-authenticity** — `mac_invalid`, a `hash_mismatch` about the payload *structure* or the *indexed columns*,
  and `checkpoint_invalid`. A row written without the key ring; the application role's credentials alone suffice.
  Checkpointing goes on (§6.3 A). An event anomaly that a checkpoint recorded ends with "recorded by the signed
  checkpoint at seq M": it was detected and alerted on (`security.audit_event_forged`) when that checkpoint was
  signed. The rows are append-only evidence, so these problems stay reported for ever: `verify` then exits **4**,
  and only a new problem brings back exit 3 — an unrecorded event anomaly, a structural one, or a
  `checkpoint_invalid`. Forged checkpoint *rows* are not recorded by checkpoints (yet), so one keeps exit 3: after
  handling it (§6.3 A), alert on an increase of `unrecorded_total` or any `structural_total` instead of on exit 3.

Any exit 3 starts the playbook in §6.3; exit 4 is an incident already detected, alerted on and handled.

## 6. Incident response

The playbooks follow the preparation → detection and analysis → containment, eradication and recovery → post-incident
structure of NIST SP 800-61 Rev. 3 and ISO/IEC 27035-1:2023. In every case: **preserve before you repair** (database
snapshot, copy of the witness file and logs, hashes recorded), keep a timeline, and remember that an incident touching
supplier or staff personal data may be a personal-data breach reportable to the ICO within 72 hours (UK GDPR Art. 33;
the DPIA and register are in [`governance/`](governance/README.md)). Attempted payment diversion is reported to the
bank and to Action Fraud.

### 6.1 Call-back DENIED (attempted mandate fraud)

Every outcome below is the caller's signed attestation, recorded after step-up (N1), through a number another
person verified independently (N3, §4.4).

*Detection.* `security.callback_denied` (severity `critical`; `mandate_rejected`, `mandate_status`, `invoices_held`,
`invoices_rejected`) — the genuine supplier, phoned on the number on file, says they did not send these bank details.
The system has already contained it: the invoice is `REJECTED`; a payee mandate that has never been paid — `PROPOSED`,
or `ACTIVE` but never provably paid (`mandate.rejected` with `previous_status`) — is `REJECTED` (its keyed blind index
keeps feeding rule R7, so the same account scores ≥ 95 on any future invoice of any supplier); the previous mandate is
**not** restored, so the supplier has no verified mandate until new details are verified; every other unpaid invoice
paying the rejected mandate has been pulled back (AUTHORISED → REJECTED, other open states → HELD, `cause:
payee_mandate_rejected`); and no call-back to the rejected payee can be recorded, so those invoices stay blocked
until their bank details are corrected or they are rejected. Nothing can be paid to it.

1. **Confirm and scope** (security auditor): open the invoice's evidence — provenance verdict, lookalike findings,
   document risk flags, rule hits — and search the audit trail for other invoices from the same sender domain or the
   same destination account (the mandate view shows other suppliers sharing the account).
2. **Contain further**: if the e-mail was genuinely authenticated (`dmarc=pass`), the supplier's mailbox is probably
   compromised (T03): tell the supplier through the verified contact, and hold all invoices from that supplier until
   the supplier confirms their mailbox is clean. If a lookalike domain was used, block it at the mail gateway.
3. **Report**: the bank (account details of the mule account), Action Fraud, and internally per policy. Do not share
   the decrypted account details by e-mail.
4. **Recover**: no system change is needed. A genuine replacement invoice is uploaded fresh; held invoices of the
   supplier are corrected to the verified bank details (or rejected). If an ACTIVE mandate was rejected, establish the
   supplier's genuine details through the number on file — its next invoice proposes them and goes through two
   call-backs and dual control.
5. **Learn**: if the invoice reached `HELD` only because of the mandate-change rule (score below the model's
   threshold otherwise), add it to the evaluation set for the next model release.

If a `DENIED` was recorded against an ACTIVE mandate **that has been paid before** (the supplier denies the invoice,
not the account), only that invoice is rejected; check for duplicate or fabricated invoices. The database refuses to
reject a mandate that has been paid (`mandate_rejection_guard`).

**First payments wait** `PAYCHECK_NEW_PAYEE_COOLING_OFF_HOURS` (24) after the activation of never-paid bank details:
the routine payment run skips such invoices (they stay AUTHORISED) and selecting one explicitly is refused (`409`).
This is the window in which a supplier's or colleague's doubt can still stop the payment — act on it with a DENIED
call-back or a rejection.

### 6.2 `security.signature_invalid` at export or download

*Detection.* `POST /api/exports` fails with `500 INTEGRITY_FAILURE` and **the whole batch is refused**; a separate
transaction appends `security.signature_invalid` for each failing invoice with PII-free problem codes
(`paycheck/policy/verification.py:payment_problems`): `missing_stage1`, `missing_stage2`, `signature_invalid`,
`statement_mismatch`, `stale_assessment`, `same_approver`, `uploader_is_checker`, `checker_role`,
`corrector_is_checker`, `callback_missing`, `verifier_is_checker`, `acknowledgement_missing`, `terms_incomplete`,
and, for an ACTIVE payee mandate, the `activation_*` codes of `paycheck/policy/activation.py:activation_problems`
(`activation_missing`, `activation_hash`, `activation_malformed`, `activation_signature`, `activation_mismatch`,
`activation_rules`, `activation_evidence`, `activation_callbacks`). The same activation check runs at ingestion
(`paycheck/ingest/analysis.py`: the mandate is treated as no mandate, the invoice is held and
`security.signature_invalid` is appended with `stage: ingestion`) and in the supplier and invoice views
(`paycheck/policy/views.py`: shown as no verified mandate). At
download, a file whose ciphertext name, decryption (AES-256-GCM, bound to its batch) or manifest signature does not
verify is refused the same way. Since round 2 the call-backs an approval commits to are checked too: one that no
longer exists, is invalidated, does not verify or no longer counts is `callback_invalid`, and a committed set without
enough independent confirmers is `callback_missing`; an approval or committed call-back signed with a key revoked
since is `signature_key_revoked` / `callback_key_revoked` (§3.5). The same event now also comes from stage 1 and 2
(`stage: approval`, `approval_stage`, codes such as `callback_missing`, `callback_key_revoked`,
`callback_number_invalid`, `stage1_signature_invalid`, `stage1_statement_mismatch`, `stage1_key_revoked`) when an
invoice's state is not supported by its authentic evidence, and from call-back recording (`stage: contact`) when a
VERIFIED number's attestation does not verify; every such event carries `severity: critical`.

1. **Do not work around it.** Exclude nothing and retry nothing until the cause is known: the check exists because a
   database insider may have changed the amount, payee or acknowledgements after sign-off (T10, ADV5).
2. **Classify** by problem code:
   * `checker_role` alone — the checker lost `FINANCE_APPROVER` after signing (an administrative change, §4.3).
     Confirm with the administrator; another approver re-approves after the invoice is moved back.
   * `signature_key_revoked`, `callback_key_revoked`, `stage1_key_revoked` — a signer's key was revoked after they
     signed and the invoice was not restated (a CLI reset, §3.5 step 3). Confirm against `auth.signing_key.revoked`;
     then reject or re-process the invoice. Not an incident unless the revocation itself was.
   * `activation_missing` on a mandate activated before migration 0006, or `signature_invalid` /
     `activation_signature` right after an upgrade or a ring change — expected (§2.3 step 5, §3.3, §3.6). Confirm
     the timing against `auth.signing_key.revoked` events and the migration date first; then restore a removed key
     id, reject and re-upload invoices approved with pre-0011 keys (step 5), and let a mandate without a verifying
     activation be re-proposed by the supplier's next invoice, through call-backs and dual control.
   * `signature_invalid`, `statement_mismatch`, any other `activation_*` code, or any DB-2/DB-3/DB-10 code
     (`same_approver`, `uploader_is_checker`, `corrector_is_checker`, `callback_missing`, `verifier_is_checker`,
     `acknowledgement_missing`) — the database no longer matches what was signed, a row was written without the
     signer, or the triggers were bypassed. **Treat as a security incident (ADV5; ADV10 if only the application's
     database credentials were needed, T44).**
3. **Preserve**: snapshot the database; run `paycheck audit verify` (§5.3) and keep the report; record who held owner
   or superuser access since the approvals (`approval.signed` events give the time window).
4. **Analyse**: compare the stored statement (canonical JSON, `approval.statement`) with the current rows; the
   statement names the amount, payee mandate MAC, supplier and assessment that were signed. A difference identifies
   the altered column. `pg_stat_activity` history, PostgreSQL logs and the host's access logs identify the session.
5. **Recover**: reject the affected invoices (`POST /api/invoices/{id}/reject`; a terminal state) and have the
   supplier's invoice uploaded and approved again from scratch. Export the remaining invoices in a new batch.
6. **Download failures**: the encrypted file on disk no longer matches its name (the SHA-256 of the ciphertext),
   does not decrypt under its batch's context, or decrypts to a CSV that does not match the signed manifest
   (`paycheck/export/service.py`). Do not upload anything to the bank. The batch's items and manifest in the
   database are authoritative; investigate host access to `<data_dir>/exports`. A file that cannot be decrypted
   after a ring change means a key id was removed (§3.3).

### 6.3 Audit chain integrity alert (exit status 3, `security.audit_event_forged`, refused checkpoint)

*Detection.* `paycheck audit verify` exits 3 (`status: integrity_problem`; `audit.verified` with `unrecorded` > 0);
a `security.audit_event_forged`
audit event; `paycheck audit checkpoint` exits 1 with `INTEGRITY_FAILURE`; or the `paycheck.audit` ERROR lines
`audit event(s) … fail authentication`, `audit auto-checkpoint skipped`, `audit checkpoint refused`,
`audit checkpoint row … is not authentic`, `… is in the witness file but audit_checkpoint holds no authentic row`.
**Classify first** (§5.3): any chain-structural kind in the report means B; otherwise A.

**A. Event-authenticity only** (`mac_invalid`, `hash_mismatch` about payload structure or columns, `checkpoint_invalid`).

*What you see*: `security.audit_event_forged` names the forged events (`seq` … `last_seq`), the `problem` and the
signed checkpoint that recorded them (`checkpoint_seq`, segment from `since_seq`); `verify` reports those seqs as
"recorded by the signed checkpoint at seq M" (`recorded_by`), and once all are recorded it exits 4
(`known_anomalies`) instead of 3; checkpoints keep advancing.
*What it means*: rows were written to `audit_event` (or `audit_checkpoint`) without the key ring — **database
credentials were used directly**: normally the application role's (the trigger accepts any well-formed row), or a
superuser/owner who rewrote an uncheckpointed event and recomputed its hash. The application never writes such rows.
A forged event is a false statement in the trail (e.g. a fake `approval.signed`), not by itself a change to business
data — but whoever holds those credentials can also write business tables.

1. **Keep checkpointing.** Do not stop the schedule: `checkpoint` refuses structural damage by itself, and every
   checkpoint signed now shrinks what could still be deleted undetected. **No production restore is needed**: the
   hash chain is intact and the forged rows are recorded in signed, witnessed checkpoints; they stay as evidence
   (append-only — never try to remove them).
2. **Preserve**: the verification JSON, the alert events, PostgreSQL logs, a copy of `witness.jsonl`; record digests.
3. **Contain**: rotate the `paycheck_app` password (`paycheck db set-role-password`, §4.1), update the `db_app_url`
   secret and restart the API. If a superuser rewrite is plausible (compare the event with the last backup that has
   it, §8.2), rotate owner and superuser credentials too and continue as for B, step 4.
4. **Investigate**: PostgreSQL connection and statement logs, `pg_stat_activity` history and host access logs for
   `paycheck_app` sessions that did not come from the API containers, in the window between the neighbouring genuine
   events (a forged `occurred_at` proves nothing). Treat the forged events as non-evidence; check what they claim
   against the business tables (a forged `approval.signed` against the `approval` rows and their signatures, §6.2).
5. **Close**: record the incident and the forged seqs in the risk register; from then on, problems "recorded by" a
   checkpoint are known (`verify` exits 4) — a new, unrecorded one is a new incident (exit 3). A forged checkpoint
   row cannot be recorded and keeps exit 3: after handling one, alert on an increase of `unrecorded_total` instead. `mac_invalid` on old events only, right after a
   ring change, saying the checkpoint "verified this event when it was signed", means a key id was removed (§3.3):
   restore the ring entry (configuration, not tampering).

**B. Chain-structural** (`gap`, `link_broken`, `truncated`, `checkpoint_mismatch`, `hash_mismatch` of a stored hash).

*What it means*: the hash chain was altered with triggers disabled — superuser or owner access — or production was
restored from an older backup without resetting the witness (step 6). Checkpoints are refused by design (they would
certify the damage); business transactions continue and automatic checkpoints retry every `audit_checkpoint_every`
events.

1. **Sign nothing.** The scheduled `checkpoint` refuses on its own; never work around the refusal.
2. **Preserve**: database snapshot; copies of `witness.jsonl` and of the off-host witness copies; the verification
   JSON; PostgreSQL logs. Record SHA-256 digests of all of them.
3. **Locate**: the report gives the first affected `seq` per problem. The last checkpoint *before* it is trustworthy
   evidence for everything up to its `seq`; the off-host witness copy is authoritative if the database's checkpoint
   rows were deleted (`truncated`).
4. **Escalate** as a security incident, suspend superuser and owner access, review who could connect as such, and
   rotate the database credentials, the application role's included.
5. **Reconstruct**: **this is when a restore is needed.** Restore the most recent backup taken before the first
   affected event into a scratch database and verify it (§8.2); events after that point are re-established from the
   business tables, application logs and the off-host witness. The damaged chain cannot be "repaired" — append-only
   triggers forbid edits — and must not be: it is evidence.
6. **Recover**: after restoring into production, archive the current `witness.jsonl` as evidence with
   `paycheck audit witness-rotate` (its lines beyond the restored head would otherwise make every checkpoint refuse —
   correctly — as removed events). The command refuses unless the witness contradicts the database, never overwrites
   or deletes, and prints and audits (`audit.witness.rotated`) the archive's SHA-256 and that of its last line: keep
   them with the incident record and match them against the off-host copy. Then restart the API (each process
   remembers the newest checkpoint it saw); the next checkpoint starts a new witness. Resume checkpointing once `verify`
   reports no chain-structural problem; recorded event-authenticity anomalies may remain. Record the incident in the
   risk register.

### 6.4 Model rejected at start-up

*Detection.* `security.model_rejected` with `reason` `integrity` (bad signature, file hash, schema, feature-schema
hash or rollback allow-list) or `configuration` (no public key), or `security.model_absent` (no `models/CURRENT`),
and the log line `model bundle rejected (<reason>): <detail>`. The service never scores with an unverified model and
never retries silently. What happens next depends on the deployment (B7; [`SECURITY.md`](SECURITY.md) §9):

* **Strict** — `PAYCHECK_MODEL_ALLOWED_SHA256` set, or `PAYCHECK_ENV=prod`: the API **does not start**
  (`ConfigurationError`: "The signed risk model is required and is absent/rejected"). Recover the model (steps
  below). Only if payments must run before that, set `PAYCHECK_MODEL_BREAK_GLASS=true` deliberately, record the
  decision, and expect a CRITICAL log line and `security.model_break_glass` at every start until it is unset again.
* **Otherwise** (development): the API runs in explicit rules-only mode, audits the event at every start, and the
  model card reports rules-only mode.

*Impact.* Rules R1–R13, the mandate-change call-back and dual control are unaffected (monotone safety, C53): no
payment control is lost, but detection of anomalies that no rule covers is reduced until a model is restored.

1. **Classify**: `configuration` — fix `PAYCHECK_MODEL_PUBLIC_KEY_FILE` and restart. `integrity` — treat as a
   possible supply-chain attack on the model (T13) until shown otherwise.
2. **Compare** the deployed bundle with the release record: `sha256sum models/<id>/manifest.json` against the
   allow-list and the release notes; verify `models/CURRENT` names the intended id; check that the public key is the
   release key.
3. **Recover**: redeploy the known-good bundle from the release artefacts (never re-sign on the application host),
   update the allow-list and `CURRENT` together (§3.4), restart, confirm `model <id> loaded` and the model card.
4. **If the bundle on disk was altered**, preserve it, review who can write the model mount, and check CI and the
   release machine (TB6).

## 7. Retention

`paycheck retention run [--dry-run]` applies the schedule in `retention_rule` with the **application role**;
`paycheck retention purge-rejected-mandates [--dry-run]` needs the **owner role** (`PAYCHECK_ADMIN_DSN`) because
`mandate_guard` lets only the owner strip a rejected mandate. Both print a JSON report; real runs append
`retention.purged`.

| Data class | Kept for | Action (`paycheck/retention/service.py`) |
|---|---|---|
| `email_raw` | 90 days | delete the `.eml`; null the sender address, display name and subject; keep the PII-free authentication verdict |
| `payment_export` | 90 days (from batch creation) | delete the (encrypted) payment file; set `payment_batch.file_purged_at`; batch, items, manifest and signature remain; later downloads are refused (`404`, `export.download_refused`) |
| `session` | 30 days after the session ended | delete the session row |
| `rejected_mandate` | 730 days | remove plaintext bank details and evidence of REJECTED mandates; keep the blind index for mule detection |
| `invoice_document` | 2,190 days (six years, VAT records) | delete the original document, its previews and their redacted versions |
| `callback_notes` | 2,190 days | remove the name of the person spoken to and the notes; keep who, when, which number and the outcome |

Ages run from the last use of an artefact (a byte-identical re-upload restarts the clock). Database changes commit
first, with the audit event; files are deleted afterwards and every run re-sweeps purged rows whose file still
exists. Schedule `retention run` daily, after the nightly backup:

```cron
40 2 * * *  paycheck  docker compose -f /opt/paycheck/deploy/docker-compose.yml exec -T api paycheck retention run
```

`purge-rejected-mandates` needs an owner-capable DSN *and* the application settings (it appends to the audit chain).
The shipped compose stack gives the owner-capable migrator DSN only to the one-shot `migrate` service, deliberately not
to the API, so this monthly job needs its own runner — for example a separately secured administration host with the
`paycheck` CLI, `PAYCHECK_ADMIN_DSN_FILE` and the same `PAYCHECK_*` settings as the API. Do not give the API container
the owner DSN to make the job convenient.

Run `--dry-run` first after any change to the schedule. **There is no legal hold:** an invoice under investigation
loses its `.eml` after 90 days like any other. Until a hold flag exists, export the evidence of an open case
(original file, e-mail, audit events) to the case file before the purge date.

### 7.1 Data-subject access, rectification and erasure

This is the operator procedure for a request from a supplier contact or a staff user. It uses the jobs and guards
that exist today. It does not add a command. The design reasons are in [`governance/DPIA.md`](governance/DPIA.md)
§4.9 and [`governance/RETENTION_SCHEDULE.md`](governance/RETENTION_SCHEDULE.md). The data protection lead records
the request, the decision and the date. The response is due within one calendar month. Do not put the subject's
name, e-mail address, phone number or bank details in the ticket, the audit chain or a log line; keep an internal
reference and the supplier or user id.

**Find the person.** A supplier is located in the console by the name or company number they gave. The row's
public id is the handle for everything else: `supplier_contact`, domains, sender addresses, `bank_mandate`,
invoices that name that supplier, `extracted_field`, `field_correction`, `callback_verification`, and the stored
document. A staff user is `app_user` looked up by username, then their sessions, MFA row and signing key.
Approvals and activations they made stay as evidence; those rows point at the user id, they are not a second
copy of the name. Free text that is not a ledger column lives in `email_message` (subject, from-address,
display name), `callback_verification.spoke_to_ct` and `notes_ct`, `field_correction.reason_ct` and
`approval.comment_ct`. Those values are encrypted. Read them through the application. Do not treat a ciphertext
column as the answer, and do not try to reverse a blind index: it is a keyed equality token, not the account
number (`paycheck/crypto/blind_index.py`).

**Access.** There is no subject-access export command. An operator with the role that can already see the record
collects it from the console. Audit events are listed by object (`GET /api/invoices/{id}/audit`). Say in the
response that the chain is included as a list of events and that it does not contain the personal data: the PII
guard (`paycheck/audit/pii.py`) refuses names, e-mail addresses, phone numbers, bank identifiers and full IP
addresses, so a payload is ids, enums, counts and hashes. Actor display names are joined from `app_user` at read
time; they are not stored in the payload.

**Rectification.** An invoice field is corrected through the correction flow (`paycheck/policy/corrections.py`):
the new value is validated, encrypted and audited. Bank details change by proposing a new mandate under dual
control, not by editing an ACTIVE mandate in place. The application role may update `app_user.display_name` and
may not change `username` (the grants in `db/migrations/0001_core.sql`). Record what was changed.

**Erasure, when the law allows it.** VAT records and payment evidence are kept for six years
(`RETENTION_SCHEDULE.md` R-2, R-3, R-7; Art. 17(3)(b) and (e)). If that exception applies, refuse the erasure,
say why, and keep the decision. Do not delete the row to be helpful.

**There is no per-subject erasure command.** `paycheck retention run` takes only `--dry-run`. It has no class or
subject selector: each run purges every class below for every record that has passed its retention period
(`paycheck/retention/service.py`), and it cannot remove one person's data early. Running it for a request does
nothing for that subject's recent data. If early erasure of one of these classes is granted, record the request
as blocked, exactly as for extracted values (R-7) and staff accounts (R-9) below, and tell the subject when the
schedule will remove the data. Do not hand-write SQL. A per-subject erasure tool is a follow-up roadmap item
("Per-subject erasure tool for DSAR early erasure" in the issue tracker).

What the retention schedule removes, and when, so the response can say it:

| Data | Removed by | When | What remains |
|---|---|---|---|
| Raw e-mail (subject, from-address, display name) and the `.eml` | `paycheck retention run` (`email_raw`) | 90 days after last use | The authentication verdict, which has no sender identity |
| Invoice file, previews, redacted previews | `paycheck retention run` (`invoice_document`) | 2190 days (6 years) | The invoice row |
| Name spoken to, and the call-back notes | `paycheck retention run` (`callback_notes`) | 2190 days (6 years) | Who, when, which number id, outcome, checks. `pii_purged_at` is set |
| Ended sessions | `paycheck retention run` (`session`) | 30 days after the session ended | The authentication events in the chain |
| Payment file | `paycheck retention run` (`payment_export`) | 90 days after the batch was created | Batch, items, signed manifest. A later download is refused |
| Plaintext of a REJECTED mandate | `paycheck retention purge-rejected-mandates` with `PAYCHECK_ADMIN_DSN` | 730 days | The blind index, so mule detection still matches |

The periods are the defaults; the live values are the `retention_rule` rows. Both commands act on every record
past its period, never on one subject. Run `--dry-run` first. The owner DSN is not on the API container (§7).

**What must not be done.**

* Do not `DELETE` or `UPDATE` `audit_event`, `audit_checkpoint`, or the witness file. The chain is append-only
  (DB-6) and holds no personal data, so erasing the business tables does not require editing it. A purge appends
  `retention.purged`, which is a normal link. Deleting a link makes `paycheck audit verify` exit 3.
* Do not null `supplier_contact` ciphertext or delete a contact. `supplier_contact_guard` refuses that for every
  role, the owner included (R-12). The purge of a retired number is designed and not built. Tell the subject the
  number stays encrypted until that purge exists, unless the six-year exception already applies. The privacy
  notice must not promise otherwise (`RETENTION_SCHEDULE.md` §4).
* Do not delete `app_user`. Audit, approval and activation rows reference it. There is no `user anonymise`
  command (R-9). Deactivate the account (§3.5), which revokes sessions and the approval key. The username and
  display name stay until that command exists.
* Do not change `account_bidx`. `mandate_guard` forbids it on ACTIVE and PROPOSED mandates, and dropping it
  disables mule detection.
* Do not become a superuser to force an `UPDATE` the guard rejected. Extracted values, correction reasons and
  approval comments have no erase command yet (R-7). Record the request as blocked.

**After a purge the jobs above actually performed.** Run `paycheck audit verify` (§5.3). Exit 0 means the chain
is intact. Exit 4 means the only problems are anomalies a checkpoint already recorded. Exit 3 means the chain
was damaged; stop and follow §6.3. A retention purge does not by itself cause exit 3, because it does not rewrite
the chain. The next backup still holds the pre-purge bytes until that set ages out (35 days, R-13). Say so in
the response. After any restore, run `paycheck retention run` again (§8).

## 8. Backups and restore test

### 8.1 Backups (`scripts/backup.sh`)

```bash
PAYCHECK_ADMIN_DSN=… PAYCHECK_BACKUP_CERT=/etc/paycheck/backup-recipient.pem \
PAYCHECK_BACKUP_SIGNING_KEY=/etc/paycheck/backup-signing-key.pem \
PAYCHECK_BACKUP_SIGNING_CERT=/etc/paycheck/backup-signing-cert.pem \
PAYCHECK_DATA_DIR=/var/lib/paycheck scripts/backup.sh /var/backups/paycheck
```

One run writes one **set**, named by a UTC stamp:

| File | Content |
|---|---|
| `paycheck-db-<stamp>.dump.cms` | custom-format `pg_dump` of the `paycheck` schema: business data, audit chain, checkpoints |
| `paycheck-files-<stamp>.tar.cms` | tar of `quarantine/`, `pages/`, `exports/` and `checkpoints/` (those that exist) under `PAYCHECK_DATA_DIR` |
| `paycheck-<stamp>.sha256` and `.sha256.sig` | SHA-256 of each encrypted archive, with a detached CMS signature |

Each archive is **signed, then encrypted**: CMS SignedData (RFC 5652) with the backup signing key and SHA-384, then
CMS AuthEnvelopedData with AES-256-GCM (RFC 5083, RFC 5084) to the recipient certificate. Encryption alone would
authenticate nothing — the recipient certificate is public, so anyone could encrypt a forged archive that decrypts
with a valid GCM tag — hence the inner signature, which the restore side checks against a *pinned* certificate.
The signed manifest binds the archives of a set, so an archive cannot be swapped, renamed, dropped or added. The
backup host holds only the recipient certificate; the decryption key is offline, so a compromised host cannot read
old backups. It does hold the signing key, so it could sign a malicious dump — which is why the restore side also
restores as a role that is no superuser, a member of no role and the owner of nothing but its scratch database
(§8.2).

The script refuses to run with an expired certificate, a signing key that is a symlink, not owned by the backup user,
readable by group or others, or not matching the signing certificate. A password in `PAYCHECK_ADMIN_DSN` goes into a
private `PGPASSFILE`, never onto a command line. The set is assembled in a hidden staging directory and published
archives first, signed manifest last; **a set without a valid signed manifest is incomplete** and must not be used.
Local sets older than `PAYCHECK_BACKUP_RETENTION_DAYS` (35) are deleted.

**3-2-1** (NCSC; ISO/IEC 27001:2022 A.8.13): the script makes the first copy; the schedule must copy it to a second
medium and to one off-site, immutable location (object storage with Object Lock in compliance mode). Keys are never in
a backup: the root ring and the model-signing key are escrowed separately (§3.1), and a backup is useless without the
ring — the ring that wrote the data is needed to decrypt fields and payment files and to verify audit MACs,
checkpoints, key certificates and mandate activations (§3.3).

Caveats an operator must know:

* The dump contains the schema only: **cluster roles are not included**; run `paycheck db bootstrap-roles` on any
  server you restore to. Database-level grants are not in the dump either; `paycheck db migrate` re-applies them
  (§4.1).
* The database dump and the file archive are taken one after the other, not as one snapshot; a file uploaded or
  purged in between makes the two differ slightly. Run the backup in a quiet period (for example 02:00, before the
  retention job).
* Any `tar` error (unreadable file, I/O error) fails the whole run; symbolic links are archived as links, never
  followed. Alert on a failed backup job (§9).
* Payment files are archived as the application wrote them — AES-256-GCM-encrypted under the ring (C68) — inside the
  encrypted archive; uploaded documents and previews are plaintext inside it.
* A restore brings back data that retention has deleted since the backup: **run `paycheck retention run` immediately
  after any restore** so that storage limitation still holds. Backups themselves are kept 35 days, which bounds how
  long purged data survives in them.

### 8.2 Restore test (`scripts/restore-test.sh`)

Monthly, and after every change to the backup procedure, on an isolated host holding the offline decryption key:

```bash
source .venv/bin/activate                               # the script runs `python3 -m paycheck.cli` and psycopg
export PAYCHECK_ROOT_KEYS_FILE=/secure/root-ring        # verifies event MACs and checkpoint signatures
export PAYCHECK_ACTIVE_KEY_ID=<id> PAYCHECK_BLIND_INDEX_KEY_ID=<id>   # ids present in that ring
PAYCHECK_RESTORE_ADMIN_DSN=postgresql://admin@scratch/postgres PAYCHECK_BACKUP_KEY=key.pem \
PAYCHECK_BACKUP_CERT=cert.pem PAYCHECK_BACKUP_SIGNER_CERT=backup-signer-certs.pem \
scripts/restore-test.sh /backups/paycheck-db-<stamp>.dump.cms
```

`PAYCHECK_BACKUP_SIGNER_CERT` is the pinned bundle of backup signing certificates (PEM; the current one and any
retired ones whose backups are still retained, §3.1), obtained out of band — never from the backup. Since round 3
(B3-4–B3-6) the restore cluster no longer needs the PayCheck cluster roles, so `paycheck db bootstrap-roles` is not
run there; a dedicated restore cluster is preferred, because the restoring role can still do there whatever `PUBLIC`
may do. The script, in this order:

1. copies the manifest and its detached signature into a private work directory and verifies the signature against
   the pinned bundle (certificates embedded in the message are ignored). A signer certificate's validity is judged
   **at the set's own time stamp** (`-attime`), not at restore time, so a genuine backup stays restorable after its
   signer certificate has expired;
2. requires the manifest to name exactly one database archive and at most one files archive of this stamp, and
   **every archive it names to be present** — a set with an archive missing is refused, never "restored with a
   note". Each archive is copied once into the work directory (regular files only: no symbolic links or FIFOs) and
   that copy is hashed and used, so the bytes checked are the bytes restored;
3. decrypts each archive (GCM fails on any modification) and verifies its inner signature against the same bundle,
   again at the stamp's time;
4. checks the dump's table of contents against an allow-list of object types (no extensions, languages, event
   triggers, foreign servers, large objects…);
5. restores it with `pg_restore --no-owner --no-privileges` into a fresh scratch database **owned by an ephemeral
   login role that is no superuser and a member of no role** (random password sent only as a SCRAM verifier computed
   on the client and kept in a `0600` `PGPASSFILE`, valid one hour, two connections at most; statement time-out
   `PAYCHECK_RESTORE_STATEMENT_TIMEOUT`, default `15min`, lock time-out 1 min, idle-in-transaction time-out 5 min),
   so even a validly signed malicious dump cannot run programs, read server files or alter any other database or
   role of the cluster. The superuser connection only creates and drops the scratch database and the role;
6. takes the witness file from the set's files archive (after the same checks, rejecting unsafe archive members) and
   runs `paycheck audit verify` against the scratch database. The scratch database and the role are dropped on exit. A refusal exits 3 with
`restore-test: REFUSED: …`; a failing verification exits with `verify`'s status (§5.3). With a wrong or incomplete
ring the verification reports `mac_invalid` for the events and `checkpoint_invalid` for the checkpoints made under
the missing ids. Record the date, set, event count and result of every test. Regression tests:
`tests/ops/test_backup_restore.py` (genuine set restores and verifies; unsigned, wrongly signed and swapped sets are
refused before restore; a validly signed malicious dump can neither run a program nor alter another database; a set
signed with a certificate that has expired since still restores; a set with a named archive missing is refused).

**Signer certificate rotation.** Add the new certificate to the bundle before the first backup signed with the new
key; keep the retired certificate in the bundle while backups signed with it are retained (35 days locally; longer
for off-site copies) and remove it afterwards. Because validity is judged at the stamp, a certificate left in the
bundle continues to vouch for any set whose stamp lies inside its validity period — if a signing key is *compromised*
rather than merely expired, remove its certificate from the bundle at once and treat every set it signed as
unauthenticated.

**Restoring for real** (disaster recovery; `restore-test.sh` only ever restores into a scratch database and drops
it): authenticate and decrypt the set as above, restore the dump as
`paycheck_owner` into a new database after `paycheck db bootstrap-roles`, **run `paycheck db migrate`** (no pending
migrations; it re-applies the database hardening that a logical restore loses, §4.1), set the login role passwords
(§4.1), restore the files archive into `PAYCHECK_DATA_DIR`, run `paycheck retention run`, then `paycheck audit
verify`. The witness file after a production restore is part of the audit-chain recovery procedure (§6.3).

## 9. Monitoring

Ship the container log streams and the audit events to the SIEM. Logs carry identifiers, exception types and
SQLSTATEs only, never request bodies or bank details. Client addresses appear only as networks: nginx's JSON access
log and the audit events record `client_net` (/24 for IPv4, /48 for IPv6), so correlate an attack by network and
request id (`request_id`, `api_request_id`), not by host address; the full address exists only in the proxy's and
the API's rate limiters, in memory. The security auditor can query the audit trail directly
(`GET /api/audit/events?action=…&since=…`).

| Signal | Source | Alert when | Points to |
|---|---|---|---|
| `security.callback_denied` | audit | any | §6.1 |
| `security.signature_invalid` (`stage` export, download, `ingestion`, `approval` or `contact`) | audit | any | §6.2; `contact`: §4.4 |
| `supplier.contact.verification_denied` (`reason: proposer` or `repeat_verifier`); `supplier.contact.proposed` for a supplier with open invoices | audit | repeated attempts by one user to verify their own numbers or to verify twice; new numbers for suppliers being paid | ghost-supplier attempts (T58) |
| `security.callback_number_retired` (critical; `supplier.contact.retired` with `last_verified: true`) | audit | any | a supplier's last verified number was retired: ask who retired it and why before any payee change for that supplier (§4.4; T58, R3-1) |
| Invoices held with the reason `CALLBACK_NUMBER_RECENTLY_CHANGED`; `supplier.contact.verified` (`verifications`, `verifications_required`, `complete`) shortly before a payee change | console queue, audit | every one — the checker must acknowledge it; the auditor samples them | "call our new number", then new bank details (§4.4; T58) |
| Invoices held with `DMARC_TEMPERROR` (known sender, DMARC lookup failed) or `DMARC_FAIL` from a DMARC permanent error | console queue; resolver health | a rise — with the resolver failing, every e-mailed invoice from a known sender is held for a call-back and stays held after it recovers | resolver outage, or a spoof from a supplier (sub)domain whose policy lookup fails (T01; [`SECURITY.md`](SECURITY.md) §8) |
| `callback.invalidated` / `approval.invalidated` with `cause: signer_key_revoked`; log `… revoked … without a workflow context` | audit, API log | after any revocation: check the restated invoices (§3.5); the log line means a process revoked a key without the listener (not the API or the CLI since round 3) | T60 |
| `security.model_absent`, `security.model_break_glass` (critical), CRITICAL log `BREAK-GLASS` | audit, API log | any in production; break-glass at every start until unset | §6.4 (T61) |
| `auth.signing_key.revoked` with `reason: certificate_invalid` | audit | any outside an upgrade (§2.3 step 5) | a key row written without the server: database credentials used directly (§3.6; ADV10, T44) |
| `security.model_rejected`, model card in rules-only mode | audit, log, `GET /api/analytics/model` | any | §6.4 |
| `paycheck audit verify` exit 3 (`status: integrity_problem`); `audit.verified` with `unrecorded` > 0 | cron, audit | any — **critical** | §6.3: classify first; any structural kind → B (sign nothing, preserve, escalate) |
| `paycheck audit verify` exit 4 (`known_anomalies`) | cron | no new alert: only anomalies already recorded and alerted on | the incident record (§6.3 A step 5); alert if `unrecorded_total` rises |
| `security.audit_event_forged` (`seq`…`last_seq`, `problem`, `checkpoint_seq`); log `audit event(s) … fail authentication` | audit, API log | any — **critical** | §6.3 A: keep checkpointing, rotate the `paycheck_app` password, investigate database access; no restore |
| `paycheck audit checkpoint` exit 1 with `INTEGRITY_FAILURE`; log `audit checkpoint refused`, `audit auto-checkpoint skipped` | cron, API log | any — **critical** | §6.3 B: chain-structural damage — sign nothing, preserve, escalate; a restore follows |
| log `audit checkpoint row … is not authentic`; `… holds no authentic row` | API log | any — **high** | forged checkpoint rows: app-role credentials (§6.3 A); a deleted row: superuser (§6.3 B) |
| log `audit witness read failed` / `witness write failed`; `audit.witness.rotated` | API log, audit | any — **high**; a rotation outside a recorded restore or reset is an incident | witness volume (§5.2); unplanned rotation: §6.3 B |
| Age of the newest checkpoint | `GET /api/audit/checkpoints` | > 15 min while events are written | the schedule has stopped (§5.2) |
| `auth.login.failed`, `auth.lockout`, `auth.mfa.failed`, `auth.stepup.failed` | audit | bursts per user or per client network (`client_net`). **Sum the counts, do not count the events:** since round 3 refused (throttled) logins are aggregated — the first refusal of an account at once, then at most one `auth.login.failed` with `reason: throttled` per account per minute carrying `refused: <count>`, at most 30 such events per minute overall, the remainder as `refused_before` on the account's next audited attempt. `code_shaped: true` marks a failed attempt in the form of a recovery code | password spraying, credential stuffing, lockout abuse (T05, T30, T62) |
| `access.denied`, `admin.sod.denied`, `approval.denied`, `mandate.activation_denied` | audit | any repeated pattern | probing of access control or segregation of duties (T35, T36) |
| `bank_details.revealed`, `bank_details.reveal_refused`, `bank_details.page_revealed`, `bank_details.page_reveal_refused` | audit | refusals; a user revealing far more than peers | snooping (T21) |
| `admin.role.granted`, `admin.user.created`, `admin.password.reset`, `admin.mfa.reset` | audit | outside change windows | privileged changes (T19, T36) |
| `auth.recovery_code.redeemed` | audit | a redemption the user did not expect (they also see it in their notices) | a code intercepted in delivery (T63) |
| `invoice.analysis_failed` by reason (`timeout`, `resource_limit`, `schema_violation`, `bad_preview`, …) | audit | a rise, or any `schema_violation`/`bad_preview` | hostile documents or a sandbox problem (T28, T33) |
| `latency_ms`, `parser_ms` in `invoice.analysed` | audit | p95 > 3 s | DNS, sandbox or database pressure ([`ARCHITECTURE.md`](ARCHITECTURE.md) §7) |
| `export.download_refused` | audit | unexpected | attempts to fetch a purged payment file |
| `network-isolation-unavailable` warning | API log | any, in `subprocess` mode | the sandbox runs without its own network namespace |
| HTTP 429 and 413 at the proxy; `415` and `access.denied` on `POST /api/invoices` | nginx JSON log, audit | sustained | flooding (T29); multipart sent to another route, or by a user without `invoice.upload` (T65, B3-7) |
| HTTP 503 `SERVICE_BUSY`, 408 `REQUEST_TIMEOUT`, 411 at the proxy, `423` with `Retry-After`; log `argon2 gate is refusing computations lane=…` (at most every 10 s per lane) | API and nginx logs | sustained | Argon2 or upload-slot exhaustion, trickling bodies, password spraying (T62, T64, T65). `lane=anonymous` is a login flood: those refusals write **no** audit event by design, so the logs are the only signal; new devices may be unable to sign in meanwhile (§4.3) |
| `/api/health`, container health, restarts | Docker | failing | availability (A5) |
| TLS certificate and backup-certificate expiry (recipient and signing) | host | < 30 days | outage; `backup.sh` refuses an expired certificate. Restores of sets signed before the expiry keep working as long as the retired signer certificate stays in the pinned bundle (§8.2) |
| Free space on the data and backup volumes; witness file growth | host | < 20 % free; witness not growing | storage exhaustion; stopped checkpoints |
| Backup job and monthly restore test | cron, records | missed or failed (non-zero exit, `REFUSED`) | §8 |

### 9.1 Alert rules and who answers

Nothing in this repository ships logs to a SIEM or raises a page; the only alert channel is e-mail. The host that
would run a collector is not chosen (issue #51). Do not add a log vendor, a paging service or an account here until that decision is made. Until then the
detectors that actually run are the daily `paycheck audit verify` cron (§5.2), the container health checks, and a
person reading `GET /api/audit/events` or `docker compose logs`. The table above is the rule list. Each row is one
alert, named by the text in the Signal column. This subsection is the severity and the person who answers, which the
table does not state.

| Severity | When the table says | Answer |
|---|---|---|
| Urgent, same day | **any**, **critical**, or **high** | E-mail the security contact in the repository-root [`SECURITY.md`](../SECURITY.md), `finnian.bond@sc-solutions.co.uk`, with "URGENT" in the subject. Acknowledge the same day. |
| Routine, same day | a rise, a burst, "repeated", "outside change windows", "unexpected", "sustained", or a threshold (checkpoint older than 15 minutes, p95 over 3 s, certificate under 30 days, disk under 20 % free, a missed or failed backup or restore test, witness not growing) | E-mail the same contact without the URGENT marker, and open a ticket. |
| No new alert | `paycheck audit verify` exit 4 (`known_anomalies`) | Nothing to send. Send an urgent e-mail only if `unrecorded_total` rises (§6.3). |

A privacy signal (`bank_details.revealed` and its refusals, or a data-subject complaint recorded under
[`governance/DPIA.md`](governance/DPIA.md) §4.9) is also sent to the data protection lead, the role given in
[`governance/RETENTION_SCHEDULE.md`](governance/RETENTION_SCHEDULE.md) §4. There is no separate rota and no paging vendor.

These rows are the ones marked any, critical or high, and the availability rows the table asks to watch. The Points-to
column is the runbook.

* Any: `security.callback_denied`, `security.signature_invalid`, `security.callback_number_retired`,
  `security.model_absent`, `security.model_break_glass`, `security.model_rejected`,
  `auth.signing_key.revoked` with `reason: certificate_invalid`, `network-isolation-unavailable`.
* Critical: `paycheck audit verify` exit 3, `security.audit_event_forged`, `paycheck audit checkpoint` exit 1,
  and break-glass above.
* High: an unauthentic or missing checkpoint row, a witness read or write failure, an unplanned
  `audit.witness.rotated`.
* Availability: `/api/health` and container restarts failing; certificate expiry under 30 days; free space under
  20 % or a witness file that stops growing; a missed or failed backup or monthly restore test.

A fault-injection rehearsal (a forged audit event, a denied call-back, the model removed) is not done here. It needs
a staging host, which is the same open hosting decision. Until that rehearsal exists, treat this catalogue as the
rule list and not as evidence that an alert has fired.

