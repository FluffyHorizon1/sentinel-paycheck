# PayCheck operations runbook

*Team Sentinel, CITY2165. Audience: the system administrator and the security auditor of a deployment. Every command
below exists in this repository (`paycheck` CLI in `paycheck/cli.py` and its extensions `paycheck/retention/cli.py`,
`paycheck/replay/cli.py`; scripts in `scripts/`); where the code does not yet support a procedure, this runbook says
so instead of inventing a tool. Container hardening is documented in [`deploy/README.md`](../deploy/README.md), the
security design in [`SECURITY.md`](SECURITY.md), the schema in [`DATA_MODEL.md`](DATA_MODEL.md) and the retention
schedule's legal basis in [`governance/RETENTION_SCHEDULE.md`](governance/RETENTION_SCHEDULE.md).*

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
root key, no model-signing public key, an Argon2id memory cost below 19 MiB, fixture DNS, any `http://` origin, or
`0.0.0.0/0` / `::/0` as a trusted proxy. The compose stack runs as `dev` because it uses fixture DNS.

**Configuration surface.** `paycheck/config.py:settings_from_env` reads only these variables: `PAYCHECK_ENV`,
`PAYCHECK_DATABASE_URL[_FILE]`, `PAYCHECK_ROOT_KEYS[_FILE]`, `PAYCHECK_ACTIVE_KEY_ID`, `PAYCHECK_BLIND_INDEX_KEY_ID`,
`PAYCHECK_MODEL_PUBLIC_KEY[_FILE]`, `PAYCHECK_MODEL_DIR`, `PAYCHECK_MODEL_ALLOWED_SHA256`, `PAYCHECK_PREFER_NATIVE_SCORER`,
`PAYCHECK_DATA_DIR`, `PAYCHECK_SANDBOX_MODE`, `PAYCHECK_PARSER_SOCKET`, `PAYCHECK_PARSER_CONCURRENCY`,
`PAYCHECK_PARSER_SERVICE_ALLOWED_UIDS`, `PAYCHECK_DNS_MODE`, `PAYCHECK_DNS_FIXTURE_PATH`, `PAYCHECK_DNS_NAMESERVERS`,
`PAYCHECK_REGISTRY_MODE`, `PAYCHECK_DOMAIN_REGISTRY_PATH`, `PAYCHECK_TRUSTED_AUTHSERV_IDS`,
`PAYCHECK_BOUNDARY_MTA_HOSTS`, `PAYCHECK_PROVENANCE_TRUST_MODE`, `PAYCHECK_ARC_TRUSTED_SEALERS`,
`PAYCHECK_ALLOWED_ORIGINS`, `PAYCHECK_TRUSTED_PROXIES`, `PAYCHECK_TIMEZONE`, `PAYCHECK_HOLD_SCORE_THRESHOLD`. The
native library path comes from `PAYCHECK_NATIVE_LIB` (`paycheck/ml/native.py`) and the CLI's owner connection from
`PAYCHECK_ADMIN_DSN[_FILE]`. **Every other setting is a code default** that cannot be changed from the environment:
session idle/absolute lifetime (15 min / 8 h), lockout (5 failures, 15 min), login rate (10 per minute per client),
reveal limit, window and time-to-live (10 per 10 min, 120 s), `audit_checkpoint_every` (100), upload and page limits,
sandbox time and memory limits, DNS time-out and query budget, the high-value threshold. Changing one is a code
change and goes through review.

### Pre-flight checklist for a production-like deployment

| # | Check | Why |
|---|---|---|
| 1 | Root key ring generated for this deployment, held only in the secret store; `PAYCHECK_ACTIVE_KEY_ID` and `PAYCHECK_BLIND_INDEX_KEY_ID` set (§3) | T11, T20; the start-up check refuses the development key |
| 2 | `PAYCHECK_MODEL_PUBLIC_KEY_FILE` set to the release key; `PAYCHECK_MODEL_ALLOWED_SHA256` lists the deployed manifest digest (§3.4) | T13; rollback protection |
| 3 | `PAYCHECK_DNS_MODE=live` with `PAYCHECK_DNS_NAMESERVERS` pointing at a local caching, validating resolver; `PAYCHECK_REGISTRY_MODE=rdap` (or `off`) | T01, T31; latency budget ([`ARCHITECTURE.md`](ARCHITECTURE.md) §7) |
| 4 | `PAYCHECK_TRUSTED_AUTHSERV_IDS` and `PAYCHECK_BOUNDARY_MTA_HOSTS` name the organisation's real boundary MTA (the defaults are the fictitious `mx.harbourside-accounts.example`) | T04, C08 |
| 5 | Decide the e-mail trust mode: `arc-required` with `PAYCHECK_ARC_TRUSTED_SEALERS` set to the boundary MTA's ARC signing domain, once that MTA seals inbound mail; otherwise accept the documented residual of `uploaded-headers` ([ADR-010](adr/ADR-010-independent-email-authentication-arc.md)) | T43, C57 |
| 6 | `PAYCHECK_ALLOWED_ORIGINS` is the single public `https://` origin; `PAYCHECK_TRUSTED_PROXIES` (and uvicorn's `FORWARDED_ALLOW_IPS`) is the proxy's fixed address only | T15, T30 |
| 7 | **Parser peer allow-list.** Give the parser service the API's uid: `--allowed-uid 10001` on its command line or `PAYCHECK_PARSER_SERVICE_ALLOWED_UIDS=10001` in its environment. The shipped `deploy/docker-compose.yml` sets neither, so the service accepts only its own uid (10002) and every upload fails closed as `ANALYSIS_FAILED` ([`TRACEABILITY.md`](TRACEABILITY.md) §6) | C44 |
| 8 | TLS certificates from the organisation's CA for the proxy and PostgreSQL (the scripts make self-signed development certificates) | TB1, TB4 |
| 9 | Host clock synchronised (NTP/chrony) | TOTP (RFC 6238) and audit timestamps |
| 10 | Host prerequisites of [`deploy/README.md`](../deploy/README.md) §8: user-namespace remapping, AppArmor/SELinux, egress filtering, ideally gVisor for the parser; encrypted volumes for `appdata` and `quarantine` (plaintext files, [`ARCHITECTURE.md`](ARCHITECTURE.md) §6) | T33, R5 |
| 11 | Schedules installed: checkpoint and verification (§5), retention (§7), backups (§8); log shipping to the SIEM (§9) | T12, storage limitation |
| 12 | PostgreSQL `log_statement` is `none` or `mod` while role passwords are set (§4.1) | the password appears in the statement text |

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
   (drift or tampering).
4. Restart the API; check `/api/health`, the start-up log line for the model (§6.4) and the console's model card.

## 3. Keys

### 3.1 Inventory

| Key | Where it lives | Created by | Protects | Rotation |
|---|---|---|---|---|
| Root key ring (`<id>:<base64 32 bytes>`, comma-separated) | secret file `PAYCHECK_ROOT_KEYS_FILE`, API container only | `paycheck keys generate-root` | HKDF-SHA-256 parent of every server key: field encryption, blind indexes, signing-key wrap, checkpoint and export signing ([`SECURITY.md`](SECURITY.md) §2) | add an id, switch `PAYCHECK_ACTIVE_KEY_ID` (§3.2); old ids cannot be retired (§3.3) |
| Blind-index key id | `PAYCHECK_BLIND_INDEX_KEY_ID` (an id in the ring) | — | equality look-ups of accounts and phone numbers | **do not change** (§3.3) |
| Model-signing private key (Ed25519, PKCS#8 PEM) | **offline**: release officer's encrypted medium; optionally passphrase-protected (`PAYCHECK_MODEL_KEY_PASSPHRASE`) | `paycheck keys generate-model-signing --out FILE` or `python -m paycheck.ml.export keygen --out FILE` | model bundle manifests (`PAYCHECK-MODEL-MANIFEST-V1`) | new key pair → re-sign the bundles in service, update the public key |
| Model-signing public key | `PAYCHECK_MODEL_PUBLIC_KEY_FILE` | printed by the generator, or `python -m paycheck.ml.export pubkey --key FILE` | verification before parsing | with the private key |
| Per-user approval keys (Ed25519) | `user_signing_key`, wrapped by Argon2id(password) and the ring | the user's first own password | approval statements ([ADR-005](adr/ADR-005-password-bound-approval-keys.md)) | re-wrapped automatically; key pair replaced only after revocation (§3.5) |
| DB role passwords and DSNs | secret files (`db_app_url`, migrator DSN) | `scripts/gen-dev-secrets.sh` (development) / platform | TB4 | `paycheck db set-role-password` (§4.1) |
| TLS keys (proxy, PostgreSQL) | deployment secrets | `scripts/gen-dev-cert.sh` (development) / organisation CA | TB1, TB4 | before expiry (§9) |
| Backup recipient certificate / private key | certificate on the backup host; **private key offline** | organisation CA | backup confidentiality (§8) | new certificate; keep old private keys while their backups are retained |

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
prefer `--out`. After the restart, new ciphertexts, new approval-key wraps, checkpoints and payment manifests use the
new id. Existing approval keys are re-wrapped under the new server key the next time each user signs in
(`auth.signing_key.rewrapped`). Old ciphertexts stay readable because each `PCE1` value names its key id.

### 3.3 What cannot be rotated yet

* **Retiring an old key id is not supported.** There is no re-encryption command (`paycheck/crypto/aead.py` has a
  `reencrypt_field` helper, but nothing calls it), and the column grants and `mandate_guard` prevent the application
  from rewriting most ciphertext columns in place. Removing an id from the ring therefore makes every value encrypted
  under it undecryptable, every checkpoint signed under it fail verification (`checkpoint_invalid`) and every payment
  manifest signed under it unverifiable. Keep every id that has ever been active. A re-encryption tool, run as the
  owner role, is a prerequisite for answering a suspected ring compromise ([`SECURITY.md`](SECURITY.md) §14).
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
weaker but validly signed bundle. An empty allow-list disables that protection. The native scorer is used only if
`libpaycheck_scorer.so` passes the ownership/permission checks and the parity probe; otherwise the Python scorer
serves the same bundle (`scorer=python` in the log).

### 3.5 Suspected compromise of a user's credentials or approval key

`paycheck user reset-password --username <name> --password-file <file>` revokes every session of the user and the
user's approval signing key, clears any lockout and forces a password change at the next login after the second
factor; a **new key pair** is created when the user sets their own password (`paycheck/auth/provisioning.py`). Revoked
keys cannot sign (`approval_guard`), but their earlier signatures remain verifiable, so the export will still pay what
the compromised key signed: list the invoices in `STAGE1_APPROVED` and `AUTHORISED` whose approvals used that key,
and reject any that cannot be confirmed independently (`POST /api/invoices/{id}/reject`). Resetting the authenticator
(`POST /api/admin/users/{id}/reset-mfa`) also revokes the signing key.

## 4. Migrations, seeding and users

### 4.1 Database roles and migrations

| Step | Command | Notes |
|---|---|---|
| Cluster roles (once per cluster) | `paycheck db bootstrap-roles` | idempotent; runs `db/bootstrap_roles.sql` with `PAYCHECK_ADMIN_DSN` |
| Database | `CREATE DATABASE paycheck OWNER paycheck_owner` | the container init script does this (`deploy/postgres/initdb/10-paycheck.sh`) |
| Schema | `paycheck db migrate` | one transaction, `SET ROLE paycheck_owner`, checksum drift check, reference data synchronised from `paycheck/contracts.py` |
| Login passwords | `paycheck db set-role-password --role paycheck_app\|paycheck_auditor [--password-file F]` | sends `ALTER ROLE … PASSWORD '<literal>'`: with `log_statement = ddl` or `all` the password is written to the server log, so lower it first or set the password as a SCRAM verifier out of band |

Migration `0004_encrypted_free_text.sql` refuses to run while plaintext correction reasons or approval comments
exist, because they cannot be encrypted inside SQL. To discard them deliberately for that one run:
`PGOPTIONS="-c paycheck.discard_legacy_free_text=on" paycheck db migrate`. Migration `0005` adds the payment-file
retention rule and `payment_batch.file_purged_at` (§7).

### 4.2 Seeding (development and staging only)

`paycheck seed --ledger data/fixtures/ledger_seed.json --users-out var/seed-users.json` loads the synthetic supplier
ledger through the owner connection (historical imports are owner-only, DB-9) and creates one development user per
role. It needs both `PAYCHECK_ADMIN_DSN` and `PAYCHECK_DATABASE_URL`. The users file holds generated passwords: keep
it out of version control and delete it after the session.

### 4.3 Users and roles

* **First administrator:** `paycheck user create --username … --display-name … --role SYSTEM_ADMIN
  [--password-file F]` (prompted when no file is given). Up to two roles per user; the toxic pairs of DB-7 are refused.
* **Everyone else:** through the console's administration page (`/api/admin/users`, role `SYSTEM_ADMIN`). An
  administrator cannot change their own roles; every grant and revocation is audited (`admin.role.granted`,
  `admin.role.revoked`, refusals `admin.sod.denied`).
* **First login:** an administrator-set password must be changed. Not yet enrolled: password → change → TOTP
  enrolment → `mfa_verified`. Enrolled (after a reset): password → TOTP → change. The holder of only the temporary
  password can therefore never set the account's password.
* **Break-glass reset:** `paycheck user reset-password` (§3.5); `POST /api/admin/users/{id}/reset-mfa` for a lost
  authenticator; `POST /api/admin/users/{id}/unlock` to end a lockout early; `POST /api/admin/users/{id}/deactivate`
  for leavers (sessions and the approval key are revoked).
* **Revoking FINANCE_APPROVER** from a user who checked an invoice that is not yet paid makes the export refuse that
  invoice (`checker_role`, §6.2): re-approve it with another checker first.
* Review the user list and role assignments monthly (security auditor); one administrator can create two colluding
  identities (T36), which only this review and HR-driven provisioning catch.

## 5. Audit checkpoints and verification

### 5.1 How the evidence is kept

Every audit event is chained, `hash_n = SHA-256("PCAUDIT1" ‖ hash_{n−1} ‖ payload_n)`, under a transaction-scoped
advisory lock, and the database itself checks each link (`audit_append_guard`). A **checkpoint** is an Ed25519
signature, with the ring's checkpoint key, over `(seq, head_hash, created_at, key_id)` of the committed head. It is
stored in `audit_checkpoint` and appended to the witness file `<data_dir>/checkpoints/witness.jsonl` (in the container
stack `/var/lib/paycheck/checkpoints/witness.jsonl` on the `appdata` volume). The application creates one automatically
whenever the committed head is 100 events (`audit_checkpoint_every`) past the last one.

Events after the newest checkpoint are protected only by the database's own triggers and privileges: a superuser who
rewrites or truncates them, and recomputes the stored hashes, is not detected until a checkpoint covering that range
is compared — and **a checkpoint signs the head it finds without re-verifying the chain** (`AuditChain.create_checkpoint`),
so a tail rewritten before the next checkpoint would be certified ([`SECURITY.md`](SECURITY.md) §6). The schedule below
therefore verifies first and signs only a verified head.

### 5.2 Schedule

```cron
# /etc/cron.d/paycheck-audit  (container stack; for a bare install drop the "docker compose … exec -T api" prefix)
*/5 * * * *  paycheck  docker compose -f /opt/paycheck/deploy/docker-compose.yml exec -T api sh -c 'paycheck audit verify >/dev/null && paycheck audit checkpoint'
17 2 * * *   paycheck  docker compose -f /opt/paycheck/deploy/docker-compose.yml exec -T api paycheck audit verify > /var/log/paycheck/audit-verify-$(date +\%F).json
```

* Every five minutes bounds the unsigned window to five minutes of events (or 100 events, whichever comes first);
  because `verify` exits non-zero on any problem, no checkpoint is signed over a damaged chain. Full verification is
  O(n) in the number of events (streamed in batches); if it becomes too slow for a five-minute cycle, keep the
  five-minute `checkpoint` and the daily full `verify`, and accept the rewrite-then-certify window between them.
* Copy each new witness line off the host (append-only object storage with Object Lock, or a log service the
  application cannot delete from). The witness file on the same volume is a local stand-in for an external witness:
  it defeats a database-only attacker, not one who also controls the host.
* Both commands append their own audit events (`audit.checkpoint.created`, `audit.verified`); the security auditor
  can do the same from the console (`POST /api/audit/checkpoints`, `GET /api/audit/verify`).

### 5.3 Reading a verification report

`paycheck audit verify` prints a JSON report and exits **0** (chain intact), **3** (integrity problem) or **1**
(operational error, e.g. database unreachable). Problem kinds (`paycheck/audit/verify.py`):

| Kind | Meaning | Typical cause |
|---|---|---|
| `hash_mismatch` | stored hash ≠ recomputed hash, or an indexed column disagrees with the hashed payload | payload or column edited with triggers disabled |
| `link_broken` | `prev_hash` ≠ hash of the preceding event | event inserted or replaced |
| `gap` | sequence number missing | event deleted |
| `checkpoint_invalid` | signature does not verify under the ring's checkpoint key for its key id, or a malformed witness line | forged checkpoint; **or a key id removed from the ring** (§3.3) |
| `checkpoint_mismatch` | checkpoint head ≠ chained hash recomputed from payloads | tail rewritten after the checkpoint |
| `truncated` | a checkpoint or the recorded head is beyond the last event | tail deleted |

Any exit 3 starts the playbook in §6.3.

## 6. Incident response

The playbooks follow the preparation → detection and analysis → containment, eradication and recovery → post-incident
structure of NIST SP 800-61 Rev. 3 and ISO/IEC 27035-1:2023. In every case: **preserve before you repair** (database
snapshot, copy of the witness file and logs, hashes recorded), keep a timeline, and remember that an incident touching
supplier or staff personal data may be a personal-data breach reportable to the ICO within 72 hours (UK GDPR Art. 33;
the DPIA and register are in [`governance/`](governance/README.md)). Attempted payment diversion is reported to the
bank and to Action Fraud.

### 6.1 Call-back DENIED (attempted mandate fraud)

*Detection.* `security.callback_denied` (severity `critical`) — the genuine supplier, phoned on the number on file,
says they did not send these bank details. The system has already contained it: the invoice is `REJECTED`, a
`PROPOSED` payee mandate is `REJECTED` (its keyed blind index keeps feeding rule R7, so the same account scores ≥ 95 on
any future invoice of any supplier), and nothing can be paid.

1. **Confirm and scope** (security auditor): open the invoice's evidence — provenance verdict, lookalike findings,
   document risk flags, rule hits — and search the audit trail for other invoices from the same sender domain or the
   same destination account (the mandate view shows other suppliers sharing the account).
2. **Contain further**: if the e-mail was genuinely authenticated (`dmarc=pass`), the supplier's mailbox is probably
   compromised (T03): tell the supplier through the verified contact, and hold all invoices from that supplier until
   the supplier confirms their mailbox is clean. If a lookalike domain was used, block it at the mail gateway.
3. **Report**: the bank (account details of the mule account), Action Fraud, and internally per policy. Do not share
   the decrypted account details by e-mail.
4. **Recover**: no system change is needed. A genuine replacement invoice is uploaded fresh.
5. **Learn**: if the invoice reached `HELD` only because of the mandate-change rule (score below the model's
   threshold otherwise), add it to the evaluation set for the next model release.

If a `DENIED` was recorded for an **ACTIVE** mandate (the supplier denies the invoice, not the account), only the
invoice is rejected; check for duplicate or fabricated invoices.

### 6.2 `security.signature_invalid` at export or download

*Detection.* `POST /api/exports` fails with `500 INTEGRITY_FAILURE` and **the whole batch is refused**; a separate
transaction appends `security.signature_invalid` for each failing invoice with PII-free problem codes
(`paycheck/policy/verification.py:payment_problems`): `missing_stage1`, `missing_stage2`, `signature_invalid`,
`statement_mismatch`, `stale_assessment`, `same_approver`, `uploader_is_checker`, `checker_role`, `callback_missing`,
`verifier_is_checker`, `acknowledgement_missing`, `terms_incomplete`. At download, a file whose SHA-256 or manifest
signature does not verify is refused the same way.

1. **Do not work around it.** Exclude nothing and retry nothing until the cause is known: the check exists because a
   database insider may have changed the amount, payee or acknowledgements after sign-off (T10, ADV5).
2. **Classify** by problem code:
   * `checker_role` alone — the checker lost `FINANCE_APPROVER` after signing (an administrative change, §4.3).
     Confirm with the administrator; another approver re-approves after the invoice is moved back.
   * `signature_invalid`, `statement_mismatch`, or any DB-2/DB-3/DB-10 code (`same_approver`, `uploader_is_checker`,
     `callback_missing`, `verifier_is_checker`, `acknowledgement_missing`) — the database no longer matches what was
     signed, or the triggers were bypassed. **Treat as a security incident (ADV5).**
3. **Preserve**: snapshot the database; run `paycheck audit verify` (§5.3) and keep the report; record who held owner
   or superuser access since the approvals (`approval.signed` events give the time window).
4. **Analyse**: compare the stored statement (canonical JSON, `approval.statement`) with the current rows; the
   statement names the amount, payee mandate MAC, supplier and assessment that were signed. A difference identifies
   the altered column. `pg_stat_activity` history, PostgreSQL logs and the host's access logs identify the session.
5. **Recover**: reject the affected invoices (`POST /api/invoices/{id}/reject`; a terminal state) and have the
   supplier's invoice uploaded and approved again from scratch. Export the remaining invoices in a new batch.
6. **Download failures**: the CSV on disk no longer matches its signed manifest. Do not upload it to the bank. The
   batch's items and manifest in the database are authoritative; investigate host access to `<data_dir>/exports`.

### 6.3 Audit chain verification failure (exit status 3)

1. **Stop the checkpoint schedule** (§5.2) and do not sign anything: a checkpoint would certify the damaged head.
2. **Preserve**: database snapshot; copies of `witness.jsonl` and of the off-host witness copies; the verification
   JSON; PostgreSQL logs. Record SHA-256 digests of all of them.
3. **Locate**: the report gives the first affected `seq` per problem. The last checkpoint *before* it is trustworthy
   evidence for everything up to its `seq`; the off-host witness copy is authoritative if the database's checkpoint
   rows were deleted (`truncated`).
4. **Determine the cause**: `checkpoint_invalid` on old checkpoints only, right after a ring change, means a key id
   was removed (§3.3) — restore the ring entry; this is a configuration error, not tampering. Every other kind means
   the evidence was altered outside the application: escalate as a security incident, suspend superuser and owner
   access, and review who could connect as such.
5. **Reconstruct**: restore the most recent backup taken before the first affected event into a scratch database and
   verify it (§8.2); events after that point are re-established from the business tables, application logs and the
   off-host witness. The chain itself cannot be "repaired" — append-only triggers forbid edits — and must not be: the
   damaged chain is evidence.
6. **Recover**: resume the schedule only after a clean `verify`; record the incident in the risk register.

### 6.4 Model rejected at start-up

*Detection.* `security.model_rejected` with `reason` `integrity` (bad signature, file hash, schema, feature-schema
hash or rollback allow-list) or `configuration` (no public key), and the log line
`model bundle rejected (<reason>): <detail>; running in rules-only mode`. The service never scores with an unverified
model and never retries silently; the model card reports rules-only mode.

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
| `payment_export` | 90 days (from batch creation) | delete the payment CSV; set `payment_batch.file_purged_at`; batch, items, manifest and signature remain; later downloads are refused (`404`, `export.download_refused`) |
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

## 8. Backups and restore test

### 8.1 Backups (`scripts/backup.sh`)

```bash
PAYCHECK_ADMIN_DSN=… PAYCHECK_BACKUP_CERT=/etc/paycheck/backup-recipient.pem \
PAYCHECK_DATA_DIR=/var/lib/paycheck scripts/backup.sh /var/backups/paycheck
```

The script writes three files per run: a custom-format `pg_dump` of the `paycheck` schema (business data, audit chain
and checkpoints), a tar of `quarantine/`, `pages/`, `exports/` and `checkpoints/`, both encrypted to the recipient
certificate as CMS authenticated-enveloped data with AES-256-GCM (RFC 5083, RFC 5084), and a SHA-256 manifest. The
backup host holds only the certificate; the private key is offline, so a compromised application host cannot read old
backups. Local copies older than `PAYCHECK_BACKUP_RETENTION_DAYS` (35) are deleted.

**3-2-1** (NCSC; ISO/IEC 27001:2022 A.8.13): the script makes the first copy; the schedule must copy it to a second
medium and to one off-site, immutable location (object storage with Object Lock in compliance mode). Keys are never in
a backup: the root ring and the model-signing key are escrowed separately (§3.1), and a backup is useless without the
ring.

Caveats an operator must know:

* The dump contains the schema only: **cluster roles are not included**; run `paycheck db bootstrap-roles` on any
  server you restore to.
* The database dump and the file archive are taken one after the other, not as one snapshot; a file uploaded or
  purged in between makes the two differ slightly. Run the backup in a quiet period (for example 02:00, before the
  retention job).
* `tar` runs with `--ignore-failed-read` and its error output discarded, so an unreadable file is skipped silently:
  check the archive's file count against the data directory in the restore test.
* A restore brings back data that retention has deleted since the backup: **run `paycheck retention run` immediately
  after any restore** so that storage limitation still holds. Backups themselves are kept 35 days, which bounds how
  long purged data survives in them.

### 8.2 Restore test (`scripts/restore-test.sh`)

Monthly, and after every change to the backup procedure, on an isolated host holding the offline private key:

```bash
source .venv/bin/activate                               # the script runs `python3 -m paycheck.cli` and psycopg
export PAYCHECK_ROOT_KEYS_FILE=/secure/root-ring        # needed to verify the checkpoint signatures
export PAYCHECK_ACTIVE_KEY_ID=<id> PAYCHECK_BLIND_INDEX_KEY_ID=<id>   # ids present in that ring
PAYCHECK_ADMIN_DSN=postgresql://admin@scratch/postgres paycheck db bootstrap-roles
PAYCHECK_RESTORE_ADMIN_DSN=postgresql://admin@scratch/postgres PAYCHECK_BACKUP_KEY=key.pem \
PAYCHECK_BACKUP_CERT=cert.pem scripts/restore-test.sh /backups/paycheck-db-<stamp>.dump.cms
```

The script checks the archive against its manifest, decrypts it (GCM authentication fails on any modification),
restores it into a fresh scratch database and runs `paycheck audit verify` against it; the scratch database is dropped
on exit. Without the ring the verification reports every checkpoint as `checkpoint_invalid`. The witness is verified
only if `PAYCHECK_DATA_DIR` points at a restored `checkpoints/` directory; decrypt the file archive the same way
(`openssl cms -decrypt …`) and check its contents. Record the date, archive, event count and result of every test.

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
| `security.signature_invalid` | audit | any | §6.2 |
| `security.model_rejected`, model card in rules-only mode | audit, log, `GET /api/analytics/model` | any | §6.4 |
| `audit.verified` with `ok=false`; `paycheck audit verify` exit ≠ 0 | audit, cron | any | §6.3 |
| Age of the newest checkpoint | `GET /api/audit/checkpoints` | > 15 min while events are written | the schedule has stopped (§5.2) |
| `auth.login.failed`, `auth.lockout`, `auth.mfa.failed`, `auth.stepup.failed` | audit | bursts per user or per client network (`client_net`) | password spraying, credential stuffing, lockout abuse (T05, T30) |
| `access.denied`, `admin.sod.denied`, `approval.denied`, `mandate.activation_denied` | audit | any repeated pattern | probing of access control or segregation of duties (T35, T36) |
| `bank_details.revealed`, `bank_details.reveal_refused`, `bank_details.page_revealed`, `bank_details.page_reveal_refused` | audit | refusals; a user revealing far more than peers | snooping (T21) |
| `admin.role.granted`, `admin.user.created`, `admin.password.reset`, `admin.mfa.reset` | audit | outside change windows | privileged changes (T19, T36) |
| `invoice.analysis_failed` by reason (`timeout`, `resource_limit`, `schema_violation`, `bad_preview`, …) | audit | a rise, or any `schema_violation`/`bad_preview` | hostile documents or a sandbox problem (T28, T33) |
| `latency_ms`, `parser_ms` in `invoice.analysed` | audit | p95 > 3 s | DNS, sandbox or database pressure ([`ARCHITECTURE.md`](ARCHITECTURE.md) §7) |
| `export.download_refused` | audit | unexpected | attempts to fetch a purged payment file |
| `network-isolation-unavailable` warning | API log | any, in `subprocess` mode | the sandbox runs without its own network namespace |
| HTTP 429 and 413 at the proxy | nginx JSON log | sustained | flooding (T29) |
| `/api/health`, container health, restarts | Docker | failing | availability (A5) |
| TLS certificate and backup-certificate expiry | host | < 30 days | outage; `backup.sh` refuses an expired certificate |
| Free space on the data and backup volumes; witness file growth | host | < 20 % free; witness not growing | storage exhaustion; stopped checkpoints |
| Backup job and monthly restore test | cron, records | missed | §8 |
