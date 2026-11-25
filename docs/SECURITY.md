# PayCheck security architecture

*Team Sentinel, CITY2165 (CITY2163 defensive application; CITY2162 risk treatment evidence). This document describes
the security design **as implemented** on 25 November 2026. Every mechanism below is named by the file and
function, trigger or setting that implements it; claims about verification point at
[`TRACEABILITY.md`](TRACEABILITY.md). The threats (`T01`–`T43`), controls (`C01`–`C57`) and database invariants
(`DB-1`–`DB-10`) are defined in [`THREAT_MODEL.md`](THREAT_MODEL.md). The vulnerability disclosure policy and the
Semester 2 Rules of Engagement are in the repository-root [`SECURITY.md`](../SECURITY.md); container hardening is
justified flag by flag in [`deploy/README.md`](../deploy/README.md).*

## Contents

1. [Design principles](#1-design-principles)
2. [Cryptographic architecture and key hierarchy](#2-cryptographic-architecture-and-key-hierarchy)
3. [Passwords, MFA and sessions](#3-passwords-mfa-and-sessions)
4. [Authorisation and separation of duties](#4-authorisation-and-separation-of-duties)
5. [Approval signatures](#5-approval-signatures)
6. [Tamper-evident audit chain](#6-tamper-evident-audit-chain)
7. [Hostile-document sandbox](#7-hostile-document-sandbox)
8. [Email trust model (T43)](#8-email-trust-model-t43)
9. [Model supply chain](#9-model-supply-chain)
10. [Database least privilege and invariants](#10-database-least-privilege-and-invariants)
11. [Web hardening](#11-web-hardening)
12. [Secrets in deployment](#12-secrets-in-deployment)
13. [OWASP ASVS 4.0.3 Level 2 summary](#13-owasp-asvs-403-level-2-summary)
14. [Residual risks](#14-residual-risks)
15. [References](#15-references)

## 1. Design principles

| Principle | How it shows up in PayCheck |
|---|---|
| **Controls that do not depend on detection.** APP fraud is defeated by verifying the payee, not by recognising the fraudster. | Every change of payee details is held for an out-of-band call-back to the number already on file (C06: rule `R1_BANK_CHANGE` plus payee policy P-1 in `paycheck/ingest/analysis.py:AssessmentOutcome.hold_required`), whatever the model says. The ML score can raise risk but never lower a rule floor (C53, `paycheck/risk/engine.py:assess`). |
| **Defence in depth across trust boundaries.** | Each workflow rule is checked in Python first (precise error) and again by a PostgreSQL trigger (§10); approvals are additionally re-verified cryptographically at export (§5). |
| **Fail closed.** | Unverifiable model → explicit rules-only mode and `security.model_rejected` (§9); any sandbox anomaly → `ANALYSIS_FAILED` (§7); redaction errors never fall back to the unredacted image (§7); a refused re-verification refuses the *whole* payment batch (§5). |
| **Untrusted until validated.** | The sandbox's output is parsed as hostile (`paycheck/document/validate.py:validate_worker_output`); uploaded `.eml` headers are untrusted unless sealed by our own MTA (§8); model bytes are parsed only after their signature verifies (§9). |
| **Immutable stores hold no personal data.** | The audit chain's PII guard (`paycheck/audit/pii.py`) makes it mechanically impossible to write names, bank details, contact data or full IP addresses into an append-only log that UK GDPR erasure could never touch (§6). |
| **Standards over invention.** | Only reviewed primitives from `cryptography` (OpenSSL 3) and `argon2-cffi` are used (`paycheck/crypto/__init__.py`); email authentication follows RFC 7208/6376/7489/8617/8601; the web layer follows OWASP ASVS 4.0.3 Level 2 (§13). |

## 2. Cryptographic architecture and key hierarchy

### 2.1 Primitives

| Use | Construction | Implementation | Standard |
|---|---|---|---|
| Field encryption | AES-256-GCM, random 96-bit nonce, context-bound AAD | `paycheck/crypto/aead.py` | NIST SP 800-38D |
| Key derivation | HKDF-SHA-256, fixed salt `paycheck-kdf-salt-v1`, info `paycheck/v1/<purpose>` | `paycheck/crypto/keys.py:Keyring.subkey` | RFC 5869 |
| Blind indexes | HMAC-SHA-256 over a canonical value | `paycheck/crypto/blind_index.py` | RFC 2104, FIPS 198-1 |
| Signatures | Ed25519, domain-separated (`domain ‖ 0x00 ‖ message`) | `paycheck/crypto/signing.py:sign`, `verify` | RFC 8032 |
| Password hashing and password-derived keys | Argon2id (default m = 64 MiB, t = 3, p = 4) | `paycheck/auth/passwords.py`, `paycheck/crypto/signing.py:_password_key` | RFC 9106 §4 (second recommended option) |
| Second factor | TOTP, HMAC-SHA-1, 6 digits, 30 s, ±1 step | `paycheck/auth/totp.py` | RFC 6238, RFC 4226 |
| Hashing / content addressing | SHA-256 | audit chain, storage names, statement digests | FIPS 180-4 |
| Canonical serialisation of anything hashed or signed | sorted-key, compact UTF-8 JSON; floats rejected | `paycheck/canonical.py:canonical_json` | strict subset of RFC 8785 |
| Randomness | `secrets` / `os.urandom`; `gen_random_uuid()` in PostgreSQL | throughout | — |

### 2.2 Key hierarchy

```mermaid
flowchart TB
  subgraph RING["Root key ring (PAYCHECK_ROOT_KEYS_FILE) — 32-byte keys by key id, held only by the API container"]
    RK["root_keys[key_id]<br/>active_key_id for new writes<br/>blind_index_key_id fixed"]
  end
  RK -->|"HKDF-SHA256 info=paycheck/v1/field-encryption"| FE["AES-256-GCM field key<br/>bank details, contact data, free text, TOTP secrets"]
  RK -->|"HKDF info=.../blind-index/bank-account"| BIA["HMAC key: payee account blind index"]
  RK -->|"HKDF info=.../blind-index/phone"| BIP["HMAC key: phone blind index"]
  RK -->|"HKDF info=.../signing-key-wrap"| WR["AES-256-GCM outer wrap (server pepper)"]
  RK -->|"HKDF info=.../audit-checkpoint-signing"| CP["Ed25519 checkpoint key (deterministic)"]
  RK -->|"HKDF info=.../export-signing"| EX["Ed25519 payment-batch key (deterministic)"]
  PW["User password (NFKC)"] -->|"Argon2id + per-key salt"| IN["AES-256-GCM inner wrap"]
  IN --> UK["Per-user Ed25519 approval key<br/>(user_signing_key.wrapped_private_key)"]
  WR --> UK
  MK["Model-signing Ed25519 key<br/>offline, never on the server"] -.->|"public key only: PAYCHECK_MODEL_PUBLIC_KEY"| MV["Bundle verification"]
```

* **Purpose separation.** `paycheck/crypto/keys.py:PURPOSES` registers every HKDF purpose; an unregistered purpose
  is a `ConfigurationError`. A weakness in one use (for example the equality leakage of blind indexes) cannot be
  leveraged against another. The registered purpose `totp-secret` is not used: TOTP secrets are encrypted with the
  `field-encryption` key and separated by their AAD (`mfa_totp|secret_ct|<user public_id>`).
* **Deterministic server signing keys.** The checkpoint and export keys are Ed25519 keys whose 32-byte seeds are HKDF
  outputs (`Keyring.signing_key`), so they need no storage of their own and are rotated with the root key. A
  consequence for operations: an old key id must stay in the ring for as long as checkpoints, payment batches or
  ciphertexts made under it must be verified or decrypted ([`OPERATIONS.md`](OPERATIONS.md) §3).
* **Keys outside the ring.** The model-signing key is generated offline (`paycheck keys generate-model-signing` or
  `python -m paycheck.ml.export keygen`; PKCS#8 PEM, mode 0600, `O_EXCL`) and used only by `make train`; serving holds
  the public key. TLS keys for the proxy and the database are separate deployment secrets (§12).
* **No KMS/HSM.** The ring is a secret file read by the API process (ASVS 6.4.1/6.4.2 not met, §13). Envelope
  encryption under a cloud KMS or an HSM is the recommended production change ([`THREAT_MODEL.md`](THREAT_MODEL.md) §8).

### 2.3 Field-level authenticated encryption with context-bound AAD

Ciphertext format (`paycheck/crypto/aead.py`): `b"PCE1" ‖ len(key_id) ‖ key_id ‖ nonce(12) ‖ ciphertext ‖ tag(16)`.
The associated data is

```
AAD = "paycheck-field-v1|" + table + "|" + column + "|" + owner_id      (FieldContext.aad)
```

where `owner_id` is the row's application-generated public UUID (fields of an invoice use
`<invoice public_id>.<field name>`, `paycheck/ingest/fields.py:field_context`). A database insider who copies a
fraudster's encrypted account number into a trusted supplier's mandate, or moves a ciphertext between columns, makes
decryption fail with `IntegrityFailure` instead of silently substituting data (T11). Parts containing `|` are refused,
so the AAD encoding is unambiguous (`tests/foundation/test_crypto_canonical.py::test_field_context_rejects_ambiguous_parts`).

**Encrypted at rest (database).** `bank_mandate.{sort_code,account_number,iban,account_name,evidence}_ct`;
`supplier_contact.{phone,contact_name}_ct`; `extracted_field.value_ct` for `contracts.ENCRYPTED_FIELDS` (sort code,
account number, IBAN, account name, phone, e-mail); `field_correction.{old,new}_value_ct`, `reason_ct`;
`callback_verification.{spoke_to,notes}_ct`; `invoice_rejection.reason_ct`; `approval.comment_ct` (migration 0004);
`mfa_totp.secret_ct`; `user_signing_key.wrapped_private_key` (§5).

**Not encrypted.** Supplier legal/trading names, VAT and company numbers, invoice numbers, dates and amounts, and the
non-confidential extracted fields are plaintext columns. The e-mail sender address, display name and subject are
plaintext until the 90-day retention purge. Files outside the database — quarantined originals and `.eml` files, PNG
page previews and payment CSVs — are plaintext protected by file-system permissions only (0600 files in 0700
directories, `paycheck/ingest/storage.py`) and bounded by retention: `.eml` files and payment CSVs are deleted after
90 days (migration `0005` added the `payment_export` rule and `payment_batch.file_purged_at`), originals and previews
after six years; see [`ARCHITECTURE.md`](ARCHITECTURE.md) §6 for where bank details exist in clear.

**Nonce budget.** With random 96-bit IVs, NIST SP 800-38D §8.3 limits a key to 2³² invocations. PayCheck encrypts a
few dozen values per invoice; even 10⁶ invoices a year stays three orders of magnitude below the limit, and setting a
new `PAYCHECK_ACTIVE_KEY_ID` resets the count for new writes. The `field_name.encrypted` flag is reference data only;
the rule that confidential fields are stored as ciphertext is enforced by `paycheck/ingest/fields.py:write_field`,
not by a database constraint.

### 2.4 Keyed blind indexes

`bank_mandate.account_bidx` and `supplier_contact.phone_bidx` are `HMAC-SHA-256(k_purpose, canonical value)`
(`paycheck/crypto/blind_index.py`). The canonical account key makes a GB IBAN equal to its embedded sort code and
account (`paycheck/banking.py:BankDetails.canonical_account_key`). They answer "is this destination account used by
another supplier?" (mule detection, R7) and "is this number on file?" without decrypting every row.

*Why keyed:* a UK account identity (6-digit sort code + 8-digit account) has at most 10¹⁴ values, so an unkeyed SHA-256
index could be inverted from a database dump by exhaustive search; with HMAC the attacker also needs the key ring.
*Accepted leakage:* equality and frequency of accounts across rows — exactly the signal the fraud features need. The
blind-index key id (`PAYCHECK_BLIND_INDEX_KEY_ID`) is deliberately not rotated with the active key: changing it requires
recomputing every index, and `mandate_guard` forbids changing `account_bidx` on ACTIVE or PROPOSED mandates even for
the owner role ([`OPERATIONS.md`](OPERATIONS.md) §3).

### 2.5 Signature domains

| Domain (`paycheck/crypto/signing.py:DOMAINS`) | Signer | Verified by |
|---|---|---|
| `PAYCHECK-APPROVAL-V1` | per-user approval key (§5) | `paycheck/policy/verification.py:signature_valid`, at every read and before export |
| `PAYCHECK-AUDIT-CHECKPOINT-V1` | HKDF checkpoint key | `paycheck/audit/checkpoints.py:checkpoint_signature_problem` |
| `PAYCHECK-PAYMENT-BATCH-V1` | HKDF export key | `paycheck/export/manifest.py:verify_manifest`, and by anyone via `GET /api/exports/{id}/signature` |
| `PAYCHECK-MODEL-MANIFEST-V1` | offline model key | `paycheck/ml/serving.py:load_model_bundle` |

Every signature is over `domain ‖ 0x00 ‖ message`, so a signature made for one purpose can never be replayed as
another even if the message bytes coincide (`tests/foundation/test_crypto_canonical.py::test_signature_domain_separation`).

## 3. Passwords, MFA and sessions

### 3.1 Passwords (C10, C38)

* **Storage:** Argon2id with parameters from `Settings.password_hash`, 128-bit random salt, rehash-on-verify when
  parameters change (`PasswordService.needs_rehash`). Production refuses Argon2 memory below 19 MiB
  (`paycheck/config.py:Settings.validate_for_production`, the OWASP Password Storage Cheat Sheet minimum).
* **Policy (NIST SP 800-63B rev. 4):** at least 12 code points after NFKC normalisation, at most 1024; no composition
  rules or periodic expiry; a bundled blocklist of common/breached passwords matched on the whole password and its
  "core" (leetspeak undone, edge digits stripped) plus context words (service, organisation, username, display name);
  trivially predictable structures refused (`paycheck/auth/passwords.py:PasswordPolicy`).
* **Enumeration resistance:** every login attempt costs exactly one Argon2 verification — against the real hash, or a
  dummy hash for unknown, inactive or locked accounts (`PasswordService.verify(None, …)`, `burn`); errors are uniform
  and `423 ACCOUNT_LOCKED` is returned for unknown usernames exactly as for real ones (`PhantomLockout`).
* **No pepper** on password hashes (ASVS 2.4.5 not met; requested purpose `password-pepper`, security-core handoff §8).
  The approval-key wrap *is* peppered (§5).

### 3.2 Multi-factor authentication (C09)

TOTP is mandatory for every account. The 160-bit secret is encrypted at rest (§2.3) and shown only while enrolment is
unconfirmed; the QR code is generated locally (`segno`), never by a third-party service. A time-step is consumed with
the atomic statement `UPDATE mfa_totp SET last_used_step = s WHERE user_id = u AND last_used_step < s`, so of two
concurrent uses of one code exactly one succeeds and no earlier step can ever be replayed
(`tests/security/test_totp_service.py::test_concurrent_use_of_one_code_succeeds_exactly_once`). Candidate codes for the
whole window are compared with `hmac.compare_digest` without early exit.

### 3.3 Sign-in stages and the forced password change

```mermaid
stateDiagram-v2
    [*] --> anonymous
    anonymous --> password_verified: password OK, TOTP enrolled
    anonymous --> mfa_enrolment: password OK, no authenticator
    anonymous --> password_change_required: admin-set password, no authenticator
    password_verified --> mfa_verified: TOTP OK
    password_verified --> password_change_required: TOTP OK, admin-set password pending
    password_change_required --> mfa_verified: new password, MFA already passed
    password_change_required --> mfa_enrolment: new password, no authenticator yet
    mfa_enrolment --> mfa_verified: authenticator confirmed
    mfa_verified --> [*]: logout, idle 15 min, absolute 8 h
```

Every transition rotates the session token (`paycheck/auth/sessions.py:SessionManager.rotate`). An administrator-set
password (`app_user.must_change_password`, migration 0002) must be replaced before anything else is reachable
(`403 PASSWORD_CHANGE_REQUIRED`). For an account that already has an authenticator (a password reset), the TOTP comes
*first*, so the temporary password alone — known to the administrator, exposed in transit — can never choose the
account's password (`tests/api/test_auth_password_change.py::test_temporary_password_alone_never_reaches_the_password_change`).
Completion of the second factor is an explicit, set-once fact of the session row (`user_session.mfa_verified_at`,
migration 0010), refused in Python (`MfaRequired`) and by the CHECK `user_session_mfa_before_verified`.
The approval signing key is created at the user's own first password, or deferred to the forced change, so it is never
wrapped with a password someone else knew.

### 3.4 Sessions (C12)

| Property | Implementation |
|---|---|
| Token | `secrets.token_urlsafe(32)` (256 bits); only `SHA-256(token)` is stored (`user_session.token_hash`) |
| Cookie | `__Host-paycheck_session`; `Secure; HttpOnly; SameSite=Strict; Path=/`; no `Domain` (`paycheck/api/deps.py:set_session_cookie`); `create_app` refuses a cookie name without `__Host-` |
| Lifetimes | idle 15 min (sliding), absolute 8 h, pre-MFA stages 15 min from login and not extended (`Settings.session_*`); the application role has no UPDATE grant on `created_at`/`absolute_expires_at`, so a compromised application process cannot extend the absolute limit |
| Fixation | a login always issues a new session and revokes any session presented with it; every stage change and password change rotates the token in the same row (compare-and-swap) |
| Revocation | password change revokes all other sessions; role change, deactivation, MFA reset and in-session lockouts revoke all; anonymous login failures never revoke sessions (otherwise anyone could log a known user out) |
| Client binding | `SHA-256("paycheck-client-v1|" + User-Agent)`; a different User-Agent revokes the session — a weak, spoofable signal; IP binding is deliberately not used |

### 3.5 Lockout, rate limiting and step-up (C11, C41, C16)

* **Lockout** (`paycheck/auth/lockout.py`): every password, TOTP and step-up attempt is *reserved* with one atomic
  `UPDATE … RETURNING` before the credential is checked, so N parallel guesses consume N attempts (12 concurrent
  attempts against a budget of 5 → exactly 5 reserved). Five failures lock the account for 15 minutes; the lock is not
  extended by further attempts, and an administrator can unlock.
* **Rate limiting** (`paycheck/auth/ratelimit.py:RateLimiter`): token bucket per client, capacity
  `login_rate_per_minute` (10), bounded LRU memory. The client is the rightmost untrusted `X-Forwarded-For` hop, read
  only when the TCP peer is in `Settings.trusted_proxies` (`paycheck/auth/network.py:TrustedProxies`); IPv6 clients
  share a bucket per /64. State is per process (residual risk; nginx `limit_req` applies at the edge).
* **Step-up** (`paycheck/auth/stepup.py:StepUpService`): approvals, mandate activation and payment-batch creation need
  the password and a fresh TOTP in the request body even inside an MFA-verified session (ASVS 3.7.1). The service runs
  on an *idle* connection and commits its own bookkeeping, so a failure stays counted and a used time-step stays
  consumed even if the business transaction later rolls back; reaching the failure limit locks the account and revokes
  all its sessions. The approval routes pre-check state and separation of duties *before* step-up, so a request that
  cannot succeed never consumes the user's time-step.

## 4. Authorisation and separation of duties

**Roles** (`paycheck/contracts.py:Role`, permissions in `paycheck/auth/rbac.py:ROLE_PERMISSIONS`; deny by default, no
hierarchy, no wildcard):

| Role | Can | Can never |
|---|---|---|
| FINANCE_CLERK | upload, read, reveal (audited), correct fields, record call-backs, stage-1 (maker) sign-off, reject, onboard suppliers, propose mandates | stage-2 sign-off, activate mandates, create or download payment batches |
| FINANCE_APPROVER | stage-1 and stage-2 sign-off, call-backs, activate mandates (step-up), create/download signed batches | upload invoices or correct fields |
| SECURITY_AUDITOR | read invoices, audit chain, verification, checkpoints, analytics and model card | any write except signing an audit checkpoint |
| SYSTEM_ADMIN | administer users and roles | any finance or audit action; changing its own account |

* **Route guards.** Every `/api` route carries a guard from `paycheck/api/deps.py` (`require_permission`,
  `require_stage`, `require_account_holder`); roles are re-read on every request. At start-up
  `verify_route_guards` refuses to start the application if a route is unguarded or guarded differently from
  `ROUTE_PERMISSIONS`, and refuses to pass vacuously if route introspection sees nothing (C47). Refusals are audited
  as `access.denied` with the client's /24 or /48 network.
* **Toxic pairs** (DB-7): SYSTEM_ADMIN or SECURITY_AUDITOR may never be combined with a finance role
  (`contracts.TOXIC_ROLE_PAIRS`, synchronised into `toxic_role_pair` by `paycheck/db/migrate.py`; trigger
  `user_role_guard`, which locks the user row to close the race fixed in migration 0002).
* **Maker/checker** (DB-2): the stage-2 approver must hold FINANCE_APPROVER and differ from the stage-1 approver, the
  uploader and — for held invoices — the person who made the call-back. Checked by
  `paycheck/policy/actions.py:stage2_blocker` (audited `403 SEPARATION_OF_DUTIES`), by `approval_guard` /
  `invoice_guard`, and again at export by `paycheck/policy/verification.py:payment_problems`.
* **Mandate dual control** (DB-8): the activator of new bank details differs from the proposer and holds
  FINANCE_APPROVER; details taken from an invoice become ACTIVE only through that invoice's call-back-verified stage-2
  approval (`mandate_guard`).
* **Object-level access** (C34): resources are addressed by UUID public ids; malformed, unknown and not-permitted ids
  are all `404`, so there is no existence oracle; historical imports are never exposed.

## 5. Approval signatures

### 5.1 What is signed

`paycheck/policy/statement.py:build_statement` produces canonical JSON with the fields below; the approver's key signs
`PAYCHECK-APPROVAL-V1 ‖ 0x00 ‖ statement` (`paycheck/auth/signing.py:ApprovalSigningService.sign_approval`, with
verify-after-sign).

| Field | Purpose |
|---|---|
| `v`, `type` | format version 1, `"paycheck.approval"` |
| `invoice`, `stage`, `decision` | what is being decided |
| `supplier`, `amount_pence`, `currency` | payment terms |
| `payee_mandate`, `payee_account_mac` | the destination: mandate public id **and** the blind index of its account, so a mandate whose ciphertext was swapped no longer matches |
| `assessment_id`, `risk_score`, `acknowledged` | what the approver was shown and explicitly acknowledged (DB-10) |
| `approver`, `signed_at` | who and when (microsecond UTC, identical to `approval.signed_at`) |
| `nonce` | 128 random bits, so two approvals of identical terms never produce identical statements |

### 5.2 Re-verification before money moves (C20)

`payment_problems` runs for every invoice of a batch inside the export transaction: both live approvals must verify
against their stored public keys (kept after revocation), and each statement is **rebuilt from the current database
rows** — taking only the nonce from the stored bytes — and byte-compared in constant time. A superuser who changes the
amount, the payee, the supplier or the acknowledgements after sign-off, even with every trigger disabled, therefore
produces `statement_mismatch`; they cannot re-sign without the approvers' password-wrapped keys. Any problem refuses
the whole batch, rolls back, and appends `security.signature_invalid` per affected invoice in a separate committed
transaction (`tests/workflow/test_workflow_security.py`).

### 5.3 Password-bound per-user keys (C15, ADR-005)

```
inner = AES-256-GCM( Argon2id(password, salt), private_key, AAD = "user-signing-key|<user public_id>|inner|v1" )
outer = AES-256-GCM( HKDF(root, "signing-key-wrap"), inner,  AAD = "user-signing-key|<user public_id>|outer|<key_id>" )
```

* Without the user's password nobody — including a DBA holding a full dump *and* the key ring — can produce that user's
  signature. Without the key ring, a stolen database cannot even be used for offline guessing of the inner layer (the
  outer layer acts as a pepper).
* An envelope copied to another user's row fails authentication (`IntegrityFailure`), because both layers bind the
  user's public id.
* Life cycle: created at the first own password; re-wrapped (same key pair) on password change and transparently when
  KDF parameters or the active server key change; revoked on MFA reset, administrator password reset and deactivation
  (a new pair is created at the next own password). Revoked keys cannot sign (`approval_guard`) but their signatures
  stay verifiable.

**Limitation compared with WebAuthn.** The server sees the password, and briefly the private key, during every
sign-off. A fully compromised application server can therefore sign as any approver who signs while it is
compromised, and could exfiltrate that approver's private key; because a password change re-wraps the *same* key pair,
such a key stays usable until the key is revoked. Dual control limits the damage (two distinct users' keys are still
needed), but both approvers sign through the same server.

| Property | PayCheck (password-wrapped Ed25519) | Server-only signing | FIDO2/WebAuthn per-transaction assertion |
|---|---|---|---|
| DBA with dump + key ring can forge | no | yes | no |
| Compromised app server can forge during sign-off | yes | yes | no (key never leaves the authenticator) |
| Phishing-resistant | no (password + TOTP relayable, T05) | no | yes (origin-bound) |
| User sees what is signed on trusted hardware | no | no | no (authenticators do not display the statement; W3C Secure Payment Confirmation adds browser-mediated display) |
| Extra hardware / enrolment | none | none | authenticator per approver |

FIDO2/WebAuthn with the statement digest as the challenge is the recommended production upgrade
([ADR-005](adr/ADR-005-password-bound-approval-keys.md)).

## 6. Tamper-evident audit chain

### 6.1 Structure (C22–C24, DB-6)

```mermaid
flowchart LR
  G["genesis<br/>32 zero bytes"] --> E1["event 1<br/>hash1 = SHA-256('PCAUDIT1' ‖ genesis ‖ payload1)"]
  E1 --> E2["event 2<br/>hash2 = SHA-256('PCAUDIT1' ‖ hash1 ‖ payload2)"]
  E2 --> EN["… event n"]
  EN --> H["audit_chain_head<br/>(last_seq, last_hash)"]
  EN -.->|"every N events, or on demand"| C["audit_checkpoint<br/>Ed25519 over seq, head_hash, created_at, key_id"]
  C --> W["witness.jsonl<br/>one canonical line per checkpoint"]
```

* **Payload** = `canonical_json({seq, occurred_at, actor_user_id, action, object_type, object_id, details})`
  (`paycheck/audit/chain.py:build_payload`); at most 16 KiB.
* **DB-verified links.** The `audit_append_guard` trigger (`SECURITY DEFINER`, `search_path = paycheck, pg_temp`)
  recomputes the hash, requires `seq = head.last_seq + 1` and `prev_hash = head.last_hash`, checks that the indexed
  columns equal the hashed payload, and advances `audit_chain_head`. The application role may only `SELECT` the head
  and `INSERT` events, so even a compromised application can append (possibly false) events but cannot fork, reorder,
  edit or delete them. `forbid_mutation` triggers refuse UPDATE/DELETE/TRUNCATE on events and checkpoints.
* **Serialisation.** Appenders take `pg_advisory_xact_lock(0x5043415544495431)` (`b"PCAUDIT1"`) before reading the
  head and hold it to the end of the transaction, so events are appended last inside each business transaction and a
  rollback leaves no gap. Under REPEATABLE READ/SERIALIZABLE a race fails with `serialization_failure`; the chain is
  never forked.
* **Checkpoints cover only committed events.** The first append of a transaction records its `seq` in the
  transaction-local setting `paycheck.audit_tx_first_seq`; under the lock, "head before this transaction" is committed,
  so a checkpoint (and its witness line) can never describe an event that is later rolled back
  (`tests/audit/test_audit_chain.py::test_rolled_back_auto_checkpoint_leaves_a_truthful_witness`).
* **Witness.** Each checkpoint is appended to `<data_dir>/checkpoints/witness.jsonl` (`O_APPEND`, `fsync`). It is a
  stand-in for external WORM storage; explicit checkpoints fail closed if the witness cannot be written, automatic
  ones log an error and continue (NIST SP 800-53 AU-5 trade-off).
* **Verification** (`paycheck/audit/verify.py:verify_chain`, `paycheck audit verify`, `GET /api/audit/verify`) trusts
  nothing stored: it streams every event, recomputes stored-link hashes, links and sequence, and the chained hash from
  payloads alone; each database and witness checkpoint must verify under the *key ring's* public key for its key id
  (a stored public key is never trusted) and must equal the recomputed chained hash.

| Attack (database superuser, triggers disabled) | Detected as |
|---|---|
| edit a payload, or an indexed column | `hash_mismatch` |
| delete an event | `gap` |
| rewrite a tail recomputing every hash and link | `checkpoint_mismatch` at the first checkpoint at or after the rewrite |
| forge a checkpoint, or sign one with an own key | `checkpoint_invalid` |
| truncate below a checkpoint, deleting the checkpoint rows too | `truncated` (from the witness) |
| rewind the head only | `link_broken` / `truncated` |

### 6.2 Window of vulnerability

Let *N* = `Settings.audit_checkpoint_every` (default 100) and *k* the largest number of events one transaction appends.
An automatic checkpoint is taken at the first append of a transaction once the committed head is at least *N* events
past the newest checkpoint, and it covers the head *before* that transaction. Hence at any instant the unprotected
committed tail *U* satisfies

```
U ≤ (N − 1) + k
```

*k* is small for most operations (a stage-2 approval appends two to four events: `approval.signed`,
`invoice.state.changed` and, for new bank details, `mandate.superseded` and `mandate.activated`) but a payment batch appends one
`invoice.state.changed` per invoice plus `export.created`, so *k* can reach 501 (`MAX_BATCH = 500`). In time, the tail
is unbounded: nothing is checkpointed automatically until the next business transaction, which is why
`paycheck audit checkpoint` must run from a timer with period *T* — the time window is then at most *T*
([`OPERATIONS.md`](OPERATIONS.md) §5).

Inside the window an actor with owner or superuser rights (who can disable triggers) can delete the tail and rewind
the head, *or rewrite it with recomputed hashes* — and because `ChainedAuditLog.create_checkpoint` signs the stored head
hash without re-verifying the segment since the previous checkpoint, **the next checkpoint will then certify the
rewritten tail** (code-level observation; the security-core handoff documents the deletion case). Everything at or
before a checkpoint is protected cryptographically as long as the key ring and the witness are outside the attacker's
reach; an attacker who holds both the application host (key ring, witness) and database superuser rights can rewrite
all history and re-sign it.

Mitigations, in order of value: (1) schedule `paycheck audit checkpoint` every few minutes; (2) verify the segment
since the previous checkpoint before signing a new one (a code change, cost O(*N*)); (3) ship witness lines to storage
the DBA and the application operator cannot rewrite (S3 Object Lock, a transparency log in the style of RFC 9162,
or an RFC 3161 time-stamping authority, which also bounds back-dating); (4) move the checkpoint key to an HSM/KMS;
(5) log superuser DML on the audit tables (PostgreSQL's `log_statement = 'ddl'` records `ALTER TABLE … DISABLE TRIGGER`
but not `SET session_replication_role` or plain DML — pgAudit would).

### 6.3 Personal data and the immutable log (C35)

`paycheck/audit/pii.py:validate_details` rejects, as a programming error, any `details` key containing a deny-listed
fragment (`password`, `token`, `iban`, `phone`, `email`, `address`, `name`, …), any string with whitespace or longer
than 200 characters, and any value shaped like a sort code, 8-digit account number, IBAN, Luhn-valid card number,
e-mail address, phone number or full IP address (networks up to /24 or /64 are allowed). Free text — rejection
reasons, correction reasons, comments, the name of the person spoken to — is stored encrypted in its business table
and only its id or salted digest is audited. This turns "the append-only log never conflicts with UK GDPR erasure or
retention" into a mechanical property. Residual: a single-token value under an innocuous key (a surname alone) cannot
be recognised.

## 7. Hostile-document sandbox

The API process does three things with uploaded bytes: a size check, a magic-byte sniff at offset 0
(`paycheck/document/sniff.py:sniff_media_type`; client MIME type and file name are ignored) and SHA-256. Everything
else happens in a separate worker (`paycheck/document/worker.py`) whose output is treated as hostile.

| Layer | Defends against | Does not defend against |
|---|---|---|
| Separate process, `python -I` | memory corruption or RCE in pdfminer/PDFium/Pillow/tesseract reaching API memory, keys or DB sessions; `PYTHON*` variables, user site, module planting | kernel exploits |
| Scrubbed environment; private 0700 temporary directory (fd-based removal) | secrets in `environ`; temp-file races (CWE-377/379); symlink tricks (CWE-59) | files readable by the worker's uid elsewhere |
| `close_fds` | inherited DB sockets or key files | — |
| `RLIMIT_AS`, `RLIMIT_CPU` (hard = soft + 1), `RLIMIT_NOFILE` 64, `RLIMIT_FSIZE` 128 MiB, `RLIMIT_CORE` 0 | memory/CPU exhaustion, bombs, fd exhaustion, disk filling, documents in core dumps (C39) | page cache, kernel memory, inode exhaustion |
| `PR_SET_NO_NEW_PRIVS` | privilege gain through setuid/setcap binaries | — |
| `unshare(CLONE_NEWNET)` (needs `CAP_SYS_ADMIN`; otherwise warning `network-isolation-unavailable`) | exfiltration, SSRF, command-and-control | nothing when unavailable — the container must then supply `network_mode: none` |
| drop to `nobody` when the parent is root | reading or modifying application code and keys | non-root deployments (worker shares the API uid) |
| new session + `killpg(SIGKILL)`, `PR_SET_PDEATHSIG`, wall-clock timeout, bounded pipes (stdout ≤ 40 MiB; stderr counted, hashed, never returned) | hangs, floods, orphaned grandchildren (tesseract) | a grandchild that calls `setsid()` (use the cgroup `pids` limit) |
| worker self-attestation (`self_check`, exit 9) | a regression in `preexec_fn` silently parsing unconfined | — |
| bounded concurrency (`parser_concurrency`) | fork storms under upload bursts (CWE-770) | distributed denial of service |
| parser service: socket 0660 + `SO_PEERCRED` uid allow-list | other local users submitting documents | a compromised allowed peer |
| container (`deploy/docker-compose.yml`, service `parser`): `network_mode: none`, no secrets, uid 10002, read-only root, `cap_drop: ALL`, `no-new-privileges`, default seccomp, `pids_limit: 64`, 1 GiB | escape of the above, lateral movement, DNS exfiltration | shared-kernel escapes (gVisor recommended, `deploy/README.md` §8) |

**Parent-side validation** (`paycheck/document/validate.py`, fail closed): size and pure ASCII; JSON with duplicate keys,
`NaN` and `Infinity` rejected; Pydantic strict validation with `extra="forbid"` at every level; identity (SHA-256 equals
the parent's own hash, media type, size, parser version, page count); semantic re-validation (a field marked valid must
re-validate with `paycheck.banking`/`paycheck.phone`, so a lying worker cannot mark a bad IBAN valid; no control or bidi
characters; boxes inside the unit square; vocabularies from `contracts.DOCUMENT_RISK_FLAGS` / `DOCUMENT_WARNINGS`); PNG
previews walked chunk by chunk without inflating (CRC-32 of every chunk, IHDR first, dimension bound, chunk allow-list
without text chunks, nothing after IEND). In unix-socket mode the service validates the worker and the API validates
the service again.

**Previews only, never the raw document** (C37, ADR-004): browsers receive sandbox-rendered PNGs, `image/png` with
`nosniff` and the route's own `Content-Security-Policy: default-src 'none'`. Each page is rendered **twice, inside the
sandbox** (C32, `paycheck/document/redact.py:redacted_preview`): as rendered, and with every confidential region
painted solid black in the pixels — the union of the `sensitive_regions` the worker recorded
(`paycheck/document/regions.py`: every candidate value, every phone number and e-mail address, concealed text, the
padded bank-details block) and the box of every located field that is encrypted at rest
(`REDACTED_FIELDS = ENCRYPTED_FIELDS`), each padded by max(4 px, 0.35 × box height). Redaction fails closed: a
malformed box, or a located confidential field without a box, paints the whole page, and so does a painted image that
would not fit the preview bound. The parent requires exactly one redacted preview per page with the IHDR dimensions of
its preview and walks it like any other PNG; it never decodes an image — Pillow is not installed in the API image
(`requirements/api.in`); `tests/document/test_document_redact.py` asserts that parent-side modules import no image
decoder, and `tests/api/test_invoices_pages.py::test_the_api_process_never_imports_an_image_decoder` checks, in a
fresh interpreter, that no module of the PDF, OCR or image stack is loaded after the API has served a page. `paycheck/ingest/storage.py:PageStore` keeps `<n>.png` and `<n>.redacted.png` (0600); the default view serves
only the redacted file, and a document analysed before redacted previews existed answers `404` instead of falling back.
The unredacted page is served only within the same user's audited reveal window (`Settings.reveal_ttl_seconds`,
default 120 s), each view audited as `bank_details.page_revealed` and refusals as `bank_details.page_reveal_refused`
(`paycheck/policy/pages.py`).

Residual: only regions the sandbox located are redacted, and the parent cannot confirm without decoding that the boxes
are black — a compromised worker could return an unpainted "redacted" preview, as it could misreport any value (the
isolation layers contain it); no in-process seccomp/Landlock (the container profile supplies seccomp).

## 8. Email trust model (T43)

PayCheck computes SPF, DKIM and DMARC itself (C01) and trusts only what our own boundary MTA wrote:

* **Boundary:** the topmost `Received` field whose `by` host is in `Settings.boundary_mta_hosts`; client IP and HELO
  come from the MTA's own TCP-info comment, never from the HELO token (`paycheck/provenance/received.py:find_boundary`).
* **Authentication-Results** (RFC 8601 §5) are honoured only from `trusted_authserv_ids` *above* the boundary, and even
  then only as corroboration; every other A-R field is counted in `untrusted_auth_results_ignored` (C08).
* **The `.eml` is uploaded by a user**, so a whole message — boundary `Received` and `Return-Path` included — can be
  forged by an insider or by a fraudster who persuades a clerk to upload "the original e-mail". That makes SPF, and
  DMARC through SPF alignment, pass (T43).

`Settings.provenance_trust_mode` decides how the boundary trace is used (`paycheck/provenance/trust.py:assess_boundary`).
A trace is **sealed** only if the ARC chain validates (RFC 8617 §5.2, `paycheck/provenance/arc.py:verify_arc`), the
newest ARC-Seal's `d=` is in `arc_trusted_sealers`, its ARC-Authentication-Results authserv-id is trusted, and the AAR's
recorded SMTP client address (`policy.iprev` or `smtp.remote-ip`) equals the address in the boundary `Received`.

| Boundary trust | `uploaded-headers` (default) | `arc-required` |
|---|---|---|
| sealed | SPF from the sealed address and sealed `smtp.mailfrom` | same |
| uploaded (present, not sealed) | SPF from the unsealed boundary `Received` and `Return-Path` | SPF `none` ("boundary headers not sealed"); DMARC can pass only through aligned DKIM |
| contradicted (valid seal, different address) | SPF not evaluated; header anomaly | same |
| absent | SPF `none` | same |

The binding to the address matters: the AS covers only ARC fields and the AMS never covers the boundary `Received`, so
without it an insider could keep a genuinely sealed message and rewrite the trace to an address the spoofed supplier's
SPF record authorises (demonstrated in `tests/provenance/test_trust.py`). `HeaderFindings.boundary_trust` is shown to the
operator.

**Deployment requirement for `arc-required`** (provenance handoff §2): the boundary MTA must ARC-seal inbound mail
once, on the internet-facing listener, with a key under a domain listed in `PAYCHECK_ARC_TRUSTED_SEALERS`, and must
write `iprev … policy.iprev=<client IP>` and `spf … smtp.mailfrom=<MAIL FROM>` into its Authentication-Results. Nothing
in `deploy/` configures an MTA, and `validate_for_production` does not require the mode, so **production today runs
`uploaded-headers`** and T43 is mitigated only by C06: the call-back does not depend on e-mail authentication at all.
Ingesting directly from the mailbox (IMAP/JMAP or journaling) would remove the user from the path.

Other provenance hardening: RFC 7208 lookup and void limits, global across includes; `ptr` never queried (fail-closed
deviations); DKIM `rsa-sha1` → fail (RFC 8301), keys < 1024 bits → fail, `l=` with appended content → `policy`; DMARC
discovery per RFC 7489 §6.6.3 with an offline Public Suffix List; a per-message DNS budget with per-stage reservations so
an expensive SPF record cannot starve the DMARC lookup (C42); DNSSEC is not validated (use a local validating resolver).

## 9. Model supply chain

Bundles (`models/<id>/` with `classifier.pctree`, optional `anomaly.pctree`, `manifest.json`, `manifest.sig`;
[`specs/MODEL_FORMAT.md`](specs/MODEL_FORMAT.md)) are loaded once at start-up by
`paycheck/policy/context.py:load_model_once` → `paycheck/ml/serving.py:load_current_model`:

1. bounded, non-symlink-following, non-blocking reads of the manifest and signature;
2. **Ed25519 verification before any parsing**, JSON included (domain `PAYCHECK-MODEL-MANIFEST-V1`);
3. **rollback protection**: if `PAYCHECK_MODEL_ALLOWED_SHA256` is set, the manifest digest must be listed (otherwise
   `models/CURRENT`, unsigned by design, could select an older, weaker but validly signed bundle);
4. strict manifest validation (canonical bytes, exact key sets, no floats or duplicates, schema hash, `model_id` equal
   to the directory name);
5. each model file read **once**, hashed and parsed from the same bytes (no TOCTOU window);
6. the PCTREE/1 grammar parsed by hardened parsers in Python and C++17 that accept exactly the same language
   (6,000-mutant differential fuzzing, 0 disagreements; ASan/UBSan replay);
7. the native scorer is used only if its library passes ownership/permission checks (regular file owned by root or the
   current user, not group/world-writable, safe directory, version prefix `pctree/1 `) and agrees with the Python scorer
   within 1e-12 on adversarial probes.

No pickle, joblib or scikit-learn is imported in serving (C26; Semgrep rule `paycheck.python.insecure-deserialization`;
the API dependency lock excludes scikit-learn and joblib). A bundle that fails verification is never used: the service
starts in **explicit rules-only mode**, appends `security.model_rejected`, and the model card says so; the hard rules
keep every mandate change on hold (C53). Model files are confidential (0640/0750): a tree dump is an evasion recipe.

## 10. Database least privilege and invariants

### 10.1 Roles

| Role | Login | Privileges |
|---|---|---|
| `paycheck_owner` | no | owns schema `paycheck` and every object; reached only with `SET ROLE` by the migration tool, the seed and the rejected-mandate purge (`paycheck/ledger/owner.py:owner_connection`) |
| `paycheck_app` | yes, `NOINHERIT` | DML only, column-restricted (below); no DDL; cannot UPDATE/DELETE audit tables; cannot write historical imports |
| `paycheck_auditor` | yes, `NOINHERIT` | `SELECT` on every table except `user_session`, `mfa_totp`, `user_signing_key`; `default_transaction_read_only = on` in the deployment |
| `paycheck_migrator` (deployment only, `deploy/postgres/initdb/10-paycheck.sh`) | yes, `NOINHERIT` | member of `paycheck_owner` `WITH INHERIT FALSE, SET TRUE`: can `SET ROLE` to run migrations but inherits nothing |

Selected column grants for `paycheck_app` (`0001_core.sql` and later migrations): `bank_mandate` UPDATE only
`status, activated_at, activated_by, superseded_at` (never ciphertext or blind index); `supplier_contact` UPDATE only
`retired_at`; `invoice` UPDATE excludes `source, file_id, uploaded_by, submitted_at, created_at`; `approval` UPDATE only
`invalidated_at, invalidation_reason`; `risk_assessment` UPDATE only `superseded_at`; `user_session` UPDATE excludes
`created_at, absolute_expires_at, user_id`; `audit_chain_head` SELECT only; `audit_event`, `audit_checkpoint`,
`payment_batch_item` SELECT/INSERT only; `payment_batch` SELECT/INSERT plus UPDATE of `file_purged_at` alone (0005). `PUBLIC` has no schema access. The deployment adds TLS 1.3
with `verify-full` and SCRAM channel binding, per-role connection caps, `statement_timeout`/`lock_timeout`/
`idle_in_transaction_session_timeout`, and `search_path = paycheck, pg_temp` (`deploy/README.md` §4); the application
also sets `statement_timeout = 15 s` and `idle_in_transaction_session_timeout = 30 s` on every pooled connection
(`paycheck/db/__init__.py:Database`).

### 10.2 Invariants as implemented

| Invariant | Trigger / constraint | Enforced rule |
|---|---|---|
| DB-1 | `invoice_guard` (BEFORE INSERT OR UPDATE ON `invoice`) | uploads start RECEIVED/0; historical rows are BATCHED; immutable columns; terminal states final; `state_version` + 1 exactly (`serialization_failure` otherwise); transition must exist in `invoice_state_transition` (synchronised from `contracts.INVOICE_TRANSITIONS`); `hold_required` changes only with a transition |
| DB-2 | `invoice_guard` (AUTHORISED branch), `approval_guard` (BEFORE INSERT OR UPDATE ON `approval`) | supplier, amount, payee present; live stage-1 and stage-2 APPROVE by different users; checker ≠ uploader; checker holds FINANCE_APPROVER; for held invoices checker ≠ call-back performer; stage-1 approver holds a finance role; approval references the current assessment, a live key of the approver and `sha256(statement)`; approvals immutable, invalidation irreversible |
| DB-3 | `callback_guard` (BEFORE INSERT OR UPDATE ON `callback_verification`), `confirmed_callback_by` used by `invoice_guard` | call-backs only for HELD invoices, for the invoice's payee mandate and exact amount, to a non-retired call-back number of the same supplier, by a finance role; VERIFIED and held STAGE1_APPROVED/AUTHORISED require a live CONFIRMED call-back with all six checks passed whose amount still equals the invoice amount |
| DB-4 | `invoice_guard` (terms block) | supplier, amount, payee mandate, currency cannot change once AUTHORISED or while a live approval exists |
| DB-5 | `payment_batch_item.invoice_id UNIQUE`, `batch_item_guard` | one batch per invoice; item mandate and amount equal the authorised terms; mandate is the supplier's ACTIVE one; BATCHED requires a matching item (`invoice_guard`) |
| DB-6 | `audit_append_guard`, `forbid_mutation` ×5, `checkpoint_guard` | see §6.1; a checkpoint must match the stored hash at its `seq` |
| DB-7 | `user_role_guard` (BEFORE INSERT OR UPDATE ON `user_role`) | no toxic pair; locks the user row first (0002) |
| DB-8 | `mandate_guard` (BEFORE INSERT OR UPDATE ON `bank_mandate`), `bank_mandate_one_active` | bank details and blind index immutable (owner may clear SUPERSEDED/REJECTED for retention); SUPERSEDED/REJECTED final; ACTIVE needs a FINANCE_APPROVER activator ≠ proposer, or, for INVOICE-sourced mandates, the authorised, call-back-verified invoice approved at stage 2 by the activator; one ACTIVE mandate per supplier |
| DB-9 | `historical_import_guard` (`invoice_historical_guard`, `mandate_historical_guard`) | `source = HISTORICAL_IMPORT` only when `current_user = paycheck_owner` |
| DB-10 | `approval_acknowledgement_guard` (constraint trigger, DEFERRABLE INITIALLY DEFERRED, 0003) | a stage-2 APPROVE acknowledges every reason in `assessment_acknowledgement` for its assessment |

Also: `payment_batch_guard` (0005: a batch is immutable except its purge time, which cannot be undone or re-dated, even
by the owner), `user_session_mfa_before_verified` (0010), `field_correction_reason_encrypted` (0004), `user_signing_key_one_active`
and `approval_one_live_per_stage` (partial unique indexes), and a migration-drift check (`paycheck/db/migrate.py:migrate`
records each file's SHA-256 and refuses a changed file).

**What the database cannot stop.** The owner role owns the tables and can disable triggers; a superuser can also set
`session_replication_role = replica`. The design therefore does not rely on the triggers alone: C20 re-verification
catches payment-term tampering at export, and the audit checkpoints catch history rewriting outside the window of §6.2.
The triggers' refusal paths are not exercised by any test ([`TRACEABILITY.md`](TRACEABILITY.md) §3–§4).

## 11. Web hardening

**Headers** (`paycheck/api/middleware.py`, on every response including 401/404/413/500 and the SPA):

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:;
  font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self';
  object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'
Strict-Transport-Security: max-age=63072000; includeSubDomains
X-Content-Type-Options: nosniff        Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin   Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
X-Frame-Options: DENY                   Cache-Control: no-store (all /api responses)
```

* **Trusted Types** (`require-trusted-types-for 'script'; trusted-types 'none'`): every DOM XSS injection sink refuses
  plain strings and no policy may create trusted values, so a DOM XSS sink in the console fails closed; the console runs
  with zero violations (`frontend/tests/e2e/smoke.test.ts`). The non-production Swagger page keeps a separate policy
  without Trusted Types. A route's own CSP (page images: `default-src 'none'`) is kept and the global policy added as a
  second header — browsers enforce both. The built `index.html` also carries a CSP meta tag
  (`frontend/vite.config.ts:PRODUCTION_CSP`, without `blob:`), so for the console the effective policy is the
  intersection. `img-src blob:` in the API header is not needed by the console (frontend handoff §9) and should be removed.
* **CSRF** (C28): `SameSite=Strict` cookie; for every unsafe method `Sec-Fetch-Site: cross-site` is refused and
  `Origin` must be present and in `Settings.allowed_origins` (login included — login CSRF); every unsafe request except
  login must carry `X-CSRF-Token = base64url(HMAC-SHA-256(key = session token, "paycheck-csrf-v1"))`, checked
  statelessly in the middleware against the cookie and again against the stored `SHA-256(csrf)` in constant time. The
  token is never stored by the browser outside a module variable.
* **CORS:** none — the console is same-origin and no `Access-Control-*` header is ever sent (ASVS 14.5.3).
* **Input:** declared and streamed body limits (multipart ≤ 13 MiB, everything else ≤ 1 MiB) before routing; request
  models `extra="forbid"` with bounded lengths; magic-byte sniffing for uploads; validation errors name locations and
  error types, never submitted values; 500s carry only a request id.
* **Request ids and client addresses** are adopted from `X-Request-ID`/`X-Forwarded-For` only when the TCP peer is a
  trusted proxy; the API's request log and nginx's JSON access log (`log_format paycheck_json`, field `client_net`)
  record only the client's /24 (IPv4) or /48 (IPv6) network and never the query string — the full address is used
  only in memory, by the rate limiters (UK GDPR Art. 5(1)(c)).
* **Exposure:** OpenAPI and Swagger only when `env != "prod"` (and blocked at nginx); `--no-server-header`; the SPA
  fallback never shadows `/api` routes and never serves dot-files; `Clear-Site-Data` on logout.
* **Edge** (`deploy/nginx/nginx.conf`): TLS 1.2/1.3 with AEAD suites, no session tickets or 0-RTT, Host allow-list
  (`421`), method allow-list, `limit_req` zones (credential endpoints 6/min, step-up 10/min, uploads 20/min), full request
  buffering, `proxy_next_upstream off` so a non-idempotent approval is never replayed.

## 12. Secrets in deployment

* Secrets reach processes only as `*_FILE` paths (`paycheck/config.py:_read_secret`), never as environment values or
  image layers; `.dockerignore` denies `deploy/secrets/` to every build context; gitleaks scans history in CI.
* Per-container minimisation (`deploy/README.md` §2): the root key ring and model public key only to `api`; the
  migrator DSN only to `migrate`; nothing to `parser`; the model-signing private key is never mounted.
* `Settings.validate_for_production` (run when `PAYCHECK_ENV=prod`, the API image's default) refuses the development
  root key (`DEV_ROOT_KEY`), a missing model public key, Argon2 memory below 19 MiB, fixture DNS, plain-HTTP origins and
  universal trusted proxies; `create_app` refuses a session cookie without `__Host-`. The staging compose stack runs
  `PAYCHECK_ENV=dev` only because it uses fixture DNS by design.
* CLI helpers write key material to new files only (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600) and warn when a password
  file is group- or world-readable. `paycheck db set-role-password` sends `ALTER ROLE … PASSWORD` in clear; on a server
  with `log_statement >= ddl` run it only after `SET log_statement = 'none'` (the deployment init script does this
  itself).
* Core dumps are disabled (`ulimits: core: 0`) and swap is denied (`memswap_limit = mem_limit`) for containers holding
  key material.

## 13. OWASP ASVS 4.0.3 Level 2 summary

The requirement-by-requirement mapping for authentication, sessions, access control, logging and HTTP security is in
[`handoff/security-core.md`](handoff/security-core.md) §5. This table summarises every chapter, adding the workflow,
document and data-protection requirements outside that scope.

| Chapter | Status | Notes (requirement ids) |
|---|---|---|
| V1 Architecture | met | threat model, ADRs, this document; key life cycle in §2 and [`OPERATIONS.md`](OPERATIONS.md) |
| V2 Authentication | met with gaps | met: 2.1.1, 2.1.3–2.1.7, 2.1.9–2.1.10, 2.2.1–2.2.2, 2.3.1, 2.4.1–2.4.2, 2.8.1–2.8.6; 2.1.8, 2.1.11–2.1.12 in the console (strength meter, paste, show password); **deviation** 2.1.2 (maximum 1024 instead of 128); **not met** 2.2.3 (no security notifications), 2.4.5 (no password pepper) |
| V3 Session management | met with a gap | met: 3.1.1, 3.2.1–3.2.4, 3.3.1–3.3.3, 3.4.1–3.4.5, 3.7.1; **not met** 3.3.4 (no session listing) |
| V4 Access control | met | 4.1.1–4.1.3, 4.1.5 (deny by default, start-up audit), 4.2.1 (UUIDs, 404), 4.2.2 (CSRF), 4.3.1 |
| V5 Validation, sanitisation, encoding | met | 5.1.2 (`extra="forbid"`), 5.1.3–5.1.4 (strict schemas for API bodies and sandbox output), 5.2.4 (no eval: ESLint, Semgrep, `frontend/tests/dist`), 5.3.3 (React escaping + Trusted Types), 5.3.4 (parameterised SQL), 5.5.1/5.5.3 (no object deserialisation; signed PCTREE) |
| V6 Stored cryptography | partial | met: 6.1.1/6.1.3 for database columns, 6.2.1–6.2.3, 6.2.5–6.2.6, 6.3.1; **partial** 6.1.1/6.1.3 for files (originals, previews, payment CSVs in clear on disk); **not met** 6.4.1/6.4.2 (key ring is a file read by the application; no vault/HSM) |
| V7 Errors and logging | met | 7.1.1–7.1.4, 7.2.1–7.2.2, 7.3.1, 7.3.3 (hash chain), 7.4.1–7.4.3 |
| V8 Data protection | partial | met: 8.1.1, 8.2.1–8.2.3, 8.3.1, 8.3.4, 8.3.5 (audited reveals and page views), 8.3.7, 8.3.8 (retention job); **partial** 8.1.4 (limits but no alerting); **not met** 8.3.6 (Python cannot reliably zero plaintext in memory) |
| V9 Communications | partial | met: 9.1.1–9.1.3 at the proxy, 9.2.1 (pinned DB certificate, `verify-full`); **partial** 9.2.2 (proxy → API is plain HTTP on an internal Docker network) |
| V10 Malicious code | partial | met for models: 10.3.2 (signed bundles); container images are not signed (cosign recommended) |
| V11 Business logic | met with a gap | 11.1.1 (state machine DB-1), 11.1.3 (reveal limit), 11.1.4 (rate limits), 11.1.5 (holds, dual control), 11.1.6 (row locks, `state_version`); **partial** 11.1.7–11.1.8 (events audited, no alerting) |
| V12 Files and resources | met with gaps | met: 12.1.1, 12.2.1 (content sniffing), 12.3.1–12.3.5 (names ignored, SHA-256 storage), 12.4.1, 12.5.2 (raw uploads never served); 12.1.2 by analogy (PDF stream bombs bounded); **partial** 12.5.1 (only the console build directory is served and dot-files are refused, but there is no extension allow-list); **not met** 12.1.3 (no per-user quota), 12.4.2 (no antivirus engine — sandboxing and static triage instead) |
| V13 API | met | 13.2.1 (`405` for other methods), 13.2.3 (CSRF) |
| V14 Configuration | met with gaps | 14.1.1–14.1.2 (CI builds; native hardening flags), 14.2.1, 14.2.4–14.2.6 (hash-pinned locks, SBOMs, PDF/OCR libraries confined to the sandbox), 14.3.2–14.3.3, 14.4.1, 14.4.3–14.4.7, 14.5.1–14.5.3; **partial** 14.4.2 (`Content-Disposition: attachment` on CSV downloads only), 14.5.4 (proxy headers accepted by peer-address allow-list rather than authenticated) |

## 14. Residual risks

Consolidated from the handoffs and the analysis above; the threat model's own table is
[`THREAT_MODEL.md`](THREAT_MODEL.md) §8.

| # | Residual risk | Recommendation |
|---|---|---|
| R1 | AiTM phishing relays password + TOTP (T05) | FIDO2/WebAuthn for sign-in and approvals |
| R2 | Compromised application server sees passwords and private keys during sign-off; a captured key survives password change (ADR-005) | WebAuthn assertions; rotate the key pair (not only re-wrap) after suspected compromise |
| R3 | Audit tail after the newest checkpoint can be deleted or rewritten and then certified by the next checkpoint (§6.2) | checkpoint timer; verify-before-sign; external WORM witness; HSM checkpoint key; pgAudit |
| R4 | Key ring held by the application; checkpoint, export and field keys all derive from it | KMS/HSM envelope encryption, separate keys per purpose |
| R5 | Plaintext bank details at rest in files (originals, previews, payment CSVs until their 90-day purge) | encrypted volumes (LUKS) or per-file AEAD; purge payment CSVs as soon as the bank upload is reconciled |
| R6 | Uploaded e-mail headers forgeable (T43); production runs `uploaded-headers` | deploy ARC sealing and switch to `arc-required`, or ingest from the mailbox |
| R7 | Two colluding insiders, or an administrator minting two finance identities (T41, T36) | dual control on privileged grants; HR-driven provisioning; periodic call-back sampling |
| R8 | Trust-on-first-use MFA enrolment with an administrator-set password | deliver initial passwords out of band, short-lived; verify enrolment with the user |
| R9 | Database backstop triggers untested as refusals ([`TRACEABILITY.md`](TRACEABILITY.md) §4) | add the listed `tests/db` cases |
| R10 | Redaction covers only regions the sandbox located; reveal window is per user, not per session | label the image "redacted where located"; bind the window to the session id |
| R11 | Per-process rate-limit state; lockout as targeted denial of service | shared store or proxy limits; admin unlock |
| R12 | Synthetic training data (T40, A6) | re-train and re-evaluate on consented, de-identified real data |
| R13 | Parser service in the compose stack has no `--allowed-uid 10001` (uploads would fail closed) | add `--allowed-uid 10001` to `deploy/Dockerfile.parser` or `PAYCHECK_PARSER_SERVICE_ALLOWED_UIDS` to the service |
| R14 | Telephone-number takeover at the supplier defeats the call-back | Confirmation of Payee at the bank as an independent check |

## 15. References

* Bellare, M. and Yee, B. (1997) 'Forward integrity for secure audit logs'. Technical report, UC San Diego.
* Schneier, B. and Kelsey, J. (1999) 'Secure audit logs to support computer forensics', *ACM TISSEC*, 2(2), pp. 159–176.
* Mainka, C., Mladenov, V., Rohlmann, S. and Schwenk, J. (2021) 'Shadow attacks: hiding and replacing content in signed
  PDFs', *NDSS Symposium 2021*.
* NIST SP 800-38D (2007) *Recommendation for Block Cipher Modes of Operation: GCM and GMAC*.
* NIST SP 800-53 Rev. 5 (2020) *Security and Privacy Controls* (AU-5, AU-9, AU-10).
* NIST SP 800-63B rev. 4 *Digital Identity Guidelines: Authentication and Authenticator Management*.
* NIST SP 800-190 (2017) *Application Container Security Guide*.
* OWASP (2021) *Application Security Verification Standard 4.0.3*.
* IETF RFCs: 2104 (HMAC), 4226 (HOTP), 5869 (HKDF), 6238 (TOTP), 6376 (DKIM), 6797 (HSTS), 7208 (SPF), 7489 (DMARC),
  8032 (EdDSA), 8301 (DKIM crypto update), 8463 (Ed25519 for DKIM), 8601 (Authentication-Results), 8617 (ARC),
  8785 (JSON Canonicalization Scheme), 9106 (Argon2), 9116 (security.txt), 9162 (Certificate Transparency 2.0),
  3161 (time-stamp protocol).
* W3C: Content Security Policy Level 3; Trusted Types; Fetch Metadata Request Headers; Web Authentication Level 2;
  Secure Payment Confirmation.
