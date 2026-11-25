# PayCheck security architecture

*Team Sentinel, CITY2165 (CITY2163 defensive application; CITY2162 risk treatment evidence). This document describes
the security design **as implemented** on 25 November 2026, including the fixes F1–F9 of the first independent
security review (commit `fb6a7a9`) and the round-2 and stream-B fixes of the second ([`SECURITY_REVIEWS.md`](SECURITY_REVIEWS.md)).
Every mechanism below is named by the file and function, trigger or setting that implements it; claims about
verification point at [`TRACEABILITY.md`](TRACEABILITY.md). The threats (`T01`–`T65`), controls (`C01`–`C90`) and
database invariants (`DB-1`–`DB-12`) are defined in [`THREAT_MODEL.md`](THREAT_MODEL.md).
The vulnerability disclosure policy and the Semester 2 Rules of Engagement are in the repository-root
[`SECURITY.md`](../SECURITY.md); container hardening is justified flag by flag in
[`deploy/README.md`](../deploy/README.md). Round 3 of the review (a re-attack of every fix) is in progress; passages
that its first fixes already change carry **Round-3 review: in progress (R3-1).***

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
| **Controls that do not depend on detection.** APP fraud is defeated by verifying the payee, not by recognising the fraudster. | Every change of payee details is held for an out-of-band call-back to the number already on file (C06: rule `R1_BANK_CHANGE` plus payee policy P-1 in `paycheck/ingest/analysis.py:AssessmentOutcome.hold_required`), and so is the first payment to a mandate that has never been paid (C62, policy P-2; "paid before" only from provable payments, C71), whatever the model says; a payee change needs two independent confirmations (C63, C81), each its performer's signed attestation (C69), through a number that a second person verified from an independent source (C80). The ML score can raise risk but never lower a rule floor (C53, `paycheck/risk/engine.py:assess`). |
| **Defence in depth across trust boundaries.** | Each workflow rule is checked in Python first (precise error) and again by a PostgreSQL trigger (§10; each trigger's refusals are tested directly, [`TRACEABILITY.md`](TRACEABILITY.md) §3); approvals and the payee's mandate activation are additionally re-verified cryptographically at export (§5). |
| **What the database cannot authenticate, the application signs.** The application role's credentials alone (ADV10) must not be enough to create trusted state. | The key ring never reaches PostgreSQL, so rows whose authenticity matters carry a signature or MAC made in the application tier and are re-verified in Python before they are trusted: mandate activations (C58), signing-key certificates (C59), audit events (C60), session tokens (C12), call-back outcomes (C69), call-back number verifications (C80) and the payment history behind P-2 (signed batch manifests, C71). The triggers enforce structure, consistency and immutability around them (§10). What the role can still do is block: a forged row is never counted, but the separation-of-duties exclusions look at every row (§14, R15). |
| **Fail closed.** | Missing or unverifiable model → a strict deployment does not start, any other runs in explicit, audited rules-only mode (§9); a failing key-revocation listener aborts the revocation (§5.9); any sandbox anomaly → `ANALYSIS_FAILED` (§7); redaction errors never fall back to the unredacted image (§7); a refused re-verification refuses the *whole* payment batch (§5). |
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
| Message authentication of rows the database stores | HMAC-SHA-256: audit payloads (`audit-event-mac`), session and CSRF tokens (`session-token-mac`) | `paycheck/audit/chain.py:event_mac`; `paycheck/auth/sessions.py:token_digest` | RFC 2104, FIPS 198-1 |
| Signatures | Ed25519, domain-separated (`domain ‖ 0x00 ‖ message`) | `paycheck/crypto/signing.py:sign`, `verify` | RFC 8032 |
| Role passwords for PostgreSQL | SCRAM-SHA-256 verifier computed on the client (PBKDF2-HMAC-SHA-256, 4,096 iterations, 16-byte salt, SASLprep) | `paycheck/db/migrate.py:scram_sha256_verifier`, `set_role_password` | RFC 5802, RFC 7677, RFC 4013 |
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
  RK -->|"HKDF-SHA256 info=paycheck/v1/field-encryption"| FE["AES-256-GCM field key<br/>bank details, contact data, free text, TOTP secrets,<br/>payment CSV files"]
  RK -->|"HKDF info=.../blind-index/bank-account"| BIA["HMAC key: payee account blind index"]
  RK -->|"HKDF info=.../blind-index/phone"| BIP["HMAC key: phone blind index"]
  RK -->|"HKDF info=.../signing-key-wrap"| WR["AES-256-GCM outer wrap (server pepper)"]
  RK -->|"HKDF info=.../audit-checkpoint-signing"| CP["Ed25519 checkpoint key (deterministic)"]
  RK -->|"HKDF info=.../export-signing"| EX["Ed25519 payment-batch key (deterministic)"]
  RK -->|"HKDF info=.../signing-key-certification"| CERT["Ed25519 key-certification key<br/>certifies every user public key (F2)"]
  RK -->|"HKDF info=.../ledger-import-signing"| IMP["Ed25519 import key<br/>signs imported mandate activations (F1)"]
  RK -->|"HKDF info=.../audit-event-mac"| AMAC["HMAC key: MAC in every audit payload (F6)"]
  RK -->|"HKDF info=.../session-token-mac"| SMAC["HMAC key: stored session and CSRF token MACs"]
  RK -->|"HKDF info=.../login-throttle"| LT["HMAC key: usernames keying the anonymous login throttle (B1)"]
  RK -->|"HKDF info=.../device-cookie"| DC["HMAC key: device cookies (B1)"]
  PW["User password (NFKC)"] -->|"Argon2id + per-key salt"| IN["AES-256-GCM inner wrap"]
  IN --> UK["Per-user Ed25519 approval key<br/>(user_signing_key.wrapped_private_key)"]
  WR --> UK
  CERT -.->|"certificate over user, public key, created_at"| UK
  MK["Model-signing Ed25519 key<br/>offline, never on the server"] -.->|"public key only: PAYCHECK_MODEL_PUBLIC_KEY"| MV["Bundle verification"]
```

* **Purpose separation.** `paycheck/crypto/keys.py:PURPOSES` registers every HKDF purpose; an unregistered purpose
  is a `ConfigurationError`. A weakness in one use (for example the equality leakage of blind indexes) cannot be
  leveraged against another. The registered purpose `totp-secret` is not used: TOTP secrets are encrypted with the
  `field-encryption` key and separated by their AAD (`mfa_totp|secret_ct|<user public_id>`). Round 2 added
  `login-throttle` (the HMAC of submitted usernames that keys the in-memory login throttle) and `device-cookie` (the
  MAC of device cookies), so that neither shares a key with session tokens
  (`tests/foundation/test_crypto_canonical.py::test_subkeys_are_separated_by_purpose_and_key_id`). Both use the
  active key id: switching it voids every device cookie (users fall back to the per-client budget until their next
  completed sign-in).
* **Deterministic server signing keys.** The checkpoint, export, key-certification and import-signing keys are
  Ed25519 keys whose 32-byte seeds are HKDF outputs (`Keyring.signing_key`, which refuses any other purpose), so they
  need no storage of their own and are rotated with the root key. A consequence for operations: an old key id must
  stay in the ring for as long as checkpoints, payment batches, key certificates, import activations, audit MACs or
  ciphertexts made under it must be verified or decrypted ([`OPERATIONS.md`](OPERATIONS.md) §3).
* **The ring is what makes stored rows unforgeable.** Since the review, possession of the application role's database
  credentials (ADV10) is not enough to plant a payable mandate, an approval key, a session or an audit event — each
  needs a ring-derived key. The converse is a concentration of risk: whoever holds the ring *and* can write the
  database can certify a planted key, sign an activation with the import key and MAC events (R16, §14).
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
`supplier_contact.{phone,contact_name,source_note,retire_reason}_ct` and `contact_verification.source_note_ct`
(where a call-back number was found, and why it was retired; 0014, AAD bound to the number's public id);
`extracted_field.value_ct` for `contracts.ENCRYPTED_FIELDS` (sort code,
account number, IBAN, account name, phone, e-mail); `field_correction.{old,new}_value_ct`, `reason_ct`;
`callback_verification.{spoke_to,notes}_ct`; `invoice_rejection.reason_ct`; `approval.comment_ct` (migration 0004);
`mfa_totp.secret_ct`; `user_signing_key.wrapped_private_key` (§5).

**Encrypted at rest (files).** Payment CSVs (C68): `paycheck/export/service.py` seals each file with `encrypt_field`
under `FieldContext("payment_batch", "file", <batch public id>)` before writing it (0600, `O_EXCL`) and names it by
the *ciphertext's* SHA-256; the signed manifest binds the *plaintext's* SHA-256 (`payment_batch.file_sha256`).
`download` decrypts (GCM authentication binds the file to its batch), checks the plaintext digest and the manifest
signature, and only then serves the CSV (`paycheck/export/service.py:_read_file`). Batches written before this change
are named by the plaintext digest and read as before.

**Not encrypted.** Supplier legal/trading names, VAT and company numbers, invoice numbers, dates and amounts, and the
non-confidential extracted fields are plaintext columns. The e-mail sender address, display name and subject are
plaintext until the 90-day retention purge. The other files outside the database — quarantined originals and `.eml`
files, and the PNG page previews — are plaintext protected by file-system permissions only (0600 files in 0700
directories, `paycheck/ingest/storage.py`) and bounded by retention: `.eml` files are deleted after 90 days,
originals and previews after six years; payment CSVs (encrypted) are deleted 90 days after export (migration `0005`
added the `payment_export` rule and `payment_batch.file_purged_at`); see [`ARCHITECTURE.md`](ARCHITECTURE.md) §6 for
where bank details exist in clear.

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
| `PAYCHECK-APPROVAL-V1` | per-user approval key (§5) | `paycheck/policy/verification.py:signature_valid` (→ `ApprovalSigningService.verify_user_signature`), at every read and before export |
| `PAYCHECK-MANDATE-ACTIVATION-V1` | the activator's per-user key, or the HKDF `ledger-import-signing` key for an owner-run import (F1) | `paycheck/policy/activation.py:activation_problems` — at ingestion, in the views and before export |
| `PAYCHECK-SIGNING-KEY-CERT-V1` | HKDF `signing-key-certification` key, over `{"v":1,"user","public_key","created_at"}` (F2) | `paycheck/auth/signing.py:ApprovalSigningService.certificate_valid`, inside every user-signature check |
| `PAYCHECK-AUDIT-CHECKPOINT-V1` | HKDF checkpoint key | `paycheck/audit/checkpoints.py:checkpoint_signature_problem` |
| `PAYCHECK-PAYMENT-BATCH-V1` | HKDF export key | `paycheck/export/manifest.py:verify_manifest`, and by anyone via `GET /api/exports/{id}/signature` |
| `PAYCHECK-MODEL-MANIFEST-V1` | offline model key | `paycheck/ml/serving.py:load_model_bundle` |
| `PAYCHECK-CALLBACK-V1` | the call-back performer's per-user key, after step-up, over the call-back statement (N1, C69; §5.5) | `paycheck/policy/records.py:callbacks_for` (→ `user_signature_valid`), on every load: views, recording, stage 1 and 2, activation evidence, export |
| `PAYCHECK-CONTACT-VERIFICATION-V1` | the certified per-user key of the FINANCE_APPROVER who verifies a call-back number another user proposed (N3, C80; §5.7), or the HKDF `ledger-import-signing` key for a number of the owner-run import | `paycheck/policy/contact_statement.py:contact_problems`, before every call-back and in every view, reveal and history build |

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
* **Enumeration resistance:** every login attempt that is not blocked costs exactly one Argon2 verification — against
  the real hash, or a dummy hash for unknown or inactive accounts (`PasswordService.verify(None, …)`, `burn`); errors
  are uniform. Real and unknown usernames share one in-memory throttle (an HMAC of the submitted name under the
  `login-throttle` key), so `423 ACCOUNT_LOCKED` + `Retry-After` comes for both alike, costs no Argon2 work, and both
  reset together at a restart
  (`tests/api/test_auth_round2_lockout.py::test_real_and_unknown_usernames_stay_indistinguishable_across_a_restart`).
* **Administrator-issued credentials** (B2, C88): an administrator never chooses a password any more. Every MFA reset
  (`POST /api/admin/users/{id}/reset-mfa`) and password reset (`paycheck user reset-password`) replaces the password
  hash with Argon2id of a server-generated **recovery code** (`paycheck/auth/recovery.py:new_code`: 20 Crockford
  base32 symbols, 100 bits, `XXXXX-XXXXX-XXXXX-XXXXX`, canonicalised on input), shown once and never stored, logged
  or audited in clear; so after an MFA reset the old password opens nothing
  (`tests/api/test_auth_round2_recovery.py::test_after_an_mfa_reset_the_old_password_opens_nothing`). The first
  successful sign-in redeems it under the user-row lock with a compare-and-swap of the hash, which is then bound to
  that session (`redeemed_secret`), so exactly one session can complete the forced change
  (`::test_concurrent_redemptions_admit_exactly_one_session`). Every administrator-issued credential — codes and the
  initial password of a new account — expires `temporary_credential_ttl_hours` (24) after it was set (ASVS 2.3.1;
  `::test_recovery_codes_and_administrator_set_passwords_expire`). A reset clears both failure budgets, revokes every
  session and the signing key, and notifies the user: the events appear under `GET /api/auth/notices` at the next
  sign-in (shown by the console, `frontend/src/features/account/SecurityNotices.tsx`), and the out-of-band hook
  `SecurityCore.notifier` runs after commit (default `LoggingNotifier`, a stub: no e-mail is sent yet).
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
    anonymous --> password_change_required: recovery code or initial password, no authenticator
    password_verified --> mfa_verified: TOTP OK
    password_verified --> password_change_required: TOTP OK, admin-set password pending
    password_change_required --> mfa_verified: new password, MFA already passed
    password_change_required --> mfa_enrolment: new password, no authenticator yet
    mfa_enrolment --> mfa_verified: authenticator confirmed
    mfa_verified --> [*]: logout, idle 15 min, absolute 8 h
```

Every transition rotates the session token (`paycheck/auth/sessions.py:SessionManager.rotate`). An administrator-issued
credential (`app_user.must_change_password`, migration 0002: a recovery code, or a new account's initial password)
must be replaced before anything else is reachable (`403 PASSWORD_CHANGE_REQUIRED`). For an account that already has
an authenticator (a password reset), the TOTP comes *first*, so the temporary credential alone — exposed in transit —
can never choose the account's password (`tests/api/test_auth_password_change.py::test_temporary_password_alone_never_reaches_the_password_change`).
Completion of the second factor is an explicit, set-once fact of the session row (`user_session.mfa_verified_at`,
migration 0010), refused in Python (`MfaRequired`) and by the CHECK `user_session_mfa_before_verified`.
The approval signing key is created at the user's own first password, or deferred to the forced change, so it is never
wrapped with a password someone else knew; the key ring certifies it when it is stored (§5.3).

### 3.4 Sessions (C12)

| Property | Implementation |
|---|---|
| Token | `secrets.token_urlsafe(32)` (256 bits); only `HMAC-SHA-256(k, token)` is stored (`user_session.token_hash`), `k = keyring.subkey("session-token-mac")` (`paycheck/auth/sessions.py:token_digest`), so a database reader cannot hijack a session and a database writer (ADV10) cannot insert a usable one; rotating the active root key ends every session |
| Cookie | `__Host-paycheck_session`; `Secure; HttpOnly; SameSite=Strict; Path=/`; no `Domain` (`paycheck/api/deps.py:set_session_cookie`); `create_app` refuses a cookie name without `__Host-` |
| Lifetimes | idle 15 min (sliding), absolute 8 h, pre-MFA stages 15 min from login and not extended (`Settings.session_*`); the application role has no UPDATE grant on `created_at`/`absolute_expires_at`, so a compromised application process cannot extend the absolute limit |
| Fixation | a login always issues a new session and revokes any session presented with it; every stage change and password change rotates the token in the same row (compare-and-swap) |
| Revocation | password change revokes all other sessions; role change, deactivation, MFA and password resets and in-session lockouts revoke all; anonymous login failures never revoke sessions (otherwise anyone could log a known user out) |
| Device cookie (B1) | `__Host-paycheck_device` (`paycheck/auth/devices.py:DeviceTrust`), issued when a session reaches `mfa_verified`: `d1.<128-bit id>.<issued>.<MAC over user public id, id, issued time and password_changed_at>` under the `device-cookie` key; Secure, HttpOnly, SameSite=Strict, Path=/, 90 days. It is **not a credential**: it only selects the login-failure budget (§3.5). A password change or reset voids all of an account's cookies; logout keeps it (`Clear-Site-Data: "cache", "storage"`, the session cookie is expired explicitly) |
| Client binding | `SHA-256("paycheck-client-v1\|" + User-Agent)`; a different User-Agent revokes the session — a weak, spoofable signal; IP binding is deliberately not used |

### 3.5 Lockout, rate limiting and step-up (C11, C41, C16)

The second review showed that five anonymous wrong passwords for a known username locked an approver out of
step-up *inside a live session* (and re-locked them after an administrator's unlock), and that a correct password
reset the second-factor counter, so a holder of the password could alternate logins and TOTP guesses for ever (B1).
Two budgets now never touch (`paycheck/auth/lockout.py`; C87):

* **In-session budget** (`AccountLockout`, `app_user.failed_login_count` / `locked_until`): spent only by the second
  factor after a correct password (`mfa/verify`, `mfa/enrolment/confirm`), by step-up and by the password change.
  Each attempt is *reserved* with one atomic `UPDATE … RETURNING` before the credential is checked, so N parallel
  guesses consume N attempts (12 concurrent attempts against a budget of 5 → exactly 5 reserved). Reaching the limit
  blocks those operations and revokes every session of the account (whoever is guessing holds a session); a success
  resets it; a password login no longer does
  (`tests/api/test_auth_round2_lockout.py::test_a_password_login_does_not_refill_the_second_factor_budget`).
* **Anonymous budget** (`LoginThrottle`, process memory, bounded LRU, keyed by `HMAC(login-throttle key, submitted
  username)`): a browser holding a valid device cookie for the account (§3.4) is counted per device only; any other
  client per (account, client address — IPv4, or the IPv6 /64) **and** in one account-wide counter shared by all
  untrusted clients (`login_account_max_failures`, 20). Anonymous failures never write the in-session budget, so they
  cannot block step-up (`::test_anonymous_failures_never_block_step_up_inside_a_live_session`) or undo an
  administrator's unlock (`::test_an_administrator_unlock_is_no_longer_undone_by_the_attacker`).
* **Progressive blocks**, one `BackoffPolicy` for every counter: `login_max_failures` (5) free failures, then a block
  of `lockout_minutes` (15) doubling up to `login_backoff_cap_minutes` (24 h), one attempt after each block; blocked
  attempts are refused unchecked (`423 ACCOUNT_LOCKED` + `Retry-After`, identical for real and unknown usernames, no
  Argon2 work) and do not count; a counter quiet for a whole cap is forgotten. Guessing per account is therefore
  bounded to about `login_account_max_failures` + 7 attempts on the first day from all untrusted networks together,
  then about one a day — a rate, which the auth hand-off documents as its equivalence to NIST SP 800-63B §3.2.2's cap
  of 100 consecutive failures. An administrator's unlock clears both budgets of the account in this process.
* **Argon2 memory** (B3, C89; `paycheck/auth/argon2gate.py`): every Argon2id computation — login, dummy `burn`,
  step-up, password change, rehash, signing-key wrap and unwrap, recovery codes — passes one process-wide weighted FIFO
  gate: `argon2_memory_budget_mib` (256 = four 64 MiB computations), at most `argon2_max_waiting` (16) waiters for at
  most `argon2_wait_seconds` (2), otherwise `503 SERVICE_BUSY` + `Retry-After` at once; a busy refusal costs the user
  nothing from either budget. Parameters read from the database (stored hashes, key-envelope `kdf_params`) are checked
  against a ceiling (memory within the budget, t ≤ 10, p ≤ 16) before computing, so a planted `m = 4 GiB` hash costs one
  dummy verification. At start-up the budget plus the upload spool must fit in half the container's memory limit
  (refused in production, warned elsewhere); compose sets `MALLOC_ARENA_MAX=2`. The production cost (m = 64 MiB, t = 3,
  p = 4) is kept: below glibc's mmap threshold freed blocks stay resident per thread, so a smaller cost would make
  resident memory follow the thread count rather than the gate (`docs/handoff/auth-round2.md` §1, B3).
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
| FINANCE_CLERK | upload, read, reveal (audited), correct fields, record call-backs, stage-1 (maker) sign-off, reject, onboard suppliers, propose mandates and call-back numbers, retire numbers | stage-2 sign-off, activate mandates, verify call-back numbers, create or download payment batches |
| FINANCE_APPROVER | stage-1 and stage-2 sign-off, call-backs, activate mandates and verify call-back numbers (step-up; never their own proposals), create/download signed batches | upload invoices or correct fields |
| SECURITY_AUDITOR | read invoices, audit chain, verification, checkpoints, analytics and model card | any write except signing an audit checkpoint |
| SYSTEM_ADMIN | administer users and roles | any finance or audit action; changing its own account |

* **Route guards.** Every `/api` route carries a guard from `paycheck/api/deps.py` (`require_permission`,
  `require_stage`, `require_account_holder`); roles are re-read on every request. At start-up
  `verify_route_guards` refuses to start the application if a route is unguarded or guarded differently from
  `ROUTE_PERMISSIONS`, if an `/api` route is listed in none of `ROUTE_PERMISSIONS`, `STAGE_ROUTES` and
  `PUBLIC_ROUTES` whatever guard it carries (round 2), and refuses to pass vacuously if route introspection sees
  nothing (C47; `tests/api/test_auth_round2_guards.py::test_an_unlisted_route_is_refused_even_with_a_permission_guard`). Refusals are audited
  as `access.denied` with the client's /24 or /48 network.
* **Toxic pairs** (DB-7): SYSTEM_ADMIN or SECURITY_AUDITOR may never be combined with a finance role
  (`contracts.TOXIC_ROLE_PAIRS`, synchronised into `toxic_role_pair` by `paycheck/db/migrate.py`; trigger
  `user_role_guard`, which locks the user row to close the race fixed in migration 0002).
* **Maker/checker** (DB-2): the stage-2 approver must hold FINANCE_APPROVER and differ from the stage-1 approver and the
  uploader, must not have confirmed any of the invoice's call-backs (F4) and must not have corrected a field that
  decides supplier, payee or amount (F5; `paycheck/policy/records.py:TERM_FIELDS`). Checked by
  `paycheck/policy/actions.py:stage2_blocker` (audited `403 SEPARATION_OF_DUTIES`, reasons `same_approver`,
  `uploader`, `callback_verifier`, `corrector`), by `approval_guard` / `invoice_guard` and `approval_sod_guard`
  (migration 0007), and again at export by `paycheck/policy/verification.py:payment_problems`. A mandate proposed while
  a user corrects the bank details is attributed to that user (`proposer_id`), so the corrector is also the proposer
  and cannot activate it.
* **Independent call-backs** (DB-3, F4, C63): a payee-changing invoice — a PROPOSED payee (P-1) or an ACTIVE payee
  that has never been paid (P-2, `UNPROVEN_MANDATE`) — needs two CONFIRMED call-backs by two different users, neither
  of them the uploader; any other held invoice needs one, not by the uploader (`paycheck/policy/callbacks.py:record_callback`,
  `paycheck/policy/records.py:callbacks_required`; SQL `callback_sod_guard`, `invoice_callback_guard`). With the
  checker excluded from the confirmers, a payee change involves at least four distinct recorded identities: uploader,
  two confirmers, checker. Since round 2 a confirmation counts only as its performer's signed attestation (C69, §5.5),
  so rows written with the application role's credentials never count (N1); the number dialled must have been
  verified by a second person (C80), and the supplier's creator, the proposer and verifier of that number and the
  proposer of the payee mandate never confirm (C81, §5.7) — so paying new bank details takes at least four distinct
  **people**, not only identities — five through a number added in the application since round 3
  (`tests/workflow/test_review_round2_phase2.py::test_n3_minimum_people_is_five_for_a_new_number`).
* **Call-back numbers** (N3, C80): proposed by a finance user, verified by a FINANCE_APPROVER who is not the proposer
  (`supplier.contact.verify`; the proposer gets an audited `403` before any step-up), retired by any finance user;
  `paycheck/policy/contacts.py`, §5.7. **Round-3 review: in progress (R3-1).** Since migration 0016 a number added in the application needs two
  such approvers.
* **Mandate dual control** (DB-8): the activator of new bank details differs from the proposer and holds
  FINANCE_APPROVER; details taken from an invoice become ACTIVE only through that invoice's call-back-verified stage-2
  approval (`mandate_guard`). Every activation is also a **signed act** (F1, C58, §5.4): the database accepts the status
  change only together with an immutable activation record of the same activator and time (`mandate_activation_guard`,
  `mandate_activation_required`, migration 0006), and the application trusts the mandate only if that record's
  signature verifies.
* **Object-level access** (C34): resources are addressed by UUID public ids; malformed, unknown and not-permitted ids
  are all `404`, so there is no existence oracle; historical imports are never exposed.

## 5. Approval signatures

### 5.1 What is signed

`paycheck/policy/statement.py:build_statement` produces canonical JSON with the fields below; the approver's key signs
`PAYCHECK-APPROVAL-V1 ‖ 0x00 ‖ statement` (`paycheck/auth/signing.py:ApprovalSigningService.sign_approval`, with
verify-after-sign).

| Field | Purpose |
|---|---|
| `v`, `type` | format version 2, `"paycheck.approval"` (version 1 is no longer accepted) |
| `invoice`, `stage`, `decision` | what is being decided |
| `supplier`, `amount_pence`, `currency` | payment terms |
| `payee_mandate`, `payee_account_mac` | the destination: mandate public id **and** the blind index of its account, so a mandate whose ciphertext was swapped no longer matches |
| `assessment_id`, `risk_score`, `acknowledged` | what the approver was shown and explicitly acknowledged (DB-10) |
| `callbacks` | sorted SHA-256 of the signed call-back statements counted towards the requirement when the approver signed (`paycheck/policy/records.py:relied_on_callbacks`; empty when none was required, at most 32) — the sign-off commits to the evidence it relied on (C70) |
| `approver`, `signed_at` | who and when (microsecond UTC, identical to `approval.signed_at`) |
| `nonce` | 128 random bits, so two approvals of identical terms never produce identical statements |

A call-back added, invalidated or altered after a sign-off changes the list rebuilt at verification and so refuses
the batch (`statement_mismatch`, `callback_invalid`, `callback_missing`;
`tests/workflow/test_review_round2.py::test_n1_a_genuine_callback_added_after_stage2_breaks_export_verification`).

### 5.2 Re-verification before money moves (C20)

`paycheck/policy/verification.py:payment_problems` runs for every invoice of a batch inside the export transaction
and returns PII-free problem codes:

* **Signatures** — both live approvals must verify under `PAYCHECK-APPROVAL-V1` with a key that the key ring has
  certified *for that approver* and that was valid when they signed, `created_at ≤ signed_at < revoked_at`
  (`paycheck/policy/signatures.py:user_signature_valid` → `ApprovalSigningService.verify_user_signature`, F2). A key
  row planted in the database with the application role's credentials never verifies, whatever public key it holds
  (`signature_invalid`). A genuine key revoked since still verifies what it signed before its revocation, but until
  the invoice is paid such a sign-off **does not count**: `signature_key_revoked` for an approval, `callback_key_revoked`
  for a committed call-back (round 2, C; §5.9).
* **Statements** — each statement is **rebuilt from the current database rows** — taking only the nonce from the
  stored bytes — and byte-compared in constant time (`statement_mismatch`); an approval of a superseded assessment is
  `stale_assessment`.
* **Dual control again, in Python** — `same_approver`, `uploader_is_checker`, `checker_role`, `verifier_is_checker`
  (F4), `corrector_is_checker` (F5), `acknowledgement_missing` (DB-10), `terms_incomplete`.
* **Call-backs** (C70) — the call-backs each approval commits to must exist among the invoice's call-backs, be live,
  authentic (§5.5) and count towards the requirement as of the approval's `signed_at` (`callback_invalid`), and the
  committed set alone must contain enough independent confirmers (`callback_missing`;
  `paycheck/policy/verification.py:committed_callback_problems`). A number retired after the sign-off does not undo a
  confirmation the controls relied on.
* **The payee mandate's signed activation** (F1) — for an ACTIVE payee, every `activation_*` code of
  `paycheck/policy/activation.py:activation_problems` (§5.4).

A superuser who changes the amount, the payee, the supplier or the acknowledgements after sign-off, even with every
trigger disabled, therefore produces `statement_mismatch`; they cannot re-sign without an approver's password-wrapped
key — or the key ring *and* database write access, with which a new key can be planted and certified (R16). Any
problem refuses the whole batch, rolls back, and appends `security.signature_invalid` per affected invoice in a
separate committed transaction (`tests/workflow/test_workflow_security.py`,
`tests/workflow/test_review_regressions.py::test_f1_export_refuses_a_payee_whose_activation_was_tampered_with`).

### 5.3 Password-bound per-user keys (C15, ADR-005)

```
inner = AES-256-GCM( Argon2id(password, salt), private_key, AAD = "user-signing-key|<user public_id>|inner|v1" )
outer = AES-256-GCM( HKDF(root, "signing-key-wrap"), inner,  AAD = "user-signing-key|<user public_id>|outer|<key_id>" )
```

* Without the user's password nobody — including a DBA holding a full dump *and* the key ring — can use *that user's
  key*. Without the key ring, a stolen database cannot even be used for offline guessing of the inner layer (the
  outer layer acts as a pepper).
* An envelope copied to another user's row fails authentication (`IntegrityFailure`), because both layers bind the
  user's public id.
* **Certification (F2, C59, DB-11).** A stored public key proves nothing by itself: `paycheck_app` may insert keys, so
  before the review the application role's credentials were enough to plant a key for an approver and sign in their
  name. Every key the server creates is now certified — `ApprovalSigningService.certify` signs
  `{"v":1,"user":<owner public id>,"public_key":<base64>,"created_at":<µs UTC>}` under `PAYCHECK-SIGNING-KEY-CERT-V1`
  with the ring's `signing-key-certification` key, stored in `user_signing_key.certificate` / `cert_key_id` (migration
  0011). `verify_user_signature` — the only verifier the workflow uses — accepts a signature only from a key whose
  certificate verifies under the ring and names the stated user, made no earlier than the key's creation and before
  its revocation. In the database (`signing_key_guard`, CHECK `user_signing_key_live_is_certified`) a live key must
  carry a certificate, cannot be inserted already revoked, keeps its owner, public key, creation time and certificate
  for ever, and revocation is final — so a revoked key cannot be revived and a back-dated revocation can only
  invalidate signatures, never validate one.
* Life cycle: created and certified at the first own password; re-wrapped (same key pair, same certificate) on
  password change and transparently when KDF parameters or the active server key change; revoked on MFA reset,
  administrator password reset and deactivation (a new pair is created at the next own password). Revoked keys cannot
  sign (`approval_guard`, `mandate_activation_guard`, `callback_statement_guard`, `contact_verification_guard`); what a
  certified key signed before its revocation stays verifiable, but on an invoice not yet paid it no longer counts, and
  the revocation itself invalidates it (§5.9).
  A live key without a valid certificate — planted, or created before migration 0011, which revoked every live key —
  is never used to sign (`sign_statement` raises `IntegrityFailure`) and is replaced at the owner's next password
  login (`paycheck/auth/authentication.py:Authenticator._plan_key`: `auth.signing_key.revoked` with reason
  `certificate_invalid`, then `auth.signing_key.created`). Its signatures are shown as `uncertified` and refused at
  export.
* The same key signs mandate activations (§5.4), call-back outcomes (§5.5) and call-back number verifications
  (§5.7); `USER_SIGNATURE_DOMAINS` lists the only domains a user key may sign. Every revocation goes through
  `ApprovalSigningService.revoke`, which calls the listeners registered on `paycheck/auth/hooks.py` inside the
  revoking transaction (a static test fails if anything else writes `user_signing_key.revoked_at`:
  `tests/security/test_signing_key_hooks.py::test_every_revocation_goes_through_the_service`).

**Limitation compared with WebAuthn.** The server sees the password, and briefly the private key, during every
sign-off. A fully compromised application server can therefore sign as any approver who signs while it is
compromised, and could exfiltrate that approver's private key; because a password change re-wraps the *same* key pair,
such a key stays usable until the key is revoked. Dual control limits the damage (two distinct users' keys are still
needed), but both approvers sign through the same server. A compromised server also holds the ring, so it can certify
keys of its own (R16).

| Property | PayCheck (password-wrapped, certified Ed25519) | Server-only signing | FIDO2/WebAuthn per-transaction assertion |
|---|---|---|---|
| Forgery with database read access and the key ring (dump + ring) | no | yes | no |
| Forgery with database write access, without the ring (ADV10) | no — a planted key has no valid certificate (C59) | no | no if registered credentials are certified as in C59; otherwise a replaced credential key forges |
| Forgery with database write access *and* the ring | yes — plant a key and certify it (R16) | yes | yes if the certification key is in the same ring |
| Compromised app server can forge during sign-off | yes | yes | no (key never leaves the authenticator) |
| Phishing-resistant | no (password + TOTP relayable, T05) | no | yes (origin-bound) |
| User sees what is signed on trusted hardware | no | no | no (authenticators do not display the statement; W3C Secure Payment Confirmation adds browser-mediated display) |
| Extra hardware / enrolment | none | none | authenticator per approver |

FIDO2/WebAuthn with the statement digest as the challenge is the recommended production upgrade
([ADR-005](adr/ADR-005-password-bound-approval-keys.md)).

### 5.4 Signed mandate activations (C58, F1)

Before the review one `UPDATE` with the application role's credentials could make a mule mandate ACTIVE:
`mandate_guard` only checked that `activated_by` named *some* FINANCE_APPROVER other than the proposer — an identity the
role simply asserts — and the export checked only `status = 'ACTIVE'`. A mandate is now payable only through an
**activation statement** (`paycheck/policy/activation.py:build_statement`, canonical JSON, domain
`PAYCHECK-MANDATE-ACTIVATION-V1`) stored in `mandate_activation` (migration 0006):

| Field | Content |
|---|---|
| `v`, `type` | `1`, `"paycheck.mandate-activation"` |
| `mandate`, `supplier`, `account_mac`, `version`, `source` | which bank details: mandate and supplier public ids, the account's blind index (`bank_mandate.account_bidx`), version and source |
| `proposer`, `activator` | proposer and activator public ids (`null` / `"ledger-import"` for an import) |
| `evidence` | stage 2 of the invoice that proposed it: `{"invoice", "stage2_statement_sha256"}`; the supplier page: `{"callbacks": [...]}` (the live CONFIRMED call-backs of the mandate — usually none, which is why P-2 holds its first payment); an import: `{"import": ...}` |
| `activated_at`, `nonce` | time (identical to `bank_mandate.activated_at`) and 128 random bits |

* **Who signs.** The activator with their own certified key, after step-up — the checker at stage 2
  (`paycheck/policy/approvals.py:_activate_payee_mandate`) or a second approver on the supplier page
  (`paycheck/policy/suppliers.py:activate_mandate`) — or, for the owner-run historical import (`paycheck seed`), the
  ring's `ledger-import-signing` key (`sign_import_activation`; DB-9).
* **What the database enforces** (it cannot verify Ed25519): the record exists at commit with the same activator and
  time as the status change (`mandate_activation_required`, deferred), describes a PROPOSED or ACTIVE mandate, uses
  the activator's own live key, the activator holds FINANCE_APPROVER and differs from the proposer, import records
  only by the owner role for imported mandates, and the record is immutable even for the owner
  (`mandate_activation_guard`).
* **Re-verification** (`activation_problems`): the stored hash, the signature (user activations through
  `user_signature_valid`, imports against the ring under the record's key id), the statement **rebuilt from the
  current mandate, supplier and users** and byte-compared (only nonce and evidence are taken from the stored bytes),
  and the evidence checked against the database — the invoice pays this mandate, its live stage-2 signature is the
  activator's and is the one named, and the call-backs that stage-2 statement commits to are two independent,
  authentic confirmations, none by the activator; or each listed call-back is authentic (§5.5). Activation evidence
  does not require the committed call-backs to be live: once AUTHORISED nothing legitimate invalidates them, and
  whoever can set `invalidated_at` must not be able to revoke a mandate's activation. Codes: `activation_missing`, `activation_hash`, `activation_malformed`,
  `activation_signature`, `activation_mismatch`, `activation_rules`, `activation_evidence`, `activation_callbacks`.
* **Where.** At ingestion (`paycheck/ingest/analysis.py:resolve_payee`: an ACTIVE mandate whose activation does not
  verify is *no mandate* — the invoice is held, the incoming details become a new proposal and
  `security.signature_invalid` is appended), in the views (`paycheck/policy/views.py:_ledger_mandate`: never shown as
  the trusted side of the mandate diff) and at export (`payment_problems`: the batch is refused).

An ACTIVE mandate created before migration 0006 has no activation record and is therefore treated as no mandate from
the first invoice after the upgrade; it is replaced through the normal call-back and dual-control path
([`OPERATIONS.md`](OPERATIONS.md) §4.1).

### 5.5 Signed call-back attestations (C69, N1)

The second review showed that a call-back was a plain row: with the application role's credentials alone one could
insert two CONFIRMED call-backs "by" two real finance users, force the invoice to VERIFIED, and honest colleagues then
saw "2 of 2 confirmed", signed, and the export paid the mule account. Now **every outcome** — CONFIRMED, DENIED and
NO_ANSWER — requires step-up (password + fresh TOTP, as for approvals) and is signed by the performer's certified key
under `PAYCHECK-CALLBACK-V1` (`paycheck/policy/callbacks.py:record_callback`). The statement
(`paycheck/policy/callback_statement.py:build_callback_statement`, canonical JSON, `v` 1, `type`
`"paycheck.callback"`) binds the call-back, invoice and outcome, the supplier, the payee mandate and its account MAC,
the amount and currency, the number dialled and its phone MAC, the six checklist items, the SHA-256 of the encrypted
name and notes, the performer, the time and a 128-bit nonce.

* **One verification path.** Every load of call-backs (`paycheck/policy/records.py:callbacks_for`) re-checks the stored
  hash, the signature (key owned and certified for the performer, valid at `performed_at`) and the statement **rebuilt
  from the current rows** (only the nonce — and the free-text digests once retention purged the ciphertexts — come
  from the stored bytes), byte-compared. Only verified call-backs count: when recording, at stage 1 and 2, in the
  views (`signature_valid`), in activation evidence and at export. The separation-of-duties *exclusions* keep looking
  at every row, so a refusal never depends on a forgery being genuine.
* **The database as second layer** (migration 0013, `callback_statement_guard`, `callback_check_guard`): a new row must
  carry statement, hash and signature bound to the performer's live key, and the statement must describe exactly that
  row (a signature lifted from another call-back cannot be attached); each check row must equal the signed value;
  record, signature and checks are immutable except `invalidated_at` (once) and the retention purge of the free text
  (once); the database's own counts ignore unsigned rows. It cannot verify Ed25519 — the Python checks are
  authoritative.
* **What a signature proves**: who attested the outcome, not that the call happened or that the person who answered was
  genuine (ADR-009, ADR-011). Call-backs recorded before 0013 never count; an invoice in flight with them is corrected
  (re-analysed to HELD) or rejected and re-uploaded.

### 5.6 Provable payments for policy P-2 (C71, variant A)

P-2 holds the first payment to an ACTIVE mandate that has never been paid. "Paid before" used to be decided from
invoice states and batch rows the application role can fabricate (an invoice forced to BATCHED, a payment batch with
a garbage signature). `paycheck/ledger/repository.py:mandate_paid_before` now accepts only a BATCHED **historical
import** paying the mandate (written by the owner role alone, DB-9) or an item listed in a **payment-batch manifest
whose export-key signature verifies** and that names this batch, invoice, mandate, payee MAC and amount. At most
`PAID_PROOF_CANDIDATES` (100) items are examined per mandate, in batch order; a mandate whose only proof lies beyond
them is unproven — the fail-safe direction, more call-backs, never fewer
(`tests/traceability/test_trace_round2.py::test_c71_paid_before_examines_at_most_100_items_and_fails_safe`). The SQL
backstop `payee_changing` (redefined in 0013) no longer counts BATCHED uploads; it cannot verify the manifest signature,
so the Python check is authoritative at analysis, call-back, stage 1, stage 2 and export.

### 5.7 Independently verified call-back numbers and independent confirmers (C80, C81, N3)

A call-back is only as independent as the number it dials. Until round 2 a supplier's first number was whatever its
creator typed, recorded as verified by that same person: one malicious clerk could onboard a supplier (or add a "new
accounts line") ringing a phone they control, and every honest colleague's genuine, signed call-back reached the
fraudster (the "ghost supplier"). Now (migration 0014, `paycheck/policy/contacts.py`,
`paycheck/policy/contact_statement.py`):

* **Proposed, then verified by someone else.** A number is proposed `PENDING_VERIFICATION` — at supplier creation
  (`callback_source`, `callback_source_note`) or with `POST /api/suppliers/{id}/contacts` — with its proposer, time,
  `ContactSource` (`SIGNED_CONTRACT`, `OFFICIAL_WEBSITE`, `PUBLIC_DIRECTORY`, `PRIOR_VERIFIED_CORRESPONDENCE`, `OTHER`)
  and an encrypted note of where it was found; a number already on file for another supplier is refused. It becomes
  VERIFIED only when a FINANCE_APPROVER other than the proposer looks it up in an independent source of their own
  and, after step-up, signs the canonical statement (domain `PAYCHECK-CONTACT-VERIFICATION-V1`: supplier, contact,
  phone MAC, label, both sources and note digests, proposer, verifier, times, nonce). Numbers of the owner-run ledger
  import (`HISTORICAL_IMPORT`) are attested with the ring's `ledger-import-signing` key (`import_contact`, owner role
  only); numbers written before 0014 became pending. **Round-3 review: in progress (R3-1).** Since migration 0016 a number added in the
  application needs `callback_number_verifiers_required` (default 2; production refuses fewer) distinct verifying
  approvers, each excluded from confirming through it.
* **Re-verified wherever it is used.** `contact_problems` checks the record (present, matching `verified_at` and
  `verified_by`), the hash, the statement rebuilt from the current rows (only the nonce from the stored bytes), the
  signature (verifier's certified key valid at `verified_at`, or the import key), the rules (verifier ≠ proposer; the
  import attests only imported numbers) and that the ciphertext still decrypts to the number its blind index names —
  before every call-back, in every view (`CallbackContactView.signature_valid`), in every reveal and when the history
  features are built. Only a VERIFIED, unretired number whose attestation verifies is dialled or revealed; a VERIFIED
  number whose attestation fails is refused with `400` and a `security.signature_invalid` (`stage: contact`). A
  number planted with the application role's credentials is shown invalid (`phone_masked: "unreadable"` if its
  ciphertext was made without the ring), never revealed and refused with an alert
  (`tests/workflow/test_review_round2_phase2.py::test_n3_a_number_planted_in_the_database_is_unusable`).
* **Retirement** (`.../retire`, reason encrypted, never audited) is final; confirmations made through a number before
  it was retired stay valid evidence (`CallbackRow.number_valid`).
* **Independent confirmers** (C81): CONFIRMED is refused from — and never counted for — the uploader, the supplier's
  creator, the proposer and the verifier of the number dialled, the proposer of the payee mandate and a repeat
  confirmer; the checker is never a confirmer. Python (`records.counts_towards`, `callbacks.record_callback`) and SQL
  (`callback_sod_guard` and both counting functions, which since 0014 also exclude the uploader) apply exactly the same
  rules (`tests/db/test_verified_numbers_db.py::test_sql_counts_mirror_counts_towards`).
* **The database's part** (0014): `supplier_contact_guard` (created pending, imports owner-only, immutable but for one
  verification together with its record and one final retirement, never deleted), `contact_verification_guard` (hash,
  the verifier's own live key, FINANCE_APPROVER, verifier ≠ proposer, the statement describes exactly this number;
  immutable), `callback_verified_number_guard` (the number dialled was verified, with its record, before the call and
  is not retired). As everywhere, the database cannot verify the Ed25519 signature; Python is authoritative.

**Minimum people.** With every overlap the rules permit and one verifier per number (the round-2 design), paying a new
supplier or new bank details takes four distinct people: a maker who creates the supplier, proposes its number and
mandate, uploads and gives stage 1; an approver who activates the mandate, verifies the number and gives stage 2 (none
of which is a confirmation); and two confirmers who are neither of them nor each other. The ghost-supplier attack of
one clerk with deceived colleagues fails at the first call-back: nobody can dial the clerk's number until another
approver has verified it
(`tests/workflow/test_review_round2_phase2.py::test_n3_one_clerk_cannot_pay_a_ghost_supplier_through_deceived_colleagues`).
**Round-3 review: in progress (R3-1).** Round 3 showed that a lone verifying approver was still enough with an outside fraudster (a number
proposed in good faith from a compromised mailbox, verified alone, the genuine number retired); the fix in the working
tree requires two verifiers per number added in the application, which makes paying through such a number take five
people (`tests/workflow/test_review_round2_phase2.py::test_n3_minimum_people_is_five_for_a_new_number`). What remains
then is stated in the threat model's §6: two colluding insiders, or an external compromise — a supplier phone line
taken over, or a fully fabricated supplier whose "independent" sources the fraudster controls — which only
Confirmation of Payee and supplier due diligence address (§14, R7 and R25).

### 5.8 DENIED on a never-paid payee, and the first-payment cooling-off (C82, C85; N5, G)

A DENIED call-back rejects the payee mandate whenever it has never been paid — PROPOSED, or ACTIVE but not proven paid
by `mandate_paid_before` (the P-2 hold exists precisely because such a mandate may be a mule activated on the supplier
page). The previous mandate is **not** restored: the supplier has no verified mandate until new details are
verified. Every other unpaid invoice paying the rejected mandate is pulled back in the same transaction — its
call-backs and approvals invalidated, AUTHORISED → REJECTED, every other open state → HELD (`cause:
payee_mandate_rejected`) — and call-backs to a REJECTED payee are refused (`409`)
(`paycheck/policy/callbacks.py:_reject_unproven_payee`, `paycheck/policy/invalidation.py:pull_back_payee_invoices`;
`tests/workflow/test_review_round2_phase2.py::test_n5_denied_rejects_the_never_paid_active_mandate_and_pulls_back_its_invoices`).
`security.callback_denied` (critical) carries `mandate_rejected`, `mandate_status`, `invoices_held` and
`invoices_rejected`; the rejected mandate's blind index keeps feeding mule detection (R7). In SQL,
`mandate_rejection_guard` (0014) allows ACTIVE → REJECTED only without any BATCHED invoice or batch item and only with a
signed DENIED call-back on the mandate. A paid ACTIVE mandate is never rejected: the denial voids that invoice only.

**Cooling-off** (G): the export does not pay a never-paid mandate activated less than `new_payee_cooling_off_hours`
(24; `PAYCHECK_NEW_PAYEE_COOLING_OFF_HOURS`) ago — time for the genuine supplier or a colleague to notice a fraudulent
change before the money moves. A routine payment run skips such invoices (they stay AUTHORISED); selecting one
explicitly is `409` (`paycheck/export/service.py:_cooling_off`;
`tests/workflow/test_review_round2_phase2.py::test_g_a_new_payee_is_paid_only_after_the_cooling_off`). The test suite and the corpus replay run with 0.

### 5.9 Sign-offs by since-revoked keys, and forced states (C83, C84; round 2, C and E)

A key is revoked when its owner is deactivated, has their authenticator or password reset, or its certificate or
envelope fails (reasons in `paycheck/auth/hooks.py:REVOCATION_REASONS`). Two rules follow:

1. **Until an invoice is BATCHED, a sign-off by a since-revoked key does not count** (`ApprovalRow.trusted`,
   `CallbackRow.trusted_at`): the views show it `signature_valid: false` and leave it out of `callbacks_confirmed`;
   stage 1 and 2 refuse (stage 2 also re-verifies the stage-1 approval, `verification.stage1_problems`); the export
   refuses with `signature_key_revoked` / `callback_key_revoked`; the SQL counts ignore call-backs whose key is revoked.
   Evaluating a sign-off as it was made — the call-backs an approval relied on, a mandate activation's evidence —
   judges keys as of that moment, so an activation that happened stays valid
   (`tests/workflow/test_review_round2_phase2.py::test_c_an_activation_that_happened_is_exempt`).
2. **The revocation restates what the key signed for.** `paycheck/policy/revocation.py:on_signing_key_revoked` is
   registered on `paycheck.auth.hooks` when a `WorkflowContext` is built; inside the revoking transaction it
   invalidates every live call-back and approval signed with the revoked key on unpaid invoices, every approval
   committing to such a call-back and any stage 2 standing on an invalidated stage 1 (`callback.invalidated` /
   `approval.invalidated`, `cause: signer_key_revoked`), then restates each invoice by legal transitions only
   (`paycheck/policy/invalidation.py:restate`: AUTHORISED → REJECTED, STAGE1_APPROVED → HELD or VERIFIED or READY,
   VERIFIED → HELD). A listener exception rolls the revocation back — fail closed, the key stays live
   (`tests/workflow/test_review_round2_phase2.py::test_c_revoking_a_key_restates_the_invoices_it_signed_for`, `tests/workflow/test_review_round2_phase2.py::test_c_a_failing_listener_aborts_the_revocation`).
   A process without a workflow context for the database — the `paycheck user reset-password` CLI — revokes without
   restating: rule 1 still applies, and stage 2 and export refuse those invoices with an alert (§14, R26).

**Forced states** (E, C84): stage 1 of a VERIFIED and stage 2 of a STAGE1_APPROVED invoice re-derive what the state
claims from authentic, counting evidence (`verification.callback_evidence_problems`, `stage1_problems`). An invoice whose
state that evidence does not support — forced with database credentials, or left behind by a revoked signer — is
refused (`409 STATE_CONFLICT`) and one critical `security.signature_invalid` (`stage: approval`, `approval_stage`,
PII-free `problems` such as `callback_missing`, `callback_key_revoked`, `callback_number_invalid`,
`stage1_signature_invalid`, `stage1_statement_mismatch`, `stage1_key_revoked`) is appended per attempt in its own
transaction (`tests/workflow/test_review_round2_phase2.py::test_e_a_forced_state_is_refused_and_alerted`).

## 6. Tamper-evident audit chain

### 6.1 Structure (C22–C24, DB-6)

```mermaid
flowchart LR
  G["genesis<br/>32 zero bytes"] --> E1["event 1<br/>hash1 = SHA-256('PCAUDIT1' ‖ genesis ‖ payload1)"]
  E1 --> E2["event 2<br/>hash2 = SHA-256('PCAUDIT1' ‖ hash1 ‖ payload2)"]
  E2 --> EN["… event n"]
  EN --> H["audit_chain_head<br/>(last_seq, last_hash)"]
  EN -.->|"every N events, or on demand"| C["audit_checkpoint (v2)<br/>Ed25519 over seq, head_hash, created_at, key_id,<br/>since, anomaly runs"]
  C --> W["witness.jsonl<br/>one canonical line per checkpoint"]
```

* **Payload** = `canonical_json(body + {"mac": mac})` with `body = {seq, occurred_at, actor_user_id, action,
  object_type, object_id, details}` and `mac = hex(HMAC-SHA-256(keyring.subkey("audit-event-mac"), canonical_json(body)))`
  (`paycheck/audit/chain.py:build_payload`, `event_mac`; F6, C60); at most 16 KiB. The MAC key never reaches the
  database, so an event written by anyone without the ring — the application role used directly (ADV10), or a
  superuser rewriting history with recomputed hashes — fails verification as `mac_invalid`. MACs are checked under
  every key id of the ring, active first (`mac_problem`), so a root-key rotation keeps older events verifiable while
  their key stays in the ring.
* **DB-verified links.** The `audit_append_guard` trigger (`SECURITY DEFINER`, `search_path = paycheck, pg_temp`)
  recomputes the hash, requires `seq = head.last_seq + 1` and `prev_hash = head.last_hash`, checks that the indexed
  columns equal the hashed payload, and advances `audit_chain_head`. The application role may only `SELECT` the head
  and `INSERT` events, so even a compromised application can append (possibly false) events but cannot fork, reorder,
  edit or delete them; an event it appends without the ring carries no valid MAC. `forbid_mutation` triggers refuse
  UPDATE/DELETE/TRUNCATE on events and checkpoints, even for the owner role
  (`tests/traceability/test_trace_db_backstops.py::test_db6_audit_rows_are_append_only_even_for_the_owner_and_every_link_is_checked`).
* **Checkpoint authenticity** (F6, C61; migration 0012). `paycheck_app` may INSERT checkpoint rows (the application
  signs checkpoints), so the table may hold rows whose signature does not verify. They are ignored and logged at ERROR
  (`audit checkpoint row … is not authentic`) — never counted as "already checkpointed" — and `UNIQUE (seq)` was
  dropped so that a forged row cannot occupy the slot of the real checkpoint.
* **Two problem classes** (N2, C72; `paycheck/audit/chain.py`, "Problem classes"). Before a head is signed, the segment
  since the anchor is re-verified (`verify_segment`). **Chain-structural** problems — a missing `seq`, a broken link, a
  stored hash that is not the hash of its payload, a rewritten or truncated checkpointed prefix, a head the chain does
  not reach — cannot be produced without disabling the triggers; they **refuse** signing (explicit checkpoints raise
  `IntegrityFailure`; automatic ones log `audit auto-checkpoint skipped` and back off for `audit_checkpoint_every`
  events). **Event-authenticity** problems — a MAC that does not verify, a payload that is not the canonical audit
  structure, indexed columns that disagree with it — are what the application role's credentials produce; they
  **never block**: the checkpoint (format v2, migration 0015) signs `since` and the sorted anomaly runs, and the same
  transaction appends one `security.audit_event_forged` per run (PII-free: `seq`, `last_seq`, `problem`,
  `checkpoint_seq`, `since_seq`). Nothing is laundered — the forged events stay and every verification reports them as
  "recorded by the signed checkpoint at seq M" — and the alert cannot be suppressed: if the recording transaction is
  rolled back, either nothing durable was written and the next checkpoint finds the run again, or the witness line
  survived and the first process anchoring there re-raises the alert.
* **Anchor** (N6, C73). The newest authentic checkpoint is the highest of the process's own floor, the last authentic
  line of the witness file (outside the database, read backwards and cached on device, inode, size and mtime) and the
  first authentic row among at most 64 rows above it (`CHECKPOINT_SCAN_LIMIT`); rows found forged are remembered and
  skipped, so a flood of forged rows can neither push the anchor back to genesis nor make a lookup cost more than 64
  signature checks. The expensive re-verification runs *before* the chain lock; under the lock only the events
  committed meanwhile are verified (`AuditWorkStats`). A witnessed checkpoint whose row was deleted still anchors; a
  missing witness means database rows only; an unreadable one fails explicit checkpoints.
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
  (a stored public key is never trusted) and must equal the recomputed chained hash. Each problem carries its
  `category` (structural or authenticity) and, if a signed checkpoint recorded it, `recorded_by`; the report's status
  is `intact`, `known_anomalies` or `integrity_problem`, and the CLI exits **0**, **4** or **3** accordingly, so
  monitoring alerts on 3 — structural damage, or an anomaly no checkpoint has recorded — while the evidence of a
  handled incident stays visible for ever (exit 4). A forged checkpoint row is not recorded by checkpoints and keeps
  exit 3; after handling it, alert on increases of `unrecorded_total`.

| Attack (database superuser, triggers disabled) | Detected as |
|---|---|
| edit a payload, or an indexed column | `hash_mismatch` |
| delete an event | `gap` |
| rewrite a tail recomputing every hash and link | `mac_invalid` for every rewritten event (no ring); `checkpoint_mismatch` at the first checkpoint at or after the rewrite |
| append a convincing event through the trigger with the application role's credentials (ADV10) | `mac_invalid`, recorded by the next checkpoint (one `security.audit_event_forged`); checkpointing continues |
| rewrite an uncheckpointed event and recompute its hash, the later links and the head | `mac_invalid` (or `hash_mismatch` of its columns), recorded — indistinguishable from a forged append |
| forge a checkpoint, or sign one with an own key | `checkpoint_invalid` |
| flood `audit_checkpoint` with forged rows to push the anchor back | rows ignored; the anchor stays at the witnessed checkpoint |
| truncate below a checkpoint, deleting the checkpoint rows too | `truncated` (from the witness) |
| rewind the head only | `link_broken` / `truncated` |

### 6.2 Window of vulnerability

Let *N* = `Settings.audit_checkpoint_every` (default 100) and *k* the largest number of events one transaction appends.
An automatic checkpoint is taken at the first append of a transaction once the committed head is at least *N* events
past the anchor, and it covers the head *before* that transaction (checkpoints describe committed events only). Hence
the unprotected committed tail *U* satisfies

```
U ≤ (N − 1) + k   (plus whatever an attacker inserts between two business transactions)
```

*k* is small for most operations (a stage-2 approval appends two to four events: `approval.signed`,
`invoice.state.changed` and, for new bank details, `mandate.superseded` and `mandate.activated`) but a payment batch appends one
`invoice.state.changed` per invoice plus `export.created`, so *k* can reach 501 (`MAX_BATCH = 500`). In time, the tail
is unbounded in quiet periods, which is why `paycheck audit checkpoint` must run from a timer with period *T* — the
time window is then at most *T* ([`OPERATIONS.md`](OPERATIONS.md) §5.2). The bound holds because forged or altered
events **no longer stop checkpointing** (N2, C72): before round 2 one event appended through the trigger with the
application role's credentials made every later checkpoint refuse, so the window grew without bound
(`tests/audit/test_audit_review_round2.py::test_one_forged_event_no_longer_stops_checkpointing`). It assumes two things:
business transactions keep auditing or the timer runs *without* being gated on `verify` (a recorded forged event keeps
`verify` from exiting 0 for ever), and the chain is not structurally damaged — then signing stops by design, because
a superuser has already rewritten history ([`OPERATIONS.md`](OPERATIONS.md) §6.3 B).

Inside the window an actor with owner or superuser rights (who can disable triggers) can **delete** the tail and rewind
the head undetected, because no signed statement covers it yet
(`tests/audit/test_audit_tamper.py::test_window_of_vulnerability_tail_after_last_checkpoint_is_not_detectable`).
Editing or forging events there is detected (`mac_invalid`) unless the attacker also holds the key ring, and the next
checkpoint records such events rather than certifying them as genuine. Everything at or before a checkpoint is
protected cryptographically: rewriting it breaks the checkpoint (`checkpoint_mismatch`) and truncating below it is
caught by the witness (`truncated`). An attacker who holds both the application host (key ring, witness) and database
superuser rights can rewrite all history and re-sign it.

Mitigations, in order of value: (1) schedule `paycheck audit checkpoint` every few minutes, not gated on `verify`;
(2) ship witness lines to storage the DBA and the application operator cannot rewrite (S3 Object Lock, a
transparency log in the style of RFC 9162, or an RFC 3161 time-stamping authority, which also bounds back-dating);
(3) lower `audit_checkpoint_every`; (4) move the checkpoint key to an HSM/KMS; (5) log superuser DML on the audit
tables (PostgreSQL's `log_statement = 'ddl'` records `ALTER TABLE … DISABLE TRIGGER` but not `SET
session_replication_role` or plain DML — pgAudit would). A database dropped and re-created, or restored from an older
dump, while the data directory keeps the old witness makes every checkpoint refuse until the witness is rotated with
`paycheck audit witness-rotate`, which archives the file (never deletes it) and records the rotation as
`audit.witness.rotated` ([`OPERATIONS.md`](OPERATIONS.md) §6.3).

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
| parser service: socket 0660 + `SO_PEERCRED` uid allow-list (the compose `parser` service passes `--allowed-uid 10001`, the API's uid only) | other local users submitting documents | a compromised allowed peer |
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

**Content drawn without a text layer** (N4, C74; `paycheck/document/unaccounted.py`). A text-layer page used to be read
from its text layer alone, so a pasted image of the bank-details box, or an annotation appearance, was never OCR'd,
extracted or redacted — legible in the "redacted" preview, and able to show the human new bank details while the text
layer kept the genuine ones for the fraud checks. Every text-layer page with an image object (Form XObjects walked) or
an annotation is now rendered twice at the preview's scale — as shown, and with every image object deactivated and
annotations off — and the difference, pooled into 6 pt cells and split into connected components, gives the regions
the text layer does not account for. The preview is the oracle, so rotated, clipped and tiled images and every
annotation flag behave exactly as PDFium draws them. The regions are OCR'd (background lifted to white, deskewed, one
tesseract run), merged with the page's text-layer words (repeats dropped), extracted as alternatives, cross-checked
(a labelled sort code, account number or total in an image that contradicts the text layer is re-read twice; two of
three agreeing gives `text-layer-visual-mismatch`, rule R13) and redacted. Whatever cannot be read within the bounds
— 48 regions, 4.2 MP each, 6 MP per document, a 2 s reserve for the previews — or that reads as text the OCR cannot
vouch for (turned, stylised) is **painted whole**, with the warning `drawn-content-not-read` (or
`visual-check-unavailable` without tesseract). Pages with neither images nor annotations do no extra work. Tests:
`tests/document/test_document_unaccounted.py` (27).

Residual: redaction does not cover details drawn as vector outlines or inside tiling patterns, Type 3 glyph
procedures or soft-mask groups; content OCR can neither read nor recognise as text (isoluminant colours on a
background, handwriting, QR codes and other 2-D barcodes); turned or stylised text on pages OCR'd as a whole; an
account name printed without any label; values in formats the sandbox does not parse; and values an operator types.
A redacted preview is therefore never presented as "fully redacted". The parent cannot confirm without decoding that
the boxes are black — a compromised worker could return an unpainted "redacted" preview, as it could misreport any
value (the isolation layers contain it); no in-process seccomp/Landlock (the container profile supplies seccomp).

## 8. Email trust model (T43)

PayCheck computes SPF, DKIM and DMARC itself (C01) and trusts only what our own boundary MTA wrote:

* **Boundary** (B4, C75; `paycheck/provenance/received.py:find_boundary`): `Received` fields are walked **from the
  top**. Fields written by hosts in `Settings.internal_mta_hosts` (`PAYCHECK_INTERNAL_MTA_HOSTS`: final delivery,
  filters, internal relays) are skipped, contiguously from the top only; the first other field **must** be by a host
  in `boundary_mta_hosts`, otherwise the boundary is **absent**: SPF `none` with the explanation "trust boundary
  unknown", Authentication-Results and Return-Path untrusted, one more header anomaly. Before B4 the first listed
  host's field anywhere in the message was trusted, which could be the attacker's own forged `by mx…` field below the
  genuine top field (a backup or renamed MX, a front-end). Every MX and internet-facing front-end therefore belongs in
  `boundary_mta_hosts`. Client IP and HELO come from the MTA's own TCP-info comment, never from the HELO token. A valid
  ARC seal is bound to the boundary field this walk finds and never stands in for a missing one.
* **Authentication-Results** (RFC 8601 §5) are honoured only from `trusted_authserv_ids` *above* the boundary, and even
  then only as corroboration; every other A-R field is counted in `untrusted_auth_results_ignored` (C08).
* **The `.eml` is uploaded by a user**, so a whole message — boundary `Received` and `Return-Path` included — can be
  forged by an insider or by a fraudster who persuades a clerk to upload "the original e-mail". That makes SPF, and
  DMARC through SPF alignment, pass (T43).
* **An e-mail vouches only for its own attachment** (F9, C66, T47). A genuinely authenticated e-mail must not lend its
  SPF/DKIM/DMARC pass, or its supplier match, to a document it never carried. The provenance report lists the SHA-256
  of every MIME attachment (`ProvenanceReport.attachment_sha256`, `paycheck/provenance/message.py:attachment_digest`);
  when the list is non-empty and the uploaded document is not in it, `paycheck/ingest/analysis.py:assess_invoice`
  ignores the e-mail for supplier matching and features and records `DOCUMENT_NOT_IN_EMAIL`. An empty list (a
  message without attachments, or an older analyser) means "unknown" and changes nothing.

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

**DMARC temperror.** A transient failure of the `_dmarc` lookup yields `DMARC_TEMPERROR` (severity MEDIUM, "DMARC could
not be checked"; `paycheck/provenance/dmarc.py`), without a hold floor: a temperror cannot make a spoof *pass*, a
payee change is held anyway (R1/P-1) and a first payment by P-2, and a hold on every temperror would hold every
invoice during a resolver outage (accepted residual, §14 R18). An ambiguous From (several mailboxes) is `permerror`
even when the lookup fails, because a sender could otherwise pick a first mailbox whose lookup fails to turn
`DMARC_FAIL` into a temporary error.

**Lookalikes** (B10, C76). `paycheck/provenance/lookalike.py:skeleton` applies the full UTS #39 skeleton
(`paycheck/provenance/confusables.py`: NFD, default-ignorable code points removed, all prototypes) to every non-ASCII
code point, then the version-1 folds; ASCII labels keep exactly their previous key, and a non-ASCII candidate is also
scored as a typo between the two skeletons, so folded homoglyphs plus one unlisted substitution still hold. The data
is `confusables.txt` 13.0.0, vendored hash-pinned (`tests/provenance/data/confusables-13.0.0.txt.gz`), generated into
`paycheck/provenance/confusables_data.py` (a `check` command fails on drift) and verified equal to ICU 74.2's
`uspoof_getSkeleton` for every code point assigned in Unicode 15.1 ([`REUSE_DECLARATION.md`](REUSE_DECLARATION.md)).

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
7. **an output bound** (B8, C78): a model is valid only if *W* = |base| + Σ over trees (2·*I* + 1)·*M* ≤ 1e30, where
   *I* is a tree's number of internal nodes and *M* its largest absolute node value — enforced identically by both
   parsers (`paycheck/ml/model_format.py:output_bound`, `paycheck::pctree::output_bound`); *W* bounds every raw score,
   bias and contribution for every input, so no accepted model can produce ±inf or NaN. Score-time checks remain as
   defence in depth: a non-finite output raises `ModelOutputError` and the invoice is `ANALYSIS_FAILED` (never a silent
   probability of 0 or 1); the C ABI (1.1.0) returns `PC_ERR_NON_FINITE_OUTPUT` (−6) and writes nothing; parity
   comparisons treat any NaN or infinity as an infinite gap;
8. the native scorer is used only if its library passes the **descriptor-based loading policy** (B9, C79;
   `paycheck/ml/native.py:_open_library`): an absolute path resolved component by component from `/` with
   `openat(O_PATH|O_NOFOLLOW)`, every directory owned by root or the service user and not group- or world-writable (a
   root-owned sticky directory may be traversed but not hold the library), symbolic links trusted only under the same
   rules, the file opened `O_NOFOLLOW` and checked on its descriptor (regular, same inode, owner, no group/world write),
   then loaded through `/proc/self/fd/<n>` under a name unique in the process — so the inode checked is the inode
   loaded — with the version prefix `pctree/1 `; and it must agree with the Python scorer within 1e-12 on adversarial
   probes. Any refusal is logged and the Python scorer serves the same bundle.

No pickle, joblib or scikit-learn is imported in serving (C26; Semgrep rule `paycheck.python.insecure-deserialization`;
the API dependency lock excludes scikit-learn and joblib). A bundle that fails verification is never used, and a
missing bundle is never silent (B7, C86; `paycheck/policy/context.py:load_model_once`, `model_required`):

* a **strict** deployment — a rollback allow-list is configured (`PAYCHECK_MODEL_ALLOWED_SHA256`: the operator has
  said exactly which signed model must run) or `PAYCHECK_ENV=prod` — refuses to start when the model is absent
  (`models/CURRENT` missing) or rejected (`ConfigurationError`), after auditing `security.model_absent` or
  `security.model_rejected` (`tests/api/test_invoices_model_startup.py::test_a_strict_deployment_refuses_to_start_without_its_model`,
  `::test_production_requires_the_model_too`);
* only the explicit break-glass setting `PAYCHECK_MODEL_BREAK_GLASS=true` lets a strict deployment run rules-only —
  with a CRITICAL log line and `security.model_break_glass` (severity critical) at every start
  (`::test_break_glass_runs_rules_only_loudly`);
* any other deployment (development without an allow-list) runs in **explicit rules-only mode**, auditing
  `security.model_absent` or `security.model_rejected` at every start, and the model card says so.

In every rules-only case the hard rules keep every mandate change on hold (C53). Model files are confidential
(0640/0750): a tree dump is an evasion recipe.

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
`retired_at` and, since 0014, `verified_at, verified_by, retired_by, retire_reason_ct` (each constrained by
`supplier_contact_guard`); `contact_verification` SELECT/INSERT only (0014); `invoice` UPDATE excludes `source, file_id, uploaded_by, submitted_at, created_at`; `approval` UPDATE only
`invalidated_at, invalidation_reason`; `risk_assessment` UPDATE only `superseded_at`; `user_session` UPDATE excludes
`created_at, absolute_expires_at, user_id`; `audit_chain_head` SELECT only; `audit_event`, `audit_checkpoint`,
`payment_batch_item` SELECT/INSERT only; `payment_batch` SELECT/INSERT plus UPDATE of `file_purged_at` alone (0005);
`mandate_activation` SELECT/INSERT only (0006); `user_signing_key` UPDATE only `revoked_at, wrapped_private_key,
kdf_salt, kdf_params, wrap_key_id` — never the owner, public key, creation time or the certificate columns of 0011.
`PUBLIC` has no schema access and no `TEMPORARY` privilege on the database (0020, re-applied by
`paycheck/db/migrate.py:harden_database` on every migration run, because database ACLs are not copied by
`CREATE DATABASE … TEMPLATE` or a logical restore), and every function of the schema pins
`search_path = paycheck, pg_temp`, so no session-local relation can shadow a table a trigger reads (F7, DB-12). The
deployment adds TLS 1.3 with `verify-full` and SCRAM channel binding, per-role connection caps,
`statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout`, and `search_path = paycheck, pg_temp`
(`deploy/README.md` §4); the application also sets `statement_timeout = 15 s` and
`idle_in_transaction_session_timeout = 30 s` on every pooled connection (`paycheck/db/__init__.py:Database`). Role
passwords are set as SCRAM-SHA-256 verifiers computed on the client (`paycheck db set-role-password`, §12).

### 10.2 Invariants as implemented

| Invariant | Trigger / constraint | Enforced rule |
|---|---|---|
| DB-1 | `invoice_guard` (BEFORE INSERT OR UPDATE ON `invoice`) | uploads start RECEIVED/0; historical rows are BATCHED; immutable columns; terminal states final; `state_version` + 1 exactly (`serialization_failure` otherwise); transition must exist in `invoice_state_transition` (synchronised from `contracts.INVOICE_TRANSITIONS`); `hold_required` changes only with a transition |
| DB-2 | `invoice_guard` (AUTHORISED branch), `approval_guard` (BEFORE INSERT OR UPDATE ON `approval`); `approval_sod_guard` (BEFORE INSERT ON `approval`, 0007) and the AUTHORISED branch of `invoice_callback_guard` (0007) | supplier, amount, payee present; live stage-1 and stage-2 APPROVE by different users; checker ≠ uploader; checker holds FINANCE_APPROVER; for held invoices checker ≠ call-back performer; stage-1 approver holds a finance role; approval references the current assessment, a live key of the approver and `sha256(statement)`; approvals immutable, invalidation irreversible; a stage-2 APPROVE is refused from anyone who confirmed one of the invoice's call-backs (F4) or corrected a payee, amount or supplier field (F5) |
| DB-3 | `callback_guard` (BEFORE INSERT OR UPDATE ON `callback_verification`), `confirmed_callback_by` used by `invoice_guard`; `callback_sod_guard` (BEFORE INSERT), `confirmed_callback_users`, `payee_changing` and `invoice_callback_guard` (BEFORE UPDATE ON `invoice`) (0007); `callback_statement_guard` (BEFORE INSERT OR UPDATE OR DELETE ON `callback_verification`), `callback_check_guard` (ON `callback_check`) and the counting functions redefined to ignore unsigned rows (0013); `supplier_contact_guard` (BEFORE INSERT OR UPDATE OR DELETE ON `supplier_contact`), `contact_verification_guard` (ON `contact_verification`), `callback_verified_number_guard` (BEFORE INSERT ON `callback_verification`), `callback_sod_guard` and the counting functions redefined again (0014) | call-backs only for HELD invoices, for the invoice's payee mandate and exact amount, to a non-retired call-back number of the same supplier that was verified, with its immutable verification record, before the call, by a finance role; numbers created pending and verified once by a FINANCE_APPROVER other than the proposer; the uploader, the supplier's creator, the number's proposer and verifier and the payee mandate's proposer cannot confirm and nobody confirms the same payee twice; call-backs whose signing key has been revoked do not count; VERIFIED and held STAGE1_APPROVED/AUTHORISED require live CONFIRMED call-backs with all six checks passed whose amount still equals the invoice amount — two by different users other than the uploader when the payee is PROPOSED, never paid, or recorded `UNPROVEN_MANDATE` (P-1/P-2), otherwise one — and at AUTHORISED the checker is none of the confirmers |
| DB-4 | `invoice_guard` (terms block) | supplier, amount, payee mandate, currency cannot change once AUTHORISED or while a live approval exists |
| DB-5 | `payment_batch_item.invoice_id UNIQUE`, `batch_item_guard` | one batch per invoice; item mandate and amount equal the authorised terms; mandate is the supplier's ACTIVE one; BATCHED requires a matching item (`invoice_guard`) |
| DB-6 | `audit_append_guard`, `forbid_mutation` ×5, `checkpoint_guard` | see §6.1; a checkpoint must match the stored hash at its `seq` |
| DB-7 | `user_role_guard` (BEFORE INSERT OR UPDATE ON `user_role`) | no toxic pair; locks the user row first (0002) |
| DB-8 | `mandate_guard` (BEFORE INSERT OR UPDATE ON `bank_mandate`), `bank_mandate_one_active`; `mandate_activation_guard` (BEFORE INSERT OR UPDATE OR DELETE ON `mandate_activation`) and `mandate_activation_required` (constraint trigger, DEFERRABLE INITIALLY DEFERRED, ON `bank_mandate`) (0006) | bank details and blind index immutable (owner may clear SUPERSEDED/REJECTED for retention); SUPERSEDED/REJECTED final; ACTIVE needs a FINANCE_APPROVER activator ≠ proposer, or, for INVOICE-sourced mandates, the authorised, call-back-verified invoice approved at stage 2 by the activator; one ACTIVE mandate per supplier; a mandate becomes ACTIVE only with an activation record of the same activator and time (or the owner's import record), checked at commit; the record names the activator's own live key, describes a PROPOSED or ACTIVE mandate, is immutable even for the owner; ACTIVE → REJECTED only for a never-paid mandate with a signed DENIED call-back (`mandate_rejection_guard`, 0014) |
| DB-9 | `historical_import_guard` (`invoice_historical_guard`, `mandate_historical_guard`); import branch of `mandate_activation_guard` (0006) | `source = HISTORICAL_IMPORT` only when `current_user = paycheck_owner`; import activation records only by the owner role, for imported mandates |
| DB-10 | `approval_acknowledgement_guard` (constraint trigger, DEFERRABLE INITIALLY DEFERRED, 0003) | a stage-2 APPROVE acknowledges every reason in `assessment_acknowledgement` for its assessment |
| DB-11 | CHECK `user_signing_key_live_is_certified`, `signing_key_guard` (BEFORE INSERT OR UPDATE ON `user_signing_key`) (0011) | a live key carries a certificate and its key id; no key is inserted already revoked; owner, public key, creation time and certificate never change; revocation is final (cannot be undone or re-dated) |
| DB-12 | migration 0020; `paycheck/db/migrate.py:harden_database` | every function of the schema pins `search_path = paycheck, pg_temp`; `TEMPORARY` revoked from `PUBLIC` on the database |

Also: `payment_batch_guard` (0005: a batch is immutable except its purge time, which cannot be undone or re-dated, even
by the owner), `user_session_mfa_before_verified` (0010), `field_correction_reason_encrypted` (0004), the
`mandate_activation` CHECK (an activator with their key, or an import key, never both; 0006), `user_signing_key_one_active`
and `approval_one_live_per_stage` (partial unique indexes), the index `audit_checkpoint_seq` that replaced
`UNIQUE (seq)` (0012), and a migration-drift check (`paycheck/db/migrate.py:migrate` records each file's SHA-256 and
refuses a changed file).

**What the database cannot stop.** The owner role owns the tables and can disable triggers; a superuser can also set
`session_replication_role = replica`. And no trigger can verify an Ed25519 signature or an HMAC, because the key ring
never reaches the database: the triggers accept a well-formed approval, activation record or audit event whose
signature is garbage. The design therefore does not rely on the triggers alone: C20 re-verification catches
payment-term tampering at export, C58, C59 and C69 reject activations, approvals and call-backs that are not signed by
a certified key of the stated person, C71 ignores payment history whose manifest does not verify, C60 marks events
written without the ring, and the audit checkpoints catch history rewriting outside the window of §6.2. Each trigger's refusal branches are exercised directly, as the application role and as
the owner, by `tests/traceability/test_trace_db_backstops.py` ([`TRACEABILITY.md`](TRACEABILITY.md) §3–§4).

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
  statelessly in the middleware against the cookie and again against the stored `HMAC-SHA-256(k, "csrf|" + csrf)`
  (`k` the `session-token-mac` key; `SessionManager.csrf_matches`) in constant time. The token is never stored by the
  browser outside a module variable.
* **CORS:** none — the console is same-origin and no `Access-Control-*` header is ever sent (ASVS 14.5.3).
* **Input:** declared and streamed body limits (multipart ≤ 13 MiB, everything else ≤ 1 MiB) before routing; request
  models `extra="forbid"` with bounded lengths; magic-byte sniffing for uploads; validation errors name locations and
  error types, never submitted values; 500s carry only a request id.
* **Nothing read or stored before authentication** (B6, C90; `paycheck/api/middleware.py:SecurityMiddleware`, steps
  5–7): for every unsafe `/api` request except login and logout the session is resolved and the CSRF header compared
  with the session's **stored** MAC before a body byte is read (`401` and the stale cookie cleared / `403
  CSRF_FAILED`); round 1 compared only the cookie-derived token there, so a self-made cookie passed and a whole
  13 MiB multipart body was parsed and spooled before the route answered `401`. A multipart body also needs stage
  `mfa_verified` (`403 MFA_REQUIRED` / `PASSWORD_CHANGE_REQUIRED`) and an upload slot — two per user (`429`),
  `upload_max_concurrent` (4) per process (`503`), with `Retry-After`. The multipart limit applies only to such
  pre-authenticated requests (login and logout keep 1 MiB whatever `Content-Type` they declare), and every body must
  arrive within `request_body_timeout_seconds` (120) of the request head (`408 REQUEST_TIMEOUT`, answered by the
  middleware itself) (`tests/api/test_auth_round2_uploads.py`).
* **Request ids and client addresses** are adopted from `X-Request-ID`/`X-Forwarded-For` only when the TCP peer is a
  trusted proxy; the API's request log and nginx's JSON access log (`log_format paycheck_json`, field `client_net`)
  record only the client's /24 (IPv4) or /48 (IPv6) network and never the query string — the full address is used
  only in memory, by the rate limiters (UK GDPR Art. 5(1)(c)).
* **Exposure:** OpenAPI and Swagger only when `env != "prod"` (and blocked at nginx); `--no-server-header`; the SPA
  fallback never shadows `/api` routes and never serves dot-files; `Clear-Site-Data: "cache", "storage"` on logout
  (the session cookie is expired explicitly; the device cookie, which is not a credential, is kept).
* **Edge** (`deploy/nginx/nginx.conf`): TLS 1.2/1.3 with AEAD suites, no session tickets or 0-RTT, Host allow-list
  on both the routed `$host` and the forwarded `$http_host` (`421`; only the validated value is forwarded, port kept),
  method allow-list, `limit_req` zones (credential endpoints 6/min, step-up 10/min, uploads 20/min), `limit_conn` 2
  per client on uploads and on login, password, MFA and step-up (each holds an Argon2 or upload slot in the API),
  `proxy_next_upstream off` so a non-idempotent approval is never replayed. JSON bodies are capped at 128 KiB, the
  size of the in-memory body buffer, so they never spill to disk; uploads are **streamed** to the API
  (`proxy_request_buffering off`), which authenticates before reading, with `Content-Length` required and no
  `Transfer-Encoding` (`411`); `client_body_timeout` is 10 s per read and responses never go to temp files
  (`proxy_max_temp_file_size 0`). nginx was not available in the project's environment: the configuration is
  checked as text (`tests/traceability/test_trace_round2_auth.py`), not executed. The round-2 step-up routes (call-back,
  number verification) fall under the general zone, not the step-up zone ([`TRACEABILITY.md`](TRACEABILITY.md) §6).

## 12. Secrets in deployment

* Secrets reach processes only as `*_FILE` paths (`paycheck/config.py:_read_secret`), never as environment values or
  image layers; `.dockerignore` denies `deploy/secrets/` to every build context; gitleaks scans history in CI.
* Per-container minimisation (`deploy/README.md` §2): the root key ring and model public key only to `api`; the
  migrator DSN only to `migrate`; nothing to `parser`; the model-signing private key is never mounted.
* `Settings.validate_for_production` (run when `PAYCHECK_ENV=prod`, the API image's default) refuses the development
  root key (`DEV_ROOT_KEY`), a missing model public key, Argon2 memory below 19 MiB, fixture DNS, plain-HTTP origins and
  universal trusted proxies, and — since round 2 — a device cookie without `__Host-`, an Argon2 budget smaller than one
  computation, administrator-issued credentials living longer than 72 h and a back-off cap shorter than the lockout
  (`tests/traceability/test_trace_round2_auth.py::test_c87_c88_c89_production_refuses_weak_round2_authentication_settings`);
  `create_app` refuses a session or device cookie without `__Host-` in any environment, and in production an Argon2
  budget plus upload spool larger than half the container's memory limit. The staging compose stack runs
  `PAYCHECK_ENV=dev` only because it uses fixture DNS by design.
* CLI helpers write key material to new files only (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600) and warn when a password
  file is group- or world-readable. `paycheck db set-role-password` (C67, T48) never sends the password: it computes
  the SCRAM-SHA-256 verifier on the client (`paycheck/db/migrate.py:scram_sha256_verifier`: SASLprep exactly as
  PostgreSQL applies it, PBKDF2-HMAC-SHA-256 with 4,096 iterations and a 16-byte random salt) and sends only
  `ALTER ROLE … PASSWORD 'SCRAM-SHA-256$4096:<salt>$<StoredKey>:<ServerKey>'`, which PostgreSQL stores as is; a logged
  verifier allows neither a login nor, without an offline guessing attack, recovery of the password
  (`tests/security/test_role_password_scram.py`). The container's first-start script
  (`deploy/postgres/initdb/10-paycheck.sh`) still sets the three role passwords with plaintext `ALTER ROLE … PASSWORD`
  inside a session that has `SET log_statement = 'none'`; the server stores SCRAM verifiers
  (`password_encryption = 'scram-sha-256'`, `deploy/postgres/postgresql.conf`), but the statement text carries the
  password while it runs (accepted residual, §14 R17). Rotate role passwords afterwards with `paycheck db
  set-role-password`, which covers all three login roles, `paycheck_migrator` included (`LOGIN_ROLES`;
  `tests/ops/test_role_passwords.py`).
* Core dumps are disabled (`ulimits: core: 0`) and swap is denied (`memswap_limit = mem_limit`) for containers holding
  key material.
* Backups never contain keys. `scripts/backup.sh` signs each archive (CMS SignedData with the backup host's key) and
  then encrypts it (CMS AuthEnvelopedData, AES-256-GCM) to a recipient certificate whose private key is offline, and
  signs a manifest of the set (B5, C77); `scripts/restore-test.sh` verifies the manifest and the inner signatures
  against a *pinned* signer certificate (certificates embedded in the messages ignored) before any plaintext is used,
  checks the dump's object types against an allow-list, and restores into a scratch database as an ephemeral
  non-superuser role (random password sent only as a client-computed SCRAM verifier, valid one hour) that cannot run
  programs or read server files, then runs `paycheck audit verify` (`tests/ops/test_backup_restore.py`;
  [`OPERATIONS.md`](OPERATIONS.md) §8). The key ring is
  escrowed separately: without it a restored database cannot decrypt fields or verify MACs, certificates,
  activations and checkpoints.

## 13. OWASP ASVS 4.0.3 Level 2 summary

The requirement-by-requirement mapping for authentication, sessions, access control, logging and HTTP security is in
[`handoff/security-core.md`](handoff/security-core.md) §5. This table summarises every chapter, adding the workflow,
document and data-protection requirements outside that scope.

| Chapter | Status | Notes (requirement ids) |
|---|---|---|
| V1 Architecture | met | threat model, ADRs, this document; key life cycle in §2 and [`OPERATIONS.md`](OPERATIONS.md) |
| V2 Authentication | met with gaps | met: 2.1.1, 2.1.3–2.1.7, 2.1.9–2.1.10, 2.2.1–2.2.2, 2.3.1, 2.4.1–2.4.2, 2.8.1–2.8.6; 2.1.8, 2.1.11–2.1.12 in the console (strength meter, paste, show password); **deviation** 2.1.2 (maximum 1024 instead of 128); **partial** 2.2.3 (security notices in the console after sign-in, `GET /api/auth/notices`; the out-of-band sender is a stub); **not met** 2.4.5 (no password pepper). 2.3.1 holds only since round 2: resets issue random, single-use recovery codes, and every administrator-issued credential — a new account's administrator-set initial password included — expires after 24 h |
| V3 Session management | met with a gap | met: 3.1.1, 3.2.1–3.2.4, 3.3.1–3.3.3, 3.4.1–3.4.5, 3.7.1; **not met** 3.3.4 (no session listing) |
| V4 Access control | met | 4.1.1–4.1.3, 4.1.5 (deny by default, start-up audit), 4.2.1 (UUIDs, 404), 4.2.2 (CSRF), 4.3.1 |
| V5 Validation, sanitisation, encoding | met | 5.1.2 (`extra="forbid"`), 5.1.3–5.1.4 (strict schemas for API bodies and sandbox output), 5.2.4 (no eval: ESLint, Semgrep, `frontend/tests/dist`), 5.3.3 (React escaping + Trusted Types), 5.3.4 (parameterised SQL), 5.5.1/5.5.3 (no object deserialisation; signed PCTREE) |
| V6 Stored cryptography | partial | met: 6.1.1/6.1.3 for database columns and payment CSV files, 6.2.1–6.2.3, 6.2.5–6.2.6, 6.3.1; **partial** 6.1.1/6.1.3 for the other files (originals, `.eml` files and page previews in clear on disk); **not met** 6.4.1/6.4.2 (key ring is a file read by the application; no vault/HSM) |
| V7 Errors and logging | met | 7.1.1–7.1.4, 7.2.1–7.2.2, 7.3.1, 7.3.3 (hash chain with a MAC per event), 7.4.1–7.4.3 |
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
| R3 | Audit tail after the newest checkpoint can be deleted and the head rewound undetected until a checkpoint or witness covers it (§6.2); an edited or forged event there is detected by its MAC unless the attacker also holds the ring, and since N2 forged events never stop checkpointing, so the window stays bounded | checkpoint timer not gated on `verify`; external WORM witness; HSM checkpoint key; pgAudit |
| R4 | Key ring held by the application; field, blind-index, checkpoint, export, key-certification, import-signing, audit-MAC and session-MAC keys all derive from it | KMS/HSM envelope encryption, separate keys per purpose |
| R5 | Plaintext bank details at rest in files: quarantined originals and `.eml` files, and the unredacted page previews (payment CSVs are encrypted since the review, C68) | encrypted volumes (LUKS) or per-file AEAD for the quarantine and page stores |
| R6 | Uploaded e-mail headers forgeable (T43); production runs `uploaded-headers` | deploy ARC sealing and switch to `arc-required`, or ingest from the mailbox |
| R7 | Two colluding insiders, or an administrator minting two finance identities (T41, T36) — since round 2 the minimum for any internal path to new bank details: two approvers who both verify a number the fraudster answers (with one verifier per number, a single approver sufficed: round 3, R3-1 **Round-3 review: in progress (R3-1).**), or two confirmers who both lie ([`THREAT_MODEL.md`](THREAT_MODEL.md) §6) | dual control on privileged grants; HR-driven provisioning; periodic sampling of call-backs and number verifications; review of recurring approver, verifier and confirmer pairs |
| R8 | Trust-on-first-use MFA enrolment: whoever holds a new account's initial password or a recovery code first enrols the authenticator | deliver codes out of band (phone or in person), never by e-mail to the account; they expire after 24 h and are single use (C88); verify enrolment with the user |
| R9 | *Closed:* every database backstop's refusal branches are now tested directly (`tests/traceability/test_trace_db_backstops.py`); the few branches still untested are listed in [`TRACEABILITY.md`](TRACEABILITY.md) §4 | — |
| R10 | Redaction does not cover vector-outline text, patterns and Type 3 glyphs, content OCR cannot read or recognise (isoluminant colours, handwriting, QR codes), turned text on fully OCR'd pages, unlabelled account names, unparsed formats (§7); the reveal window is per user, not per session | label the image "redacted where located"; bind the window to the session id |
| R11 | Per-process rate-limit and anonymous login-throttle state: a restart resets it, instances do not share it, and during a distributed attack a genuine user on a new device can be blocked (B1); a password holder guessing TOTP can block the account's step-up (deliberate: it also revokes their session) | a shared store behind `LoginThrottle` for multi-instance deployments; nginx limits persist at the edge; admin unlock clears the process's state |
| R12 | Synthetic training data (T40, A6) | re-train and re-evaluate on consented, de-identified real data |
| R13 | *Closed:* the compose `parser` service now passes `--allowed-uid 10001` (`deploy/docker-compose.yml`); not yet executed end to end (no Docker daemon in the project's environment) | run `scripts/compose-smoke.sh` on the first host |
| R14 | Telephone-number takeover at the supplier defeats the call-back | Confirmation of Payee at the bank as an independent check |
| R15 | Availability against the application role (ADV10): forged call-back or approval rows are never counted (C69, C70, C71), but the separation-of-duties exclusions look at every row, so a forged CONFIRMED "by" a clerk stops that clerk confirming, and invalidating a committed call-back refuses that invoice's export; recovery needs the owner role. A planted call-back number is likewise shown invalid and refused with an alert | accepted for availability (fails loudly) |
| R16 | Whoever holds the key ring *and* database write access can certify a planted key (C59), sign an activation with the import key (C58), MAC events (C60) and mint sessions (C12) | KMS/HSM for the certification and import-signing keys first; keep the ring off any host that holds the owner or migrator DSN |
| R17 | The container's first-start script sets the initial role passwords with plaintext `ALTER ROLE … PASSWORD` (statement logging switched off for its session) — accepted | rotate all three role passwords with `paycheck db set-role-password` after the first start |
| R18 | A transient `_dmarc` failure yields `DMARC_TEMPERROR` (MEDIUM) without a hold floor (§8) — accepted for availability | a policy floor "re-analyse before approval" if wanted |
| R19 | Boundary hosts are matched by exact name; front-ends whose names change per message cannot be listed (their mail: SPF `none` plus an anomaly, DKIM only) | list every MX and front-end; `arc-required` with the organisation's own seal |
| R20 | `confusables.txt` 13.0.0: four letters revised in Unicode 16.0/17.0 are not yet folded | refresh from the official file and repeat the ICU comparison |
| R21 | The model output bound guarantees finiteness, not plausibility: a holder of the model-signing key can still sign any finite model | keep the signing key offline; rule floors do not depend on the model (C53) |
| R22 | Library-loading checks trust kernel-reported ownership: a user-controlled FUSE mount with `allow_other` defeats them; developers with `umask 002` get group-writable build directories (refused, Python fallback) | no user FUSE mounts on the API host; `chmod g-w` the build directory |
| R23 | The backup host holds the backup signing key, so a compromised host could sign a malicious dump | the restore runs as a non-superuser role with an object-type allow-list (C77); keep the signing key on the backup host only |
| R24 | Forged audit events and forged checkpoint rows stay in the append-only tables for ever | `verify` exit 4 for recorded anomalies; alert on exit 3 and on increases of `unrecorded_total` |
| R25 | A supplier phone line taken over, or a fully fabricated supplier whose "independent" sources (website, directory entry) the fraudster controls: the number is genuinely verified and still reaches the fraudster; a number's verification proves an independent person attested an independent source, not that the source was genuine (§5.7) | external controls only: Confirmation of Payee at the bank before the first payment to new details; supplier due diligence at onboarding; the cooling-off (C85) leaves time to notice |
| R26 | A revocation in a process without a workflow context (the `paycheck user reset-password` CLI) does not restate the invoices the key signed for — they no longer count, and stage 2 and export refuse them with an alert; verifications of call-back numbers by a since-revoked key stay valid; a revocation racing a sign-off, or two simultaneous DENIED call-backs, can deadlock and fail one request | review the user's unpaid invoices after a CLI reset ([`OPERATIONS.md`](OPERATIONS.md) §3.5); retire the numbers a compromised key verified; retry |
| R27 | A DENIED call-back pulls back every unpaid invoice of the rejected payee, all or nothing — AUTHORISED invoices can only become REJECTED | accepted: the genuine supplier's denial outweighs; genuine invoices are uploaded again once new details are verified |
| R28 | An authenticated insider can hold two upload slots for the 120 s body deadline; under load the Argon2 gate answers `503 SERVICE_BUSY` instead of queueing (about 2–4 credential checks per second per API instance with `cpus: 1.0`) | accepted: bounded and audited; scale API instances; nginx's 6 r/min per client on credential endpoints sits far below the gate's rate |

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
