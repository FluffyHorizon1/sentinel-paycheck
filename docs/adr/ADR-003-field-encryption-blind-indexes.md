# ADR-003: Field-level AES-256-GCM with context-bound AAD, and keyed blind indexes

* **Status:** Accepted (amended 2026-11-25 after the first and the second security review; see the amendments at the end)
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-002, ADR-005; threats T11, T20, T24; controls C21, C31, C35; [`SECURITY.md`](../SECURITY.md) §2

## Context

The supplier ledger is a fraud toolkit if it leaks: account numbers, sort codes, IBANs and call-back numbers of every
supplier (asset A2; UK GDPR Art. 32 for sole traders). The threat model's ADV5 is a database administrator or anyone
holding a database dump or backup *without* the application's key ring; T11 is that insider swapping a fraudster's
encrypted account number into a trusted supplier's mandate. At the same time the fraud features need equality
questions answered in SQL: "is this account already used by another supplier?" (mule detection, rule R7) and "is this
number on file?".

## Decision

* **Encrypt in the application, per field**, with AES-256-GCM (NIST SP 800-38D), 96-bit random nonces, in a
  self-describing format `b"PCE1" ‖ key id ‖ nonce ‖ ciphertext ‖ tag` (`paycheck/crypto/aead.py`). Encrypted:
  mandate bank details and evidence, contact phone numbers and names, the six confidential extracted fields, corrected
  values, operator free text (call-back notes and the person spoken to, correction and rejection reasons, approval
  comments — the last two from migration `0004`) and TOTP secrets ([`DATA_MODEL.md`](../DATA_MODEL.md) §4.2).
* **Bind every ciphertext to its place**: AAD = `paycheck-field-v1|<table>|<column>|<owner id>`, where the owner id is
  the row's application-generated public UUID (or a documented composite). A ciphertext copied to another row or
  column fails authentication with `IntegrityFailure` instead of decrypting to someone else's data (T11).
* **Derive purpose-separated keys** from a root key ring with HKDF-SHA-256 (RFC 5869; salt `paycheck-kdf-salt-v1`,
  info `paycheck/v1/<purpose>`); an unregistered purpose is a configuration error.
* **Answer equality questions with keyed blind indexes**: `HMAC-SHA-256(k_purpose, canonical value)` for the account
  (a GB IBAN and its embedded sort code and account map to the same canonical key) and for phone numbers, under their
  own HKDF purposes and a fixed key id.
* **Keys live in the application tier**: a root ring file read by the API container only (`PAYCHECK_ROOT_KEYS_FILE`);
  the database never sees a key.

## Consequences

* Positive: a database dump, a backup or a DBA without the ring reveals no bank details or phone numbers; the AAD makes
  ciphertext substitution detectable; key ids make rotation of the *active* key a configuration change.
* Positive: mule detection and the number-on-file check run as indexed look-ups without decrypting the ledger.
* Accepted leakage: blind indexes reveal equality and frequency of accounts and numbers across rows — exactly the
  signal the fraud features need. Unkeyed hashes were rejected because a UK account (sort code + account number) has at
  most 10¹⁴ values and could be inverted by exhaustive search.
* Negative: the database can enforce no constraint on encrypted values (no `UNIQUE`, no foreign key, no `CHECK` on
  content); those rules move to blind indexes and application code ([`DATA_MODEL.md`](../DATA_MODEL.md) §5.4).
* Negative: rotation is incomplete. There is no re-encryption tool, so old key ids can never be removed from the ring,
  and the blind-index key cannot be rotated without a dedicated re-indexing migration
  ([`OPERATIONS.md`](../OPERATIONS.md) §3.3).
* Negative: plaintext exists in application memory while it is used ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §6), and
  three file stores outside the database (originals, previews, payment CSVs) are protected by permissions and retention,
  not by this decision.
* Nonce budget: random 96-bit nonces allow 2³² encryptions per key (NIST SP 800-38D §8.3); PayCheck's volume is orders
  of magnitude below that, and a new active key id resets the count.
* Without a KMS or HSM, ASVS 6.4.1/6.4.2 are not met; envelope encryption under a KMS is the recommended production
  change.

## Alternatives considered

| Option | Why not |
|---|---|
| Transparent data encryption or full-disk encryption | protects stolen media only; a DBA, a SQL dump or a logical backup sees plaintext. (Community PostgreSQL has no TDE.) Recommended *in addition* for the file volumes |
| `pgcrypto` in SQL | keys or passphrases travel to the database in SQL text, where statement logs, `pg_stat_activity` and the DBA can see them — the adversary the control exists for |
| Deterministic encryption (e.g. AES-SIV) for searchable columns | gives equality search but leaks equality for every encrypted column under one key; HMAC indexes leak the same for the two columns that need it while the values themselves stay randomised |
| Encrypt whole rows or documents (JSON blobs) | coarser access, and every read decrypts everything; field level lets views show masked values without touching unrelated secrets |
| Cloud KMS / HSM envelope encryption | the right production design (per-purpose KMS keys, audited unwrap); out of scope for an academic deployment without a cloud account, and compatible with this format (the ring becomes data keys wrapped by the KMS) |

## Amendment 2026-11-25: security review F1–F9 (commit `fb6a7a9`)

* **Payment files are now encrypted with the same format** (C68): `paycheck/export/service.py` seals each CSV with
  AES-256-GCM under `FieldContext("payment_batch", "file", <batch public id>)`, stores it under the SHA-256 of the
  ciphertext and decrypts it only for an authorised download; the signed manifest binds the plaintext's digest. Of
  the three file stores named under Consequences, only the originals and the previews remain plaintext (encrypted
  volumes recommended).
* **The ring now authenticates as well as encrypts.** New HKDF purposes in `paycheck/crypto/keys.py:PURPOSES`:
  `signing-key-certification` and `ledger-import-signing` (Ed25519 keys; F2, F1), `audit-event-mac` (F6) and
  `session-token-mac` (session and CSRF tokens stored only as keyed HMACs, C12). They share the ring's rotation rules,
  which makes the retirement problem sharper: removing a key id also invalidates key certificates, import activations
  and audit MACs made under it ([`OPERATIONS.md`](../OPERATIONS.md) §3.3), and switching the active id ends every
  session. Whoever holds the ring *and* write access to the database can now forge more than before
  ([`SECURITY.md`](../SECURITY.md) §14, R16) — a further reason for the KMS/HSM recommendation.

## Amendment 2026-11-25: security review round 2 and stream B

* **New encrypted columns** (0014, N3): where a call-back number was found (`supplier_contact.source_note_ct`,
  `contact_verification.source_note_ct`) and why it was retired (`supplier_contact.retire_reason_ct`), each bound to
  the number's public id in the AAD; none of this text is ever audited.
* **The phone blind index gains two uses**: a number already on file for another supplier is refused (one phone
  answering for two suppliers is a fraud signal, like a shared account, R7), and the signed call-back and
  number-verification statements bind the number by its blind index (`contact_phone_mac`), never by the number itself.
  `contact_problems` also checks that a number's ciphertext still decrypts to the number its blind index names, so a
  row planted without the key ring is shown as unreadable and never dialled.
* **Two new HKDF purposes** (stream B, B1): `login-throttle` keys the HMAC of submitted usernames in the anonymous
  login throttle and `device-cookie` the MAC of device cookies, so neither shares a key with `session-token-mac`
  (`tests/foundation/test_crypto_canonical.py::test_subkeys_are_separated_by_purpose_and_key_id`). Both use the
  active key id: switching it voids every device cookie.
