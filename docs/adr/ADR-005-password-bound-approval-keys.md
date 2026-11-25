# ADR-005: Password-bound per-user Ed25519 approval keys

* **Status:** Accepted (cited by `paycheck/auth/signing.py` and `paycheck/crypto/signing.py`)
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-002, ADR-003, ADR-006; threats T08, T10, T17; controls C15, C16, C20; residual R2 in
  [`SECURITY.md`](../SECURITY.md) §14; detail in [`SECURITY.md`](../SECURITY.md) §5

## Context

Dual control is only as strong as the evidence of *who* approved *what*. Audit rows alone can be written by anyone with
database access, and a single server signing key proves only that the server signed. PayCheck needs:

1. approval evidence that names a person and the exact terms (amount, payee, supplier, risk assessment, acknowledged
   reasons), verifiable by a third party (T17, non-repudiation);
2. that a database insider with a full dump — even with the server key ring — cannot forge or alter an approval
   (T10, ADV5);
3. that an administrator, who can reset passwords, cannot sign as someone else (T08);
4. a design that works in an ordinary browser, without hardware tokens, for an academic deployment.

## Decision

* **One Ed25519 key pair per user** (RFC 8032), in `user_signing_key`, at most one live key per user (partial unique
  index). It is created at the user's first login with **their own** password — never under a password an
  administrator set (`paycheck/auth/authentication.py`, `paycheck/auth/signing.py`).
* **Two wrap layers bound to the user**: an inner AES-256-GCM layer under a key derived with Argon2id
  (RFC 9106; m = 64 MiB, t = 3, p = 4, per-key salt) from the NFKC-normalised password, and an outer layer under the
  ring's `signing-key-wrap` key, both with the user's public id in the AAD. The outer layer acts as a pepper: without
  the ring, a stolen database cannot even be used to guess passwords against the envelope.
* **Unwrap only at step-up**: each sign-off requires the password and a fresh TOTP code (C16, RFC 6238); the Argon2
  computation runs on an idle database connection, and the private key exists in memory only for the signature.
* **Sign a canonical statement** (RFC 8785-style canonical JSON, floats forbidden): the domain-separated message
  `PAYCHECK-APPROVAL-V1 ‖ 0x00 ‖ statement` binds invoice, stage, decision, supplier, amount, currency, payee mandate
  and the keyed MAC of its account, assessment and score, acknowledged reasons, approver, time and a 128-bit nonce;
  the service verifies after signing.
* **Verify before paying**: the export rebuilds every statement from the current rows and checks both signatures
  against the stored public keys (kept after revocation), refusing the whole batch on any difference (C20).
* **Life cycle**: re-wrapped (same pair) on password change and when the KDF parameters or the active server key
  change; revoked on an administrator password reset, an MFA reset and deactivation, after which the user's next own
  password creates a new pair.

## Consequences

* Positive: an approval signature can be produced only with the approver's password at that moment; a DBA with the
  database *and* the ring cannot forge one, and a changed amount or payee is caught at export by the rebuilt
  statement (`statement_mismatch`).
* Positive: signatures are verifiable by anyone from the stored public key and the statement bytes; revocation does
  not invalidate history.
* **Negative (the limitation code docstrings point to):** the server sees the password, and briefly the private key,
  during every sign-off. A fully compromised application server can sign as any approver who signs while it is
  compromised, and can exfiltrate that approver's key; because a password change re-wraps the *same* pair, an
  exfiltrated key stays usable until the key is revoked (for example by `paycheck user reset-password`,
  [`OPERATIONS.md`](../OPERATIONS.md) §3.5). Dual control still requires two different users' keys, but both sign
  through the same server.
* Negative: every sign-off costs an Argon2id derivation (64 MiB, three passes) on the server; step-up attempts are
  rate-limited at the proxy and count towards the lockout.
* Negative: revoking a key does not stop the export from paying what that key signed before revocation; invoices
  signed with a key revoked for suspected compromise must be reviewed by hand.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| **WebAuthn / FIDO2** platform or roaming authenticators, ideally with transaction confirmation | the private key never leaves the authenticator and the server never sees a secret — strictly stronger, and the recommended production upgrade ([`THREAT_MODEL.md`](../THREAT_MODEL.md) §8). Not chosen now: standard WebAuthn signs a server challenge rather than displaying the payment terms to the user, transaction-display extensions are not broadly supported, and the project's users and testers have no security keys. The statement format is compatible: the challenge could be the hash of the canonical statement |
| **Server-only signing** with one application key | proves that the application signed, not which person; anyone who compromises the server or obtains the ring signs as everyone |
| **Keys in the browser** (WebCrypto non-extractable keys in IndexedDB) | per-device keys and key loss; any XSS can use the key to sign, and the server cannot tell |
| **Smart cards or qualified electronic signatures** (eIDAS/UK eIDAS) | strong legal standing, but cost, middleware and card readers are out of scope |
| **HMAC "signatures" with a per-user secret** | verification needs the secret, so a verifier can also forge; no third-party verifiability |
