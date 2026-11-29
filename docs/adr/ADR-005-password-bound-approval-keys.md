# ADR-005: Password-bound per-user Ed25519 approval keys

* **Status:** Accepted (cited by `paycheck/auth/signing.py` and `paycheck/crypto/signing.py`; amended 2026-11-25 after the first and the second security review and 2026-11-26 after round 3 — see the amendments at the end)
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

## Amendment 2026-11-25: security review F1–F9 (commit `fb6a7a9`)

* **Certified keys (F2, C59, DB-11).** A stored public key proved nothing on its own: `paycheck_app` may insert keys,
  so the application role's credentials sufficed to plant a key for an approver and sign in their name (T08, ADV10).
  Every key the server creates now carries a certificate — an Ed25519 signature by the ring's
  `signing-key-certification` key, domain `PAYCHECK-SIGNING-KEY-CERT-V1`, over owner, public key and creation time
  (migration 0011). `paycheck/auth/signing.py:ApprovalSigningService.verify_user_signature` is the only verifier: it
  accepts a signature only from a key whose certificate verifies under the ring, that belongs to the stated user, and
  that was created no later than, and not revoked before, the signing time. Migration 0011 revoked every existing key;
  a live key without a valid certificate is replaced at its owner's next login
  ([`OPERATIONS.md`](../OPERATIONS.md) §3.6).
* **Second statement type (F1, C58).** The same keys sign mandate activations (domain
  `PAYCHECK-MANDATE-ACTIVATION-V1`, `paycheck/policy/activation.py`); the second review added two more (next
  amendment).
* **Forgery, restated.** With a database *dump* and the ring, no approval can be forged (unchanged). With *write*
  access to the database but without the ring, a planted key no longer verifies. With write access **and** the ring,
  an attacker can certify a planted key and sign in another approver's name until that approver's next login replaces
  it — the residual R16 in [`SECURITY.md`](../SECURITY.md) §14, which is why the certification key belongs in an HSM
  first.

## Amendment 2026-11-25: security review round 2 and stream B

* **Two more statement types.** The same certified keys sign call-back outcomes (`PAYCHECK-CALLBACK-V1`, N1, C69) and
  call-back number verifications (`PAYCHECK-CONTACT-VERIFICATION-V1`, N3, C80), after the same step-up; the approval
  statement (version 2) commits to the call-backs it relied on (C70). [ADR-011](ADR-011-signed-callbacks-and-verified-numbers.md)
  records those decisions.
* **A revoked key's sign-offs** (round 2, C; C83). What a certified key signed before its revocation still *verifies*,
  but until the invoice is paid such an approval or call-back no longer *counts*, and the revocation itself —
  `ApprovalSigningService.revoke`, the only path that writes `revoked_at` — calls the listeners registered on
  `paycheck/auth/hooks.py` inside the revoking transaction; the workflow's listener invalidates what the key signed on
  unpaid invoices and restates them, and an exception aborts the revocation. Mandate activations and number
  verifications are judged as of their own time and stay valid.
* **Resets** (stream B, B2; C88). An MFA or password reset revokes the key, as before, and now replaces the password
  with a single-use recovery code, so the new key pair created at the user's next own password is again never wrapped
  with a credential an administrator knew.
* **Argon2 memory** (B3; C89). Every wrap, unwrap and re-wrap runs inside the process-wide Argon2 gate, and an
  envelope whose stored `kdf_params` exceed the ceiling is an `IntegrityFailure` rather than a computation.
* The residual is unchanged: a fully compromised application server can sign during a user's own step-up; FIDO2
  transaction confirmation remains the upgrade path.

## Amendment 2026-11-26: security review round 3

* **The CLI restates too.** `paycheck user reset-password` revoked a signing key without the workflow's listener, so
  the invoices that key had signed for were not restated (they no longer counted, but stayed in their states). The
  CLI now builds a workflow context — and with it the listener — before any command that revokes a key
  (`paycheck/cli.py:CliContext.workflow`;
  `tests/workflow/test_review_round3.py::test_r26_cli_commands_that_revoke_a_key_register_the_listener_first`). Only a
  process that uses the security core without a workflow context still revokes without restating.
* **One Argon2 reservation per sign-off** (stream B, B3-1; C89). A step-up needs two Argon2 computations — the
  password check and the unwrap of the signing key. Asking the gate twice let a sign-off be refused `503` after its
  TOTP step had been spent, and an anonymous login flood could starve it altogether. Step-up now reserves the larger
  of the two once, before anything is spent, in the gate's session lane, and the signature that follows runs inside
  that reservation ([`SECURITY.md`](../SECURITY.md) §3.5).
* **Number verifications are signed with the same keys, by two approvers** (R3-1; ADR-011). Each verifier signs
  their own `PAYCHECK-CONTACT-VERIFICATION-V1` statement; a verification made with a key revoked since stays valid,
  judged as of its own time, as before.
