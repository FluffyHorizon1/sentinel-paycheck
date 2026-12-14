# ADR-012: Optional WebAuthn beside TOTP for approver sign-in and step-up

* **Status:** Proposed. Not implemented. TOTP remains an accepted second factor, including for an approver who has enrolled a passkey, until Mort accepts a stricter rule. This record does not claim that enrolment stops a relay.
* **Date recorded:** 2026-12-14
* **Deciders:** Mort. The record stays Proposed until he accepts it. Drafted against issue #48.
* **Related:** ADR-005 (password-bound Ed25519 approval keys; WebAuthn was an alternative not chosen there), ADR-009 and ADR-011 (what a sign-off commits to); threat T05 (credential phishing, including an adversary-in-the-middle that relays TOTP); control C16; [`THREAT_MODEL.md`](../THREAT_MODEL.md) §8; `paycheck/auth/stepup.py`, `paycheck/auth/totp.py`, `paycheck/auth/recovery.py`

## Context

Every account's second factor is TOTP (RFC 6238, HMAC-SHA-1, 6 digits, 30 seconds, one use per step). Step-up for an approval, a mandate activation or a payment batch is the account password **and** a fresh TOTP code (`paycheck/auth/stepup.py`). The password is then used, in the same request, to unwrap that user's Ed25519 approval key and sign the canonical statement (ADR-005). The signature, not the TOTP code, is what export verifies.

Approvers are the accounts whose signatures move a payment to the bank file. TOTP can be relayed by a phishing site in real time: the approver types the code into the attacker's page, and the attacker submits it with the password to the real service inside the same 30-second step. [`THREAT_MODEL.md`](../THREAT_MODEL.md) §8 names that residual (T05) and recommends FIDO2/WebAuthn. ADR-005 already considered WebAuthn as the approval key itself and did not choose it: a standard assertion signs a server challenge, transaction-confirmation extensions are not widely available, and the statement format was kept so a later challenge could be the hash of the canonical statement.

A recovery code is not a second factor and not a signature. It replaces the password hash, is shown once to an administrator, and only the session that redeemed it can set a new password and enrol a new authenticator (`paycheck/auth/recovery.py`). The approval key is re-wrapped under the new password (ADR-005). A recovery code must not become a way to skip step-up.

## Decision

WebAuthn is **optional for approvers**, and **not required** for the v1.0 pilot.

* **TOTP stays accepted** for every account, including an approver who has enrolled a passkey (SEC-01). An approver with no WebAuthn credential signs in and steps up exactly as today: password and a fresh TOTP code.
* **Enrolment is per approver, not per role grant.** An approver may register one or more platform or roaming authenticators. The credential id and public key are stored against the user. The private key never leaves the authenticator. Enrolment itself requires the password and a fresh TOTP code, so a phished session cannot add an authenticator the approver does not hold.
* **Sign-in is in scope, and it does not become phishing-resistant.** After the password, the session stage that today requires a TOTP code accepts **either** a fresh TOTP code **or** a WebAuthn assertion, once a credential is enrolled. One of them is enough. The sign-in challenge carries no payment statement. It is a server-issued value, `H(domain ‖ "sign-in" ‖ random nonce)`, stored with a short expiry and consumed when the assertion is accepted. A sign-in assertion does not step up and does not sign. A relayed TOTP code still opens a session, because TOTP is still accepted.
* **Step-up, once a credential is enrolled.** The password is still required, because the approval key will not unwrap without it. The second factor is again **either** a fresh TOTP code **or** a WebAuthn assertion. One of them is enough. A relayed TOTP code still steps up. The passkey ceremony is phishing-resistant only for the attempt that actually uses the passkey. The challenge is **not** the bare SHA-256 of the canonical statement. That hash is deterministic: it cannot expire, and an assertion over it could be replayed later for the same statement. The challenge is a server-issued value that commits to the statement, `H(domain ‖ statement hash ‖ random nonce)`, stored with that statement hash, a short expiry, and the time it was consumed. It is single-use. An assertion for one challenge cannot be presented again, and cannot be presented for a different statement (approval, call-back, or contact verification). The assertion is checked against the stored public key and recorded on the audit event as the method (`totp` or `webauthn`) and a hash of the credential id. That record says which method was used. It does not say the approver can no longer be phished. It is **not** the approval signature. Export keeps verifying the Ed25519 signature from ADR-005.
* **The password-bound approval key is unchanged.** This record does not move the approval private key onto the authenticator, and it does not remove the server's brief view of that key at sign-off (the negative consequence in ADR-005). Doing that needs a signature the authenticator can make over the statement bytes, which standard WebAuthn does not give us. That remains the open residual in [`THREAT_MODEL.md`](../THREAT_MODEL.md) §8.
* **Recovery codes do not assert WebAuthn and do not sign.** Redeeming a recovery code deletes that user's WebAuthn credentials. The user sets a new password and enrols TOTP again, and may enrol WebAuthn again only after that TOTP exists. A help-desk reset plus a previously registered authenticator is not sufficient to step up.
* **Not required.** Requiring a passkey before the pilot would stop approvers whose browser or machine cannot create one, and the pilot does not include handing out security keys. An approver who never enrols is no weaker than today, and no stronger.
* **Not built here.** No route, table, ceremony or dependency is added by this record. Implementation waits until this record is Accepted.

## Consequences

* Positive: a ceremony that uses the passkey cannot be relayed, and a step-up assertion commits to one statement and one nonce, so it cannot be replayed for another statement or after it is consumed. This is a property of that ceremony only.
* Positive: approvers who do not enrol are unchanged, and export verification does not grow a second algorithm.
* Negative: T05 is unchanged for an enrolled approver. TOTP is still accepted at sign-in and at step-up, so an adversary-in-the-middle who relays a TOTP code still gets the session and the sign-off. Enrolment does not stop relaying. Closing that gap means a later decision that refuses TOTP at both stages after enrolment, and keeps TOTP only for enrolment and for re-enrolment after recovery. This record does not make that decision.
* Negative: the password is still sent to the server, and the approval private key is still unwrapped there. A compromised application server can still sign as an approver who steps up during the compromise (ADR-005). WebAuthn does not close that.
* Negative: two step-up methods mean two failure paths. A WebAuthn refusal must count toward the same lockout as a bad TOTP code, or an attacker can probe the authenticator without locking the account. The implementation has to do that before it is turned on.
* Negative: deleting credentials on recovery means a lost authenticator is recovered only through the administrator-issued code, which is the point of that code. There is no "use the passkey to reset the password" path; that path would let the authenticator bypass the recovery design in `paycheck/auth/recovery.py`.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| **Required for approvers** before the pilot | Correct end state for a payments product, and the wrong gate for a pilot that has not issued authenticators. An approver who cannot enrol would be unable to sign. |
| **WebAuthn replaces the Ed25519 approval key** | The threat-model recommendation in full. Standard WebAuthn signs a challenge, not the statement, and transaction confirmation is not widely supported (ADR-005). Third-party verification of a payment would then depend on authenticator behaviour we do not control. Left open, not decided here. |
| **WebAuthn replaces the password, TOTP stays** | The approval key is wrapped under the password. Removing the password means a new wrap, which is a different design from step-up and reopens ADR-005. |
| **Optional for every account, including clerks** | Clerks do not sign payments. The phishing value is concentrated on approvers. Widening enrolment adds recovery and lockout cases without protecting a signature. |
| **Refuse TOTP at sign-in and step-up once a passkey is enrolled** | This is what would stop a relay. TOTP would remain only so the approver can enrol, and can enrol again after recovery. Not chosen here: it changes SEC-01 for that approver, and Mort has not accepted it. The consequences record the residual of leaving TOTP accepted. |
| **Do nothing, and leave §8 as a recommendation with no record** | The residual is already written down. Issue #48 asks for a decision. "Optional, not required, TOTP still accepted, not a replacement for the approval key" is that decision. |

## What implementation has to cover

Recorded so a later change does not relitigate this record. Not in scope now.

* A migration for credential id, public key, sign count and creation time, immutable except for the sign count and a revocation timestamp. The application role must not be able to replace the public key.
* Registration and authentication ceremonies checked with a maintained WebAuthn library. No homemade signature scheme.
* Sign-in and step-up challenges are the server-issued values specified above: single-use, short-lived, and, for step-up, a commitment to the statement hash plus a nonce. The challenge is not the statement hash alone.
* Lockout shared with TOTP. Audit events name the method and carry no personal data.
* Recovery deletes the credentials, in the same transaction as the password replacement.
* Tests: a relayed TOTP still succeeds for an approver with no credential and for an approver who has enrolled, at sign-in and at step-up; a sign-in assertion does not step up; an assertion for statement A is refused for statement B; a consumed or expired challenge is refused; a recovery code does not step up; export still requires the Ed25519 signature.
