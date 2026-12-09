# ADR-012: WebAuthn/passkeys as the phishing-resistant second factor for approvers

* **Status:** Proposed (draft for [#48](https://github.com/FluffyHorizon1/sentinel-paycheck/issues/48); not accepted until this record is merged)
* **Date recorded:** 2026-12-03
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-005; threats T05, T08, T63; controls C09, C16, C88; residuals R1, R2, R8 in
  [`SECURITY.md`](../SECURITY.md) §14; recommendation in [`THREAT_MODEL.md`](../THREAT_MODEL.md) §8

## Context

Every PayCheck account uses a password plus a TOTP authenticator (`paycheck/auth/totp.py`, C09). Sign-off and other
privileged acts require a fresh step-up of password and TOTP (C16), which also unwraps the password-bound Ed25519
approval key of ADR-005. Administrator-mediated recovery is a single-use, expiring recovery code (C88).

That design does not resist an adversary-in-the-middle (AiTM) phish: a relay of the password and the current TOTP code
defeats C09 and C16 (T05; residual R1). Approvers who sign money movements, and administrators who can reset MFA, are
the high-value targets. The threat model already recommends FIDO2/WebAuthn, and ADR-005 recorded WebAuthn as the
stronger *approval-signing* design but deferred it: testers had no security keys, and a standard WebAuthn assertion
signs a server challenge rather than displaying the payment terms.

This record decides the *second-factor* question for approver roles — how WebAuthn fits with step-up, with ADR-005's
keys, and with recovery codes — without silently replacing ADR-005.

## Decision

**Require WebAuthn (passkeys or security keys) as the second factor for `FINANCE_APPROVER` and `SYSTEM_ADMIN`.
Keep TOTP as the second factor for `FINANCE_CLERK` and `SECURITY_AUDITOR`, where it may also be offered as an
optional WebAuthn upgrade. Do not replace ADR-005's password-bound Ed25519 approval keys in this increment.**

* **Where it applies.** Login and step-up (the C16 ceremony) for the required roles use a WebAuthn assertion with
  user verification, not a TOTP code. The password remains part of step-up because it is what unwraps the ADR-005
  approval key. TOTP stays mandatory for roles that are not required to use WebAuthn, and remains the enrolment
  factor on a brand-new required-role account only until the first WebAuthn credential is confirmed (so a tester
  or a new joiner can reach the enrolment page). Once a required-role account has a registered credential, TOTP
  is not accepted as a standing login or step-up factor for that account — leaving it would re-open R1.
* **Approval signatures stay on ADR-005.** A later record may adopt a WebAuthn assertion over the canonical
  statement digest (the challenge format ADR-005 already noted as compatible), or W3C Secure Payment Confirmation
  once it can display the terms. Until then, residual R2 stands: a fully compromised application server can still
  see the password and the unwrapped private key during a genuine sign-off.
* **Authenticator classes.** Both platform authenticators (including synced passkeys) and roaming authenticators
  (FIDO2 security keys) are accepted. Academic testers and a small finance team cannot be assumed to hold a
  roaming key, which is why platform passkeys are in scope; a roaming key is the recommended *second* credential
  because it is not recoverable through a consumer cloud account.
* **Registration policy.** Each required-role account must register at least two credentials before the TOTP
  fallback is withdrawn, so loss of one device is not an immediate lock-out. Discoverable credentials (resident
  keys) are preferred; non-discoverable credentials remain allowed for older roaming keys. User verification is
  required on every registration and assertion. The relying-party ID is the production API's registrable domain,
  and credentials are origin-bound in the usual WebAuthn way (HTTPS only; no cross-origin use of the RP ID).
* **Library choice.** The server uses the Duo Labs Python package [`webauthn`](https://pypi.org/project/webauthn/)
  (the maintained `py_webauthn` line) for option generation, attestation/assertion verification and COSE algorithm
  handling. The console uses the browser's `navigator.credentials` API only — no new runtime dependency, in
  keeping with ADR-001's three-package console. Allowed algorithms are at least ES256, RS256 and EdDSA.
* **Attestation policy.** Conveyance is `none`. PayCheck needs a phishing-resistant, user-verified authenticator,
  not a vendor-attested device class. Verifying packed or enterprise attestation against the FIDO Metadata
  Service would exclude many consumer passkeys, add a supply-chain and availability dependency, and is out of
  proportion for this deployment. An AAGUID allow-list or enterprise attestation can be added later as an
  operational tightening; it is not required to accept this record. Credential public keys and AAGUIDs are stored
  so that a later policy can be applied without re-enrolment where the authenticator permits.
* **Recovery.** C88 is unchanged: an administrator reset still issues a single-use, expiring recovery code, shown
  once, stored only as an Argon2id hash, and redeemable once; sessions and the ADR-005 signing key are revoked;
  the user is notified. Redeeming a recovery code on a required-role account clears WebAuthn credentials and
  returns the account to enrolment (TOTP of a new authenticator, then at least two WebAuthn credentials). Codes
  are still delivered out of band, never by e-mail to the account (R8). There is no self-service "skip MFA"
  path, and no recovery codes printed at enrolment as a backdoor second factor — those would be phishable.
* **Enrolment and role changes.** Granting `FINANCE_APPROVER` or `SYSTEM_ADMIN` to an account that has no WebAuthn
  credentials places it in an enrolment stage until the policy above is met; those privileges cannot be exercised
  until then. Removing the last required role may leave WebAuthn in place (optional) and re-enable TOTP. An
  administrator must not be able to enrol or assert a credential on someone else's behalf.
* **Implementation** is out of this record. If this ADR is accepted, separate issues should cover the data model,
  API, console flows, step-up changes, tests (including AiTM / wrong-origin rejection) and operations notes.

## Consequences

* Positive: origin-bound assertions close the TOTP relay path for the roles that can move money or reset MFA
  (T05 / R1 for those roles). A phished password alone is not enough to pass login or step-up.
* Positive: platform passkeys make the requirement usable for testers and staff without a security key, which
  was the practical objection in ADR-005.
* Positive: keeping ADR-005 for the approval statement means this increment does not wait on transaction-display
  support, does not change the export verifier, and does not weaken C59 key certification.
* Negative: R2 is not closed. Step-up still presents the password to the server, and the approval private key
  still exists briefly in process memory. Dual control still requires two users, but both still sign through the
  same server.
* Negative: synced passkeys move part of the residual from "phish the TOTP code" to "take over the approver's
  Apple, Google or Microsoft account and the devices it syncs to". The two-credential rule and the
  recommendation of a roaming key as the second credential are the mitigation, not a complete answer.
* Negative: `none` attestation means the server cannot reliably distinguish a platform passkey from a roaming
  key, nor refuse a virtual authenticator. A determined adversary who already has a foothold on the enrollee's
  client can register a credential the server will accept (the same class of client compromise that already
  defeats TOTP enrolment).
* Negative: recovery remains administrator-mediated and trust-on-first-use (R8, T63). Whoever first redeems the
  recovery code enrols their own authenticators. That is accepted and already documented; WebAuthn does not make
  it worse, but it makes a botched out-of-band delivery more valuable.
* Negative: clerks and auditors who stay on TOTP remain relayable (T05). That is accepted for this increment:
  they cannot complete stage-2 approval or administer users.
* Negative: a new Python dependency (`webauthn`) and new enrolment / assertion routes increase the
  authentication surface and the supply chain (T37). They belong in the API image, with tests for failure-closed
  verification, replay, and origin / RP ID mismatch.
* Operational: lost-device recovery needs a reachable administrator and a working out-of-band channel within the
  24-hour C88 window. Requiring two credentials is intended to make that the exception.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| **Defer WebAuthn** with a rationale that TOTP is enough for an academic deployment | Rejected as the long-term stance. T05 / R1 is already recorded as a medium residual on the payment path; the issue asked for a decision, and the recommended upgrade in [`THREAT_MODEL.md`](../THREAT_MODEL.md) §8 is WebAuthn. Deferral would only be justified if this record were rejected. |
| **Optional WebAuthn for approvers**, TOTP remaining a valid factor | Rejected as the end state. An optional factor is bypassed by phishable TOTP, so R1 is unchanged for any approver who keeps TOTP or who can be talked into using it. Optional enrolment is acceptable only for clerks and auditors, and as a transitional state until a required-role account has two credentials. |
| **Required for every role** | Stronger consistency, but clerks and auditors are not the T05 payment-path target, and it would raise enrolment and recovery cost for every test account. Can be tightened later without superseding the required-role decision. |
| **Replace ADR-005 now** — use a WebAuthn assertion over the statement digest as the approval signature | The stronger end state, and the one that would close R2, but standard WebAuthn still does not display the payment terms to the user (see the comparison in [`SECURITY.md`](../SECURITY.md) §5.3). Transaction confirmation and Secure Payment Confirmation are not broadly available enough to hang production approvals on. The statement format remains compatible; this is left for a later record. |
| **Keep TOTP as a permanent fallback** for approvers who lose a device | Re-opens R1 on demand: an AiTM phish that also prompts for the fallback succeeds. Lost-device recovery stays on C88, after which new credentials are enrolled. |
| **Roaming authenticators only** (no synced passkeys) | Best against consumer-cloud takeover, but repeats ADR-005's blocker: testers and a small finance team cannot be assumed to hold security keys. Allowed and recommended as the second credential, not required as the only class. |
| **Direct or enterprise attestation**, or an AAGUID allow-list from day one | High operational cost, excludes common platform passkeys, and is not needed to gain origin binding. Deferred as an optional tightening. |
| **Other server libraries** (`fido2` from Yubico, a hand-rolled verifier, or a TypeScript server) | `webauthn` is the usual Python implementation, has a clear verification API, and fits the FastAPI service. A hand-rolled verifier is refused (SECURITY checklist: no homemade construction). A second back-end language would break ADR-001. |
| **A console helper library** (for example SimpleWebAuthn) | Convenient, but it would be a fourth runtime dependency and is unnecessary: `navigator.credentials` is sufficient. A TypeScript helper in *devDependencies* would be a later engineering choice, not a decision of this record. |

## Threat considerations

* **T05 / R1 (AiTM relay).** Origin-bound WebAuthn assertions are not relayable to `paycheck.example` from a look-alike
  origin in the way TOTP is. This is the residual this record is meant to close, but only for roles that may not
  use TOTP. A downgrade (accepting TOTP after enrolment, or a login path that does not require the assertion) would
  restore the residual; implementation must not leave one.
* **T08 (forgery in another approver's name) and R2 (compromised application server).** WebAuthn as a second factor
  does not change ADR-005. A server that sees a genuine step-up can still unwrap and use that approver's Ed25519
  key. Certification (C59) still prevents a planted key without the ring; a holder of the ring and database write
  access can still certify a planted key (R16). Closing R2 needs a later assertion-based approval signature.
* **T63 / R8 (reset and enrolment).** Recovery codes and first enrolment remain the trust-on-first-use moment.
  Delivery must stay out of band. The enrolment stage after a reset must not leave the previous WebAuthn
  credentials usable, and must not leave the old password valid (already C88).
* **Synced-passkey takeover.** A phished or recovered Apple/Google/Microsoft account can reproduce a synced passkey
  on the attacker's device. User verification then runs on *their* device, not the approver's. Mitigation: at least
  two credentials, with a roaming key recommended; security notices on new-credential enrolment; C88 if compromise
  is suspected (which also revokes the ADR-005 key).
* **Credential stuffing and replay.** Assertions are origin-bound, single-use, and must be checked against a
  server-stored challenge with a short lifetime, the credential id, the sign counter (where the authenticator
  provides one), and the user-verification flag. Failed assertions count toward the existing in-session second
  factor budget (C87), not a new independent lockout.
* **Client-side compromise at enrolment.** With `none` attestation, malware on the enrollee's machine can register
  an authenticator the server will trust. This is accepted (it already applies to TOTP enrolment) and is why
  enrolment after a recovery code should be done on a machine the user trusts, and confirmed with the user (R8).
* **Supply chain (T37).** Pin `webauthn` with hashes in the API lock like every other runtime dependency; it does
  not belong in the parser image.

