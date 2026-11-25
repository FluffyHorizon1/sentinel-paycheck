"""Security core: identity, MFA, sessions, CSRF, RBAC, step-up and per-user approval signing keys.

Module map
----------
=====================  ============================================================================
``passwords``          Argon2id hashing, rehash-on-verify, NIST SP 800-63B rev. 4 policy + blocklist
``totp``               RFC 6238 second factor, encrypted secrets, atomic single-use time-steps
``sessions``           staged server-side sessions (tokens stored as keyed MACs), rotation, derived CSRF token
``lockout``            in-session failure budget (database) and the anonymous login throttle (memory, per
                       client / account-wide / per trusted device), progressive blocks
``devices``            device cookies ("this browser completed a sign-in of this account before")
``recovery``           single-use, short-lived recovery codes; lifetime of administrator-issued credentials
``argon2gate``         process-wide memory gate around every Argon2id computation (503 when exhausted)
``hooks``              signing-key revocation listeners (run inside the revoking transaction)
``notifications``      own-account security notices and the out-of-band notifier hook
``ratelimit``          bounded-memory per-client token buckets
``rbac``               ``Permission``, role -> permission sets, route -> permission table
``signing``            ``SigningService``: per-user, server-certified Ed25519 keys (``sign_statement``,
                       ``verify_user_signature``)
``stepup``             ``StepUpVerifier``: password + fresh TOTP for high-risk operations
``authentication``     login / MFA / logout / password-change flows
``provisioning``       user administration (shared by the admin API and the CLI)
``core``               ``SecurityCore`` - wires everything from ``Settings``
``clock``              injectable clock (``SystemClock``, ``ManualClock`` for tests/simulation)
=====================  ============================================================================

This package ``__init__`` deliberately imports nothing eagerly (the audit package imports ``auth.clock``), so
import submodules directly, e.g. ``from paycheck.auth.rbac import Permission``.
"""
