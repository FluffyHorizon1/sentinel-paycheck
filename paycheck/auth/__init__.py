"""Security core: identity, MFA, sessions, CSRF, RBAC, step-up and per-user approval signing keys.

Module map
----------
=====================  ============================================================================
``passwords``          Argon2id hashing, rehash-on-verify, NIST SP 800-63B rev. 4 policy + blocklist
``totp``               RFC 6238 second factor, encrypted secrets, atomic single-use time-steps
``sessions``           staged server-side sessions (tokens stored as keyed MACs), rotation, derived CSRF token
``lockout``            per-account failure budget (+ phantom counters for unknown usernames)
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
