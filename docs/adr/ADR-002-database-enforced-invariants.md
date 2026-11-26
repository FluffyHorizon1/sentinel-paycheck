# ADR-002: Enforce the workflow invariants in the database as well as the application

* **Status:** Accepted (amended 2026-11-25 after the first and the second security review and 2026-11-26 after round 3; see the amendments at the end)
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-005 (re-verification at export), ADR-006; invariants DB-1 to DB-12; threats T10, T12, T16, T35,
  T36, T41, T44, T46; controls C19, C22, C29, C48, C49, C55, C58, C65

## Context

The payment controls — legal state transitions, dual control by two different people, a verified call-back for the
exact payee and amount, frozen terms after sign-off, one payment per invoice, dual-control mandate activation — are
the system's reason to exist (asset A1). If they live only in Python, any path that reaches the database without
passing through that code defeats them: a bug in a new endpoint, a forgotten check in a script, or an attacker who
gains the application's database credentials (ADV6 after an RCE, ADV3 with a stolen DSN). The threat model also
assumes a database insider (ADV5) who may act outside the application altogether.

## Decision

1. **Every invariant is checked twice.** The application checks first and returns a precise error (`409`, `403`,
   `422`); the database re-checks in triggers that raise `check_violation` or `serialization_failure`:
   DB-1 to DB-9 in `0001_core.sql` (with the `user_role_guard` fix of `0002`) and DB-10 in `0003_workflow.sql`
   ([`DATA_MODEL.md`](../DATA_MODEL.md) §4.4, [`SECURITY.md`](../SECURITY.md) §10.2).
2. **The application cannot change the rules.** All objects belong to the `NOLOGIN` role `paycheck_owner`, reached
   only by the migration tool and two owner-only maintenance commands with `SET ROLE`; the application role
   `paycheck_app` has DML on named columns only, so it can neither disable a trigger nor rewrite an immutable column
   (for example ciphertexts, blind indexes, signatures, audit rows).
3. **Vocabularies come from one place.** States, legal transitions, roles, toxic role pairs and reason codes are
   synchronised into reference tables from `paycheck/contracts.py` on every migration, and the triggers read them,
   so Python and SQL use the same state machine.
4. **Concurrency is part of the invariant.** Every state change increments `state_version` by exactly one under
   `SELECT … FOR UPDATE`, partial unique indexes allow one live approval per stage and one ACTIVE mandate per
   supplier, and `payment_batch_item.invoice_id` is unique (T16).
5. **The superuser is handled cryptographically, not by triggers.** A superuser can disable triggers; the export
   therefore rebuilds every signed approval statement from the current rows and re-verifies both signatures and the
   dual-control conditions in Python before paying (ADR-005, `paycheck/policy/verification.py`).

## Consequences

* Positive: a bypass of the application layer cannot pay an unapproved invoice, approve one's own invoice, call back a
  number that is not on file, or change the amount after sign-off; the database refuses and the transaction rolls back.
* Positive: the invariants are written down in one executable place that an assessor can read
  (`db/migrations/0001_core.sql`), independent of the Python code.
* Negative: two implementations can drift. Because the application refuses first, most trigger refusal branches are
  never reached by the workflow tests. [`TRACEABILITY.md`](../TRACEABILITY.md) recorded DB-2, DB-3, DB-4, DB-5, DB-8
  and DB-10 as *unverified* until `tests/traceability/test_trace_db_backstops.py` exercised them through the database
  alone (see the amendment).
* Negative: PL/pgSQL is harder to review and test than Python, and errors surface as SQLSTATEs that the API maps to
  generic responses.
* Neutral: the cost is a few indexed look-ups per state change; it is invisible next to the document analysis.

## Alternatives considered

| Option | Why not |
|---|---|
| Application-only checks (the common ORM pattern) | one implementation, but no protection against a bypass of the application, which is the threat that matters for payment fraud |
| All writes through `SECURITY DEFINER` stored procedures (no table DML for the application) | strongest form of this idea; rejected for the project's time budget, because the whole workflow would move into PL/pgSQL. Column grants plus triggers give most of the benefit |
| PostgreSQL row-level security policies | RLS filters *which rows* a role sees or changes; it cannot express "this transition requires a different approver and a confirmed call-back". It would complement, not replace, the triggers |
| Event sourcing with invariants checked when events are appended | elegant audit story, but a large paradigm change, and the invariants would still live in application code |
| Rely on the signed statements alone (ADR-005) | detects tampering at export, but does not prevent an inconsistent state from being written; prevention and detection are both wanted |

## Amendment 2026-11-25: security review F1–F9 (commit `fb6a7a9`)

* **New and extended invariants.** DB-8 now also requires, at commit, one immutable activation record of the same
  activator and time for every ACTIVE mandate (`mandate_activation_guard`, deferred `mandate_activation_required`;
  0006, F1). DB-2 and DB-3 gained independent call-backs: a payee-changing hold needs two CONFIRMED call-backs by two
  different users, neither of them the uploader, and the checker may be neither confirmer (0007, F4, F5).
  **DB-11**: `signing_key_guard` makes a key's owner, public key, creation time and certificate immutable and its
  revocation final (0011, F2). **DB-12**: every function pins `search_path = paycheck, pg_temp` and the application
  role cannot create temporary tables (0020 and `harden_database` on every migration run, F7). `audit_checkpoint` lost
  `UNIQUE (seq)` so that a forged row cannot occupy the slot of the authentic checkpoint (0012, F6). The second
  review's changes to DB-3, DB-6 and DB-8 are in the next amendment.
* **What triggers cannot do (ADV10).** The review showed that the application role's credentials alone could make a
  mule mandate ACTIVE, plant a signing key for an approver, write convincing audit events or mint a session: every
  trigger was satisfied, because the identities in those rows are simply asserted by the role that writes them.
  Decision 5 therefore now covers anyone who can write with the application's credentials, not only the superuser:
  activations are signed (C58), keys are certified by the key ring (C59), audit payloads carry a key-ring MAC (C60) and
  session tokens are stored as key-ring MACs (C12), and all of them are verified outside the database.
* **Testing.** `tests/traceability/test_trace_db_backstops.py` drives the refusal branches of DB-1 to DB-6 and DB-8 to
  DB-10 with SQL as `paycheck_app` (owner or superuser only to arrange state); DB-7 and DB-12 are covered by
  `tests/db/test_function_hardening.py`, DB-11 by `tests/security/test_signing_key_certification.py`. Known drift
  between the two implementations is listed in [`TRACEABILITY.md`](../TRACEABILITY.md) §6.

## Amendment 2026-11-25: security review round 2 and stream B

* **DB-3, signed call-backs (0013, N1).** Every new call-back row must carry its performer's statement, hash and
  signature, bound to the performer's live key and describing exactly that row (`callback_statement_guard`); each
  check row must equal the signed value (`callback_check_guard`); record, signature and checks are immutable except
  invalidation and the retention purge; the database's own counts ignore unsigned rows; `payee_changing` counts only
  BATCHED historical imports and batch items as "paid".
* **DB-3, verified numbers and independent confirmers (0014, N3).** Numbers are created pending (imports only by the
  owner role), verified once by a FINANCE_APPROVER other than the proposer with their own live key together with an
  immutable `contact_verification` record, retired once and never deleted (`supplier_contact_guard`,
  `contact_verification_guard`); a call-back may dial only a number verified before the call and not retired
  (`callback_verified_number_guard`); CONFIRMED is refused from the supplier's creator, the number's proposer and
  verifier and the payee mandate's proposer (`callback_sod_guard`). `confirmed_callback_by` and
  `confirmed_callback_users` now mirror the workflow's `counts_towards` exactly — including the uploader, whom 0001's
  version had counted (the drift recorded in [`TRACEABILITY.md`](../TRACEABILITY.md) §6 is resolved) — and ignore
  call-backs whose signing key has been revoked.
* **DB-8, rejection of a never-paid mandate (0014, N5).** `mandate_rejection_guard` allows ACTIVE → REJECTED only for
  a mandate without any BATCHED invoice or batch item and with a signed DENIED call-back on it.
* **DB-6, checkpoint format (0015, N2).** CHECK `audit_checkpoint_format`: format 1, or format 2 with a bounded
  `since_seq` and anomaly list.
* **Decision 5 restated once more.** The database still cannot verify Ed25519: for call-backs (C69) and number
  verifications (C80) the triggers enforce presence, consistency, immutability and separation of duties, and Python
  re-verifies every signature and rebuilt statement before anything counts. Every function of 0013 and 0014 declares
  `SET search_path = paycheck, pg_temp` itself (DB-12).
* **Testing.** `tests/workflow/test_review_round2.py` (0013) and `tests/db/test_verified_numbers_db.py` (every guard of
  0014 and both counting functions, through SQL alone); `tests/traceability/test_trace_round2.py` (0015).

## Amendment 2026-11-26: security review round 3 (R3-1)

* **DB-3, two-person verification of call-back numbers (0016).** `contact_verification` now holds one record per
  verifier (surrogate key `verification_id`; unique `(contact_id, verifier_id)`; at most one import record) and
  `supplier_contact.verifications_required` (1–5, default 2, immutable) says how many the number needs.
  `supplier_contact_guard` lets a number become VERIFIED only together with its last required record;
  `callback_verified_number_guard` requires the number to be completely verified before the call
  (`contact_fully_verified`); `callback_sod_guard` and both counting functions exclude *every* verifier
  (`contact_verified_by_user`). Unretired numbers that one approver had verified under 0014 became pending again.
* **The floor is the application's, the backstop the database's.** The database enforces the per-row number; the
  workflow requires the larger of that and `callback_number_verifiers_required`, and production refuses a setting
  below 2 ([`SECURITY.md`](../SECURITY.md) §5.7). Decision 5 stands: the triggers cannot verify the Ed25519
  signatures, Python re-verifies every one.
* **A consequence for retention.** Since 0014 `supplier_contact` rows can be neither deleted nor rewritten by any
  role, the owner included, and 0016 kept that. Retention rule R-12 can therefore not be executed for supplier
  contact data; the purge that would allow it — owner-run, once per retired number, stamping `pii_purged_at` — is
  designed, not implemented ([`governance/RETENTION_SCHEDULE.md`](../governance/RETENTION_SCHEDULE.md)).
* **Migration comments are frozen.** The headers of 0014 and 0016 name threat ids as their authors used them (T02;
  T03, T07, T41) where the threat model says T45 and T58. They stay as they are: the drift check of
  `paycheck/db/migrate.py` hashes each applied file, comments included.
* **Testing.** `tests/db/test_verified_numbers_db.py` (the guards and counts as redefined by 0016) and
  `tests/workflow/test_review_round3.py`; round 4 attacked the control through SQL (a forged second verification, a
  lowered `verifications_required`) and found it sound ([`SECURITY_REVIEWS.md`](../SECURITY_REVIEWS.md) §6).
