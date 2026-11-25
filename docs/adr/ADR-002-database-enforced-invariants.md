# ADR-002: Enforce the workflow invariants in the database as well as the application

* **Status:** Accepted
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-005 (re-verification at export), ADR-006; invariants DB-1 to DB-10; threats T10, T12, T16, T35,
  T36, T41; controls C19, C22, C29, C48, C49, C55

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
  never reached by the test suite: [`TRACEABILITY.md`](../TRACEABILITY.md) records DB-2, DB-3, DB-4, DB-5, DB-8 and
  DB-10 as *unverified* and lists the `tests/db` cases that would close the gap (direct SQL as `paycheck_app`).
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
