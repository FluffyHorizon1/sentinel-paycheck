# Post-merge QA audit, 9–13 December 2026

Read-only review of `main` at `9afb2b7` (14 December 2026). Nothing in this audit was merged, tagged, or released. The merges below landed with no QA sign-off on the head. This note is that review. It is not a release approval.

Three defects were confirmed against the tree and filed. No critical defect was found. Coverage floors are unchanged by this document (94.1% lines, 85.8% branches).

## Scope

Merges on 9–10 December, plus #67, #85, and #86, which merged on 12–13 December the same way.

| PR | Merge | What landed | Verdict |
|---|---|---|---|
| #83 | `94585e6` | minimatch 11.0.12 | Pass |
| #81 | `d1ada18` | frontend minor/patch group | Pass |
| #82 | `52b85e5` | Python minor/patch group | Pass |
| #88 | `4d2c047` | track `frontend/.env.mock` | Pass |
| #87 | `02269a4` | skip role-password checks when PostgreSQL is down | Pass |
| #89 | `317fb36` | fail CI when version declarations disagree | Defect, low: [#108](https://github.com/FluffyHorizon1/sentinel-paycheck/issues/108) |
| #90 | `e39eac3` | CHANGELOG | Pass |
| #75 | `aead43f` | DSAR and erasure procedure | Pass |
| #76 | `705de99` | monitoring alert rules and on-call contact | Defect, medium: [#109](https://github.com/FluffyHorizon1/sentinel-paycheck/issues/109) |
| #92 | `8ed5823` | clusters 503 without scikit-learn | Pass |
| #94 | `c4118af` | `GET /api/ready` | Defect, low: [#107](https://github.com/FluffyHorizon1/sentinel-paycheck/issues/107) |
| #98 | `22c3f3a` | regressions for clusters and readiness | Pass |
| #101 | `5be2c2c` | clusters 503 regression without PostgreSQL | Pass |
| #67 | `1a1398f` | digest-pinned base images | Pass |
| #85 | `6aee1bb` | frontend e2e against compose | Pass |
| #86 | `9afb2b7` | weekly corpus-eval, fail on metric regression | Pass |

#80 (9 December) had one shared-account approval and was outside this set. Dependabot bumps were checked for lock agreement only. A version bump by itself is not a defect.

## #102 is not on main

The 14 December inventory listed #102 (`b643783`, rekey failure and resume tests) as merged to main on 10 December. GitHub shows that pull request merged into `feat/45-rekey-tool`, not `main`. `b643783` is not an ancestor of `9afb2b7`. The rekey tests are on `feat/45-rekey-tool` only. That is an inventory correction, not a defect in main, so no issue was filed for it. #96 and #97 still have no rekey tool on main (#91 was closed unmerged).

## Defects

### [#107](https://github.com/FluffyHorizon1/sentinel-paycheck/issues/107) — readiness can stay ready if the transaction fails on the way out

Low. `paycheck/api/readiness.py` sets `database` and `audit_chain` to `ok` before `conn.transaction()` commits. The generic handler logs the failure and does not change `checks`. `GET /api/ready` returns 200 when every check is `ok` (`paycheck/api/app.py`). An error leaving that transaction, after the reads succeeded, is swallowed and the probe still says ready. `_NotReady` is unaffected: `audit_chain` is set to `fail` before that exception. The function comment says any failure means not ready.

### [#108](https://github.com/FluffyHorizon1/sentinel-paycheck/issues/108) — version check misses the e2e Compose default

Low. `tests/ops/test_version_consistency.py` reads five `${PAYCHECK_VERSION:-…}` defaults from `deploy/docker-compose.yml` and does not read `deploy/docker-compose.e2e.yml` line 17, the `seed` image. A bump that updates the tracked declarations and leaves that default behind still passes. The frontend-e2e job sets `PAYCHECK_VERSION` itself, so CI does not use the default. A compose invocation without the variable can start `seed` from an older API tag.

### [#109](https://github.com/FluffyHorizon1/sentinel-paycheck/issues/109) — §9.1 severity rules do not match the signal table

Medium. `docs/OPERATIONS.md` §9.1 classifies an alert as urgent when the Alert-when cell contains "any", "critical", or "high". Several cells use "any" inside a phrase that the later bullet list does not treat as urgent (`after any revocation`, `any repeated pattern`, `or any schema_violation`), and those cells also match routine words. `CALLBACK_NUMBER_RECENTLY_CHANGED` ("every one"), `auth.recovery_code.redeemed` ("did not expect"), and `/api/health` failing match neither rule. An operator following §9.1 can page the security contact for a normal revocation, or follow the bullet list and drop the same rows, and has no severity for a failed health check. Nothing in the repository sends these alerts. #53 would encode this list.

## What was checked and passed

- **#88.** `frontend/.env.mock` is the mock flag and a comment. `tests/ops/test_frontend_env_mock.py` rejects secret assignments. `.dockerignore` still excludes `**/.env*`.
- **#87.** The role-password tests use the shared database fixture, which skips when PostgreSQL is down. CI starts PostgreSQL 16 and does not run pytest until `pg_isready` succeeds, so a down server fails the job before the skip. The tests still assert the login roles and a client-side SCRAM verifier when the database is up.
- **#90.** The 0.9.0 section matches tag `8f80a49`. The coverage floors in the changelog match CI (94.1% lines, 85.8% branches).
- **#75.** §7.1 matches the retention commands: `paycheck retention run` and `purge-rejected-mandates` take only `--dry-run`, there is no per-subject erasure command (#93), contact ciphertext cannot be cleared, and audit payloads stay free of personal data. Exit 0, 4, and 3 match `paycheck audit verify`.
- **#92, #98, #101.** Clusters without scikit-learn return 503 `FEATURE_UNAVAILABLE`. The no-Postgres regression still calls the import before the "not enough invoices" path. Summary and the model card do not import scikit-learn.
- **#94, other than #107.** The probe is public, returns 503 when a check is not `ok`, and does not check MACs, so a forged event cannot take the process out of rotation. The body is only `ok`, `fail`, or `skipped`.
- **#67.** Registry `FROM` lines and the compose postgres and nginx images are `tag@sha256`. The CI service container that still tracks `postgres:16-bookworm` is the one the digest test documents as not shipped.
- **#85.** The e2e job is loopback, seeded from the synthetic ledger, and skips live tests unless both origin and the users file are set. The RFC 6238 vectors are the published codes. The seed literal itself is the subject of #103, not a product defect in the e2e behaviour.
- **#86.** `corpus-eval` is weekly on `main` (and manual dispatch), after the required jobs succeed. A metric drop past the tolerance fails `scripts/check_eval_baseline.py`. It is not a pull-request job.
- **#81, #82, #83.** Declared versions match the lockfiles. No lock split.

## Not approved

These merges are already on `main`. This audit does not reopen them and does not approve a release. #107, #108, and #109 stay open until fixed. Owner-approval items (#41, #44, #46, #49–#52, #54–#56) were not reviewed for implementation.
