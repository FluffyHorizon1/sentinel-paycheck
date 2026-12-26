# DevSecOps handoff: containers, topology, CI/CD security pipeline (WBS 1.7), supply chain

Owner: DevSecOps (security-owner placeholder `@sentinel/finnian` in `.github/CODEOWNERS`). Status: complete for
review. The design rationale (every hardening flag → threat → CIS Docker Benchmark title / NIST SP 800-190
section) is in [`deploy/README.md`](../../deploy/README.md); this note covers what exists, how it was verified, its
limits, and what other components need to do.

## 1. Files

| Area | Files |
|---|---|
| Images | `deploy/Dockerfile.api` (stages: `frontend` → `native` [+ `native-artifact` export target] → `python-deps` → `app-build` → `runtime`), `deploy/Dockerfile.parser`, `deploy/hadolint.yaml`, `deploy/.trivyignore`, `.dockerignore` (deny by default) |
| Topology | `deploy/docker-compose.yml`, `deploy/docker-compose.staging.yml` (noexec evidence volumes), `deploy/postgres/{postgresql.conf,pg_hba.conf,entrypoint.sh,initdb/10-paycheck.sh}`, `deploy/nginx/{nginx.conf,security.txt}`, `deploy/README.md` |
| Secrets/certs | `scripts/gen-dev-secrets.sh`, `scripts/gen-dev-cert.sh` → `deploy/secrets/` (git-ignored, excluded from build contexts) |
| Locks | `requirements/{api,parser,dev,build,semgrep,lock-tools}.in` + hash-pinned `.txt`, `requirements/sdist-allowlist.txt`, `requirements/audit-exceptions.txt`, `scripts/lock.sh`, `scripts/check_locks.py`, `scripts/pip-install-locked.sh`, `scripts/audit-locks.sh` |
| Build/verify | `scripts/build-native.sh`, `scripts/check-elf-hardening.sh`, `scripts/install_app_shim.py`, `scripts/compose-smoke.sh`, `scripts/provision-staging-storage.sh` |
| CI/governance | `.github/workflows/ci.yml`, `.github/dependabot.yml`, `.github/CODEOWNERS`, `.github/pull_request_template.md` |
| Static analysis | `.semgrep/paycheck.yml` (15 rules), `.semgrep/tests/rule_cases.{py,tsx}` |
| Dev tooling | `Makefile` (`make help`), `.pre-commit-config.yaml`, `.gitleaks.toml`, `.gitignore`, `.editorconfig` |
| Policy | `SECURITY.md` (disclosure policy, scope, Semester 2 Rules of Engagement, Computer Misuse Act 1990 safe harbour) |

## 2. Topology and trust zones

```mermaid
flowchart LR
  browser(["browser"]) -->|"HTTPS 127.0.0.1:8443"| proxy
  subgraph EDGE["edge: network edge (only published port)"]
    proxy["proxy - nginx 1.30, uid 101"]
  end
  subgraph APP["application: proxy_net + backend (internal)"]
    api["api - uvicorn, uid 10001, key ring"]
  end
  subgraph DATA["data: backend (internal)"]
    db[("db - PostgreSQL 16, uid 999")]
    migrate["migrate - paycheck_migrator"]
  end
  subgraph SBX["sandbox: network_mode none"]
    parser["parser - PDF/OCR, uid 10002, no secrets"]
  end
  proxy -->|"api:8000, XFF trusted from proxy IP only"| api
  api -->|"TLS 1.3 verify-full + channel binding"| db
  migrate -->|"SET ROLE paycheck_owner"| db
  api -->|"Unix socket on tmpfs volume, 0660 group 10003"| parser
```

Every service: `read_only`, `cap_drop: [ALL]` (no `cap_add` anywhere), `no-new-privileges`, non-root numeric uid,
pids/memory(=swap)/CPU limits, `core: 0`, `ipc: private`, `init`, rotated logs. `PAYCHECK_SANDBOX_MODE=unix-socket`.
Secrets only as `*_FILE`; per-service secret matrix in `deploy/README.md` §2. The API image runs
`PAYCHECK_ENV=prod` by default (fail closed); compose sets `dev` because `validate_for_production()` rejects
fixture DNS, which the isolated stack uses by design.

## 3. CI job matrix (`.github/workflows/ci.yml`)

Triggers: push to `main`, pull requests, weekly schedule (re-audits unchanged dependencies), manual dispatch.
`permissions: contents: read`; concurrency cancels superseded PR runs; checkouts never persist the token.

| Job | Runs | Blocks merge on |
|---|---|---|
| `lint` | lock drift (`check_locks.py`), ruff, bandit (medium+), Semgrep self-test + scan (SARIF artefact), shellcheck, mypy | any finding |
| `test-python` | PostgreSQL 16 service, tesseract; pytest with line and branch coverage (`--cov-branch` on `-m "not security"`, then `-m security` with `--cov-append`); JUnit, job-summary table, and `coverage.xml` | any test failure, or combined line coverage under 94.1%, or combined branch coverage under 85.8% |
| `native` | hardened release build + ctest + ELF hardening check; ASan/UBSan build + ctest; 60 s libFuzzer run (clang, if the runtime exists); `pytest -m native` parity | any failure |
| `frontend` | `npm ci --ignore-scripts`, `npm audit signatures`, lint, typecheck, test, build, `test:dist`, `npm audit --audit-level=high` | any failure |
| `frontend-e2e` | ephemeral `docker-compose.yml` + `docker-compose.e2e.yml` (profile `e2e`, loopback, fixture DNS); `paycheck seed` of `data/fixtures/ledger_seed.json` only; `npm run test:e2e` against `https://localhost:8443`; JUnit report and Playwright traces uploaded; `compose down -v` always | any failure |
| `supply-chain` | pip-audit on every lock (time-boxed exceptions), gitleaks over full history (pinned image; scope below), CycloneDX SBOMs (Python locks + npm lockfile) | vulnerability, expired exception or leaked secret |
| `container` (needs `lint`) | hadolint (hash-pinned); build both images (BuildKit + GHA cache, OCI labels); hardened `docker run` smoke tests; Trivy vuln+secret scan of both images (HIGH/CRITICAL, ignore-unfixed) + image SBOMs; full stack `docker compose up --wait` + `scripts/compose-smoke.sh` | any failure |
| `corpus-eval` | Monday 04:23 UTC on this repository's default branch, and manual dispatch on any ref of this repository, after every other job has succeeded (`success()`): integer corpus seed (default 20261125) from the job environment; bootstrap the throwaway database, seed the ledger, then corpus → replay → train (ephemeral signing key and app password in the runner temp directory, never uploaded) → evaluate; fails if precision, PR-AUC, recall, false-positive rate, or Python/C++ probability parity regress against the committed `reports/evaluation.json`; uploads `reports/` and model manifests | a failed run, including a metric or parity regression. A skipped or failed needed job does not start it |

## 4. Supply-chain controls

* **Hash-pinned Python locks** split by trust zone: `api` (35 pins, no PDF/OCR stack, no scikit-learn/scipy/joblib),
  `parser` (16, no DB driver/web framework/crypto/numpy), `dev` (123, constrained to the runtime pins), plus
  isolated `semgrep`, `build` (setuptools/wheel) and `lock-tools` (pip-tools) - 252 hash-pinned entries, compiled with
  Python 3.12 (`scripts/lock.sh`). Installs everywhere use `scripts/pip-install-locked.sh`:
  `--require-hashes --no-deps --only-binary=:all:` with a one-entry sdist allow-list (`dkimpy`, which publishes no
  wheel) built `--no-build-isolation` against the hash-pinned back end, `pip check`, and a target venv that never
  receives pip/setuptools/wheel.
* **Drift gate:** `scripts/check_locks.py` fails if a pyproject dependency is missing from the `.in` files, specifiers
  differ, a pin violates its specifier, an entry lacks a hash, shared packages differ between locks, or a lock was not
  compiled with Python 3.12. Deterministic and offline.
* **Vulnerability gate:** `scripts/audit-locks.sh` (pip-audit `--strict --require-hashes --disable-pip`) with
  `requirements/audit-exceptions.txt`: per-lock, justified, and failing after the review-by date.
* **npm:** exact pins, `ignore-scripts`, lockfile integrity, registry-signature verification, `npm audit`.
* **Images:** official images pinned by tag and manifest-list digest (tags checked on Docker Hub on 2026-11-25:
  `python:3.12-slim-bookworm`, `node:22-bookworm-slim`, `debian:bookworm-slim`, `postgres:16-bookworm`,
  `nginx:1.31-trixie`). Dependabot `docker` and `docker-compose` update the tag and the digest together.
* **SBOMs:** CycloneDX for every lock, the npm lockfile, and both images (Trivy, OS packages included).
* **Actions:** version tags with the SHA-pinning rationale in the workflow header; Dependabot `github-actions`.
* **Secrets:** gitleaks (default rules + PayCheck root-key and PostgreSQL-URI rules; allow-list limited to
  `data/fixtures/keys/`, the Semgrep fixtures and `paycheck_*_{dev,test}_only` throwaway passwords), pre-commit
  `detect-private-key`, Trivy secret scanning of image layers, deny-by-default `.dockerignore`.
* **gitleaks scope (#118):** on `pull_request` and `push` the CI scan covers every commit reachable from the
  commit under test (`--log-opts=HEAD`). For a pull request that is its merge commit, so main's history plus the
  PR's commits; after the squash merge, the push run covers the same content. PR-time and push-time therefore see
  the same commits, and a commit on an unrelated branch can no longer turn a PR or its merge commit red (the #82
  case). The weekly scheduled run scans every fetched ref (`--all`), so commits that exist only on other branches
  are still scanned, at most a week later. The pre-commit hook scans staged changes only. The allow-list in
  `.gitleaks.toml` (including the two pinned commits) applies to both scopes.

## 5. What was validated, and how

| Claim | Evidence (run in this sandbox, 2026-11-25) |
|---|---|
| Locks resolve and install exactly as the images do | `pip-install-locked.sh` into pip-less Python 3.12 venvs for `api`, `parser`, `dev`, `semgrep`: hashes verified, wheels only except `dkimpy`, `pip check` clean, no pip/setuptools/wheel in target |
| Trust-zone split matches the real code | in the API-only venv, `paycheck.api.app`, `paycheck.cli`, `paycheck.ml.serving/native`, `paycheck.provenance` import with no sklearn/scipy/joblib/PDF/OCR loaded; in the parser-only venv the service, worker and sandbox import with no psycopg/fastapi/crypto/numpy |
| The API runs with compose-style config | `create_app()` in the API-only venv with `*_FILE` secrets, against a TLS-only DB: `/api/health` 200 `{"status":"ok"}`, session endpoint queries the DB, client-supplied `X-Request-ID` ignored, HSTS + `no-store` set |
| PostgreSQL configuration | a private PostgreSQL 16 on port 55432 started with `deploy/postgres/postgresql.conf` + `pg_hba.conf`; the init script ran **sourced**, as the official entrypoint does, with no shell-option leakage. 9/9 auth assertions passed (TLS 1.3 + `verify-full` + `channel_binding=require` OK; `sslmode=disable`, wrong pinned cert, wrong SAN, wrong DB, wrong password, network superuser and wrong local password all rejected). Role defaults applied, auditor read-only, PUBLIC has no TEMP. **The real `paycheck.db.migrate.migrate()` ran as `paycheck_migrator`** (objects owned by `paycheck_owner`, idempotent re-run). The app role was denied DDL and audit-chain tampering. **No password appeared in the server log** despite `log_statement=ddl` |
| Noexec semantics behind §5 of the README | Docker Engine v28.5.2 and moby/sys/mount v0.3.5 sources read from the Go module proxy; on this kernel a raw `mount(2)` with `MS_BIND\|MS_NOEXEC\|MS_NOSUID\|MS_NODEV` yields `rw,relatime`, while a plain bind of a noexec source yields `nosuid,nodev,noexec` |
| Internal networks stop DNS exfiltration | `libnetwork/resolver.go` (`forwardExtDNS`, `Sandbox.hasExternalAccess`) in the v28.5.2 source |
| uvicorn proxy-header semantics | uvicorn 0.54.0 source: `FORWARDED_ALLOW_IPS` default, CIDR support; CLI flags checked with `--help` |
| Native hardening | `build-native.sh release` and `sanitize` on the real `native/` sources (copied out of tree); all ELF checks pass (full RELRO, NX, no TEXTREL, W^X, no RUNPATH, stack protector, FORTIFY, CET); the checker fails a deliberately weak `.so`; ASan/UBSan and the 4,000-mutation fuzz replay ran clean |
| Dev secrets and certificates | root key = `k1:` + 32 bytes; Ed25519 seed matches the public key; DSNs well-formed; P-256 certs with the right SANs, 397 days; `openssl verify` accepts each self-signed leaf as its own anchor; idempotent re-run keeps everything |
| Compose | `docker compose config` valid for the base file and base+staging (client-side, no daemon) |
| YAML/TOML | every YAML/TOML file parses; the workflow structure is checked (read-only token, no floating refs, `persist-credentials: false`, dispatch-only corpus job) |
| Lint of my files | hadolint 2.15.1 clean, shellcheck 0.11.0 clean, ruff clean on `scripts/`, bandit clean |
| Semgrep | 15/15 rules pass self-tests (10 Python, 5 TypeScript); blocking scan of `paycheck tools scripts frontend/src` exits 0; path scoping confirmed on the real tree |
| Supply-chain targets | `make sbom` → 7 CycloneDX SBOMs; `make audit-deps` → runtime/dev/build/lock-tools locks clean, npm 0 vulnerabilities; an expired exception correctly fails |
| Tests on the dev lock + shim | `pytest -m security`: 442 passed / 2 failed; `pytest -m db`: 130 passed; `tests/document`: the sandboxed worker spawns under `python -I` via the `.pth` shim |
| Makefile | `make help`; `make lint` (stops at a teammate's ruff E501, see §7); `make semgrep`, `make sbom` pass; `make audit-deps` passes after the exceptions |

## 6. Limitations

* **No images were built and the stack was never started** (no Docker daemon here). The Dockerfiles, the compose
  runtime behaviour (tmpfs uid/gid options, volume copy-up, the postgres entrypoint under `user: 999` with a read-only
  root) and `scripts/compose-smoke.sh` are first exercised by the CI `container` job. They were reasoned against the
  engine source and validated piecewise (configs, init script, app, locks), not end to end.
* nginx was not syntax-checked by an nginx binary (none available); Trivy and gitleaks were not run locally.
  An attempt to build actionlint and gitleaks from the Go module proxy was **denied by this environment's permission
  policy** and not pursued: the workflow was checked structurally instead. Run `actionlint` and `gitleaks git` once
  locally, or rely on the first CI run.
* Registry image digests are pinned (`tests/ops/test_image_digests.py`). The original note that they were not
  pinned described this sandbox, where Docker Hub rate-limited digest lookups.
* The quarantine volume is **noexec only with the staging override** (README §5): Docker cannot express it on a
  named volume. The base file documents this rather than shipping a no-op option.
* `requirements/audit-exceptions.txt` accepts 8 CVEs in Semgrep's pinned dependencies (`mcp`, `opentelemetry-api`,
  `wcmatch`), justified as not reachable, until 2027-02-28. `CVE-2026-141598` (wcmatch `GLOBSTAR` with three or more
  `**`, fixed in 13.0.0, which `semgrep` 1.189.0 and 1.190.0 both refuse via `wcmatch~=8.3`) is ignored on
  `semgrep.txt` until 2027-01-05: the scan is CI-only on this tree, and our rule paths compile to at most two `**`.
  `CVE-2026-137940` (Pillow ImageMath, no fixed release through 13.0.0) is ignored on `parser.txt` and `dev.txt`
  until 2027-01-05, behind `pillow_limits`.
* Semgrep 1.187.0 partially fails to parse `paycheck/api/middleware.py` and `paycheck/features/history.py`
  (internal `String.sub` error, warning level): rules may miss findings in those two files (ruff/bandit still cover them).

## 7. Requested changes (other components)

**API / config**
1. Adopt `X-Request-ID` from the trusted proxy when it matches `^[0-9a-f]{32}$` (the source is in
   `FORWARDED_ALLOW_IPS`), so one id spans edge and application logs. nginx already logs both ids.
2. Add a `staging` value to `Settings.env` (production validation except `dns_mode`), so the staging stack need not run
   as `dev` (which also enables `/api/docs`; those paths are blocked at the proxy for now).
3. Align CSPs: the API's `CONTENT_SECURITY_POLICY` allows `img-src blob:` and lacks `frame-src`/`worker-src`/
   `manifest-src`, unlike `frontend/vite.config.ts` `PRODUCTION_CSP` (the nginx fallback mirrors the latter).
4. `/api/health` already meets the contract (200 `{"status":"ok"}`, no DB, no Host restriction): keep it so.

**CLI**
5. `_read_secret_file` warns on group/other-readable files; Compose secrets are 0644 by design (README §2): skip
   the warning for paths under `/run/secrets/`.
6. Register `replay` (and `seed`) as CLI extensions: `make replay` calls `paycheck replay`. Confirm the feature CSV
   path; the Makefile defaults to `reports/features.csv` for `train`/`evaluate` (all overridable variables).

**Document pipeline (parser)**
7. Expose `ParserService(allowed_uids=...)` as `--allowed-uid` so compose can pass `--allowed-uid 10001`
   (SO_PEERCRED defence in depth on top of the 0660 socket).
8. `tests/document/test_document_sandbox.py`: 3 failures here (triage `risk_flags` not empty; the flate bomb reports
   `TIMEOUT` instead of `RESOURCE_LIMIT`, plausibly CPU contention on a shared 2-CPU host); `test_document_ocr`
   `producer` assertion. Make timing-sensitive assertions tolerant.

**Native**
9. `ctest`: `mutations_never_break_invariants` fails (`identity_gap <= 1e-9 * (1 + |raw|)`) in both unit suites,
   reproducibly with the project's own flags, so it is not caused by `build-native.sh`. The Docker build runs ctest,
   so the API image will not build until this passes (`--build-arg NATIVE_CTEST=0` is the local-only escape hatch).

**Frontend**
10. `.npmrc` `ignore-scripts=true` also suppresses `postbuild`, so `vitest.dist.config.ts` ("run automatically by
    npm run build via postbuild") does not run automatically. CI and the Dockerfile call `npm run test:dist`
    explicitly; update the comment or the scripts.
11. `src/lib/preferences.ts` is the single path-excluded file in `paycheck.web.no-local-storage` (and in CODEOWNERS
    as security-owned); keep storage access confined there.

**Database**
12. Consider moving `paycheck_migrator` (LOGIN NOINHERIT; `GRANT paycheck_owner ... WITH INHERIT FALSE, SET TRUE`)
    into `db/bootstrap_roles.sql`, so tests and deployments share one role model.
13. `paycheck.db.migrate.set_role_password` sends `ALTER ROLE ... PASSWORD` in clear: on a server with
    `log_statement >= ddl` that lands in the log. Issue `SET log_statement = 'none'` in that session first, as the
    deploy init script does.

**Project / repository**
14. Add `pytest-cov`, `cyclonedx-bom`, `pre-commit`, `shellcheck-py`, `hadolint-py` to pyproject
    `[project.optional-dependencies].dev` (today only in `requirements/dev.in`; `check_locks.py` tolerates the
    superset).
15. `ruff check .` currently fails on `tests/corpus/test_corpus_units.py:230` (E501, 131 > 130).
16. Commit `data/fixtures/*.json` if the staging stack should run fixture DNS from a fresh clone (compose mounts
    `data/fixtures` read-only; it is no longer baked into the image). Keep `data/corpus/` out of git.
17. Replace the `@sentinel/*` CODEOWNERS placeholders and the `security-contact@example.invalid` contact (SECURITY.md,
    `deploy/nginx/security.txt`) before anything is shared beyond the team; then enable branch protection with
    required status checks and code-owner review.
18. Plan the bookworm → trixie move for the Python and PostgreSQL images (bookworm has been in Debian LTS since
    June 2026).
