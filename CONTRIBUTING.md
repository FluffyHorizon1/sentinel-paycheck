# Contributing to PayCheck

PayCheck is owned by **Secured Cyber Solutions Ltd**. The source is published for reference. Copyright is reserved; public visibility of this repository grants **no licence** to use, copy, modify or distribute the code. See [`LICENSE`](LICENSE).

## Who may contribute

Contributions are **by invitation**. Work on this repository is carried out by people authorised by Secured Cyber Solutions Ltd. Unsolicited pull requests from outside that group may be closed without review.

## Security reports

Do not open a public issue, pull request or discussion for a suspected vulnerability. Follow [`SECURITY.md`](SECURITY.md) and report privately.

## Workflow

1. Create a branch from the latest `main` (for example `docs/…`, `fix/…`, `feat/…`).
2. Open a pull request targeting `main`. Complete the pull-request template.
3. **CI must be green.** The `ci` workflow must pass before merge.
4. **CODEOWNERS review.** A pull request needs an approving review from a code owner of every touched path (see [`.github/CODEOWNERS`](.github/CODEOWNERS)).

Do not commit secrets, credentials, private keys, tokens, or real personal or financial data.

## Dependency updates

Dependabot opens weekly minor and patch updates. Those follow the pull-request path above.

A **major upgrade** needs a plan issue, in the style of #24-#28, before its pull request is merged. That covers a new major of a runtime image (Python, Node, PostgreSQL, nginx), a language line Dependabot does not classify as `semver-major` (Python 3.12 to 3.13 is a minor update of the `3.x` tag), and a semver-major jump of an application library. Do not merge that pull request without the plan issue. Minor and patch updates are not majors and do not need one.

`react-router` 8.x is the accepted line: it is already on `main` (via #10). Dependabot may keep opening 8.x minor and patch updates. A later major (9.x and above) is fenced in `.github/dependabot.yml` and still needs a plan issue.

## Local checks

After a fresh clone:

```bash
make install
.venv/bin/pre-commit install
```

`make help` lists every target. The checks that should pass before you open a pull request are the same ones CI runs:

| Target | What it does |
|---|---|
| `make lint` | lock drift, ruff, bandit, Semgrep, shellcheck, hadolint |
| `make typecheck` | mypy |
| `make test` | pytest with coverage |
| `make test-security` | abuse-case / negative security tests (`-m security`) |
| `make test-db` | database invariant tests (`-m db`; needs PostgreSQL) |
| `make native` | C++ scorer release build, ctest, ELF hardening check |
| `make native-sanitize` | ASan + UBSan build and ctest |
| `make frontend` | console: lint, typecheck, test, build, dist checks, audit |
| `make audit-deps` | pip-audit on every lock, npm audit on the console |
| `make compose-smoke` | run-time hardening of a running compose stack |

You do not need every target for every change: run those that cover what you touched, and rely on CI for the full suite. A documentation-only change still goes through CI.

## Secrets and gitleaks

The pre-commit hook runs **gitleaks** (see `.gitleaks.toml`) on staged changes, together with `detect-private-key` and a large-file check. CI re-runs these checks. If a hook or CI job reports a secret, do not rewrite history to hide it — rotate the credential if it was real and contact the security contact in [`SECURITY.md`](SECURITY.md).

Never put secrets in the source, logs, exception messages, or URLs. Development secrets belong under `deploy/secrets/` (git-ignored); generate them with `make dev-secrets` and `make dev-cert`.

## Commit hygiene

* Write a short, imperative subject (for example `Add issue templates for M1 governance`).
* Keep commits focused; do not mix unrelated changes.
* Do not commit generated artefacts, local virtualenvs, or secrets.
* Reference the issue or milestone in the pull-request body when there is one.

## Licence

Copyright (c) 2026 Secured Cyber Solutions Ltd. All rights reserved. See [`LICENSE`](LICENSE).
