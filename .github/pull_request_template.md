<!--
PayCheck pull request (Team Sentinel, CITY2165). Keep every box; tick it, or write "n/a - <reason>".
A PR is mergeable only when the Definition of Done below is met in full.
-->

## What and why

<!-- One paragraph: the change, the problem it solves, and the WBS item / issue it closes (e.g. WBS 1.7, #42). -->

Closes #

**Type:** feature / fix / security fix / refactor / docs / dependencies / infrastructure

## How it was verified

<!-- Commands run and their result (e.g. `make lint test-security native`), new or changed tests, screenshots for
console changes. A control without a test is unverified (docs/THREAT_MODEL.md section 1). -->

## Definition of Done

- [ ] **Peer review:** approved by at least one other team member (and by the code owner of every touched path).
- [ ] **CI green:** every job passes - lint, test-python, native, frontend, frontend-e2e, supply-chain, container.
- [ ] **Zero high/critical findings:** no new HIGH/CRITICAL from Trivy, pip-audit, npm audit, bandit, Semgrep
      (ERROR rules) or gitleaks. Any suppression (`# nosemgrep`, `# nosec`, `deploy/.trivyignore`) carries a
      written justification and an expiry/review date, and is called out below.
- [ ] **Documentation updated:** specs (`docs/specs/`), ADRs, the threat model / traceability matrix, handoff notes
      and README/operational docs reflect the change.
- [ ] **Contribution log updated** with this work (who, what, hours) for the CITY2165 team record.

## Security checklist

- [ ] **Input:** every new input from a user, file, email, header or the parser sandbox is validated with an
      explicit bound (length, size, type, allow-list) before use; nothing from the sandbox is trusted.
- [ ] **Authorisation:** new routes/actions are deny-by-default with an explicit role check; separation of duties
      (maker/checker, toxic role pairs) is preserved in the API **and** the database; unknown or forbidden objects
      return 404.
- [ ] **Secrets and keys:** no secret, key, password, token or real personal data is committed, logged, printed,
      put in an exception message or a URL; new secrets are read from `*_FILE`; keys come only from the key ring.
- [ ] **Data protection:** bank details and other personal data stay encrypted at rest and masked by default;
      audit-event details are PII-free; data minimisation and the retention schedule are respected.
- [ ] **Cryptography:** only the project's existing primitives (AES-256-GCM, HKDF-SHA-256, Ed25519, Argon2id,
      `secrets`); no new algorithm, mode or homemade construction without a recorded design review.
- [ ] **Database:** parameterised SQL only; no new privilege for `paycheck_app` without review; schema changes are a
      new migration file (applied migrations are immutable) and keep invariants DB-1..DB-9.
- [ ] **Audit:** security-relevant actions append an audit event; nothing bypasses the hash chain.
- [ ] **Dependencies:** new or upgraded packages are justified, added to `requirements/*.in`, re-locked with hashes
      (`make lock`) and land in the right image (API vs parser vs dev only).
- [ ] **Deployment:** container and compose changes keep non-root, read-only root, `cap_drop: [ALL]`,
      `no-new-privileges`, resource limits and the network zones (`scripts/compose-smoke.sh` passes).
- [ ] **Abuse cases:** negative tests marked `@pytest.mark.security` cover how this change could be misused.
- [ ] **Threat model:** if a trust boundary, data flow or asset changed, `docs/THREAT_MODEL.md` was updated.

## Suppressions, residual risk and rollback

<!-- List any suppressed finding with its justification, any accepted residual risk, and how to roll back. -->
