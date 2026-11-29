# PayCheck

**Invoice mandate-fraud detection and dual-control payment approval** — Team Sentinel, CITY2165 Team Project
(Level 5), version 0.9.0.

PayCheck protects a small finance team from *mandate fraud*: the invoice or e-mail that asks for the next payment to
go to a "new" bank account. A clerk uploads a supplier invoice (PDF or image) with the e-mail it came in. PayCheck
analyses the document in an isolated sandbox, evaluates the e-mail's SPF, DKIM and DMARC itself, matches the supplier
and payee against a verified ledger, and scores the invoice with hard rules and a signed, calibrated machine-learning
model. Anything risky — and every change of bank details or first payment to new details, whatever the score — is
held until the supplier has been phoned on a number already on file — one that two approvers other than its proposer
each verified from an independent source: twice, by two different people, when the payee changes.

Money moves only through two signed approvals by different people and a signed payment file. Every approval is an
Ed25519 signature over the exact payment terms, made with a key that only the approver's password unlocks and that
the server has certified, and it is checked again against the database before the file is produced. Every action lands in a tamper-evident audit chain.
PayCheck never sends money itself: the approver uploads the signed CSV to the bank portal.

## Headline security properties

* **No payment without dual control and verification.** Legal state transitions; maker ≠ checker; a checker who
  confirmed no call-back and corrected no payment term; a confirmed call-back for the exact payee and amount — two,
  for every payee change, by people who are neither the uploader nor the supplier's creator nor the proposer or a
  verifier of the number dialled nor the proposer of the new bank details; frozen terms after sign-off; and one
  payment per invoice are enforced by the application *and* by database triggers (DB-1 to DB-12,
  [ADR-002](docs/adr/ADR-002-database-enforced-invariants.md)). Paying new bank details therefore takes at least four
  distinct people, and five through a call-back number added in the application.
* **A payee change needs two colluding insiders** — or a compromised supplier phone line, or a fully fabricated
  supplier whose "independent" sources the fraudster controls. No single insider suffices: one dishonest clerk cannot
  pay a ghost supplier, and one dishonest approver cannot make a fraudster's "new direct line" dialable, because a
  call-back number added in the application is dialled only after **two** approvers other than its proposer have each
  verified it independently, and none of the three may confirm through it; a payee change shortly after a change of
  call-back numbers must be acknowledged by the checker, and retiring a supplier's last verified number raises an
  alert (round 3, finding R3-1 — the round-2 design needed only one verifier). The remaining paths are collusion —
  two approvers who both verify a number the fraudster answers, pinned as an accepted residual by
  `tests/workflow/test_review_round3.py::test_r3_two_colluding_approvers_still_succeed`, or two confirmers who both
  lie — which rotation and sampling must catch, and external compromise, which only Confirmation of Payee and
  supplier due diligence address ([`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) §6,
  [ADR-011](docs/adr/ADR-011-signed-callbacks-and-verified-numbers.md)).
* **Approvals are signatures, re-verified before money moves.** Per-user Ed25519 keys wrapped by Argon2id of the
  user's own password and certified by the server, so a key planted in the database signs nothing; the export rebuilds
  every signed statement from the current rows and refuses the whole batch on any difference; until an invoice is
  paid, a sign-off by a key revoked since no longer counts, and the revocation restates the invoice
  ([ADR-005](docs/adr/ADR-005-password-bound-approval-keys.md)).
* **Database credentials alone cannot forge any attestation.** Mandate activations, approvals, call-back outcomes and
  call-back number verifications are Ed25519 signatures by server-certified per-user keys, re-verified — statement
  rebuilt from the current rows — before anything counts; "paid before" counts only through signed payment manifests;
  audit events and session tokens carry key-ring MACs; every database function pins its `search_path`. Someone
  holding only the application's database password can no longer activate a mule account, plant a signing key or a
  call-back number, forge call-back confirmations or a payment history, forge audit evidence or mint a session; a
  state forced past its evidence is refused and raises a critical alert ([`docs/SECURITY.md`](docs/SECURITY.md) §1).
* **The mandatory call-back does not depend on the model or on e-mail.** A new payee, and the first payment to any
  mandate, is always held; the console offers only numbers on file that another person verified, re-verified before
  every call-back; a DENIED call-back rejects a never-paid payee and pulls back its other invoices; the first payment
  to new bank details waits 24 hours ([ADR-009](docs/adr/ADR-009-mandatory-callback.md),
  [ADR-011](docs/adr/ADR-011-signed-callbacks-and-verified-numbers.md)). The model can raise a risk score but never
  lower a rule floor ([ADR-008](docs/adr/ADR-008-hybrid-risk-engine.md)).
* **Hostile documents never meet the keys.** Parsing and OCR run in a separate, network-less, secret-less sandbox
  whose output is validated as hostile; browsers see only sandbox-rendered PNG previews, redacted by default —
  including bank details drawn as images or annotations, which are read or painted whole
  ([ADR-004](docs/adr/ADR-004-document-sandbox-previews-only.md)).
* **Bank details are encrypted field by field.** AES-256-GCM with the row's identity in the associated data, and keyed
  HMAC blind indexes for mule detection; payment files are encrypted at rest too; masked by default (account names
  included), revealed only for a stated purpose, audited and rate-limited
  ([ADR-003](docs/adr/ADR-003-field-encryption-blind-indexes.md)).
* **Tamper-evident evidence.** A database-verified SHA-256 hash chain, a key-ring MAC on every event, Ed25519-signed
  checkpoints and a witness file, verifiable by `paycheck audit verify`; forged events are recorded by the next signed
  checkpoint and alerted, never stopping checkpointing; no personal data in the chain
  ([ADR-006](docs/adr/ADR-006-tamper-evident-audit.md)).
* **Sign-in that cannot be turned against its users.** Anonymous failures never lock a signed-in approver out of
  step-up; progressive blocks per device, network and account; resets issue single-use recovery codes that expire
  after 24 hours; Argon2 memory is bounded per process; nothing is read or stored before a request is authenticated
  ([`docs/SECURITY.md`](docs/SECURITY.md) §3.5, §11).
* **No code in model files.** Signed PCTREE/1 bundles verified before parsing, with a rollback allow-list and a bound
  on every output, scored by a header-only C++17 library loaded only from a path no other user can write, or by its
  Python twin — never pickle; a production deployment does not start without its model
  ([ADR-007](docs/adr/ADR-007-signed-pctree-native-scorer.md)).
* **Independent e-mail authentication.** SPF/DKIM/DMARC computed from DNS, not read from forgeable headers, behind a
  configured mail boundary, with an ARC-based `arc-required` trust mode for uploaded messages and lookalike detection
  on the full Unicode UTS #39 skeleton ([ADR-010](docs/adr/ADR-010-independent-email-authentication-arc.md)). A known
  sender whose DMARC result is a temporary or permanent error is held whatever the model says; a supplier domain
  that publishes no DMARC record is not (accepted residual, [`docs/SECURITY.md`](docs/SECURITY.md) §8).

The full design, its limits and the residual risks are in [`docs/SECURITY.md`](docs/SECURITY.md); every control is
traced to its code and tests in [`docs/TRACEABILITY.md`](docs/TRACEABILITY.md); every finding of the independent
security reviews (two reviewer streams, three attack rounds and a verification round), its fix and its regression
tests are in [`docs/SECURITY_REVIEWS.md`](docs/SECURITY_REVIEWS.md).

**What this assurance is worth.** The reviewers were AI agents directed by the project's integrator, not accredited
human testers; no production deployment was tested; the nginx and container configuration was reviewed as text and
has never been parsed by nginx or started under Docker in the project's environment; and every round so far found
new issues in the controls the previous round had added. Independent human review is recommended before any real
use ([`docs/SECURITY_REVIEWS.md`](docs/SECURITY_REVIEWS.md), "Limits of this assurance").

## Architecture

```mermaid
flowchart LR
  user(["Finance staff<br/>browser"])
  subgraph edge["Edge"]
    proxy["nginx reverse proxy<br/>TLS, rate limits"]
  end
  subgraph app["Application zone"]
    api["FastAPI API<br/>auth, RBAC, workflow,<br/>provenance, risk, export"]
    scorer["C++17 PCTREE scorer"]
  end
  subgraph sandbox["Sandbox: no network, no secrets"]
    parser["Document workers<br/>PDF, OCR, previews"]
  end
  subgraph data["Data zone"]
    db[("PostgreSQL 16<br/>triggers DB-1 to DB-12<br/>encrypted fields, audit chain")]
    files[("Quarantine, previews,<br/>exports, witness")]
  end
  models[("Signed model bundles")]
  bank["Bank portal"]
  user -->|HTTPS| proxy --> api
  api -->|"bytes in, untrusted JSON and PNGs out"| parser
  api --> db
  api --> files
  models -->|"verify, then parse"| api
  api --- scorer
  files -.->|"signed CSV, uploaded by hand"| bank
```

Container and component views, trust boundaries TB1–TB7, request flows and the bank-details data flow are in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Repository map

| Path | Contents |
|---|---|
| `paycheck/` | the Python application: `api/` (FastAPI app, routes, middleware), `auth/` (passwords, TOTP, sessions, RBAC, step-up, signing keys), `crypto/` (key ring, AEAD, blind indexes, signatures), `db/` (pool, migrations runner), `document/` (sandbox, parent-side validation, worker, OCR, redaction), `provenance/` (SPF, DKIM, DMARC, ARC, lookalikes), `ingest/`, `ledger/`, `features/`, `risk/`, `ml/` (training, PCTREE export, serving), `policy/` (workflow), `export/`, `audit/`, `retention/`, `analytics/`, `replay/`, `cli.py` |
| `db/` | `bootstrap_roles.sql` and the migrations in `db/migrations/`: `0001`–`0007`, `0010`–`0016` and `0020` (15 files) |
| `native/` | header-only C++17 PCTREE/1 parser and scorer, C ABI, unit, C-API and fuzz-replay tests |
| `frontend/` | React 19 + TypeScript console (Vite), unit, distribution and end-to-end tests |
| `deploy/` | hardened Dockerfiles, `docker-compose.yml` (proxy, API, parser, PostgreSQL, migrate), staging override, nginx and PostgreSQL configuration |
| `scripts/` | development secrets and certificates, compose smoke test, locked installs, native build and ELF checks, backup and restore test |
| `tests/` | pytest suites by component (`api`, `audit`, `db`, `document`, `provenance`, `risk`, `security`, `workflow`, `ops`, …) and `traceability` (each database backstop exercised through SQL alone; lock-file pins) |
| `tools/corpus/`, `data/` | deterministic synthetic corpus generator, fixtures (ledger seed, DNS zone, domain registry) |
| `reports/` | evaluation and training outputs |
| `requirements/` | hash-pinned lock files per trust zone (API, parser, development) |
| `docs/` | technical, security and governance documentation (index below) |

## Quick start: development

Prerequisites: Python ≥ 3.12, PostgreSQL 16, Node.js 22, Tesseract OCR; a C++17 compiler and CMake for the native
scorer (optional — the Python scorer is used without it).

```bash
make install                                   # .venv with the hash-pinned dev lock and the `paycheck` CLI
export PAYCHECK_ADMIN_DSN=postgresql://postgres@127.0.0.1:5432/postgres
paycheck db bootstrap-roles                    # paycheck_owner, paycheck_app, paycheck_auditor
psql "$PAYCHECK_ADMIN_DSN" -c "CREATE DATABASE paycheck OWNER paycheck_owner"
export PAYCHECK_ADMIN_DSN=postgresql://postgres@127.0.0.1:5432/paycheck
paycheck db migrate
paycheck db set-role-password --role paycheck_app --password-file app-password.txt
export PAYCHECK_DATABASE_URL=postgresql://paycheck_app:<password>@127.0.0.1:5432/paycheck

make corpus                                    # synthetic corpus into data/corpus
paycheck seed --ledger data/fixtures/ledger_seed.json --users-out var/seed-users.json
paycheck replay --corpus data/corpus --users var/seed-users.json --out reports

.venv/bin/uvicorn paycheck.api.app:create_app --factory --reload --host 127.0.0.1 --port 8000   # or: make run-dev
npm --prefix frontend ci --ignore-scripts
npm --prefix frontend run dev                  # console on http://localhost:5173, /api proxied to :8000
```

`npm --prefix frontend run dev:mock` runs the console against built-in mock data, without the API. Development
settings use a fixed, obviously insecure root key and fixture DNS; `PAYCHECK_ENV=prod` refuses to start with either.
The runbook ([`docs/OPERATIONS.md`](docs/OPERATIONS.md)) covers keys, users, checkpoints, retention and backups.

## Quick start: containers

```bash
scripts/gen-dev-secrets.sh                     # deploy/secrets/: key ring, DB credentials, model-signing key pair
scripts/gen-dev-cert.sh                        # self-signed development certificates
docker compose -f deploy/docker-compose.yml up -d --build --wait
curl --cacert deploy/secrets/proxy_tls_cert https://localhost:8443/api/health
scripts/compose-smoke.sh                       # asserts the run-time hardening
```

The stack binds to `127.0.0.1:8443` by default (`PAYCHECK_BIND_ADDRESS`). Create the first administrator with
`docker compose -f deploy/docker-compose.yml exec -T api paycheck user create --username admin --display-name
"Administrator" --role SYSTEM_ADMIN --password-file /dev/stdin < my-password-file`. Read
[`deploy/README.md`](deploy/README.md) for the trust zones and hardening, and the pre-flight list in
[`docs/OPERATIONS.md`](docs/OPERATIONS.md) §1 before exposing the stack — in particular item 12 (rotate the database
role passwords with `paycheck db set-role-password`) and item 13 (escrow the key ring before the first login).

## Tests

```bash
python -m pytest                               # whole suite; PostgreSQL tests skip when no server is reachable
python -m pytest -m db                         # database tests (PAYCHECK_TEST_ADMIN_DSN, a CREATEDB/CREATEROLE DSN)
python -m pytest -m security                   # abuse-case and negative security tests
python -m pytest -m "not slow"                 # skip corpus generation, OCR and training
python -m pytest -m native                     # tests that need the compiled scorer
python -m pytest tests/corpus                  # corpus generator checks
python -m pytest tests/traceability            # control-to-test traceability (database backstops, lock pins)
cmake -S native -B native/build && cmake --build native/build -j2 && ctest --test-dir native/build   # or: make native
make native-sanitize                           # ASan + UBSan build and ctest
npm --prefix frontend run lint                 # also: typecheck, test, build, test:dist, test:e2e, audit, verify
make lint                                      # lock drift, ruff, bandit, Semgrep (with rule self-tests), shellcheck, hadolint
```

Markers (`pyproject.toml`): `db` (needs PostgreSQL), `slow`, `native` (needs `libpaycheck_scorer.so`) and `security`.
CI runs the non-security suite and the security suite separately, plus the native, frontend, lock, SBOM and
vulnerability gates ([`docs/handoff/devsecops.md`](docs/handoff/devsecops.md)).

## Evaluation

Two independent synthetic corpora of 1,000 invoices each (850 benign incl. hard negatives, 150 fraud = 30 per class;
`tools/corpus`, seeds 20261125 and 20261126) were replayed **end to end through the real pipeline** (sandboxed parsing,
email provenance, features, rules, signed model, dual-control workflow). The model was trained and selected on the
earliest 70 % of corpus A only (temporal hold-out, supplier-grouped CV, isotonic calibration), then frozen and
applied unchanged to corpus B.

| Proposal goal | Result | Evidence |
|---|---|---|
| ≥ 95 % of simulated mandate and domain-spoofing attacks detected | **100 % (120/120)** on corpus B, 95 % CI [96.9 %, 100 %] (Clopper-Pearson lower bound 97.0 %); 100 % (42/42) on the corpus-A temporal test block | `reports/confirmation_corpus_b.md`, `reports/EVALUATION.md` §3 |
| < 5 % false-positive holds | **4.9 % (42/850)** of benign invoices held on corpus B, of which 29 are mandatory verification holds (genuine bank changes, first payments to new mandates); discretionary false alarms **1.5 %**; 2.4 % on the corpus-A test block | `reports/confirmation_corpus_b.md` |
| < 3 s parse + score per invoice | median **0.63 s**, p95 **1.35 s**, worst case 2.38 s end to end on a 2-vCPU host (final code, native scorer); the corpus PDFs use the standard fonts, so these figures exclude the glyph check that embedded-font documents pay (about +0.5 s per page read, capped; 1.23 s median for a single-page embedded-font invoice in `tests/document/test_document_performance.py`) | `reports/confirmation_corpus_b.json` |

The corpus-B figures are from the **final hardened code** (commit `d6852c0`, after three rounds of independent security review and a fourth verification round), run on a fresh database: all 1,000 hold decisions and risk scores are identical to the run made before the reviews, so the added controls cost no detection and no extra false alarm on this corpus. Every workflow completed under the final separation-of-duties rules (849 invoices paid in 79 signed batches, 150 rejected, 1 left unpaid by design because its payee was superseded), and the audit chain verified afterwards (10,436 events, 103 signed checkpoints, no problem).

All fraud classes including duplicate/inflated invoices: 94.7 % (142/150) on corpus B. Over-billing by a genuine
supplier with otherwise clean signals is the documented gap: duplicates are always held, but some inflated amounts are
indistinguishable from legitimate large invoices on the available features (`reports/EVALUATION.md` §8).
Under an adaptive attacker who games every attacker-controllable feature, the model alone falls from 92 % to 15 %
detection while the deployed system holds 88.5 %, because rule floors and the call-back control do not depend on the
model (`reports/EVALUATION.md` §6). The C++17 scorer matches the Python scorer exactly (max |Δ| = 0 over 1,000 real
feature vectors) and is ~10× faster (57 µs vs 575 µs per invoice).

Detailed reports: [`reports/EVALUATION.md`](reports/EVALUATION.md) (model selection, calibration, McNemar tests,
ablation, permutation importance, evasion, unsupervised structure, threats to validity),
[`reports/confirmation_corpus_b.md`](reports/confirmation_corpus_b.md) and
[`reports/replay_corpus_a_rules_only.md`](reports/replay_corpus_a_rules_only.md).

## Module mapping (CITY216x)

| Module | What PayCheck provides | Main artefacts |
|---|---|---|
| **CITY2165** Team Project (all year) | the client problem, Scrum and CyberDevOps pipeline, full life-cycle documentation and the working prototype | this repository; [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/adr/`](docs/adr/README.md), CI in `.github/` |
| **CITY2162** Ethics, Legal and Management (all year) | UK GDPR / DUAA 2025 processing of financial and personal data, ethics of automated fraud flagging, an ISO/IEC 27005 risk assessment of the built system | [`docs/governance/`](docs/governance/README.md) (DPIA, legal register, ROPA, retention schedule, risk assessment, ethics) |
| **CITY2161** Data Modelling and ML for Cyber Security (S1) | conceptual, logical and physical 3NF models in PostgreSQL; supervised fraud classification and unsupervised anomaly detection | [`docs/DATA_MODEL.md`](docs/DATA_MODEL.md), `paycheck/features/`, `paycheck/ml/`, `paycheck/analytics/`, `reports/` |
| **CITY2163** Offensive and Defensive Security (S1) | the defensive verification and policy-enforcement engine: SPF/DKIM/DMARC, lookalike detection, upload sandboxing, two-person approval locks | `paycheck/provenance/`, `paycheck/document/`, `paycheck/policy/`, `paycheck/audit/`, [`docs/SECURITY.md`](docs/SECURITY.md) |
| **CITY2164** Penetration Testing (S2) | a multi-tier target the team owns and may attack under PTES: parser fuzzing, approval races, RBAC bypass, scorer evasion | `deploy/` staging stack, [`docs/governance/RULES_OF_ENGAGEMENT.md`](docs/governance/RULES_OF_ENGAGEMENT.md), [`SECURITY.md`](SECURITY.md) |
| **CITY2160** Advanced Software Engineering (S2) | a measurable hot path (document parsing and the inline fraud scorer), several paradigms, a full CI test suite | `native/`, `python -m paycheck.ml.bench`, `tests/` |

## Documentation

| Document | Purpose |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | C4 context and container views, components, trust boundaries, request flows, bank-details data flow, performance design |
| [`docs/SECURITY.md`](docs/SECURITY.md) | security architecture: cryptography, authentication, authorisation, signatures, audit, sandbox, e-mail trust, supply chain, ASVS mapping, residual risks |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | STRIDE-per-element threats T01–T65, controls C01–C90, attack tree, invariants DB-1 to DB-12 |
| [`docs/SECURITY_REVIEWS.md`](docs/SECURITY_REVIEWS.md) | consolidated log of the independent security reviews (streams A and B, rounds 1–3, and the round-4 verification): method, every finding with severity, fix, regression tests and state, and the limits of this assurance |
| [`docs/threat-model/paycheck.threatdragon.json`](docs/threat-model/paycheck.threatdragon.json) | the same model for OWASP Threat Dragon 2.x |
| [`docs/TRACEABILITY.md`](docs/TRACEABILITY.md) | control → implementation → test matrix, with verification status |
| [`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) | conceptual, logical and physical data model, normalisation, feature store |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | runbook: deployment, keys, migrations, users, checkpoints, incident response, retention, backups, monitoring |
| [`docs/adr/`](docs/adr/README.md) | architecture decision records (ADR-001 onwards) |
| [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md) | requirements |
| [`docs/REUSE_DECLARATION.md`](docs/REUSE_DECLARATION.md) | declaration of reused code, libraries and generated material |
| [`docs/governance/`](docs/governance/README.md) | DPIA, legal obligations, ROPA, retention schedule, ISO/IEC 27005 risk assessment, ethics, rules of engagement |
| [`docs/specs/`](docs/specs/) | API, fixtures and PCTREE/1 model-format specifications |
| [`docs/handoff/`](docs/handoff/) | component hand-off notes: implementation detail, measurements, test inventories |
| [`deploy/README.md`](deploy/README.md) | container hardening and the staging stack |
| [`SECURITY.md`](SECURITY.md) | vulnerability disclosure and testing rules |
| [`reports/EVALUATION.md`](reports/EVALUATION.md) | evaluation results |

## Licence and academic note

Copyright (c) 2026 Secured Cyber Solutions Ltd. All rights reserved.

PayCheck is owned by Secured Cyber Solutions Ltd. The source is published for reference; no permission is granted to
use, copy, modify or distribute it without prior written consent. See [`LICENSE`](LICENSE).

PayCheck began as an academic project of Team Sentinel for CITY2165 (Level 5). All data in
this repository — suppliers, invoices, e-mails, bank details, domains and people — is **synthetic** and generated by
`tools/corpus`; any resemblance to real organisations is coincidental, and the `.example` domains are reserved for
documentation (RFC 2606). The models are trained on that synthetic data and must be re-trained and re-evaluated on
consented, de-identified real data before any production use. Security testing of a deployment is permitted only
under [`SECURITY.md`](SECURITY.md) and the [Rules of Engagement](docs/governance/RULES_OF_ENGAGEMENT.md). Third-party
components and any reused or generated material are declared in [`docs/REUSE_DECLARATION.md`](docs/REUSE_DECLARATION.md).
