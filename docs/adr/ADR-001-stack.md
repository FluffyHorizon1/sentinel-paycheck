# ADR-001: Python/FastAPI, PostgreSQL and a React/TypeScript console

* **Status:** Accepted (amended 2026-11-25 after the first security review and 2026-11-26 after round 3; see the amendments at the end)
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-002, ADR-004, ADR-006, ADR-007; threats T25, T34, T37, T38

## Context

PayCheck has to (a) parse hostile PDFs and images, run OCR and evaluate e-mail authentication; (b) train and serve
tree-ensemble models on 49 engineered features; (c) enforce a payment workflow whose invariants must hold even if the
application is bypassed; (d) give a small finance team a console that cannot be turned against them by a malicious
invoice. The team works in Python for CITY2161 (data modelling and machine learning) and has one academic year. The
proposal fixes a latency budget of under 3 s per invoice on modest hardware, and every runtime dependency is a
supply-chain liability (T37).

## Decision

* **Back end:** Python ≥ 3.12 with **FastAPI** on uvicorn (ASGI), **pydantic v2** models with `extra="forbid"` and
  strict types on every request body and on the sandbox's output (C51), and an application factory
  (`paycheck/api/app.py:create_app`) that audits its own route table at start-up
  (`paycheck/api/deps.py:verify_route_guards`: an unguarded `/api` route, or one whose permission differs from
  `paycheck/auth/rbac.py:ROUTE_PERMISSIONS`, aborts start-up).
* **Database:** **PostgreSQL 16** through **psycopg 3** with a connection pool; SQL only with bound parameters
  (C45, enforced by a Semgrep rule). PostgreSQL is chosen for features the design depends on: PL/pgSQL triggers and a
  deferred constraint trigger (ADR-002), partial unique indexes, column-level grants, `SECURITY DEFINER` functions with
  pinned `search_path`, transaction-scoped advisory locks and `REPEATABLE READ, READ ONLY` snapshots (ADR-006), SCRAM
  authentication with TLS channel binding.
* **Console:** **React 19** and **TypeScript** (strict) built with **Vite**, with exactly three runtime dependencies
  (`react`, `react-dom`, `react-router`); the API serves the built single-page application under a strict CSP with
  Trusted Types (C36).
* **Hot path in C++17:** the model scorer is a header-only C++17 library behind a C ABI, loaded with `ctypes`
  (ADR-007); everything else stays in Python.

## Consequences

* Positive: one language for parsing, provenance, features, training and serving, so the feature builder used in
  production is the one that produced the training data (no train/serve skew, [`DATA_MODEL.md`](../DATA_MODEL.md) §6).
  The mature Python document stack (pdfplumber/pdfminer, pypdf, PDFium via pypdfium2, Tesseract) and e-mail stack
  (dnspython, dkimpy) are available.
* Positive: FastAPI and pydantic make deny-by-default validation cheap, and the OpenAPI schema is generated (and not
  exposed in production).
* Negative: the document stack is memory-unsafe native code with a long vulnerability history; it must never run in
  the process that holds keys. This consequence *is* ADR-004, and it is why the API image does not contain the
  document stack at all.
* Negative: Python cannot reliably erase secrets from memory (ASVS 8.3.6 is not met, [`SECURITY.md`](../SECURITY.md)
  §13), and CPU-bound work is limited by the interpreter; the sandbox runs in separate processes anyway and the
  scorer moved to C++.
* Negative: business rules exist twice — in Python (for usable errors) and in PL/pgSQL (as a backstop) — and the two
  can drift (ADR-002).
* Static typing is partial: mypy runs in CI on `paycheck` and is blocking, so a type error fails the `lint` job; third-party packages without stubs are not checked (`ignore_missing_imports`).

## Alternatives considered

| Option | Why not |
|---|---|
| Django + Django REST framework | mature admin and ORM, but the ORM encourages application-only invariants, and the admin site is a large privileged surface the project would have to disable; no advantage for the ML and parsing work |
| Node.js (NestJS/Express) back end | one language with the console, but weaker PDF/OCR and ML ecosystems; the parsing would still need a Python or native service |
| Java/Spring or C#/.NET | strong typing and security libraries, but the team's ML work is in Python and two back-end languages would double the supply chain |
| SQLite or MySQL | SQLite lacks role-based privileges and concurrent writers; MySQL lacks partial indexes and deferred constraint triggers that DB-5/DB-8/DB-10 use |
| Server-rendered templates (Jinja, HTMX) | smaller client-side surface, but the reveal countdowns, call-back checklist and approval dialogs are stateful; React's default escaping plus Trusted Types gives a strong XSS position with three runtime dependencies |
| Vue or Angular | comparable; React was the team's existing skill and has the strictest Trusted Types story with no `dangerouslySetInnerHTML` (forbidden by lint) |

## Amendment 2026-11-25: security review F1–F9 (commit `fb6a7a9`)

* PostgreSQL features the design now also depends on: a second deferred constraint trigger
  (`mandate_activation_required`, migration 0006, beside `approval_acknowledgement_guard`); a pinned
  `search_path = paycheck, pg_temp` on **every** function of the schema, not only the `SECURITY DEFINER` one, with
  `TEMPORARY` revoked from `PUBLIC` (migration 0020, re-applied on every run by
  `paycheck/db/migrate.py:harden_database`; F7, C65); and SCRAM-SHA-256 role passwords whose verifier the client
  computes, so no password reaches the server (`paycheck/db/migrate.py:set_role_password`, C67).
* Lesson for the stack choice: PostgreSQL can check that a row is *consistent*, but not *who* wrote it — an identity
  column is whatever the writing role asserts. Where authorship matters, the application signs with keys the database
  never holds and re-verifies outside it (ADR-002 amendment; [`SECURITY.md`](../SECURITY.md) §1).

## Amendment 2026-11-26: security review round 3 (supply chain and edge)

* **CI actions are pinned to commit SHAs** (stream B, INFO; C50, T37; commit `608dfb1`). Every `uses:` in
  `.github/workflows/ci.yml` names a 40-character commit with its version as a comment, and the scanner images run
  in `docker run` steps are pinned by digest; `tests/ops/test_ci_pinning.py` fails on a tag-only reference. A tag can
  be moved to other code by whoever controls an action's repository; a commit cannot. **Deliberately not pinned by
  digest:** the Dockerfile base images and the CI service container stay on patch-tracking tags, so that a rebuild
  picks up the distribution's security fixes — the price is that a rebuild is not bit-for-bit reproducible and trusts
  the tag ([`SECURITY.md`](../SECURITY.md) §14, R30; pinning by digest at release is described in
  [`deploy/README.md`](../../deploy/README.md) §6).
* **The reverse proxy remains unexecuted.** Round 3 added edge directives (limits keyed per IPv4 address or IPv6 /64,
  response buffering for slow readers, a cache for the console's bundles, caps on page previews;
  [`SECURITY.md`](../SECURITY.md) §11), but the project's environment has neither nginx nor Docker: the configuration is
  checked as text only and must pass `nginx -t` in the image before any release (R29).
