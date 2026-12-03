# PayCheck developer tasks (Team Sentinel, CITY2165). `make help` lists every target.
#
# The same scripts run locally, in CI and in the image builds, so a green `make lint test native frontend` here
# means the same checks pass there: scripts/pip-install-locked.sh (hash-pinned installs), scripts/build-native.sh
# (hardening flags), scripts/check_locks.py (lock drift).

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help
MAKEFLAGS += --no-builtin-rules --no-print-directory

# Must match the runtime images (python:3.12-slim-bookworm). No trailing comments on assignments: make would keep
# the spaces before the '#' as part of the value.
PYTHON  ?= python3.12
VENV    ?= .venv
PY      := $(VENV)/bin/python
BIN     := $(VENV)/bin
SEMGREP_VENV ?= .venv-semgrep
COMPOSE ?= docker compose -f deploy/docker-compose.yml
REPORTS ?= reports

PYTEST_ARGS   ?=
# Corpus -> replay -> train -> evaluate pipeline. Commands are variables so they can follow the components'
# entry points without editing this file (see docs/handoff/devsecops.md).
CORPUS_CMD    ?= $(PY) -m tools.corpus.generate
CORPUS_ARGS   ?=
REPLAY_CMD    ?= $(BIN)/paycheck replay
REPLAY_ARGS   ?=
FEATURES_CSV  ?= $(REPORTS)/features.csv
MODEL_SIGNING_KEY ?= deploy/secrets/model_signing_private_key.pem
TRAIN_CMD     ?= $(PY) -m paycheck.ml.train
TRAIN_ARGS    ?= --csv $(FEATURES_CSV) --reports $(REPORTS) --models-root models --signing-key $(MODEL_SIGNING_KEY)
EVALUATE_CMD  ?= $(PY) -m paycheck.ml.evaluate
EVALUATE_ARGS ?= --csv $(FEATURES_CSV) --reports $(REPORTS)

SHELL_SCRIPTS := scripts/*.sh deploy/postgres/*.sh deploy/postgres/initdb/*.sh
DOCKERFILES   := deploy/Dockerfile.api deploy/Dockerfile.parser
SEMGREP_TARGETS := paycheck tools scripts frontend/src
LOCKS := api parser dev build semgrep lock-tools

.PHONY: help install lint semgrep typecheck test test-security test-db native native-sanitize frontend corpus \
        replay train evaluate sbom audit-deps dev-cert dev-secrets run-dev compose-up compose-down compose-smoke \
        lock clean

help: ## list targets
	@printf 'PayCheck make targets (variables: VENV=%s PYTHON=%s)\n\n' '$(VENV)' '$(PYTHON)'
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(PY):
	$(PYTHON) -m venv $(VENV)

install: $(PY) ## create .venv; install the hash-pinned dev lock; make the source tree importable (app shim)
	bash scripts/pip-install-locked.sh --target $(PY) requirements/dev.txt
	$(PY) -I scripts/install_app_shim.py --app-root $(CURDIR)
	@echo "Next: $(BIN)/pre-commit install   (git hooks: ruff, gitleaks, private-key and large-file checks)"

lint: ## lock drift, ruff, bandit, semgrep, shellcheck, hadolint
	$(PY) -I scripts/check_locks.py
	$(BIN)/ruff check .
	$(BIN)/bandit -q -c pyproject.toml -r paycheck tools --severity-level medium --confidence-level medium
	$(MAKE) semgrep
	$(BIN)/shellcheck --severity=style $(SHELL_SCRIPTS)
	$(BIN)/hadolint --config deploy/hadolint.yaml $(DOCKERFILES)

$(SEMGREP_VENV)/bin/semgrep:
	$(PYTHON) -m venv $(SEMGREP_VENV)
	bash scripts/pip-install-locked.sh --target $(SEMGREP_VENV)/bin/python requirements/semgrep.txt

semgrep: $(SEMGREP_VENV)/bin/semgrep ## project Semgrep rules: self-test, then blocking scan (ERROR severity)
	@# One fixture per invocation: semgrep --test crashes when a single config file is paired with a directory.
	for fixture in .semgrep/tests/rule_cases.*; do \
	  $(SEMGREP_VENV)/bin/semgrep --metrics=off --quiet --test --config .semgrep/paycheck.yml "$$fixture"; \
	done
	$(SEMGREP_VENV)/bin/semgrep scan --metrics=off --quiet --disable-version-check --error --severity ERROR \
	  --config .semgrep/ $(SEMGREP_TARGETS)

typecheck: ## mypy (blocking in CI)
	$(BIN)/mypy paycheck

test: ## pytest with coverage (PostgreSQL via PAYCHECK_TEST_ADMIN_DSN)
	$(PY) -m pytest -p no:cacheprovider --cov=paycheck --cov-fail-under=0 \
	  --cov-report=term-missing:skip-covered --cov-report=json:$(REPORTS)/coverage.json $(PYTEST_ARGS)
	$(PY) scripts/check_coverage_floor.py $(REPORTS)/coverage.json

test-security: ## abuse-case / negative security tests only (-m security)
	$(PY) -m pytest -p no:cacheprovider -m security $(PYTEST_ARGS)

test-db: ## database invariant tests only (-m db)
	$(PY) -m pytest -p no:cacheprovider -m db $(PYTEST_ARGS)

native: ## C++ scorer: hardened release build, ctest, ELF hardening check
	bash scripts/build-native.sh release --test

native-sanitize: ## C++ scorer: ASan + UBSan build and ctest
	bash scripts/build-native.sh sanitize --test

frontend: ## web console: npm ci (no lifecycle scripts), lint, typecheck, test with coverage, build, dist checks, audit
	cd frontend && npm ci --ignore-scripts && npm run lint && npm run typecheck && npm run test:coverage \
	  && npm run build && npm run test:dist && npm audit --audit-level=high

corpus: ## generate the synthetic corpus into data/corpus (deterministic; git-ignored)
	$(CORPUS_CMD) $(CORPUS_ARGS)

replay: ## replay the corpus through the workflow to build the ledger and the feature CSV
	$(REPLAY_CMD) $(REPLAY_ARGS)

train: ## train, export (PCTREE/1) and Ed25519-sign a model bundle into models/
	@test -r '$(MODEL_SIGNING_KEY)' || { echo "missing $(MODEL_SIGNING_KEY): run 'make dev-secrets' or set MODEL_SIGNING_KEY" >&2; exit 1; }
	$(TRAIN_CMD) $(TRAIN_ARGS)

evaluate: ## evaluate the trained models on the held-out split -> reports/
	$(EVALUATE_CMD) $(EVALUATE_ARGS)

sbom: ## CycloneDX SBOMs of every Python lock and of the npm lockfile -> reports/sbom/
	mkdir -p $(REPORTS)/sbom
	for lock in $(LOCKS); do \
	  $(BIN)/cyclonedx-py requirements --output-reproducible --of JSON \
	    -o $(REPORTS)/sbom/python-$$lock.cdx.json requirements/$$lock.txt; \
	done
	cd frontend && npm sbom --sbom-format cyclonedx --package-lock-only > $(abspath $(REPORTS))/sbom/npm-frontend.cdx.json
	@ls -1 $(REPORTS)/sbom

audit-deps: ## known-vulnerability audit: pip-audit on every lock (reviewed exceptions), npm audit on the console
	status=0; PIP_AUDIT=$(BIN)/pip-audit bash scripts/audit-locks.sh || status=1; \
	(cd frontend && npm audit --audit-level=high) || status=1; \
	exit $$status

dev-cert: ## self-signed P-256 development TLS certificates (proxy, database) -> deploy/secrets/
	bash scripts/gen-dev-cert.sh

dev-secrets: ## development root key ring, DB passwords and DSNs, model-signing key pair -> deploy/secrets/
	bash scripts/gen-dev-secrets.sh

run-dev: ## API on 127.0.0.1:8000 with auto-reload (dev settings; console: cd frontend && npm run dev)
	PAYCHECK_ENV=dev $(BIN)/uvicorn paycheck.api.app:create_app --factory --reload --host 127.0.0.1 --port 8000

compose-up: dev-secrets dev-cert ## build and start the hardened stack; wait until every service is healthy
	$(COMPOSE) up -d --build --wait

compose-down: ## stop the stack (volumes are kept; add `-v` by hand to destroy data)
	$(COMPOSE) down

compose-smoke: ## assert the run-time hardening of the running stack (scripts/compose-smoke.sh)
	bash scripts/compose-smoke.sh

lock: ## regenerate the hash-pinned lock files after editing requirements/*.in (scripts/lock.sh)
	bash scripts/lock.sh

clean: ## remove build and test artefacts (never secrets, models, the corpus, venvs or database volumes)
	rm -rf native/build native/build-sanitize native/build-fuzz frontend/dist frontend/coverage \
	  $(REPORTS)/sbom $(REPORTS)/junit*.xml $(REPORTS)/coverage.xml .coverage .coverage.* htmlcov \
	  .pytest_cache .ruff_cache .mypy_cache .hypothesis
	find . -type d -name __pycache__ -not -path './.venv*' -prune -exec rm -rf {} +
