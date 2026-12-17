"""CI supply chain: third-party actions are pinned to commit SHAs and scanner images to digests.

Security review stream B (INFO, rounds 2 and 3): every ``uses:`` referenced a mutable version tag. Whoever controls
an action's repository can move a tag (tj-actions/changed-files, CVE-2025-30066); a commit SHA cannot be moved.
These checks are textual on purpose - they must hold for every workflow file, including ones added later.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))

USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(?P<ref>\S+)(?:\s+#\s*(?P<comment>.+))?\s*$")
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"^v\d+\.\d+\.\d+$")
DIGEST = re.compile(r"^[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")


def _assert_permissions_read_only(
    permissions: object,
    *,
    label: str,
    allow_security_events_write: bool = False,
) -> None:
    if isinstance(permissions, dict):
        for key, level in permissions.items():
            if allow_security_events_write and key == "security-events" and level == "write":
                continue
            assert level in {"read", "none"}, f"{label}: {permissions}"
        return
    assert permissions in {"read-all", {}}, f"{label}: {permissions}"


def test_there_is_a_workflow_to_check():
    assert WORKFLOWS, "no workflow files found"


def test_codeql_config_ignores_only_rule_self_test_fixtures():
    config_path = ROOT / ".github" / "codeql" / "codeql-config.yml"
    document = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert document["paths-ignore"] == [".semgrep/tests/**"]
    assert "paths" not in document
    workflow = ROOT / ".github" / "workflows" / "codeql.yml"
    assert "config-file: ./.github/codeql/codeql-config.yml" in workflow.read_text(encoding="utf-8")


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit_sha_with_its_version_as_a_comment(workflow: Path):
    references = []
    for number, line in enumerate(workflow.read_text(encoding="utf-8").splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        match = USES.match(line)
        if match is None:
            continue
        ref, comment = match.group("ref"), match.group("comment")
        if ref.startswith("./"):  # a local action lives in this repository and is reviewed with it
            continue
        references.append(ref)
        assert PINNED.match(ref), f"{workflow.name}:{number}: {ref} is not pinned to a 40-character commit SHA"
        assert comment and VERSION_COMMENT.match(comment.strip()), (
            f"{workflow.name}:{number}: keep the release tag as a comment (# vX.Y.Z) so reviewers and Dependabot "
            f"can see which release the SHA is"
        )
    assert references, f"{workflow.name} uses no actions - is the pattern still matching?"


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_scanner_images_are_pinned_by_digest(workflow: Path):
    document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    images = {key: value for key, value in (document.get("env") or {}).items() if key.endswith("_IMAGE")}
    for key, value in images.items():
        assert DIGEST.match(value), f"{workflow.name}: {key}={value} must be <image>:<tag>@sha256:<digest>"


def test_frontend_e2e_job_is_an_ephemeral_synthetic_stack():
    """The console e2e job stays on the runner: loopback compose, fixture DNS, ledger seed, always torn down."""
    workflow = ROOT / ".github" / "workflows" / "ci.yml"
    document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    job = document["jobs"]["frontend-e2e"]
    assert "permissions" not in job
    rendered = yaml.dump(job)
    assert "docker-compose.staging.yml" not in rendered
    assert "PAYCHECK_DNS_MODE" not in rendered
    assert "docker-compose.e2e.yml" in rendered
    scripts = "\n".join(step.get("run", "") for step in job["steps"] if isinstance(step.get("run"), str))
    assert "down -v" in scripts
    assert "--profile e2e run --rm --no-deps seed" in scripts
    teardown = [step for step in job["steps"] if isinstance(step.get("run"), str) and "down -v" in step["run"]]
    assert teardown and all(step.get("if") == "always()" for step in teardown)
    overlay = (ROOT / "deploy" / "docker-compose.e2e.yml").read_text(encoding="utf-8")
    assert "ledger_seed.json" in overlay
    assert "docker-compose.staging.yml" not in overlay
    assert "PAYCHECK_DNS_MODE: fixture" in overlay
    assert 'profiles: ["e2e"]' in overlay


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_the_workflow_token_is_read_only_and_there_is_no_privileged_trigger(workflow: Path):
    document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    triggers = document.get("on", document.get(True))  # YAML 1.1 parses the bare key `on` as boolean True
    assert triggers is not None
    names = set(triggers) if isinstance(triggers, dict) else set(triggers if isinstance(triggers, list) else [triggers])
    assert "pull_request_target" not in names and "workflow_run" not in names
    permissions = document.get("permissions")
    assert permissions is not None, "declare top-level permissions (default tokens can be read-write)"
    _assert_permissions_read_only(permissions, label=f"{workflow.name} (workflow)")
    # CodeQL must upload SARIF / alerts, which requires security-events: write on the analyze
    # job only. No other write permission is allowed, and only workflows that actually invoke
    # github/codeql-action may request it.
    allow_codeql_upload = "github/codeql-action/" in workflow.read_text(encoding="utf-8")
    for name, job in document["jobs"].items():
        job_permissions = job.get("permissions")
        if job_permissions is None:
            continue
        _assert_permissions_read_only(
            job_permissions,
            label=f"{workflow.name} job {name}",
            allow_security_events_write=allow_codeql_upload,
        )


def test_apt_update_drops_the_unsigned_microsoft_prod_list():
    """GitHub-hosted Ubuntu 24.04 lists packages.microsoft.com. Its InRelease is unsigned and
    answers 403, so ``apt-get update`` exits 100 before tesseract or ninja can be installed.
    """
    for workflow in WORKFLOWS:
        lines = workflow.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, start=1):
            if "apt-get update" not in line or line.lstrip().startswith("#"):
                continue
            window = "\n".join(lines[max(0, number - 4) : number])
            assert "microsoft-prod.list" in window, (
                f"{workflow.name}:{number}: drop /etc/apt/sources.list.d/microsoft-prod.list "
                "before apt-get update"
            )
