"""The CI gitleaks scan has the same scope at PR time and at push time, and the weekly run covers every ref (#118)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))["jobs"]
DOC = (ROOT / "docs" / "handoff" / "devsecops.md").read_text(encoding="utf-8")


def _step() -> dict:
    return next(step for step in JOBS["supply-chain"]["steps"] if "gitleaks" in str(step.get("name", "")))


def _docker_args(tmp_path: Path, event: str) -> list[str]:
    """Run the step with docker replaced by a function that prints its arguments, one per line."""
    script = 'docker() { printf "%s\\n" "$@"; }\n' + _step()["run"]
    done = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
        env={
            "GITHUB_EVENT_NAME": event,
            "GITHUB_WORKSPACE": str(tmp_path),
            "GITLEAKS_IMAGE": "gitleaks:test",
            "PATH": "/usr/bin:/bin",
        },
    )
    return done.stdout.splitlines()


@pytest.mark.parametrize("event", ["pull_request", "push", "workflow_dispatch"])
def test_pr_and_push_scan_the_history_of_the_commit_under_test(tmp_path: Path, event: str) -> None:
    args = _docker_args(tmp_path, event)
    assert "--log-opts=HEAD" in args
    assert "--log-opts=--all" not in args
    assert "--config" in args and "/repo/.gitleaks.toml" in args
    assert "--redact" in args
    assert _has_exit_code_1(args)


def _has_exit_code_1(args: list[str]) -> bool:
    """gitleaks exits 1 on findings only when `--exit-code 1` is passed; without it a finding would not fail CI."""
    return any(args[i : i + 2] == ["--exit-code", "1"] for i in range(len(args) - 1))


def test_the_weekly_run_scans_every_ref(tmp_path: Path) -> None:
    args = _docker_args(tmp_path, "schedule")
    assert "--log-opts=--all" in args
    assert _has_exit_code_1(args)


def test_full_history_is_fetched_and_the_scope_is_documented() -> None:
    checkout = next(step for step in JOBS["supply-chain"]["steps"] if "actions/checkout" in step.get("uses", ""))
    assert checkout["with"]["fetch-depth"] == 0
    assert "gitleaks scope (#118)" in DOC
    assert "--log-opts=HEAD" in DOC and "--all" in DOC
