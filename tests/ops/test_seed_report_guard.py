"""The frontend-e2e seed report check prints pass or a count only, never report content (#115)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-seed-report.sh"
JOBS = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))["jobs"]

# Planted markers, built at run time so no literal credential-looking value sits in the repository.
PLANTED = "x" * 4 + "-planted-" + "7" * 6


def _run(tmp_path: Path, body: str) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    report = tmp_path / "seed-report.json"
    report.write_text(body, encoding="utf-8")
    destination = tmp_path / "results" / "seed-report.json"
    destination.parent.mkdir()
    done = subprocess.run(
        ["bash", str(SCRIPT), str(report), str(destination)],
        capture_output=True,
        text=True,
        check=False,
    )
    return done, report, destination


def test_clean_report_passes_and_is_kept(tmp_path: Path) -> None:
    done, report, destination = _run(tmp_path, json.dumps({"users": ["clerk.amira", "auditor.grace"]}))
    assert done.returncode == 0
    assert "pass" in done.stdout
    assert not report.exists()
    assert destination.exists()


def test_planted_markers_fail_without_echoing_content(tmp_path: Path) -> None:
    for key in ("password", "TOTP_SECRET", "-----BEGIN PRIVATE KEY"):
        body = json.dumps({"users": [{"name": "clerk.amira", key: PLANTED}]})
        sub = tmp_path / key.strip("-").replace(" ", "_")
        sub.mkdir()
        done, report, destination = _run(sub, body)
        assert done.returncode == 1
        log = done.stdout + done.stderr
        assert "fail" in log
        assert PLANTED not in log
        assert key.lower() not in log.lower()
        # The report is removed, so the artifact upload cannot pick it up.
        assert not report.exists()
        assert not destination.exists()


def test_missing_report_fails(tmp_path: Path) -> None:
    done = subprocess.run(
        ["bash", str(SCRIPT), str(tmp_path / "absent.json"), str(tmp_path / "out.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1


def test_workflow_uses_the_quiet_check_outside_the_uploaded_folder() -> None:
    steps = JOBS["frontend-e2e"]["steps"]
    seed = next(step for step in steps if step.get("name") == "Seed the synthetic ledger")
    run = seed["run"]
    assert "scripts/check-seed-report.sh" in run
    assert '> "$RUNNER_TEMP/seed-report.json"' in run
    # No bare grep over the report: a non-quiet grep prints matching lines to the log.
    for line in run.splitlines():
        if "grep" in line and "seed-report" in line:
            raise AssertionError(f"report grep left in the workflow: {line.strip()}")
