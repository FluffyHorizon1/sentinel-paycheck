"""The coverage floors are numbers CI will enforce, and the checker rejects a report under them."""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_coverage_floor.py"


def test_pyproject_measures_branches_and_sets_a_line_floor() -> None:
    document = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    run = document["tool"]["coverage"]["run"]
    report = document["tool"]["coverage"]["report"]
    assert run["branch"] is True
    assert report["fail_under"] >= 91


def test_the_checker_rejects_a_line_or_branch_drop(tmp_path: Path) -> None:
    def invoke(totals: dict[str, float]) -> subprocess.CompletedProcess[str]:
        path = tmp_path / "coverage.json"
        path.write_text(json.dumps({"totals": totals}), encoding="utf-8")
        return subprocess.run([sys.executable, str(SCRIPT), str(path)], check=False, capture_output=True, text=True)

    low_line = invoke({"percent_statements_covered": 90.0, "percent_branches_covered": 100.0})
    assert low_line.returncode == 1
    assert "line coverage" in low_line.stderr
    low_branch = invoke({"percent_statements_covered": 95.0, "percent_branches_covered": 1.0})
    assert low_branch.returncode == 1
    assert "branch coverage" in low_branch.stderr
    ok = invoke({"percent_statements_covered": 95.0, "percent_branches_covered": 100.0})
    assert ok.returncode == 0
    usage = subprocess.run([sys.executable, str(SCRIPT)], check=False, capture_output=True, text=True)
    assert usage.returncode == 2
