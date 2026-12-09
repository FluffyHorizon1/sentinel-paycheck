"""The scheduled corpus evaluation fails when headline metrics or scorer parity regress (#30)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import yaml

from scripts import check_eval_baseline as baseline_check

ROOT = Path(__file__).resolve().parents[2]
DOCUMENT = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
WORKFLOW = DOCUMENT.get("on", DOCUMENT.get(True))
JOBS = DOCUMENT["jobs"]

BASE = {
    "system": {"rules_plus_ml": {
        "metrics": {"pr_auc": {"point": 0.96}, "recall": {"point": 0.92}, "fpr": {"point": 0.02}},
        "bundle_probability_parity_max_abs_diff": 0.0,
    }},
    "classifiers": {
        "rf": {"metrics": {"pr_auc": {"point": 0.97}, "recall": {"point": 0.92}, "fpr": {"point": 0.02}}},
        "gb": {"metrics": {"pr_auc": {"point": 0.97}, "recall": {"point": 0.96}, "fpr": {"point": 0.03}}},
    },
}


def _set(document: dict, path: str, value: float) -> None:
    current = document
    parts = path.split(".")
    for part in parts[:-1]:
        current = current[part]
    current[parts[-1]] = value


def test_a_matching_evaluation_is_not_a_regression() -> None:
    assert baseline_check.regressions(BASE, copy.deepcopy(BASE)) == []


def test_a_score_drop_a_higher_fpr_or_broken_parity_fails() -> None:
    worse = copy.deepcopy(BASE)
    _set(worse, "system.rules_plus_ml.metrics.pr_auc.point", 0.94)
    _set(worse, "classifiers.rf.metrics.fpr.point", 0.05)
    _set(worse, "system.rules_plus_ml.bundle_probability_parity_max_abs_diff", 0.01)
    found = baseline_check.regressions(BASE, worse)
    assert any("pr_auc" in line for line in found)
    assert any("fpr" in line and "classifiers.rf" in line for line in found)
    assert any("parity" in line for line in found)


def test_a_small_move_inside_the_tolerance_passes() -> None:
    nudged = copy.deepcopy(BASE)
    _set(nudged, "system.rules_plus_ml.metrics.recall.point", 0.915)
    _set(nudged, "system.rules_plus_ml.bundle_probability_parity_max_abs_diff", 1e-9)
    assert baseline_check.regressions(BASE, nudged) == []


def test_a_missing_metric_fails() -> None:
    candidate = copy.deepcopy(BASE)
    del candidate["system"]["rules_plus_ml"]["bundle_probability_parity_max_abs_diff"]
    found = baseline_check.regressions(BASE, candidate)
    assert any("missing from the new evaluation" in line for line in found)


def test_the_command_exits_nonzero_on_a_regression(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    candidate = tmp_path / "candidate.json"
    baseline.write_text(json.dumps(BASE), encoding="utf-8")
    worse = copy.deepcopy(BASE)
    _set(worse, "classifiers.gb.metrics.recall.point", 0.90)
    candidate.write_text(json.dumps(worse), encoding="utf-8")
    script = ROOT / "scripts" / "check_eval_baseline.py"
    failed = subprocess.run(
        [sys.executable, str(script), str(baseline), str(candidate)],
        check=False, capture_output=True, text=True)
    assert failed.returncode == 1
    assert "recall" in failed.stderr
    ok = subprocess.run(
        [sys.executable, str(script), str(baseline), str(baseline)],
        check=False, capture_output=True, text=True)
    assert ok.returncode == 0


def test_corpus_eval_is_scheduled_weekly_off_the_pull_request_path() -> None:
    job = JOBS["corpus-eval"]
    assert WORKFLOW["schedule"] == [{"cron": "23 4 * * 1"}]
    condition = job["if"]
    assert "schedule" in condition
    assert "workflow_dispatch" in condition
    assert "pull_request" not in condition
    assert set(job["needs"]) == {"lint", "test-python", "native", "frontend", "supply-chain", "container"}
    assert job["concurrency"]["group"] == "corpus-eval-${{ github.ref }}"
    assert job["concurrency"]["cancel-in-progress"] is False
    steps = job["steps"]
    runs = [step.get("run", "") for step in steps]
    assert any("RUNNER_TEMP/secrets" in run for run in runs)
    assert any("check_eval_baseline.py" in run for run in runs)
    assert any('MODEL_SIGNING_KEY="$RUNNER_TEMP/secrets/model_signing_private_key.pem"' in run for run in runs)
    upload = next(step for step in steps if "upload-artifact" in step.get("uses", ""))
    assert "model_signing_private_key" not in " ".join(upload["with"]["path"].split())
