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
    "system": {
        "rules_plus_ml": {
            "metrics": {
                "precision": {"point": 0.88},
                "pr_auc": {"point": 0.96},
                "recall": {"point": 0.92},
                "fpr": {"point": 0.02},
            },
            "bundle_probability_parity_max_abs_diff": 0.0,
        }
    },
    "classifiers": {
        "rf": {
            "metrics": {
                "precision": {"point": 0.90},
                "pr_auc": {"point": 0.97},
                "recall": {"point": 0.92},
                "fpr": {"point": 0.02},
            }
        },
        "gb": {
            "metrics": {
                "precision": {"point": 0.91},
                "pr_auc": {"point": 0.97},
                "recall": {"point": 0.96},
                "fpr": {"point": 0.03},
            }
        },
    },
}


def _set(document: dict, path: str, value: float) -> None:
    current = document
    parts = path.split(".")
    for part in parts[:-1]:
        current = current[part]
    current[parts[-1]] = value


def _job() -> dict:
    return JOBS["corpus-eval"]


def _runs() -> list[str]:
    return [step.get("run") or "" for step in _job()["steps"]]


def test_a_matching_evaluation_is_not_a_regression() -> None:
    assert baseline_check.regressions(BASE, copy.deepcopy(BASE)) == []


def test_a_score_drop_a_higher_fpr_or_broken_parity_fails() -> None:
    worse = copy.deepcopy(BASE)
    _set(worse, "system.rules_plus_ml.metrics.pr_auc.point", 0.94)
    _set(worse, "system.rules_plus_ml.metrics.precision.point", 0.80)
    _set(worse, "classifiers.rf.metrics.fpr.point", 0.05)
    _set(worse, "system.rules_plus_ml.bundle_probability_parity_max_abs_diff", 0.01)
    found = baseline_check.regressions(BASE, worse)
    assert any("pr_auc" in line and "rules_plus_ml" in line for line in found)
    assert any("precision" in line and "rules_plus_ml" in line for line in found)
    assert any("fpr" in line and "classifiers.rf" in line for line in found)
    assert any("parity" in line for line in found)


def test_a_small_move_inside_the_tolerance_passes() -> None:
    nudged = copy.deepcopy(BASE)
    _set(nudged, "system.rules_plus_ml.metrics.recall.point", 0.915)
    _set(nudged, "system.rules_plus_ml.metrics.precision.point", 0.875)
    _set(nudged, "system.rules_plus_ml.bundle_probability_parity_max_abs_diff", 1e-9)
    assert baseline_check.regressions(BASE, nudged) == []


def test_a_missing_metric_fails() -> None:
    candidate = copy.deepcopy(BASE)
    del candidate["system"]["rules_plus_ml"]["bundle_probability_parity_max_abs_diff"]
    found = baseline_check.regressions(BASE, candidate)
    assert any("missing from the new evaluation" in line for line in found)


def test_classifier_precision_is_gated() -> None:
    worse = copy.deepcopy(BASE)
    _set(worse, "classifiers.gb.metrics.precision.point", 0.80)
    found = baseline_check.regressions(BASE, worse)
    assert any("precision" in line and "classifiers.gb" in line for line in found)


def test_the_committed_report_matches_itself() -> None:
    document = json.loads((ROOT / "reports" / "evaluation.json").read_text(encoding="utf-8"))
    assert baseline_check.regressions(document, document) == []
    assert any(path.endswith("precision.point") for path, _higher in baseline_check.METRICS)


def test_the_command_exits_nonzero_on_a_regression(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    candidate = tmp_path / "candidate.json"
    baseline.write_text(json.dumps(BASE), encoding="utf-8")
    worse = copy.deepcopy(BASE)
    _set(worse, "classifiers.gb.metrics.recall.point", 0.90)
    candidate.write_text(json.dumps(worse), encoding="utf-8")
    script = ROOT / "scripts" / "check_eval_baseline.py"
    failed = subprocess.run(
        [sys.executable, str(script), str(baseline), str(candidate)], check=False, capture_output=True, text=True
    )
    assert failed.returncode == 1
    assert "recall" in failed.stderr
    ok = subprocess.run([sys.executable, str(script), str(baseline), str(baseline)], check=False, capture_output=True, text=True)
    assert ok.returncode == 0


def test_corpus_eval_is_scheduled_weekly_on_this_repository_default_branch() -> None:
    job = _job()
    assert WORKFLOW["schedule"] == [{"cron": "23 4 * * 1"}]
    condition = job["if"]
    assert "schedule" in condition
    assert "workflow_dispatch" in condition
    assert "pull_request" not in condition
    assert "success()" in condition
    assert "always()" not in condition
    assert "github.repository == 'FluffyHorizon1/sentinel-paycheck'" in condition
    assert "github.event_name == 'schedule' && github.ref == 'refs/heads/main'" in condition
    assert "github.event_name == 'workflow_dispatch'" in condition
    assert set(job["needs"]) == set(JOBS) - {"corpus-eval"}
    assert job["concurrency"]["group"] == "corpus-eval-${{ github.ref }}"
    assert job["concurrency"]["cancel-in-progress"] is False
    runs = _runs()
    assert any("RUNNER_TEMP/secrets" in run for run in runs)
    assert any("check_eval_baseline.py" in run for run in runs)
    assert any('MODEL_SIGNING_KEY="$RUNNER_TEMP/secrets/model_signing_private_key.pem"' in run for run in runs)
    upload = next(step for step in job["steps"] if "upload-artifact" in step.get("uses", ""))
    uploaded = " ".join(upload["with"]["path"].split())
    assert "model_signing_private_key" not in uploaded
    assert "db_app_password" not in uploaded
    assert "seed-users.json" not in uploaded


def test_dispatch_inputs_are_passed_through_the_environment() -> None:
    job = _job()
    assert set(WORKFLOW["workflow_dispatch"]["inputs"]) == {"corpus_seed"}
    seed = job["env"]["CORPUS_SEED"]
    assert "inputs.corpus_seed" in seed
    assert "20261125" in seed
    for run in _runs():
        assert "${{ inputs." not in run
        assert "${{ github.event.inputs." not in run
    upload = next(step for step in job["steps"] if "upload-artifact" in step.get("uses", ""))
    assert upload["with"]["name"] == "corpus-eval-${{ env.CORPUS_SEED }}"


def test_the_seed_is_an_integer_and_corpus_args_is_a_bash_array() -> None:
    runs = "\n".join(_runs())
    assert 'corpus_args=(--seed "${CORPUS_SEED}")' in runs
    assert 'CORPUS_ARGS="${corpus_args[*]}"' in runs
    assert '[[ ! "${CORPUS_SEED}" =~ ^[0-9]{1,18}$ ]]' in runs
    step = next(item for item in _job()["steps"] if item.get("name") == "Validate corpus seed")
    rejected = subprocess.run(
        ["bash", "-c", step["run"]], check=False, capture_output=True, text=True, env={"CORPUS_SEED": "20261125;true"}
    )
    assert rejected.returncode != 0
    assert "integer" in rejected.stderr
    empty = subprocess.run(["bash", "-c", step["run"]], check=False, capture_output=True, text=True, env={"CORPUS_SEED": ""})
    assert empty.returncode != 0
    accepted = subprocess.run(
        ["bash", "-c", step["run"]], check=False, capture_output=True, text=True, env={"CORPUS_SEED": "20261125"}
    )
    assert accepted.returncode == 0


def test_replay_waits_for_a_bootstrapped_database() -> None:
    runs = "\n".join(_runs())
    for snippet in (
        ".venv/bin/paycheck db bootstrap-roles",
        "CREATE DATABASE",
        ".venv/bin/paycheck db migrate",
        ".venv/bin/paycheck db set-role-password --role paycheck_app",
        "PAYCHECK_DATABASE_URL",
        ".venv/bin/paycheck seed --ledger data/fixtures/ledger_seed.json --users-out var/seed-users.json",
        "replay_args=(--corpus data/corpus --users var/seed-users.json --out reports)",
        'REPLAY_ARGS="${replay_args[*]}"',
    ):
        assert snippet in runs


def test_the_checker_imports_from_the_scripts_package() -> None:
    assert (ROOT / "scripts" / "__init__.py").is_file()
    assert baseline_check.__name__ == "scripts.check_eval_baseline"
    assert baseline_check.METRICS


REFERENCE = {"metrics": {path: baseline_check._lookup(BASE, path) for path, _higher in baseline_check.METRICS}}


def test_small_drops_that_add_up_past_the_cumulative_limit_fail() -> None:
    # Four refreshed baselines, each 0.008 lower than the last: every step is inside the per-run tolerance,
    # but the total drop of 0.032 is past the cumulative limit against the pinned reference.
    path = "system.rules_plus_ml.metrics.recall.point"
    step = 0.008
    previous = copy.deepcopy(BASE)
    found: list[str] = []
    for _run in range(4):
        candidate = copy.deepcopy(previous)
        _set(candidate, path, baseline_check._lookup(previous, path) - step)
        assert baseline_check.regressions(previous, candidate) == []
        found = baseline_check.regressions(previous, candidate, REFERENCE)
        previous = candidate
    assert step * 4 > baseline_check.CUMULATIVE_TOLERANCE > baseline_check.SCORE_TOLERANCE
    assert any(path in line and "pinned reference" in line for line in found)


def test_a_cumulative_rise_in_fpr_fails_and_a_move_inside_the_limit_passes() -> None:
    path = "classifiers.gb.metrics.fpr.point"
    worse = copy.deepcopy(BASE)
    _set(worse, path, 0.03 + baseline_check.CUMULATIVE_TOLERANCE + 0.001)
    assert any(path in line for line in baseline_check.reference_regressions(REFERENCE, worse))
    nudged = copy.deepcopy(BASE)
    _set(nudged, path, 0.03 + baseline_check.CUMULATIVE_TOLERANCE - 0.001)
    assert baseline_check.reference_regressions(REFERENCE, nudged) == []


def test_a_reference_without_a_metric_fails() -> None:
    partial = {"metrics": dict(REFERENCE["metrics"])}
    del partial["metrics"]["classifiers.rf.metrics.recall.point"]
    found = baseline_check.reference_regressions(partial, copy.deepcopy(BASE))
    assert any("missing from the pinned reference" in line for line in found)
    assert baseline_check.reference_regressions({}, copy.deepcopy(BASE)) == ["reference: no metrics map"]


def test_the_committed_report_is_within_the_pinned_reference() -> None:
    document = json.loads((ROOT / "reports" / "evaluation.json").read_text(encoding="utf-8"))
    reference = json.loads((ROOT / "reports" / "evaluation-reference.json").read_text(encoding="utf-8"))
    assert set(reference["metrics"]) == {path for path, _higher in baseline_check.METRICS}
    assert baseline_check.reference_regressions(reference, document) == []


def test_the_command_takes_the_pinned_reference(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    reference = tmp_path / "reference.json"
    candidate = tmp_path / "candidate.json"
    drifted = copy.deepcopy(BASE)
    _set(drifted, "classifiers.rf.metrics.pr_auc.point", 0.97 - 0.025)
    previous = copy.deepcopy(drifted)
    _set(previous, "classifiers.rf.metrics.pr_auc.point", 0.97 - 0.018)
    baseline.write_text(json.dumps(previous), encoding="utf-8")
    reference.write_text(json.dumps(REFERENCE), encoding="utf-8")
    candidate.write_text(json.dumps(drifted), encoding="utf-8")
    script = ROOT / "scripts" / "check_eval_baseline.py"
    args = [sys.executable, str(script), str(baseline), str(candidate)]
    assert subprocess.run(args, check=False, capture_output=True, text=True).returncode == 0
    failed = subprocess.run([*args, str(reference)], check=False, capture_output=True, text=True)
    assert failed.returncode == 1
    assert "pinned reference" in failed.stderr
    assert "classifiers.rf.metrics.pr_auc.point" in failed.stderr


def test_the_workflow_passes_the_pinned_reference() -> None:
    runs = "\n".join(_runs())
    assert "reports/evaluation-reference.json" in runs


def test_no_connection_string_is_written_to_github_env_in_clear() -> None:
    steps = _job()["steps"]
    assert steps[0]["run"].strip() == 'echo "::add-mask::${PAYCHECK_TEST_ADMIN_DSN}"'
    bootstrap = next(step for step in steps if step.get("name") == "Bootstrap the throwaway database and seed the ledger")
    run = bootstrap["run"]
    env_block = run[run.index("{\n", run.index("--users-out")) : run.index('>> "$GITHUB_ENV"')]
    assert "PAYCHECK_ADMIN_DSN=" not in env_block
    assert "PAYCHECK_ADMIN_DSN_FILE=" in env_block
    # Every connection string that reaches GITHUB_ENV, or any later command, is masked before it is used.
    mask_admin = run.index('echo "::add-mask::${paycheck_admin_dsn}"')
    assert mask_admin < run.index('export PAYCHECK_ADMIN_DSN="${paycheck_admin_dsn}"')
    assert run.index('echo "::add-mask::${database_url}"') < run.index("export PAYCHECK_DATABASE_URL=")
    assert 'chmod 600 "$RUNNER_TEMP/secrets/admin_dsn"' in run
    upload = next(step for step in steps if "upload-artifact" in step.get("uses", ""))
    assert "admin_dsn" not in upload["with"]["path"]
