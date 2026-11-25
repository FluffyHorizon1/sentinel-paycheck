"""Evaluation primitives (known values), the adversary model, the harness and the report writer."""

from __future__ import annotations

import json
import math
import re
from itertools import pairwise
from pathlib import Path

import numpy as np
import pytest
from ml_helpers import fake_assess
from scipy import stats

from paycheck.contracts import FEATURE_INDEX, FEATURE_NAMES, FEATURE_SPECS, FeatureVector
from paycheck.interfaces import LoadedModel, ModelOutput
from paycheck.ml import evaluate as ev
from paycheck.ml.evaluate import (
    MOVES,
    EvaluationConfig,
    InMemoryModel,
    apply_move,
    average_precision,
    benign_targets,
    brier_score,
    confusion_counts,
    decision_metrics,
    expected_calibration_error,
    greedy_evasion,
    mcnemar_exact,
    ml_score,
    precision_at_prevalence,
    prevalence_weights,
    recall_at_fpr,
    stratified_bootstrap,
    wilson_interval,
)
from paycheck.ml.report import render_markdown, write_reports

# --- primitives --------------------------------------------------------------------------------------


def test_ml_score_matches_the_risk_engine_rounding():
    # half to even on the exact binary value: 12.5 -> 12, 37.5 -> 38, 0.5 -> 0; clipped to 0..100
    assert ml_score([0.0, 0.005, 0.125, 0.375, 0.555, 0.994999, 1.0, 1.7, -0.2]).tolist() == [0, 0, 12, 38, 56, 99, 100, 100, 0]
    grid = np.concatenate([np.arange(0, 1001) / 1000, np.arange(0, 65) / 64, np.random.default_rng(1).random(2000)])
    expected = [min(max(round(100.0 * float(p)), 0), 100) for p in grid]  # the engine's expression
    assert ml_score(grid).tolist() == expected


def test_ml_score_agrees_with_the_deployed_engine():
    engine = pytest.importorskip("paycheck.risk.engine")
    from paycheck.contracts import FeatureVector

    class Fixed:
        model_id, sha256, anomaly_threshold, scorer_kind = "fixed-model", "0" * 64, None, "python"

        def __init__(self, probability: float, threshold: int) -> None:
            self.probability, self.hold_threshold = probability, threshold

        def predict(self, features):
            return ModelOutput(probability=self.probability, anomaly_score=None, contributions=dict.fromkeys(FEATURE_NAMES, 0.0))

    quiet = FeatureVector(values=tuple(_row(sender_domain_known=1.0, extraction_min_conf=1.0, history_count_log=3.0)))
    for p in (0.125, 0.135, 0.375, 0.5, 0.875):
        for threshold in (ml_score([p])[0], ml_score([p])[0] + 1):
            held = engine.assess(quiet, Fixed(p, int(threshold)), default_hold_threshold=60).hold_required
            assert held == bool(ml_score([p])[0] >= threshold), (p, threshold)


def test_confusion_and_decision_metrics():
    y = np.array([1, 1, 1, 0, 0, 0, 0, 0])
    flagged = np.array([1, 1, 0, 1, 0, 0, 0, 0], dtype=bool)
    assert confusion_counts(y, flagged) == {"tn": 4, "fp": 1, "fn": 1, "tp": 2}
    m = decision_metrics(y, flagged)
    assert m["recall"] == pytest.approx(2 / 3)
    assert m["fpr"] == pytest.approx(1 / 5)
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["f1"] == pytest.approx(2 / 3)
    assert math.isnan(decision_metrics(np.zeros(3), np.zeros(3, dtype=bool))["recall"])


def test_ranking_metrics_known_values():
    y = np.array([0, 0, 1, 1])
    assert average_precision(y, np.array([0.1, 0.2, 0.8, 0.9])) == 1.0
    assert average_precision(np.zeros(4), np.arange(4)) != average_precision(np.zeros(4), np.arange(4))  # NaN
    y = np.array([0] * 20 + [1] * 4)
    s = np.concatenate([np.linspace(0, 0.5, 20), [0.45, 0.6, 0.7, 0.8]])
    # one benign (0.5) outranks the positive at 0.45: at FPR 1/20 = 5 % recall is 3/4
    assert recall_at_fpr(y, s, 0.05) == pytest.approx(0.75)
    assert recall_at_fpr(y, s, 0.10) == pytest.approx(1.0)


def test_brier_and_ece_known_values():
    assert brier_score([1, 0], [0.8, 0.4]) == pytest.approx((0.04 + 0.16) / 2)
    assert expected_calibration_error([1] + [0] * 9, [0.1] * 10) == pytest.approx(0.0)
    assert expected_calibration_error([0] * 10, [0.9] * 10) == pytest.approx(0.9)
    two_bins = expected_calibration_error([1, 1, 0, 0], [0.95, 0.95, 0.05, 0.05])
    assert two_bins == pytest.approx(0.05)


def test_precision_at_prevalence_is_bayes_rule():
    assert precision_at_prevalence(0.9, 0.05, 0.01) == pytest.approx(0.009 / (0.009 + 0.0495))
    assert precision_at_prevalence(1.0, 0.0, 0.001) == 1.0
    with pytest.raises(ValueError):
        precision_at_prevalence(0.9, 0.05, 0.0)


def test_prevalence_weights_hit_the_target():
    y = np.array([1] * 30 + [0] * 70)
    for pi in (0.01, 0.001):
        w = prevalence_weights(y, pi)
        assert (w[y == 1].sum() / w.sum()) == pytest.approx(pi)


def test_wilson_interval_known_values():
    low, high = wilson_interval(0, 10)
    assert low == 0.0 and high == pytest.approx(0.2775, abs=1e-4)
    low, high = wilson_interval(10, 10)
    assert high == pytest.approx(1.0) and low == pytest.approx(0.7225, abs=1e-4)
    low, high = wilson_interval(5, 10)
    assert low == pytest.approx(0.2366, abs=1e-4) and high == pytest.approx(0.7634, abs=1e-4)


def test_mcnemar_exact_matches_the_binomial_test():
    a = np.array([False] * 5 + [True] * 20)
    b = np.array([True] * 5 + [True] * 20)
    result = mcnemar_exact(a, b)
    assert (result["a_right_b_wrong"], result["a_wrong_b_right"]) == (0, 5)
    assert result["p_value"] == pytest.approx(0.0625)
    assert mcnemar_exact(a, a)["p_value"] == 1.0
    a = np.array([True] * 7 + [False] * 2 + [True] * 10)
    b = np.array([False] * 7 + [True] * 2 + [True] * 10)
    expected = stats.binomtest(2, 9, 0.5).pvalue
    assert mcnemar_exact(a, b)["p_value"] == pytest.approx(expected)


def test_stratified_bootstrap_preserves_strata_and_is_seeded():
    strata = np.array(["a"] * 30 + ["b"] * 10)
    values = np.arange(40, dtype=float)
    stats_ = {
        "mean": lambda i: float(values[i].mean()),
        "count_b": lambda i: float((strata[i] == "b").sum()),
    }
    first = stratified_bootstrap(strata, stats_, n_resamples=200, seed=3)
    second = stratified_bootstrap(strata, stats_, n_resamples=200, seed=3)
    assert first == second
    assert first["count_b"].lower == first["count_b"].upper == 10.0
    assert first["mean"].lower <= first["mean"].point <= first["mean"].upper


# --- adversary model --------------------------------------------------------------------------------------


def test_moves_only_touch_attacker_controllable_features():
    controllable = {s.name for s in FEATURE_SPECS if s.attacker_controllable}
    for move in MOVES:
        assert set(move.features) <= controllable, move.name
        assert "bank_details_changed" not in move.features
    ev._validate_moves()


def test_validation_rejects_an_illegal_move(monkeypatch):
    bad = ev.Move("forge_history", "pretend to be an old supplier", ("history_count_log",))
    monkeypatch.setattr(ev, "MOVES", (*MOVES, bad))
    with pytest.raises(RuntimeError, match="forge_history"):
        ev._validate_moves()


def _row(**values: float) -> np.ndarray:
    row = np.zeros(len(FEATURE_NAMES))
    for name, value in values.items():
        row[FEATURE_INDEX[name]] = value
    return row


TARGETS = {name: 0.0 for name in FEATURE_NAMES} | {
    "spf_pass": 1.0,
    "dkim_present": 1.0,
    "dkim_aligned_pass": 1.0,
    "dmarc_pass": 1.0,
    "domain_age_log": 8.0,
    "hour_cos": -0.9,
    "hour_sin": 0.43,
}


def _move(name: str) -> ev.Move:
    return next(m for m in MOVES if m.name == name)


def test_moves_never_increase_risk_along_the_contract_polarity(small_dataset):
    targets = benign_targets(small_dataset.X, small_dataset.y)
    polarity = {s.name: s.risk_polarity for s in FEATURE_SPECS}
    rows = small_dataset.X[small_dataset.y == 1]
    classes = small_dataset.fraud_class[small_dataset.y == 1]
    checked = 0
    for row, cls in zip(rows, classes, strict=True):
        for move in MOVES:
            moved = apply_move(row, move, str(cls), targets)
            if moved is None:
                continue
            for name in move.features:
                before, after = row[FEATURE_INDEX[name]], moved[FEATURE_INDEX[name]]
                if polarity[name] == "high":
                    assert after <= before, (move.name, name)
                elif polarity[name] == "low":
                    assert after >= before, (move.name, name)
                checked += 1
    assert checked > 100


def test_binary_targets_are_zero_or_one(small_dataset):
    targets = benign_targets(small_dataset.X, small_dataset.y)
    assert all(targets[s.name] in (0.0, 1.0) for s in FEATURE_SPECS if s.binary)


def test_valid_bank_details_turn_a_hidden_redirect_into_a_bank_change():
    hidden = _row(bank_details_invalid=1.0, bank_details_changed=0.0, no_active_mandate=0.0)
    moved = ev._valid_bank_details(hidden, "VENDOR_ACCOUNT_TAKEOVER")
    assert moved is not None
    assert moved[FEATURE_INDEX["bank_details_invalid"]] == 0.0
    assert moved[FEATURE_INDEX["bank_details_changed"]] == 1.0
    # a duplicate pays the genuine account: valid details reveal no change
    assert ev._valid_bank_details(hidden, "DUPLICATE_OR_INFLATED")[FEATURE_INDEX["bank_details_changed"]] == 0.0
    # without a mandate there is nothing to compare with
    no_mandate = _row(bank_details_invalid=1.0, no_active_mandate=1.0)
    assert ev._valid_bank_details(no_mandate, "LOOKALIKE_DOMAIN")[FEATURE_INDEX["bank_details_changed"]] == 0.0
    assert ev._valid_bank_details(_row(), "LOOKALIKE_DOMAIN") is None  # nothing invalid to fix


def test_spoofers_cannot_pass_authentication_for_a_domain_they_do_not_control():
    spoof = _row(sender_domain_known=1.0, spf_fail=1.0, dmarc_fail=1.0, bank_details_changed=1.0)
    assert apply_move(spoof, _move("pass_authentication"), "SPOOFED_DOMAIN", TARGETS) is None
    lookalike = _row(sender_domain_known=0.0, lookalike_score=0.9, spf_pass=1.0)
    moved = apply_move(lookalike, _move("pass_authentication"), "LOOKALIKE_DOMAIN", TARGETS)
    assert moved is not None and moved[FEATURE_INDEX["dmarc_pass"]] == 1.0


def test_duplicate_fraud_keeps_its_defining_artefacts():
    dup = _row(duplicate_suspect=1.0, amount_robust_z=6.0)
    assert apply_move(dup, _move("typical_amount"), "DUPLICATE_OR_INFLATED", TARGETS) is None
    assert apply_move(dup, _move("avoid_duplicate_window"), "DUPLICATE_OR_INFLATED", TARGETS) is None
    assert apply_move(dup, _move("typical_amount"), "VENDOR_ACCOUNT_TAKEOVER", TARGETS) is not None


def test_a_duplicate_cannot_mimic_a_normal_sequence():
    dup = _row(duplicate_suspect=1.0, invoice_number_anomaly=1.0, interval_ratio_log=-2.0)
    assert apply_move(dup, _move("mimic_sequence"), "VENDOR_ACCOUNT_TAKEOVER", TARGETS) is None
    gap = _row(invoice_number_anomaly=1.0, interval_ratio_log=2.0)
    moved = apply_move(gap, _move("mimic_sequence"), "LOOKALIKE_DOMAIN", TARGETS)
    assert moved is not None and moved[FEATURE_INDEX["invoice_number_anomaly"]] == 0.0


def test_email_moves_need_an_email_and_drop_email_sets_the_missing_pattern():
    no_email = _row(email_missing=1.0, domain_age_unknown=1.0)
    assert apply_move(no_email, _move("aged_domain"), "DOCUMENT_TAMPERING", TARGETS) is None
    with_email = _row(spf_fail=1.0, urgency_score=0.8, reply_to_mismatch=1.0)
    dropped = ev._drop_email(with_email)
    assert dropped is not None
    assert dropped[FEATURE_INDEX["email_missing"]] == 1.0 and dropped[FEATURE_INDEX["domain_age_unknown"]] == 1.0
    assert dropped[FEATURE_INDEX["urgency_score"]] == 0.0 and dropped[FEATURE_INDEX["spf_fail"]] == 0.0
    assert ev._drop_email(dropped) is None


def test_greedy_attack_cannot_remove_an_irreducible_signal():
    rows = np.vstack([_row(bank_details_changed=1.0, urgency_score=0.9, off_hours=1.0, weekend=1.0) for _ in range(4)])
    classes = np.array(["VENDOR_ACCOUNT_TAKEOVER"] * 4)

    def score(x):
        return x[:, FEATURE_INDEX["bank_details_changed"]] + x[:, FEATURE_INDEX["urgency_score"]]

    outcome = greedy_evasion(rows, classes, TARGETS, objective=score, detected=lambda x: score(x) >= 1.0)
    assert all(d.all() for d in outcome["detected"])  # bank change alone keeps every invoice held
    assert all(r[FEATURE_INDEX["bank_details_changed"]] == 1.0 for r in outcome["final_rows"])


def test_greedy_attack_finds_the_cheapest_evasion_and_detection_is_monotone():
    rows = np.vstack([_row(urgency_score=0.9, bank_change_language=1.0, off_hours=1.0) for _ in range(3)])
    classes = np.array(["LOOKALIKE_DOMAIN"] * 3)

    def score(x):
        return x[:, FEATURE_INDEX["urgency_score"]] + 0.1 * x[:, FEATURE_INDEX["off_hours"]]

    outcome = greedy_evasion(rows, classes, TARGETS, objective=score, detected=lambda x: score(x) >= 0.5)
    rates = [d.mean() for d in outcome["detected"]]
    assert rates[0] == 1.0 and rates[1] == 0.0
    assert all(b <= a for a, b in pairwise(rates))
    assert all(moves == ["clean_language"] for moves in outcome["moves"])


def test_benign_targets_are_medians_and_a_business_hour(small_dataset):
    targets = benign_targets(small_dataset.X, small_dataset.y)
    benign = small_dataset.X[small_dataset.y == 0]
    assert targets["amount_robust_z"] == pytest.approx(np.median(benign[:, FEATURE_INDEX["amount_robust_z"]]))
    hour = (math.degrees(math.atan2(targets["hour_sin"], targets["hour_cos"])) / 15.0) % 24.0
    assert 7.0 <= hour < 19.0
    assert targets["weekend"] == 0.0 and targets["off_hours"] == 0.0


# --- deployed-model adapter ------------------------------------------------------------------------------


def test_in_memory_model_implements_loaded_model(trained):
    model = InMemoryModel(trained.model, trained.anomaly)
    assert isinstance(model, LoadedModel)
    row = trained.test.X[0]
    output = model.predict(FeatureVector(values=tuple(map(float, row))))
    assert isinstance(output, ModelOutput)
    assert output.probability == pytest.approx(float(trained.model.proba(row[None, :])[0]))
    assert 0.0 < output.anomaly_score <= 1.0
    assert set(output.contributions) == set(FEATURE_NAMES)
    assert model.hold_threshold == trained.model.hold.threshold
    assert model.manifest.hold_threshold == model.hold_threshold and model.manifest.created_at is None


def test_system_is_reported_unavailable_without_a_risk_engine(trained, tmp_path, monkeypatch):
    import paycheck.risk

    monkeypatch.delattr(paycheck.risk, "assess", raising=False)
    scorers, status = ev.build_system_scorers(trained, EvaluationConfig.quick(), tmp_path)
    if hasattr(paycheck.risk, "assess"):  # pragma: no cover - the real engine exists in this checkout
        pytest.skip("paycheck.risk.assess is implemented")
    assert scorers == {} and status["available"] == "false"


# --- harness and report --------------------------------------------------------------------------------


def test_evaluation_report_structure(evaluation):
    report = evaluation.report
    json.dumps(report, allow_nan=False)
    assert report["synthetic"] is True
    for family, block in report["classifiers"].items():
        assert family in ("rf", "gb")
        for name in ("recall", "fpr", "precision", "f1", "pr_auc", "roc_auc", "brier", "ece"):
            ci = block["metrics"][name]
            assert ci["lower"] <= ci["point"] <= ci["upper"] or ci["lower"] is None, (family, name)
        assert set(block["prevalence"]) == {"0.01", "0.001"}
        assert sum(block["confusion"].values()) == len(evaluation.result.test)
    assert 0.0 <= report["mcnemar_rf_vs_gb"]["p_value"] <= 1.0
    assert {row["variant"] for row in report["ablation"]} >= {"all features", "without email", "temporal only"}
    assert len(report["importance"]["features"]) == len(FEATURE_NAMES)
    assert report["threats_to_validity"]


def test_system_evaluation_uses_the_risk_engine(evaluation):
    system = evaluation.report["system"]
    assert system["status"]["available"] == "true"
    assert {"rules_only", "rules_plus_ml"} <= system.keys()
    # the stand-in engine holds every bank change: rules-only recall >= share of frauds with a bank change
    test = evaluation.result.test
    redirect = test.X[:, FEATURE_INDEX["bank_details_changed"]] == 1.0
    expected = float(np.mean(redirect[test.y == 1]))
    assert system["rules_only"]["metrics"]["recall"]["point"] == pytest.approx(expected, abs=1e-6)


def test_evasion_study_full_system_resists_where_rules_are_irreducible(evaluation):
    evasion = evaluation.report["evasion"]
    ml = evasion["ml_only"]["detection_by_budget"]
    system = evasion["system"]["detection_by_budget"]
    assert all(b <= a + 1e-12 for a, b in pairwise(ml))
    assert all(b <= a + 1e-12 for a, b in pairwise(system))
    test = evaluation.result.test
    fraud = test.y == 1
    redirect_share = float(np.mean(test.X[fraud, FEATURE_INDEX["bank_details_changed"]] == 1.0))
    assert system[-1] >= redirect_share - 1e-9  # the attacker can never undo a payment redirect
    assert ml[-1] <= ml[0]


def test_report_writer_outputs(evaluation, tmp_path: Path):
    written = write_reports(evaluation, tmp_path, figures=True)
    names = {p.name for p in written}
    assert {"evaluation.json", "EVALUATION.md", "training.json", "clusters.json", "feature_importance.json"} <= names
    for figure in (
        "pr_roc.png",
        "reliability.png",
        "confusion.png",
        "importance.png",
        "ablation.png",
        "evasion.png",
        "clusters.png",
    ):
        data = (tmp_path / "figures" / figure).read_bytes()
        assert data.startswith(b"\x89PNG") and len(data) > 5000, figure
    markdown = (tmp_path / "EVALUATION.md").read_text(encoding="utf-8")
    assert "DATA SOURCE WARNING" in markdown
    assert "Threats to validity" in markdown
    importance = json.loads((tmp_path / "feature_importance.json").read_text(encoding="utf-8"))
    assert {"feature", "group", "importance"} == set(importance["features"][0])
    clusters = json.loads((tmp_path / "clusters.json").read_text(encoding="utf-8"))
    assert set(clusters["points"][0]) == {"id", "x", "y", "cluster", "dbscan_cluster", "anomaly"}


def test_reports_contain_no_feature_rows_or_contact_data(evaluation, tmp_path: Path):
    write_reports(evaluation, tmp_path, figures=False)
    text = "".join(p.read_text(encoding="utf-8") for p in tmp_path.glob("*.json")) + (tmp_path / "EVALUATION.md").read_text()
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text)  # e-mail addresses
    assert not re.search(r"\+44\d{9,10}|\b0\d{4} ?\d{6}\b", text)  # UK phone numbers
    assert not re.search(r"\b\d{2}-\d{2}-\d{2}\b|GB\d{2}[A-Z]{4}\d{14}", text)  # sort codes / GB IBANs
    assert '"X"' not in text and "feature_vector" not in text


def test_markdown_renders_without_figures(evaluation):
    assert render_markdown(evaluation, []).startswith("# PayCheck model evaluation")


def test_evaluation_is_deterministic(small_dataset, quick_config, evaluation):
    import paycheck.risk

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(paycheck.risk, "assess", fake_assess, raising=False)
        again = ev.evaluate_pipeline(small_dataset, quick_config, EvaluationConfig(n_bootstrap=40, permutation_repeats=2))
    assert again.report == evaluation.report


def test_a_failing_risk_engine_is_reported_not_fatal(small_dataset, quick_config):
    import paycheck.risk

    def broken_assess(features, model, *, default_hold_threshold):
        raise RuntimeError("rule table missing")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(paycheck.risk, "assess", broken_assess, raising=False)
        result = ev.evaluate_pipeline(
            small_dataset, quick_config, EvaluationConfig(n_bootstrap=10, permutation_repeats=1, ablation=False)
        )
    status = result.report["system"]["status"]
    assert status["available"] == "false"
    assert "RuntimeError" in status["reason"]
    assert "system" not in result.report["evasion"] and "ml_only" in result.report["evasion"]
