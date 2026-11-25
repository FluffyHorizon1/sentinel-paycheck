"""Rendering of the evaluation: ``evaluation.json``, ``EVALUATION.md`` and figures (CITY2161).

Everything written here is aggregate statistics plus opaque invoice ids (the cluster-explorer points);
no feature vectors, amounts, names or bank details. Figures use matplotlib's object-oriented Agg API
(no global pyplot state, no display) with PNG metadata stripped of the software version, and no
wall-clock timestamps anywhere, so that re-running on the same data reproduces the same bytes.

Figure conventions: a fixed categorical order (blue, orange, aqua - validated colour-vision-deficiency
safe as an all-pairs set), one-hue sequential ramp for counts, solid hairline grids, 2 px lines,
ringed markers, a legend whenever there are two or more series, and every figure has a table twin in
``EVALUATION.md`` (the accessible equivalent).
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

import numpy as np
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.figure import Figure

from paycheck.contracts import FEATURE_SPECS

if TYPE_CHECKING:  # pragma: no cover
    from matplotlib.axes import Axes

    from paycheck.ml.evaluate import Evaluation

__all__ = ["render_markdown", "write_reports"]

INK = "#191919"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
SURFACE = "#ffffff"
MUTED = "#d6d6d6"
SERIES = ("#257de0", "#f47230", "#00b894")
SEQUENTIAL = LinearSegmentedColormap.from_list(
    "paycheck_blue", ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
)
_PNG_META = {"Software": None}
FAMILY_NAMES = {"rf": "Random Forest", "gb": "Gradient Boosting"}
GROUP_OF = {spec.name: spec.group for spec in FEATURE_SPECS}


# ---------------------------------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------------------------------


def _f(value: Any, digits: int = 3) -> str:
    if value is None or (isinstance(value, float) and not math.isfinite(value)):
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return f"{value:,}"
    return f"{float(value):.{digits}f}"


def _pct(value: Any, digits: int = 1) -> str:
    if value is None:
        return "n/a"
    return f"{100.0 * float(value):.{digits}f}%"


def _ci(block: Mapping[str, Any] | None, digits: int = 3, *, percent: bool = False) -> str:
    if not block:
        return "n/a"
    fmt = (lambda v: _pct(v, max(digits - 2, 1))) if percent else (lambda v: _f(v, digits))
    return f"{fmt(block.get('point'))} [{fmt(block.get('lower'))}, {fmt(block.get('upper'))}]"


def _interval(pair: Sequence[Any] | None, *, percent: bool = True) -> str:
    if not pair or pair[0] is None:
        return "n/a"
    fmt = _pct if percent else _f
    return f"[{fmt(pair[0])}, {fmt(pair[1])}]"


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------------
# Figures
# ---------------------------------------------------------------------------------------------------


def _figure(width: float, height: float) -> Figure:
    fig = Figure(figsize=(width, height), dpi=150, facecolor=SURFACE, layout="constrained")
    FigureCanvasAgg(fig)
    return fig


def _style(ax: Axes, *, title: str | None = None, xlabel: str | None = None, ylabel: str | None = None) -> None:
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
        ax.spines[side].set_linewidth(0.8)
    ax.tick_params(colors=INK_2, labelsize=8, length=0)
    ax.grid(True, color=GRID, linewidth=0.6, linestyle="-")
    ax.set_axisbelow(True)
    if title:
        ax.set_title(title, color=INK, fontsize=10, loc="left", pad=8)
    if xlabel:
        ax.set_xlabel(xlabel, color=INK_2, fontsize=8)
    if ylabel:
        ax.set_ylabel(ylabel, color=INK_2, fontsize=8)


def _legend(ax: Axes, **kwargs: Any) -> None:
    legend = ax.legend(frameon=False, fontsize=8, labelcolor=INK_2, **kwargs)
    if legend is not None:
        for text in legend.get_texts():
            text.set_color(INK_2)


def _save(fig: Figure, path: Path) -> Path:
    fig.savefig(path, format="png", metadata=_PNG_META, facecolor=SURFACE)
    return path


def _series_label(name: str) -> str:
    return FAMILY_NAMES.get(name, {"system": "Deployed system (rules + ML)"}.get(name, name))


def figure_pr_roc(evaluation: Evaluation, path: Path) -> Path:
    report = evaluation.report
    fig = _figure(9.0, 4.4)
    pr, roc = fig.add_subplot(1, 2, 1), fig.add_subplot(1, 2, 2)
    prevalence = float(np.mean(evaluation.result.test.y))
    names = [n for n in ("rf", "gb", "system") if n in evaluation.curves]
    for colour, name in zip(SERIES, names, strict=False):
        curve = evaluation.curves[name]
        metrics = (report["classifiers"].get(name) or report["system"].get("rules_plus_ml", {})).get("metrics", {})
        pr_auc = metrics.get("pr_auc", {}).get("point")
        label = f"{_series_label(name)} (PR-AUC {_f(pr_auc)})"
        pr.step(curve["recall"], curve["precision"], where="post", color=colour, linewidth=2, label=label)
        roc.plot(curve["fpr"], curve["tpr"], color=colour, linewidth=2, solid_joinstyle="round")
    for colour, name in zip(SERIES, names, strict=False):  # operating points at the deployed thresholds
        block = report["classifiers"].get(name) or report["system"].get("rules_plus_ml")
        if not block:
            continue
        recall = block["metrics"]["recall"]["point"]
        precision = block["metrics"]["precision"]["point"]
        fpr = block["metrics"]["fpr"]["point"]
        marker: dict[str, Any] = {
            "marker": "o", "markersize": 8, "markerfacecolor": colour, "markeredgecolor": SURFACE, "markeredgewidth": 2
        }
        pr.plot([recall], [precision], linestyle="none", **marker)
        roc.plot([fpr], [recall], linestyle="none", **marker)
    pr.axhline(prevalence, color=AXIS, linewidth=0.8)
    pr.annotate(
        f"no-skill (prevalence {_pct(prevalence)})",
        (0.02, prevalence),
        xytext=(0, 4),
        textcoords="offset points",
        fontsize=7,
        color=INK_2,
    )
    roc.plot([0, 1], [0, 1], color=AXIS, linewidth=0.8)
    roc.axvline(0.05, color=AXIS, linewidth=0.8)
    roc.annotate("FPR budget 5%", (0.05, 0.03), xytext=(4, 0), textcoords="offset points", fontsize=7, color=INK_2)
    _style(pr, title="Precision-recall (temporal test block)", xlabel="Recall", ylabel="Precision")
    _style(roc, title="ROC (dots = deployed operating points)", xlabel="False-positive rate", ylabel="True-positive rate")
    for ax in (pr, roc):
        ax.set_xlim(-0.01, 1.01)
        ax.set_ylim(-0.01, 1.02)
    # One legend for both panels (same series), outside the plots so it can never cover a curve.
    legend = fig.legend(loc="outside lower center", ncols=len(names), frameon=False, fontsize=8)
    for text in legend.get_texts():
        text.set_color(INK_2)
    return _save(fig, path)


def figure_reliability(evaluation: Evaluation, path: Path) -> Path:
    block = evaluation.report["classifiers"][evaluation.report["selected_family"]]
    calibrated, raw = block["reliability"], block["reliability_raw"]
    fig = _figure(5.6, 5.4)
    grid = fig.add_gridspec(2, 1, height_ratios=(3, 1))
    ax, hist = fig.add_subplot(grid[0]), fig.add_subplot(grid[1])
    ax.plot([0, 1], [0, 1], color=AXIS, linewidth=0.8, label="perfect calibration")
    for colour, bins, label in ((SERIES[0], calibrated, "isotonic-calibrated (OOF)"), (SERIES[1], raw, "raw ensemble score")):
        pts = [(b["mean_predicted"], b["observed_rate"]) for b in bins if b["count"] and b["mean_predicted"] is not None]
        if pts:
            xs, ys = zip(*pts, strict=True)
            ax.plot(
                xs,
                ys,
                color=colour,
                linewidth=2,
                marker="o",
                markersize=7,
                markeredgecolor=SURFACE,
                markeredgewidth=2,
                label=label,
            )
    centres = [(b["lower"] + b["upper"]) / 2 for b in calibrated]
    hist.bar(centres, [b["count"] for b in calibrated], width=0.06, color=SERIES[0], label="calibrated")
    hist.set_yscale("symlog", linthresh=10)
    _style(ax, title=f"Reliability diagram - {_series_label(evaluation.report['selected_family'])}", ylabel="Observed fraud rate")
    _style(hist, xlabel="Predicted probability (10 equal-width bins)", ylabel="Invoices")
    ax.set_xlim(-0.03, 1.03)
    ax.set_ylim(-0.03, 1.03)
    hist.set_xlim(-0.03, 1.03)
    ax.tick_params(labelbottom=False)
    _legend(ax, loc="upper left")
    return _save(fig, path)


def _confusion_panel(ax: Axes, counts: Mapping[str, int], title: str) -> None:
    matrix = np.array([[counts["tn"], counts["fp"]], [counts["fn"], counts["tp"]]], dtype=float)
    ax.imshow(np.log1p(matrix), cmap=SEQUENTIAL, vmin=0.0, vmax=float(np.log1p(matrix.max() or 1.0)))
    for (r, c), value in np.ndenumerate(matrix):
        shade = np.log1p(value) / (np.log1p(matrix.max()) or 1.0)
        ax.text(c, r, f"{int(value):,}", ha="center", va="center", fontsize=11, color=SURFACE if shade > 0.55 else INK)
    ax.set_xticks([0, 1], ["not held", "held"])
    ax.set_yticks([0, 1], ["benign", "fraud"])
    ax.tick_params(colors=INK_2, labelsize=8, length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.set_title(title, color=INK, fontsize=9, loc="left")


def figure_confusion(evaluation: Evaluation, path: Path) -> Path:
    report = evaluation.report
    panels = [(report["classifiers"][report["selected_family"]]["confusion"], f"ML only ({report['selected_family'].upper()})")]
    for key, label in (("rules_plus_ml", "Rules + ML (deployed)"), ("rules_only", "Rules only")):
        if key in report["system"]:
            panels.append((report["system"][key]["confusion"], label))
    fig = _figure(3.2 * len(panels), 3.1)
    for i, (counts, label) in enumerate(panels, start=1):
        _confusion_panel(fig.add_subplot(1, len(panels), i), counts, label)
    return _save(fig, path)


def figure_importance(evaluation: Evaluation, path: Path, top: int = 20) -> Path:
    rows = evaluation.report["importance"]["features"][:top][::-1]
    fig = _figure(6.4, 0.28 * len(rows) + 1.2)
    ax = fig.add_subplot()
    positions = np.arange(len(rows))
    ax.barh(positions, [r["importance"] for r in rows], height=0.55, color=SERIES[0])
    ax.errorbar(
        [r["importance"] for r in rows], positions, xerr=[r["sd"] for r in rows], fmt="none", ecolor=INK_2, elinewidth=0.8
    )
    ax.set_yticks(positions, [f"{r['feature']}  ({r['group']})" for r in rows])
    ax.axvline(0, color=AXIS, linewidth=0.8)
    _style(
        ax, title=f"Permutation importance on the test block (top {len(rows)})", xlabel="Drop in PR-AUC when permuted (mean, sd)"
    )
    ax.grid(axis="y", visible=False)
    return _save(fig, path)


def figure_ablation(evaluation: Evaluation, path: Path) -> Path:
    rows = evaluation.report["ablation"]
    full = rows[0]["test_pr_auc"]
    groups = [g for g in ("email", "document", "behaviour", "temporal") if any(r["group"] == g for r in rows)]
    fig = _figure(6.4, 3.4)
    ax = fig.add_subplot()
    positions = np.arange(len(groups))

    def value(label: str) -> float:
        return float(next((r["test_pr_auc"] for r in rows if r["variant"] == label), None) or 0.0)

    for offset, colour, label, variant in (
        (-0.17, SERIES[0], "without the group", "without {g}"),
        (0.17, SERIES[1], "the group alone", "{g} only"),
    ):
        ax.barh(positions + offset, [value(variant.format(g=g)) for g in groups], height=0.3, color=colour, label=label)
    ax.axvline(full, color=INK_2, linewidth=0.8)
    ax.annotate(
        f"all features: {_f(full)}",
        (full, -0.6),
        xytext=(-4, 0),
        textcoords="offset points",
        ha="right",
        va="center",
        fontsize=7,
        color=INK_2,
    )
    ax.set_yticks(positions, groups)
    ax.set_ylim(len(groups) - 0.5, -0.8)  # first group on top; room for the reference label
    ax.set_xlim(0, 1.0)
    _style(ax, title="Feature-group ablation (selected configuration, same protocol)", xlabel="Test PR-AUC")
    ax.grid(axis="y", visible=False)
    _legend(ax, loc="lower right")
    return _save(fig, path)


def figure_evasion(evaluation: Evaluation, path: Path) -> Path:
    evasion = evaluation.report["evasion"]
    fig = _figure(6.0, 3.6)
    ax = fig.add_subplot()
    for colour, key, label in ((SERIES[0], "ml_only", "ML model alone"), (SERIES[1], "system", "Deployed system (rules + ML)")):
        if key not in evasion:
            continue
        values = evasion[key]["detection_by_budget"]
        ax.plot(
            range(len(values)),
            values,
            color=colour,
            linewidth=2,
            marker="o",
            markersize=7,
            markeredgecolor=SURFACE,
            markeredgewidth=2,
            label=label,
        )
        ax.annotate(
            _pct(values[-1], 0),
            (len(values) - 1, values[-1]),
            xytext=(6, 0),
            textcoords="offset points",
            va="center",
            fontsize=8,
            color=INK,
        )
    ax.set_ylim(-0.02, 1.05)
    single = "system" not in evasion
    title = "Adaptive attacker vs the ML model alone" if single else "Adaptive attacker: detection vs budget"
    _style(
        ax,
        title=f"{title} ({evasion.get('n_fraud_test', 0)} test frauds)",
        xlabel="Coherent manipulations allowed (greedy, query access)",
        ylabel="Fraud still held",
    )
    if not single:  # one series needs no legend box: the title names it
        _legend(ax, loc="lower left")
    return _save(fig, path)


def figure_clusters(evaluation: Evaluation, path: Path) -> Path:
    result = evaluation.unsupervised
    dataset = evaluation.result.dataset
    coords = result.coordinates
    fraud = dataset.y == 1
    k = result.kmeans_k
    cols = 3
    rows = 1 + math.ceil(k / cols)
    fig = _figure(9.0, 2.9 * rows)
    ax = fig.add_subplot(rows, 1, 1)
    ax.scatter(coords[~fraud, 0], coords[~fraud, 1], s=10, color=MUTED, linewidths=0, label="benign")
    ax.scatter(
        coords[fraud, 0], coords[fraud, 1], s=14, color=SERIES[0], edgecolors=SURFACE, linewidths=0.6, label="fraud (label)"
    )
    flagged = result.anomaly_flags
    ax.scatter(
        coords[flagged, 0],
        coords[flagged, 1],
        s=26,
        marker="D",
        facecolors="none",
        edgecolors=SERIES[1],
        linewidths=1.0,
        label="Isolation Forest flag",
    )
    ev = result.explained_variance
    _style(
        ax,
        title=f"PCA projection of standardised features (PC1 {_pct(ev[0])}, PC2 {_pct(ev[1])} of variance)",
        xlabel="PC1",
        ylabel="PC2",
    )
    _legend(ax, loc="best", markerscale=1.2)
    for cluster in range(k):
        sub = fig.add_subplot(rows, cols, cols + cluster + 1)
        member = result.kmeans_labels == cluster
        sub.scatter(coords[~member, 0], coords[~member, 1], s=4, color=MUTED, linewidths=0)
        sub.scatter(coords[member, 0], coords[member, 1], s=6, color=SERIES[0], linewidths=0)
        rate = float(dataset.y[member].mean()) if member.any() else 0.0
        _style(sub, title=f"k-means cluster {cluster}: n={int(member.sum()):,}, fraud {_pct(rate, 0)}")
        sub.tick_params(labelbottom=False, labelleft=False)
    return _save(fig, path)


FIGURES = (
    ("pr_roc.png", figure_pr_roc),
    ("reliability.png", figure_reliability),
    ("confusion.png", figure_confusion),
    ("importance.png", figure_importance),
    ("ablation.png", figure_ablation),
    ("evasion.png", figure_evasion),
    ("clusters.png", figure_clusters),
)


# ---------------------------------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------------------------------


def _metric_rows(label: str, metrics: Mapping[str, Any], *, scores: bool) -> list[str]:
    row = [
        label,
        _ci(metrics.get("recall"), percent=True),
        _ci(metrics.get("fpr"), percent=True),
        _ci(metrics.get("precision"), percent=True),
        _ci(metrics.get("f1")),
    ]
    row += [_ci(metrics.get("pr_auc")), _ci(metrics.get("roc_auc"))] if scores else ["n/a", "n/a"]
    row += [_ci(metrics.get("brier")), _ci(metrics.get("ece"))] if "brier" in metrics else ["n/a", "n/a"]
    return row


def render_markdown(evaluation: Evaluation, figures: Sequence[str]) -> str:
    r = evaluation.report
    training = r["training"]
    selected = r["selected_family"]
    out: list[str] = ["# PayCheck model evaluation (CITY2161)", ""]
    if r.get("synthetic"):
        out += [
            "> **DATA SOURCE WARNING - synthetic feature-space data.** These results come from",
            "> `paycheck.ml.datasets.synthetic_feature_dataset`, a *test-only* generator. They demonstrate the",
            "> methodology end-to-end and are **not evidence** about PayCheck's performance. Regenerate with",
            "> `python -m paycheck.ml.evaluate --csv <corpus features>` (or `--database --labels manifest.jsonl`).",
            "",
        ]
    data = training["dataset"]
    split = training["split"]
    counts = ", ".join(f"{k} {v:,}" for k, v in sorted(data["class_counts"].items()))
    out += [
        "## 1. Data and protocol",
        "",
        _table(
            ["Item", "Value"],
            [
                ["Source", f"`{data['meta'].get('source', 'unknown')}`"],
                ["Dataset SHA-256", f"`{data['sha256']}`"],
                ["Invoices", f"{data['n']:,} ({counts})"],
                ["Supplier groups", f"{data['n_groups']:,}"],
                [
                    "Temporal split",
                    f"train {split['n_train']:,} (to {split['train_end']}) / "
                    f"test {split['n_test']:,} (from {split['test_start']})",
                ],
                ["Model selection", f"supplier-grouped, label-stratified {split['n_folds']}-fold CV inside the training block"],
                [
                    "Bootstrap",
                    f"{r['evaluation_config']['n_bootstrap']:,} stratified resamples (by fraud class), "
                    f"seed {r['evaluation_config']['seed']}",
                ],
            ],
        ),
        "",
        "**Method.** Rows are ordered by submission time; the earliest 70 % train and the latest 30 % test, with no",
        "shared timestamp (no look-ahead). Candidates (Random Forest with balanced class weights; Gradient Boosting)",
        "are compared on pooled out-of-fold (OOF) PR-AUC from supplier-grouped folds, so no supplier is in both the",
        "fitting and scoring part of a fold. The selected configuration is refitted on the full training block,",
        "isotonic-calibrated on its OOF scores and given an integer hold threshold chosen on calibrated OOF scores",
        "(smallest threshold with recall >= 95 % at FPR <= 5 %; otherwise maximum recall at FPR <= 5 %). Nothing in",
        "selection, calibration or thresholding sees the test block. Justifications and citations are in the",
        "docstrings of `paycheck/ml/train.py` and `paycheck/ml/evaluate.py`.",
        "",
        "## 2. Model selection (grouped CV, training block)",
        "",
        _table(
            ["Candidate", "OOF PR-AUC", "fold PR-AUC mean (sd)", "OOF ROC-AUC", "recall @ FPR<=5%"],
            [
                [
                    f"`{c['candidate']}`",
                    _f(c["cv_pr_auc"]),
                    f"{_f(c['cv_fold_pr_auc_mean'])} ({_f(c['cv_fold_pr_auc_sd'])})",
                    _f(c["cv_roc_auc"]),
                    _pct(c["cv_recall_at_fpr"]),
                ]
                for c in training["candidates"]
            ],
        ),
        "",
        f"Selected: **`{training['selected']['candidate']}`** ({_series_label(selected)}).",
        "",
    ]
    hold_rows = []
    for family, block in r["classifiers"].items():
        hold = block["hold_threshold"]
        hold_rows.append(
            [
                _series_label(family),
                str(hold["threshold"]),
                _f(hold["feasible"]),
                _pct(hold["oof_recall"]),
                _pct(hold["oof_fpr"]),
                hold["rule"],
            ]
        )
    out += [
        "**Hold thresholds** (chosen on calibrated OOF scores):",
        "",
        _table(["Model", "Threshold", "Target met", "OOF recall", "OOF FPR", "Rule applied"], hold_rows),
        "",
    ]

    out += ["## 3. Temporal test results", "", "Point estimate [95 % stratified-bootstrap CI].", ""]
    rows = [
        _metric_rows(_series_label(f) + (" (selected)" if f == selected else ""), b["metrics"], scores=True)
        for f, b in r["classifiers"].items()
    ]
    system = r.get("system", {})
    for key, label in (
        ("rules_only", "Rules only (`paycheck.risk.assess`, no model)"),
        ("rules_plus_ml", "Deployed system: rules + ML"),
    ):
        if key in system:
            rows.append(_metric_rows(label, system[key]["metrics"], scores=True))
    out += [
        _table(["Decision function", "Recall", "FP hold rate", "Precision", "F1", "PR-AUC", "ROC-AUC", "Brier", "ECE"], rows),
        "",
    ]
    status = system.get("status", {})
    if status.get("available") != "true":
        out += [f"*Deployed decision function not evaluated: {status.get('reason', 'unavailable')}.*", ""]
    else:
        out += [f"Deployed decision function: `paycheck.risk.assess` with {status.get('model_source')}."]
        if "bundle_fallback_reason" in status:
            out += [f"Bundle path not used: `{status['bundle_fallback_reason']}`."]
        parity = system.get("rules_plus_ml", {}).get("bundle_probability_parity_max_abs_diff")
        if parity is not None:
            out += [f"Probability parity, loaded bundle vs in-memory model: max |diff| = {parity:.3g}."]
        out += [""]

    out += ["### Detection by fraud class", ""]
    per_class_sources = [(f"{selected.upper()} (ML)", r["classifiers"][selected]["per_class"])]
    for key, label in (("rules_plus_ml", "System"), ("rules_only", "Rules only")):
        if key in system:
            per_class_sources.append((label, system[key]["per_class"]))
    classes = sorted(per_class_sources[0][1])
    header = ["Class", "n"] + [f"{label} rate [Wilson 95%]" for label, _ in per_class_sources]
    class_rows = []
    for cls in classes:
        row = [cls, str(per_class_sources[0][1][cls]["n"])]
        for _, block in per_class_sources:
            entry = block[cls]
            rate = entry.get("recall", entry.get("false_positive_hold_rate"))
            row.append(f"{_pct(rate)} {_interval(entry['wilson_95'])}")
        class_rows.append(row)
    out += [_table(header, class_rows), "", "For BENIGN the rate is the false-positive hold rate.", ""]

    if "mcnemar_rf_vs_gb" in r:
        m = r["mcnemar_rf_vs_gb"]
        out += [
            "### Paired comparison (exact McNemar)",
            "",
            _table(
                ["Comparison", "A right / B wrong", "A wrong / B right", "p (two-sided, exact)"],
                [
                    [
                        "RF vs GB (test decisions at their own thresholds)",
                        _f(int(m["a_right_b_wrong"])),
                        _f(int(m["a_wrong_b_right"])),
                        _f(m["p_value"], 4),
                    ]
                ]
                + (
                    [
                        [
                            "Selected ML vs deployed system",
                            _f(int(system["mcnemar_selected_ml_vs_system"]["a_right_b_wrong"])),
                            _f(int(system["mcnemar_selected_ml_vs_system"]["a_wrong_b_right"])),
                            _f(system["mcnemar_selected_ml_vs_system"]["p_value"], 4),
                        ]
                    ]
                    if "mcnemar_selected_ml_vs_system" in system
                    else []
                ),
            ),
            "",
            "A small p-value means the two decision functions make different errors more often than chance would explain;",
            "with few discordant pairs the test has little power, so p > 0.05 is *not* evidence of equivalence.",
            "",
        ]

    calib = r["classifiers"][selected]
    out += [
        "### Calibration",
        "",
        _table(
            ["Scores", "Brier", "ECE (10 bins)", "PR-AUC"],
            [
                [
                    "Raw ensemble output",
                    _f(calib["raw_uncalibrated"]["brier"], 4),
                    _f(calib["raw_uncalibrated"]["ece"], 4),
                    _f(calib["raw_uncalibrated"]["pr_auc"]),
                ],
                [
                    "Isotonic (fitted on OOF; as deployed)",
                    _ci(calib["metrics"].get("brier"), 4),
                    _ci(calib["metrics"].get("ece"), 4),
                    _ci(calib["metrics"].get("pr_auc")),
                ],
            ],
        ),
        "",
        "Isotonic regression is a monotone step function: it improves probability accuracy (Brier, ECE) but maps",
        "ranges of raw scores to the same value, and the resulting ties can lower PR-AUC relative to the raw score.",
        "The deployed score is the calibrated one (then rounded to 0..100), so the calibrated PR-AUC is the honest",
        "ranking figure; the raw value shows the ranking resolution that calibration trades away.",
        "",
        _table(
            ["Bin", "Invoices", "Mean predicted", "Observed fraud rate"],
            [
                [f"{b['lower']:.1f}-{b['upper']:.1f}", _f(int(b["count"])), _f(b["mean_predicted"]), _f(b["observed_rate"])]
                for b in calib["reliability"]
                if b["count"]
            ],
        ),
        "",
    ]

    out += [
        "### Precision at realistic prevalence",
        "",
        "Recall and FPR are prevalence-invariant; precision is not. Bayes' rule with the test TPR/FPR:",
        "",
    ]
    prev_rows = []
    for label, block in [(f"{selected.upper()} (ML)", r["classifiers"][selected])] + (
        [("Deployed system", system["rules_plus_ml"])] if "rules_plus_ml" in system else []
    ):
        for pi, entry in block["prevalence"].items():
            prev_rows.append(
                [
                    label,
                    _pct(float(pi), 1),
                    f"{_pct(entry['precision'])} {_interval(entry['precision_ci'])}",
                    _f(entry["true_alerts_per_10k"], 1),
                    _f(entry["false_alerts_per_10k"], 1),
                    _ci(
                        {
                            "point": entry.get("pr_auc"),
                            "lower": (entry.get("pr_auc_ci") or [None])[0],
                            "upper": (entry.get("pr_auc_ci") or [None, None])[1],
                        }
                    )
                    if "pr_auc" in entry
                    else "n/a",
                ]
            )
    out += [
        _table(
            [
                "Decision function",
                "Prevalence",
                "Precision [95% CI]",
                "True alerts / 10k",
                "False alerts / 10k",
                "Re-weighted PR-AUC",
            ],
            prev_rows,
        ),
        "",
    ]

    novelty = r.get("supplier_novelty", {})
    if novelty:
        out += [
            "### Suppliers seen vs unseen in training",
            "",
            _table(
                ["Test subset", "n", "fraud", "Recall", "FP hold rate", "PR-AUC"],
                [
                    [
                        k.replace("_", " "),
                        _f(v["n"]),
                        _f(v["n_fraud"]),
                        _pct(v.get("recall")),
                        _pct(v.get("fpr")),
                        _f(v.get("pr_auc")),
                    ]
                    for k, v in novelty.items()
                ],
            ),
            "",
        ]

    an = r["anomaly"]
    out += [
        "### Isolation Forest (unsupervised outlier flag)",
        "",
        _table(
            ["Threshold", "Benign flag rate", "Fraud flag rate", "PR-AUC of the score"],
            [
                [
                    _f(an["threshold"], 4),
                    _pct(an["test_benign_flag_rate"]),
                    _pct(an["test_fraud_flag_rate"]),
                    _f(an["test_pr_auc_of_score"]),
                ]
            ],
        ),
        "",
    ]

    if r.get("ablation"):
        out += [
            "## 4. Ablation by feature group",
            "",
            _table(
                [
                    "Variant",
                    "Features",
                    "CV PR-AUC",
                    "Test PR-AUC",
                    "Delta test PR-AUC",
                    "Test recall",
                    "Test FP rate",
                    "Threshold",
                ],
                [
                    [
                        row["variant"],
                        str(row["n_features"]),
                        _f(row["cv_pr_auc"]),
                        _f(row["test_pr_auc"]),
                        _f(row.get("delta_test_pr_auc")) if "delta_test_pr_auc" in row else "-",
                        _pct(row["test_recall"]),
                        _pct(row["test_fpr"]),
                        str(row["hold_threshold"]),
                    ]
                    for row in r["ablation"]
                ],
            ),
            "",
        ]

    imp = r["importance"]
    out += [
        "## 5. Feature importance (permutation, test block)",
        "",
        f"Mean drop in test PR-AUC (baseline {_f(imp['baseline_pr_auc'])}) over {imp['repeats']} permutations.",
        "",
        _table(
            ["Feature", "Group", "Importance", "sd"],
            [[f"`{row['feature']}`", row["group"], _f(row["importance"], 4), _f(row["sd"], 4)] for row in imp["features"][:15]],
        ),
        "",
        _table(
            ["Group (permuted jointly)", "Importance", "sd"],
            [[row["group"], _f(row["importance"], 4), _f(row["sd"], 4)] for row in imp["groups"]],
        ),
        "",
        "Single-feature permutation under-states correlated features (e.g. `spf_pass`/`spf_fail`); the joint group",
        "permutation and the ablation table are the better guides to what each signal family contributes.",
        "",
    ]

    ev = r.get("evasion", {})
    if "ml_only" in ev:
        budgets = range(len(ev["ml_only"]["detection_by_budget"]))
        ev_rows = [
            [
                str(b),
                _pct(ev["ml_only"]["detection_by_budget"][b]),
                _pct(ev["system"]["detection_by_budget"][b]) if "system" in ev else "n/a",
            ]
            for b in budgets
        ]
        out += [
            "## 6. Adaptive-adversary evasion study",
            "",
            "Threat model: the attacker knows the model and can query it; each manipulation is a *coherent* action",
            "that moves only `attacker_controllable` features to benign training medians, and only where it is",
            "feasible for that attack. Held fixed (irreducible): " + "; ".join(ev["irreducible"]) + ".",
            "",
            _table(
                ["Move", "Action", "Features"],
                [
                    [f"`{m['name']}`", m["description"], ", ".join(m["features"]) or "all email features -> missing"]
                    for m in ev["moves"]
                ],
            ),
            "",
            _table(["Budget (moves)", "ML alone: fraud held", "Deployed system: fraud held"], ev_rows),
            "",
        ]
        class_rows = []
        for cls, entry in ev["ml_only"]["per_class"].items():
            sys_entry = ev.get("system", {}).get("per_class", {}).get(cls, {})
            class_rows.append(
                [
                    cls,
                    str(entry["n"]),
                    _pct(entry["detected_at_budget_0"]),
                    _pct(entry["detected_at_max_budget"]),
                    _pct(sys_entry.get("detected_at_max_budget")),
                ]
            )
        out += [_table(["Class", "n", "ML: no attack", "ML: full budget", "System: full budget"], class_rows), ""]
        if "system_on_ml_optimised_attacks" in ev:
            out += [
                f"Transfer: attacks optimised against the ML model alone are still held by the deployed system in "
                f"{_pct(ev['system_on_ml_optimised_attacks'])} of cases.",
                "",
            ]
        out += [
            "Most-used manipulations against the ML model: "
            + ", ".join(f"`{k}` ({v})" for k, v in list(ev["ml_only"]["move_usage"].items())[:5])
            + ".",
            "",
        ]

    un = r["unsupervised"]
    out += [
        "## 7. Unsupervised structure",
        "",
        un["method"] + ".",
        "",
        _table(
            ["Quantity", "Value"],
            [
                ["Explained variance PC1 / PC2", f"{_pct(un['explained_variance'][0])} / {_pct(un['explained_variance'][1])}"],
                [
                    "k-means k (best silhouette)",
                    f"{un['kmeans']['k']} (silhouette {_f(un['kmeans']['silhouette_by_k'][str(un['kmeans']['k'])])})",
                ],
                [
                    "k-means purity (fraud class) / majority-class rate",
                    f"{_f(un['agreement']['kmeans_purity_fraud_class'])} / {_f(un['agreement']['majority_class_rate'])}",
                ],
                [
                    "k-means ARI (fraud class / binary)",
                    f"{_f(un['agreement']['kmeans_ari_fraud_class'])} / {_f(un['agreement']['kmeans_ari_binary'])}",
                ],
                ["DBSCAN clusters / noise fraction", f"{un['dbscan']['n_clusters']} / {_pct(un['dbscan']['noise_fraction'])}"],
                [
                    "DBSCAN ARI (fraud class / binary)",
                    f"{_f(un['agreement']['dbscan_ari_fraud_class'])} / {_f(un['agreement']['dbscan_ari_binary'])}",
                ],
            ],
        ),
        "",
        _table(
            ["k-means cluster", "Size", "Fraud rate", "Most distinctive features (mean z)"],
            [
                [
                    str(p["cluster"]),
                    _f(p["size"]),
                    _pct(p["fraud_rate"]),
                    ", ".join(f"`{d['feature']}` {d['mean_z']:+.2f}" for d in p["distinguishing_features"][:3]),
                ]
                for p in un["profiles"]
            ],
        ),
        "",
        "Purity must be read against the majority-class rate (a single cluster already achieves it); ARI is",
        "chance-corrected. The cluster-explorer UI reads `clusters.json` (ids, coordinates, cluster, anomaly flag only).",
        "",
    ]

    out += ["## 8. Threats to validity", ""] + [f"- {t}" for t in r["threats_to_validity"]] + [""]
    if figures:
        out += ["## Figures", ""] + [f"![{name}](figures/{name})" for name in figures] + [""]
    out += [
        "## Reproduction",
        "",
        "```",
        "python -m paycheck.ml.train    --csv features.csv --models-root models --signing-key model-signing.pem",
        "python -m paycheck.ml.evaluate --csv features.csv --reports reports",
        "```",
        "",
        "Library versions: "
        + ", ".join(
            f"{k} {v}" for k, v in sorted(training["manifest_training"].items()) if k in ("sklearn", "numpy", "scipy", "python")
        )
        + ".",
        "",
    ]
    return "\n".join(out)


# ---------------------------------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------------------------------


def write_reports(evaluation: Evaluation, out_dir: Path, *, figures: bool = True) -> list[Path]:
    """Write evaluation.json, EVALUATION.md, training.json, clusters.json, feature_importance.json and figures."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    names: list[str] = []
    if figures:
        fig_dir = out_dir / "figures"
        fig_dir.mkdir(exist_ok=True)
        for name, render in FIGURES:
            if name == "ablation.png" and not evaluation.report.get("ablation"):
                continue
            if name == "evasion.png" and "ml_only" not in evaluation.report.get("evasion", {}):
                continue
            written.append(render(evaluation, fig_dir / name))
            names.append(name)
    # No wall-clock timestamp: provenance is the dataset SHA-256, library versions and configuration, so
    # the same data and seed reproduce every report byte for byte.
    documents = {
        "evaluation.json": evaluation.report,
        "training.json": evaluation.report["training"],
        "clusters.json": evaluation.unsupervised.to_dict(),
        "feature_importance.json": {
            "scoring": evaluation.report["importance"]["scoring"],
            "model_candidate": evaluation.report["training"]["selected"]["candidate"],
            "features": [
                {"feature": f["feature"], "group": f["group"], "importance": f["importance"]}
                for f in evaluation.report["importance"]["features"]
            ],
        },
    }
    for name, payload in documents.items():
        path = out_dir / name
        path.write_text(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
        written.append(path)
    markdown = out_dir / "EVALUATION.md"
    markdown.write_text(render_markdown(evaluation, names), encoding="utf-8")
    written.append(markdown)
    return written
