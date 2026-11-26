"""Risk heat map for the ISO/IEC 27005:2022 risk assessment of PayCheck (CITY2162 C2).

Reads ``docs/governance/risk_register.csv`` and draws two 5 x 5 likelihood x impact grids - inherent risk (before
treatment) and residual risk (after the implemented treatment) - with every cell coloured by its level of risk from
NIST SP 800-30 Rev. 1, Table I-2 (Appendix I, p. I-1), and the risk identifiers written in the cell they occupy.

The script is the single source of truth for the level computation: it recomputes Table I-2 for every row and fails
if a level written in the CSV disagrees, so the register, the report and the figure cannot drift apart.

Usage (from the repository root)::

    python docs/governance/scripts/heatmap.py            # writes docs/governance/figures/risk_heatmap.png
    python docs/governance/scripts/heatmap.py --csv other.csv --out /tmp/heatmap.png

Deliberately light (one figure, no pandas/seaborn): matplotlib with the Agg backend only.
"""

from __future__ import annotations

import argparse
import csv
import sys
import textwrap
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless, no display server needed
import matplotlib.pyplot as plt  # after matplotlib.use(): the backend must be chosen first
from matplotlib.patches import Patch, Rectangle

HERE = Path(__file__).resolve().parent
DEFAULT_CSV = HERE.parent / "risk_register.csv"
DEFAULT_OUT = HERE.parent / "figures" / "risk_heatmap.png"

SCALE = ("Very Low", "Low", "Moderate", "High", "Very High")  # NIST SP 800-30 Rev. 1 qualitative values, 1..5
ABBREV = {"Very Low": "VL", "Low": "L", "Moderate": "M", "High": "H", "Very High": "VH"}

# NIST SP 800-30 Rev. 1, Table I-2 "Assessment scale - level of risk (combination of likelihood and impact)".
# Rows: likelihood 1 (Very Low) .. 5 (Very High); columns: impact 1 (Very Low) .. 5 (Very High).
TABLE_I2: dict[int, tuple[str, ...]] = {
    5: ("Very Low", "Low", "Moderate", "High", "Very High"),
    4: ("Very Low", "Low", "Moderate", "High", "Very High"),
    3: ("Very Low", "Low", "Moderate", "Moderate", "High"),
    2: ("Very Low", "Low", "Low", "Low", "Moderate"),
    1: ("Very Low", "Very Low", "Very Low", "Low", "Low"),
}

# Ordinal single-hue (blue) ramp, light -> dark. Validated with the dataviz skill's validate_palette.js
# (--mode light --ordinal: monotone lightness, adjacent dL >= 0.06, light end 2.06:1 against white, hue spread 7 deg).
# Colour is never the only cue: every cell also prints the level abbreviation.
COLOURS = {"Very Low": "#84b9f3", "Low": "#519ced", "Moderate": "#257de0", "High": "#1b64be", "Very High": "#0e3d7e"}
TEXT_ON = {"Very Low": "#000000", "Low": "#000000", "Moderate": "#ffffff", "High": "#ffffff", "Very High": "#ffffff"}


def level(likelihood: int, impact: int) -> str:
    if likelihood not in TABLE_I2 or not 1 <= impact <= 5:
        raise ValueError(f"likelihood and impact must be integers 1..5, got {likelihood}, {impact}")
    return TABLE_I2[likelihood][impact - 1]


def load(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise SystemExit(f"{path}: no rows")
    problems = []
    for row in rows:
        for phase in ("before", "after", "target"):
            computed = level(int(row[f"likelihood_{phase}"]), int(row[f"impact_{phase}"]))
            if row[f"level_{phase}"] != computed:
                problems.append(f"{row['risk_id']} {phase}: CSV says {row[f'level_{phase}']!r}, Table I-2 gives {computed!r}")
    if problems:
        raise SystemExit("risk register inconsistent with NIST SP 800-30 Table I-2:\n  " + "\n  ".join(problems))
    return rows


def draw_panel(ax: plt.Axes, rows: list[dict[str, str]], phase: str, title: str) -> None:
    cells: dict[tuple[int, int], list[str]] = {}
    for row in rows:
        key = (int(row[f"likelihood_{phase}"]), int(row[f"impact_{phase}"]))
        cells.setdefault(key, []).append(row["risk_id"])
    for likelihood in range(1, 6):
        for impact in range(1, 6):
            lvl = level(likelihood, impact)
            # 2 px-style surface gap between fills: draw each cell slightly inset on a white background.
            ax.add_patch(Rectangle((impact - 0.5 + 0.02, likelihood - 0.5 + 0.02), 0.96, 0.96,
                                   facecolor=COLOURS[lvl], edgecolor="none"))
            ink = TEXT_ON[lvl]
            ax.text(impact + 0.44, likelihood + 0.42, ABBREV[lvl], ha="right", va="top", fontsize=7, color=ink,
                    alpha=0.85)
            ids = cells.get((likelihood, impact), [])
            if ids:
                label = "\n".join(textwrap.wrap(" ".join(ids), width=12))
                ax.text(impact, likelihood - 0.04, label, ha="center", va="center", fontsize=7.6, color=ink,
                        fontweight="bold", linespacing=1.15)
    ax.set_xlim(0.5, 5.5)
    ax.set_ylim(0.5, 5.5)
    ax.set_xticks(range(1, 6), [f"{i}\n{s}" for i, s in enumerate(SCALE, start=1)], fontsize=8)
    ax.set_yticks(range(1, 6), [f"{s} {i}" for i, s in enumerate(SCALE, start=1)], fontsize=8)
    ax.set_xlabel("Impact (NIST SP 800-30 Rev. 1, Table H-3)", fontsize=9)
    ax.set_ylabel("Likelihood (Tables G-2/G-3, overall G-5)", fontsize=9)
    ax.set_title(title, fontsize=10.5, pad=8)
    ax.set_aspect("equal")
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)


def summary(rows: list[dict[str, str]], phase: str) -> str:
    counts = Counter(row[f"level_{phase}"] for row in rows)
    return ", ".join(f"{ABBREV[s]} {counts.get(s, 0)}" for s in reversed(SCALE))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--dpi", type=int, default=170)
    args = parser.parse_args(argv)

    rows = load(args.csv)
    fig, axes = plt.subplots(1, 2, figsize=(12.6, 6.6), constrained_layout=True)
    draw_panel(axes[0], rows, "before", f"Inherent risk - before treatment  ({summary(rows, 'before')})")
    draw_panel(axes[1], rows, "after", f"Residual risk - after implemented treatment  ({summary(rows, 'after')})")
    fig.suptitle(f"PayCheck information-security risk register ({len(rows)} risk scenarios, ISO/IEC 27005:2022) - "
                 "level of risk per NIST SP 800-30 Rev. 1 Table I-2", fontsize=11.5)
    handles = [Patch(facecolor=COLOURS[s], label=f"{s} ({ABBREV[s]})") for s in SCALE]
    fig.legend(handles=handles, loc="lower center", ncol=5, frameon=False, fontsize=8.5,
               bbox_to_anchor=(0.5, -0.045), title="Level of risk", title_fontsize=8.5)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.out, dpi=args.dpi, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"wrote {args.out} ({len(rows)} risks)")
    for phase in ("before", "after", "target"):
        print(f"  {phase:>6}: {summary(rows, phase)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
