"""Shared PCTREE/1 test corpus: valid seeds and malformed inputs for BOTH parsers.

The files under ``native/tests/corpus/{valid,malformed}`` are consumed by the C++ unit tests
(``native/tests/test_pctree.cpp``), the C++ fuzz replay driver and the Python suites
(``tests/ml_serving``, ``tests/native``). Regenerate with::

    python tests/native/pctree_corpus.py

``tests/native/test_native_parity.py::test_corpus_on_disk_is_current`` fails if the files drift from
this generator. Every case uses three features named ``f0, f1, f2``; malformed cases must be rejected
when parsed against that schema.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

CORPUS_DIR = Path(__file__).resolve().parents[2] / "native" / "tests" / "corpus"
FEATURE_NAMES = ("f0", "f1", "f2")

_HEADER = "n_features 3\nfeature 0 f0\nfeature 1 f1\nfeature 2 f2\n"

RF = (
    "PCTREE 1\nkind rf\n" + _HEADER + "aggregation mean\nbase_score 0.0\nmax_samples 0\n"
    "calibration isotonic 3\ncal 0.1 0.05\ncal 0.5 0.4\ncal 0.9 0.95\n"
    "n_trees 2\n"
    "tree 0 5\n"
    "node 0 0 0.5 1 2 0.4\n"
    "node 1 -1 0.0 -1 -1 0.1\n"
    "node 2 1 -1.25 3 4 0.7\n"
    "node 3 -1 0.0 -1 -1 0.2\n"
    "node 4 -1 0.0 -1 -1 0.9\n"
    "tree 1 3\n"
    "node 0 2 0.1 1 2 0.5\n"
    "node 1 -1 0.0 -1 -1 0.25\n"
    "node 2 -1 0.0 -1 -1 0.75\n"
    "end\n"
)

GB = (
    "PCTREE 1\nkind gb\n" + _HEADER + "aggregation sum_logit\nbase_score -0.5\nmax_samples 0\ncalibration none 0\n"
    "n_trees 2\n"
    "tree 0 3\n"
    "node 0 1 2.5 1 2 0.01\n"
    "node 1 -1 0.0 -1 -1 -0.2\n"
    "node 2 -1 0.0 -1 -1 0.3\n"
    "tree 1 5\n"
    "node 0 0 0.1 1 2 0.0\n"
    "node 1 2 -3.0 3 4 -0.05\n"
    "node 2 -1 0.0 -1 -1 0.25\n"
    "node 3 -1 0.0 -1 -1 -0.1\n"
    "node 4 -1 0.0 -1 -1 0.0\n"
    "end\n"
)

IFOREST = (
    "PCTREE 1\nkind iforest\n" + _HEADER + "aggregation iforest\nbase_score 0.0\nmax_samples 256\ncalibration none 0\n"
    "n_trees 2\n"
    "tree 0 3\n"
    "node 0 0 0.0 1 2 1.0\n"
    "node 1 -1 0.0 -1 -1 1.0\n"
    "node 2 -1 0.0 -1 -1 5.5\n"
    "tree 1 1\n"
    "node 0 -1 0.0 -1 -1 3.0\n"
    "end\n"
)


class _SplitMix64:
    """Deterministic PRNG (same algorithm as the C++ tests); not for security use."""

    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return z ^ (z >> 31)

    def uniform(self) -> float:
        return (self.next() >> 11) / float(1 << 53)


def _c(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + 0.5772156649015329) - 2.0 * (n - 1.0) / n


def _node_value(rng: _SplitMix64, kind: str, depth: int, n_samples: int, *, leaf: bool) -> float:
    if kind == "rf":
        return rng.uniform()
    if kind == "gb":
        return (rng.uniform() - 0.5) * (0.4 if leaf else 0.2)
    return depth + _c(n_samples)


def _random_tree(rng: _SplitMix64, kind: str, max_depth: int) -> list[str]:
    """Depth-first construction, so every child id is larger than its parent's."""
    nodes: list[str] = []

    def build(depth: int, n_samples: int) -> int:
        node_id = len(nodes)
        nodes.append("")
        if depth >= max_depth or n_samples < 2 or rng.uniform() < 0.2:
            value = _node_value(rng, kind, depth, n_samples, leaf=True)
            nodes[node_id] = f"node {node_id} -1 0.0 -1 -1 {value!r}"
            return node_id
        feature = rng.next() % 3
        threshold = (rng.uniform() - 0.5) * 4.0
        if rng.next() % 2:  # half of the thresholds are short decimals, half full-precision doubles
            threshold = float(f"{threshold:.7g}")
        split = max(1, int(n_samples * rng.uniform()))
        left = build(depth + 1, split)
        right = build(depth + 1, max(1, n_samples - split))
        value = _node_value(rng, kind, depth, n_samples, leaf=False)
        nodes[node_id] = f"node {node_id} {feature} {threshold!r} {left} {right} {value!r}"
        return node_id

    build(0, 128)
    return nodes


def random_model(kind: str, *, seed: int, n_trees: int, max_depth: int, calibrated: bool) -> str:
    """A random but valid model over f0..f2, written in canonical (repr) form."""
    rng = _SplitMix64(seed)
    lines = ["PCTREE 1", f"kind {kind}", "n_features 3", "feature 0 f0", "feature 1 f1", "feature 2 f2"]
    lines.append("aggregation " + {"rf": "mean", "gb": "sum_logit", "iforest": "iforest"}[kind])
    lines.append("base_score " + (repr(rng.uniform() - 0.5) if kind == "gb" else "0.0"))
    lines.append("max_samples " + ("128" if kind == "iforest" else "0"))
    if calibrated:
        k = 5
        xs = sorted({round(rng.uniform(), 6) for _ in range(k)})
        ys = sorted(round(rng.uniform(), 6) for _ in xs)
        lines.append(f"calibration isotonic {len(xs)}")
        lines.extend(f"cal {x!r} {y!r}" for x, y in zip(xs, ys, strict=True))
    else:
        lines.append("calibration none 0")
    lines.append(f"n_trees {n_trees}")
    for t in range(n_trees):
        nodes = _random_tree(rng, kind, max_depth)
        lines.append(f"tree {t} {len(nodes)}")
        lines.extend(nodes)
    lines.append("end")
    return "\n".join(lines) + "\n"


def _gb_stumps(base: str, trees: list[tuple[str, str, str]]) -> str:
    """gb over f0..f2; every tree is a stump on f0 at 0.5 with node values (root, left leaf, right leaf)."""
    body = "".join(
        f"tree {i} 3\nnode 0 0 0.5 1 2 {root}\nnode 1 -1 0.0 -1 -1 {left}\nnode 2 -1 0.0 -1 -1 {right}\n"
        for i, (root, left, right) in enumerate(trees)
    )
    return ("PCTREE 1\nkind gb\n" + _HEADER + f"aggregation sum_logit\nbase_score {base}\nmax_samples 0\n"
            f"calibration none 0\nn_trees {len(trees)}\n" + body + "end\n")


def _leaves(kind: str, values: list[str], *, base: str = "0.0") -> str:
    """Single-leaf trees (kind gb or iforest) with the given leaf values."""
    gb = kind == "gb"
    body = "".join(f"tree {i} 1\nnode 0 -1 0.0 -1 -1 {value}\n" for i, value in enumerate(values))
    return (f"PCTREE 1\nkind {kind}\n" + _HEADER + f"aggregation {'sum_logit' if gb else 'iforest'}\n"
            f"base_score {base}\nmax_samples {0 if gb else 256}\ncalibration none 0\nn_trees {len(values)}\n"
            + body + "end\n")


# Output bound (B8): W = |base| + sum_t (2 I_t + 1) max|v| must be <= 1e30. 3.333333333333333e+29 is fl(1e30 / 3):
# 3 * it rounds to exactly 1e30, 3 * its successor (3.333333333333334e+29) to 1.0000000000000002e+30.
_AT_BOUND_THIRD = "3.333333333333333e+29"
_OVER_BOUND_THIRD = "3.333333333333334e+29"


def valid_cases() -> dict[str, bytes]:
    single_leaf = RF.replace(
        "tree 1 3\nnode 0 2 0.1 1 2 0.5\nnode 1 -1 0.0 -1 -1 0.25\nnode 2 -1 0.0 -1 -1 0.75\n",
        "tree 1 1\nnode 0 -1 0.0 -1 -1 0.5\n",
    )
    cases = {
        "rf_small": RF,
        "gb_small": GB,
        "iforest_small": IFOREST,
        "rf_single_leaf_tree": single_leaf,
        "rf_random": random_model("rf", seed=1, n_trees=12, max_depth=6, calibrated=True),
        "gb_random": random_model("gb", seed=2, n_trees=20, max_depth=4, calibrated=True),
        "gb_random_uncalibrated": random_model("gb", seed=3, n_trees=8, max_depth=5, calibrated=False),
        "iforest_random": random_model("iforest", seed=4, n_trees=16, max_depth=7, calibrated=False),
        "subnormal_values": GB.replace("node 4 -1 0.0 -1 -1 0.0", "node 4 -1 0.0 -1 -1 5e-324"),
        "negative_zero_leaf_threshold": GB.replace("node 1 -1 0.0 -1 -1 -0.2", "node 1 -1 -0.0 -1 -1 -0.2"),
        "exponent_forms": GB.replace("base_score -0.5", "base_score -5E-1").replace("2.5 1 2 0.01", "25e-1 1 2 1e-02"),
        # huge but finite, and exactly at the output bound: accepted, every output finite
        "gb_at_output_bound": _gb_stumps("0.0", [("0.0", _AT_BOUND_THIRD, "-" + _AT_BOUND_THIRD)]),
        "gb_huge_finite_values": _gb_stumps("1e20", [("-1e20", "1e21", "-1e21"), ("1e21", "-1e20", "1e20")]),
        "iforest_at_output_bound": _leaves("iforest", ["5e29", "5e29"]),
    }
    return {name: text.encode("ascii") for name, text in cases.items()}


def _many_trees(count: int) -> str:
    head = RF.split("n_trees 2\n")[0].replace(
        "calibration isotonic 3\ncal 0.1 0.05\ncal 0.5 0.4\ncal 0.9 0.95\n", "calibration none 0\n"
    )
    body = "".join(f"tree {i} 1\nnode 0 -1 0.0 -1 -1 0.5\n" for i in range(count))
    return head + f"n_trees {count}\n" + body + "end\n"


def malformed_cases() -> dict[str, bytes]:
    rf, gb, iso = RF, GB, IFOREST
    t0_node2 = "node 2 1 -1.25 3 4 0.7"
    t0_node0 = "node 0 0 0.5 1 2 0.4"
    text_cases: dict[str, str] = {
        # framing and lexical structure
        "empty": "",
        "only_newline": "\n",
        "magic_version": rf.replace("PCTREE 1", "PCTREE 2"),
        "magic_case": rf.replace("PCTREE 1", "pctree 1"),
        "magic_extra_token": rf.replace("PCTREE 1", "PCTREE 1 x"),
        "no_final_newline": rf[:-1],
        "crlf": rf.replace("\n", "\r\n"),
        "tab_separator": rf.replace("kind rf", "kind\trf"),
        "double_space": rf.replace("kind rf", "kind  rf"),
        "leading_space": rf.replace("kind rf", " kind rf"),
        "trailing_space": rf.replace("kind rf", "kind rf "),
        "blank_line_inside": rf.replace("n_trees 2\n", "n_trees 2\n\n"),
        "trailing_garbage": rf + "garbage\n",
        "trailing_blank_line": rf + "\n",
        "trailing_bytes": rf + "x",
        "end_twice": rf + "end\n",
        "end_missing": rf.replace("end\n", ""),
        "end_with_argument": rf.replace("end\n", "end 0\n"),
        "nul_byte": rf.replace("kind rf", "kind rf\x00"),
        # header
        "unknown_kind": rf.replace("kind rf", "kind xgb"),
        "kind_missing_value": rf.replace("kind rf", "kind"),
        "aggregation_mismatch": rf.replace("aggregation mean", "aggregation sum_logit"),
        "aggregation_unknown": rf.replace("aggregation mean", "aggregation median"),
        "n_features_zero": rf.replace("n_features 3", "n_features 0"),
        "n_features_negative": rf.replace("n_features 3", "n_features -3"),
        "n_features_mismatch": rf.replace("n_features 3", "n_features 4").replace(
            "feature 2 f2\n", "feature 2 f2\nfeature 3 f3\n"
        ),
        "n_features_declared_without_records": rf.replace("n_features 3", "n_features 5"),
        "feature_out_of_order": rf.replace("feature 0 f0\nfeature 1 f1", "feature 1 f0\nfeature 0 f1"),
        "feature_name_uppercase": rf.replace("feature 0 f0", "feature 0 F0"),
        "feature_name_dash": rf.replace("feature 0 f0", "feature 0 f-0"),
        "feature_name_digit_first": rf.replace("feature 0 f0", "feature 0 0f"),
        "feature_name_too_long": rf.replace("feature 0 f0", "feature 0 " + "a" * 65),
        "feature_name_duplicate": rf.replace("feature 1 f1", "feature 1 f0"),
        "feature_names_wrong_schema": rf.replace("feature 2 f2", "feature 2 g2"),
        "feature_index_leading_zero": rf.replace("feature 1 f1", "feature 01 f1"),
        # numbers
        "base_score_nan": gb.replace("base_score -0.5", "base_score nan"),
        "base_score_inf": gb.replace("base_score -0.5", "base_score inf"),
        "base_score_infinity_word": gb.replace("base_score -0.5", "base_score infinity"),
        "base_score_overflow": gb.replace("base_score -0.5", "base_score 1e400"),
        "base_score_underflow": gb.replace("base_score -0.5", "base_score 2e-324"),
        "base_score_plus_sign": gb.replace("base_score -0.5", "base_score +0.5"),
        "base_score_leading_dot": gb.replace("base_score -0.5", "base_score .5"),
        "base_score_trailing_dot": gb.replace("base_score -0.5", "base_score 5."),
        "base_score_leading_zero": gb.replace("base_score -0.5", "base_score 00.5"),
        "base_score_hex": gb.replace("base_score -0.5", "base_score 0x1p3"),
        "base_score_underscore": gb.replace("base_score -0.5", "base_score 1_0"),
        "base_score_empty_exponent": gb.replace("base_score -0.5", "base_score 1e"),
        "base_score_too_long": gb.replace("base_score -0.5", "base_score 0." + "1" * 70),
        "base_score_nonzero_rf": rf.replace("base_score 0.0", "base_score 0.5"),
        "base_score_nonzero_iforest": iso.replace("base_score 0.0", "base_score 1.0"),
        "max_samples_rf_nonzero": rf.replace("max_samples 0", "max_samples 5"),
        "max_samples_iforest_zero": iso.replace("max_samples 256", "max_samples 0"),
        "max_samples_iforest_one": iso.replace("max_samples 256", "max_samples 1"),
        "max_samples_negative": iso.replace("max_samples 256", "max_samples -256"),
        "max_samples_leading_zero": iso.replace("max_samples 256", "max_samples 0256"),
        "max_samples_too_large": iso.replace("max_samples 256", "max_samples 2147483648"),
        "max_samples_int64_overflow": iso.replace("max_samples 256", "max_samples 99999999999999999999"),
        "max_samples_float": iso.replace("max_samples 256", "max_samples 256.0"),
        # calibration
        "calibration_unknown_method": rf.replace("calibration isotonic 3", "calibration platt 3"),
        "calibration_none_nonzero": gb.replace("calibration none 0", "calibration none 2"),
        "calibration_isotonic_zero": rf.replace(
            "calibration isotonic 3\ncal 0.1 0.05\ncal 0.5 0.4\ncal 0.9 0.95", "calibration isotonic 0"
        ),
        "calibration_count_short": rf.replace("calibration isotonic 3", "calibration isotonic 4"),
        "calibration_count_long": rf.replace("calibration isotonic 3", "calibration isotonic 2"),
        "calibration_x_duplicate": rf.replace("cal 0.5 0.4", "cal 0.1 0.4"),
        "calibration_x_decreasing": rf.replace("cal 0.9 0.95", "cal 0.3 0.95"),
        "calibration_y_above_one": rf.replace("cal 0.9 0.95", "cal 0.9 1.5"),
        "calibration_y_negative": rf.replace("cal 0.1 0.05", "cal 0.1 -0.05"),
        "calibration_y_decreasing": rf.replace("cal 0.5 0.4", "cal 0.5 0.01"),
        "calibration_y_nan": rf.replace("cal 0.5 0.4", "cal 0.5 nan"),
        "calibration_slope_overflow": rf.replace("cal 0.1 0.05\ncal 0.5 0.4", "cal 0.0 0.05\ncal 5e-324 0.4"),
        "calibration_on_iforest": iso.replace("calibration none 0", "calibration isotonic 1\ncal 0.5 0.5"),
        "calibration_missing_value": rf.replace("cal 0.5 0.4", "cal 0.5"),
        # trees
        "n_trees_zero": rf.replace("n_trees 2", "n_trees 0"),
        "n_trees_count_short": rf.replace("n_trees 2", "n_trees 3"),
        "n_trees_count_long": rf.replace("n_trees 2", "n_trees 1"),
        "n_trees_too_many_declared": rf.replace("n_trees 2", "n_trees 2001"),
        "n_trees_too_many_present": _many_trees(2001),
        "tree_index_wrong": rf.replace("tree 1 3", "tree 5 3"),
        "tree_nodes_zero": rf.replace("tree 1 3", "tree 1 0"),
        "tree_nodes_too_many_declared": rf.replace("tree 1 3", "tree 1 65536"),
        "tree_nodes_count_short": rf.replace("tree 1 3", "tree 1 4"),
        "tree_nodes_count_long": rf.replace("tree 1 3", "tree 1 2"),
        "tree_nodes_huge_declared": rf.replace("tree 1 3", "tree 1 4294967296"),
        # nodes
        "node_id_out_of_order": rf.replace("node 1 -1 0.0 -1 -1 0.1\nnode 2", "node 2 -1 0.0 -1 -1 0.1\nnode 1"),
        "node_child_equals_parent": rf.replace(t0_node0, "node 0 0 0.5 0 2 0.4"),
        "node_child_before_parent_cycle": rf.replace(t0_node2, "node 2 1 -1.25 1 4 0.7"),
        "node_child_out_of_range": rf.replace(t0_node2, "node 2 1 -1.25 3 5 0.7"),
        "node_child_far_out_of_range": rf.replace(t0_node2, "node 2 1 -1.25 3 65536 0.7"),
        "node_left_equals_right": rf.replace(t0_node2, "node 2 1 -1.25 3 3 0.7"),
        "node_shared_child_dag": rf.replace(
            "tree 0 5\nnode 0 0 0.5 1 2 0.4\nnode 1 -1 0.0 -1 -1 0.1\nnode 2 1 -1.25 3 4 0.7",
            "tree 0 5\nnode 0 0 0.5 1 2 0.4\nnode 1 2 0.3 3 4 0.1\nnode 2 1 -1.25 3 4 0.7",
        ),
        "node_unreachable": rf.replace("tree 1 3", "tree 1 4").replace(
            "node 2 -1 0.0 -1 -1 0.75\n", "node 2 -1 0.0 -1 -1 0.75\nnode 3 -1 0.0 -1 -1 0.75\n"
        ),
        "node_feature_out_of_range": rf.replace(t0_node0, "node 0 3 0.5 1 2 0.4"),
        "node_feature_huge": rf.replace(t0_node0, "node 0 70000 0.5 1 2 0.4"),
        "node_feature_minus_two": rf.replace(t0_node0, "node 0 -2 0.5 1 2 0.4"),
        "node_feature_minus_zero": rf.replace(t0_node0, "node 0 -0 0.5 1 2 0.4"),
        "node_internal_with_leaf_child": rf.replace(t0_node0, "node 0 0 0.5 -1 2 0.4"),
        "node_leaf_with_children": rf.replace("node 1 -1 0.0 -1 -1 0.1", "node 1 -1 0.0 3 4 0.1"),
        "node_leaf_nonzero_threshold": rf.replace("node 1 -1 0.0 -1 -1 0.1", "node 1 -1 0.5 -1 -1 0.1"),
        "node_threshold_nan": rf.replace(t0_node0, "node 0 0 nan 1 2 0.4"),
        "node_threshold_inf": rf.replace(t0_node0, "node 0 0 -inf 1 2 0.4"),
        "node_threshold_overflow": rf.replace(t0_node0, "node 0 0 1e309 1 2 0.4"),
        "node_value_nan": rf.replace("node 4 -1 0.0 -1 -1 0.9", "node 4 -1 0.0 -1 -1 nan"),
        "node_value_inf": gb.replace("node 2 -1 0.0 -1 -1 0.3", "node 2 -1 0.0 -1 -1 inf"),
        "node_value_rf_above_one": rf.replace("node 4 -1 0.0 -1 -1 0.9", "node 4 -1 0.0 -1 -1 1.5"),
        "node_value_rf_negative": rf.replace("node 4 -1 0.0 -1 -1 0.9", "node 4 -1 0.0 -1 -1 -0.1"),
        "node_value_iforest_negative": iso.replace("node 2 -1 0.0 -1 -1 5.5", "node 2 -1 0.0 -1 -1 -5.5"),
        "node_too_many_tokens": rf.replace(t0_node0, t0_node0 + " 7"),
        "node_too_few_tokens": rf.replace(t0_node0, "node 0 0 0.5 1 2"),
        "node_keyword_wrong": rf.replace(t0_node0, "nod 0 0 0.5 1 2 0.4"),
        "node_id_leading_zero": rf.replace("node 1 -1 0.0 -1 -1 0.1", "node 01 -1 0.0 -1 -1 0.1"),
        "node_child_plus_sign": rf.replace(t0_node0, "node 0 0 0.5 +1 2 0.4"),
        "truncated_mid_node": rf[: rf.index(t0_node2) + 9],
        "truncated_before_end": rf[: rf.index("end\n")],
        "truncated_after_header": rf[: rf.index("n_trees")],
        # output bound: every value finite, worst-case output not (review B8; the first is its proof of concept)
        "output_bound_gb_overflow_poc": _gb_stumps("0.0", [("-1e308", "1e308", "-1e308"), ("-1e308", "1e308", "-1e308"),
                                                           ("1e308", "-1e308", "1e308")]),
        "output_bound_gb_leaf_one_ulp_over": _leaves("gb", ["1.0000000000000002e+30"]),
        "output_bound_gb_base_one_ulp_over": _leaves("gb", ["0.0"], base="-1.0000000000000002e+30"),
        "output_bound_gb_rounded_product_over": _gb_stumps("0.0", [("0.0", _OVER_BOUND_THIRD, "0.0")]),
        "output_bound_gb_internal_value": _gb_stumps("0.0", [("4e29", "0.0", "0.0")]),
        "output_bound_gb_sum_over_trees": _leaves("gb", ["1.2e27"] * 1000),
        "output_bound_iforest_sum": _leaves("iforest", ["1e30", "1e30"]),
        "output_bound_iforest_dbl_max": _leaves("iforest", ["1.7976931348623157e+308"] * 2),
    }
    cases = {name: text.encode("latin-1") for name, text in text_cases.items()}
    cases["non_ascii_feature_name"] = rf.replace("feature 0 f0", "feature 0 fé").encode("utf-8")
    cases["non_ascii_high_byte"] = rf.encode("ascii").replace(b"kind rf", b"kind r\xff")
    cases["utf8_bom"] = b"\xef\xbb\xbf" + rf.encode("ascii")
    return cases


def write_corpus(root: Path = CORPUS_DIR) -> None:
    for sub, cases in (("valid", valid_cases()), ("malformed", malformed_cases())):
        directory = root / sub
        directory.mkdir(parents=True, exist_ok=True)
        for stale in directory.glob("*.pctree"):
            stale.unlink()
        for name, data in cases.items():
            (directory / f"{name}.pctree").write_bytes(data)


if __name__ == "__main__":
    write_corpus(Path(sys.argv[1]) if len(sys.argv) > 1 else CORPUS_DIR)
    print(f"wrote {len(valid_cases())} valid and {len(malformed_cases())} malformed cases to {CORPUS_DIR}")
