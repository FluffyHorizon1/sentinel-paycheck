"""PCTREE/1 writer and parser: round trips, the shared malformed corpus and resource limits."""

from __future__ import annotations

import math

import numpy as np
import paycheck_tests_support as support
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from paycheck.ml.model_format import (
    MAX_FILE_BYTES,
    ModelFormatError,
    Tree,
    TreeModel,
    _parse_float,
    parse_pctree,
    write_pctree,
)

NAMES = support.CORPUS_NAMES
MALFORMED = sorted((support.CORPUS_DIR / "malformed").glob("*.pctree"))
VALID = sorted((support.CORPUS_DIR / "valid").glob("*.pctree"))


def _leaf_tree(value: float) -> Tree:
    return Tree(feature=[-1], threshold=[0.0], left=[-1], right=[-1], value=[value])


def _stump(feature: int, threshold: float, values: tuple[float, float, float]) -> Tree:
    return Tree(feature=[feature, -1, -1], threshold=[threshold, 0.0, 0.0], left=[1, -1, -1], right=[2, -1, -1],
                value=list(values))


def test_corpus_present() -> None:
    assert len(MALFORMED) >= 100
    assert len(VALID) >= 10


@pytest.mark.security
@pytest.mark.parametrize("path", MALFORMED, ids=lambda p: p.stem)
def test_malformed_corpus_rejected(path) -> None:
    data = path.read_bytes()
    with pytest.raises(ModelFormatError) as info:
        parse_pctree(data, expected_features=NAMES)
    message = str(info.value)
    assert len(message) < 120
    for token in (b"garbage", b"xgb", b"median", b"platt", b"infinity", b"SECRET"):  # never echoes input
        if token in data:
            assert token.decode() not in message


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.stem)
def test_valid_corpus_accepted_and_canonical_round_trip(path) -> None:
    model = parse_pctree(path.read_bytes(), expected_features=NAMES)
    again = parse_pctree(write_pctree(model), expected_features=NAMES)
    assert again.same_as(model)


def test_expected_features_by_count_and_names() -> None:
    text = (support.CORPUS_DIR / "valid" / "rf_small.pctree").read_text()
    assert parse_pctree(text, expected_features=3).n_features == 3
    with pytest.raises(ModelFormatError, match="feature count"):
        parse_pctree(text, expected_features=4)
    with pytest.raises(ModelFormatError, match="feature names"):
        parse_pctree(text, expected_features=("f0", "f2", "f1"))
    with pytest.raises(TypeError):
        parse_pctree(text, expected_features="f0f1f2")
    with pytest.raises(TypeError):
        parse_pctree(text, expected_features=True)


@pytest.mark.security
def test_size_limit_checked_before_parsing() -> None:
    with pytest.raises(ModelFormatError, match="64 MiB"):
        parse_pctree(b"P" * (MAX_FILE_BYTES + 1), expected_features=NAMES)
    with pytest.raises(ModelFormatError, match="64 MiB"):
        parse_pctree("P" * (MAX_FILE_BYTES + 1), expected_features=NAMES)


@pytest.mark.security
def test_tree_and_node_count_limits() -> None:
    head = "PCTREE 1\nkind rf\nn_features 3\nfeature 0 f0\nfeature 1 f1\nfeature 2 f2\naggregation mean\n" \
           "base_score 0.0\nmax_samples 0\ncalibration none 0\n"
    forest = lambda n: head + f"n_trees {n}\n" + "".join(  # noqa: E731
        f"tree {i} 1\nnode 0 -1 0.0 -1 -1 0.5\n" for i in range(n)) + "end\n"
    assert parse_pctree(forest(2000), expected_features=NAMES).n_trees == 2000
    with pytest.raises(ModelFormatError, match="tree count"):
        parse_pctree(forest(2001), expected_features=NAMES)
    # maximal chain: 65,535 nodes, 32,767 splits deep - accepted; one more node - rejected
    nodes = []
    for i in range(65535):
        if i % 2 == 0 and i + 2 < 65535:
            nodes.append(f"node {i} 0 {i // 2}.0 {i + 1} {i + 2} 0.5")
        else:
            nodes.append(f"node {i} -1 0.0 -1 -1 {'1.0' if i == 65534 else '0.0'}")
    chain = head + "n_trees 1\ntree 0 65535\n" + "\n".join(nodes) + "\nend\n"
    model = parse_pctree(chain, expected_features=NAMES)
    assert model.trees[0].n_nodes == 65535
    with pytest.raises(ModelFormatError, match="node count"):
        parse_pctree(chain.replace("tree 0 65535", "tree 0 65536"), expected_features=NAMES)


@pytest.mark.security
def test_declared_counts_do_not_drive_allocation() -> None:
    text = (support.CORPUS_DIR / "valid" / "rf_small.pctree").read_text().replace("tree 1 3", "tree 1 65535")
    with pytest.raises(ModelFormatError, match="end of file"):
        parse_pctree(text, expected_features=NAMES)


def test_writer_refuses_invalid_models() -> None:
    bad = TreeModel(kind="rf", feature_names=("f0", "f1", "f2"), trees=(_stump(0, 0.5, (0.5, 0.2, 1.5)),))
    with pytest.raises(ModelFormatError, match=r"\[0, 1\]"):
        write_pctree(bad)
    cyclic = TreeModel(kind="gb", feature_names=("f0",),
                       trees=(Tree(feature=[0, -1, -1], threshold=[0.0, 0.0, 0.0], left=[0, -1, -1],
                                   right=[2, -1, -1], value=[0.0, 0.0, 0.0]),))
    with pytest.raises(ModelFormatError, match="greater than its parent"):
        write_pctree(cyclic)


def test_tree_arrays_are_read_only_and_int32_safe() -> None:
    tree = _stump(1, 0.25, (0.5, 0.25, 0.75))
    with pytest.raises(ValueError, match="read-only"):
        tree.value[0] = 0.0
    with pytest.raises(ModelFormatError, match="int32"):
        Tree(feature=np.array([2**40, -1, -1]), threshold=[0.0] * 3, left=[1, -1, -1], right=[2, -1, -1], value=[0.0] * 3)
    with pytest.raises(ModelFormatError, match="integer dtype"):
        Tree(feature=[0.5, -1, -1], threshold=[0.0] * 3, left=[1, -1, -1], right=[2, -1, -1], value=[0.0] * 3)


def test_calibration_rules() -> None:
    base = dict(kind="gb", feature_names=("f0",), trees=(_leaf_tree(0.1),))
    TreeModel(**base, calibration=((0.0, 0.5, 1.0), (0.0, 0.5, 1.0))).validate()
    TreeModel(**base, calibration=((0.3,), (0.7,))).validate()
    for calibration, message in (
        (((0.0, 0.0), (0.1, 0.2)), "strictly increasing"),
        (((0.0, 1.0), (0.5, 0.4)), "non-decreasing"),
        (((0.0, 1.0), (0.0, 1.5)), r"\[0, 1\]"),
        (((0.0, 5e-324), (0.0, 1.0)), "slope"),
        (((0.0, math.nan), (0.0, 1.0)), "finite"),
        (((), ()), "breakpoints"),
    ):
        with pytest.raises(ModelFormatError, match=message):
            TreeModel(**base, calibration=calibration).validate()
    with pytest.raises(ModelFormatError, match="only defined"):
        TreeModel(kind="iforest", feature_names=("f0",), trees=(_leaf_tree(1.0),), max_samples=8,
                  calibration=((0.0,), (0.0,))).validate()


finite = st.floats(allow_nan=False, allow_infinity=False, width=64)


@settings(max_examples=300, deadline=None)
@given(finite)
def test_repr_round_trip_is_exact(value: float) -> None:
    parsed = _parse_float(repr(value), 1)
    assert parsed == value
    assert math.copysign(1.0, parsed) == math.copysign(1.0, value)


@settings(max_examples=60, deadline=None)
@given(
    st.lists(st.tuples(st.integers(0, 2), finite, st.floats(0.0, 1.0), st.floats(0.0, 1.0), st.floats(0.0, 1.0)),
             min_size=1, max_size=8)
)
def test_round_trip_property(stumps) -> None:
    trees = tuple(_stump(f, t, (a, b, c)) for f, t, a, b, c in stumps)
    model = TreeModel(kind="rf", feature_names=NAMES, trees=trees)
    assert parse_pctree(write_pctree(model), expected_features=NAMES).same_as(model)
