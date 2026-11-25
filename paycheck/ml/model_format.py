"""PCTREE/1: the plain-text, signed tree-ensemble model format (normative spec: ``docs/specs/MODEL_FORMAT.md``).

This module owns the in-memory representation (:class:`TreeModel`), the canonical writer
(:func:`write_pctree`) and the strict, bounded parser (:func:`parse_pctree`). The C++17 parser in
``native/include/paycheck/pctree.hpp`` implements *the same language*: both parsers accept exactly the
same inputs (this is verified by a shared malformed corpus and by differential mutation testing,
``tests/native``), so a file can never mean one thing to the Python scorer and another to the native
scorer (CWE-436, interpretation conflict).

Lexical grammar (stricter than the prose of the spec, identical in both parsers)
--------------------------------------------------------------------------------
* The file is ASCII, at most :data:`MAX_FILE_BYTES` bytes, a sequence of records each terminated by
  ``"\\n"``; nothing may follow the ``end`` record. ``"\\r"``, tabs, empty records, leading, trailing or
  repeated spaces are errors.
* Integers: ``0|[1-9][0-9]*``, with ``-1`` additionally permitted where the grammar allows a leaf marker.
  At most 19 digits.
* Floats: ``-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?``, at most :data:`MAX_NUMBER_TOKEN` characters
  (``repr(float)`` emits this subset). The value must be finite, and a token whose significand has a
  non-zero digit must not round to zero (``2e-324``): ``float()`` and ``std::from_chars`` disagree on such
  underflow (``0.0`` versus ``result_out_of_range``), so both parsers reject it. ``inf``, ``nan``, ``.5``,
  ``5.``, ``+1``, hex floats and digit separators are rejected.
* Feature names: ``[a-z][a-z0-9_]{0,63}``, unique.

Semantic rules (beyond the spec's list, all enforced by both parsers and by the writer)
--------------------------------------------------------------------------------------
* ``kind`` fixes ``aggregation`` (rf -> mean, gb -> sum_logit, iforest -> iforest); ``base_score`` is 0 for
  rf/iforest; ``max_samples`` is 0 for rf/gb and in [2, 2^31-1] for iforest (c(psi) > 0).
* Calibration is only allowed for rf/gb, with 1..65,536 breakpoints: x finite and strictly increasing,
  y in [0, 1] and non-decreasing (an isotonic map of a fraud probability must never invert the ranking),
  and every segment slope finite (no overflow in the interpolation).
* Trees: node ``i`` is the ``i``-th node record; leaves are ``feature=-1, left=right=-1, threshold=0``; an
  internal node has ``0 <= feature < N``, finite threshold, ``i < left, right < n_nodes`` and
  ``left != right``; every node except the root has exactly one parent (a tree, not a DAG, and no
  unreachable "hidden" nodes). Values are finite; rf values lie in [0, 1] (class fractions), iforest values
  are >= 0 (path lengths), which guarantees probabilities in [0, 1] and anomaly scores in [0, 1].
* Output bound: :func:`output_bound` (``W = |base| + sum_t (2 I_t + 1) max_i |v_i|``, evaluated in binary64 in
  tree order) must not exceed :data:`MAX_OUTPUT_BOUND` (1e30). Finite values alone do not make finite outputs
  (``1e308 + 1e308`` is ``inf``); ``W`` bounds the raw sum, the bias and the sum of absolute Saabas
  contributions for *every* input, so every output of an accepted model is finite.

Error messages name the line number and the violated rule only; they never echo file content
(CWE-209 information exposure, CWE-117 log injection).
"""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final, Literal

import numpy as np
import numpy.typing as npt

__all__ = [
    "AGGREGATION_FOR_KIND",
    "MAX_CALIBRATION_POINTS",
    "MAX_FEATURES",
    "MAX_FILE_BYTES",
    "MAX_NODES_PER_TREE",
    "MAX_OUTPUT_BOUND",
    "MAX_SAMPLES_LIMIT",
    "MAX_TREES",
    "Aggregation",
    "Kind",
    "ModelFormatError",
    "Tree",
    "TreeModel",
    "average_path_length",
    "output_bound",
    "parse_pctree",
    "write_pctree",
]

MAGIC: Final = "PCTREE 1"
MAX_FILE_BYTES: Final = 64 * 1024 * 1024
MAX_TREES: Final = 2000
MAX_NODES_PER_TREE: Final = 65535
MAX_FEATURES: Final = 65535  # implementation bound; N must also equal the expected schema
MAX_CALIBRATION_POINTS: Final = 65536
MAX_SAMPLES_LIMIT: Final = 2**31 - 1
MAX_NAME_LENGTH: Final = 64
MAX_NUMBER_TOKEN: Final = 64
MAX_INT_DIGITS: Final = 19
EULER_GAMMA: Final = 0.5772156649015329  # == numpy.euler_gamma, bit for bit
# Limit for output_bound() (== kMaxOutputBound in pctree.hpp). Below FLT_MAX (3.4e38), so every model value and
# output is finite in float32 as well; 278 decimal orders below DBL_MAX, so neither rounding (relative growth
# <= 1.5e-8) nor downstream arithmetic on outputs can overflow; >= 17 orders above any exported model. See
# docs/specs/MODEL_FORMAT.md, "Output bound".
MAX_OUTPUT_BOUND: Final = 1e30

Kind = Literal["rf", "gb", "iforest"]
Aggregation = Literal["mean", "sum_logit", "iforest"]
AGGREGATION_FOR_KIND: Final[dict[str, str]] = {"rf": "mean", "gb": "sum_logit", "iforest": "iforest"}
CALIBRATION_KINDS: Final = frozenset({"rf", "gb"})

_INT = r"0|[1-9][0-9]*"
_CHILD = r"-1|0|[1-9][0-9]*"
_FLOAT = r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?"
_NAME = r"[a-z][a-z0-9_]{0,63}"
_INT_RE: Final = re.compile(_INT)
_FLOAT_RE: Final = re.compile(_FLOAT)
_NAME_RE: Final = re.compile(_NAME)
_FEATURE_RE: Final = re.compile(rf"feature ({_INT}) ({_NAME})")
_CAL_RE: Final = re.compile(rf"cal ({_FLOAT}) ({_FLOAT})")
_TREE_RE: Final = re.compile(rf"tree ({_INT}) ({_INT})")
_NODE_RE: Final = re.compile(rf"node ({_INT}) ({_CHILD}) ({_FLOAT}) ({_CHILD}) ({_CHILD}) ({_FLOAT})")
_NONZERO_DIGITS: Final = frozenset("123456789")


class ModelFormatError(ValueError):
    """A PCTREE/1 document (or an in-memory :class:`TreeModel`) violates the format.

    ``line`` is the 1-based record number when the error comes from the parser. The message is a fixed
    description of the violated rule and never contains bytes from the input.
    """

    def __init__(self, message: str, *, line: int | None = None) -> None:
        self.line = line
        self.rule = message
        super().__init__(f"line {line}: {message}" if line is not None else message)


def average_path_length(n: int) -> float:
    """c(n): average path length of an unsuccessful BST search over ``n`` points (Liu et al., 2008).

    Evaluated exactly as ``sklearn.ensemble._iforest._average_path_length`` does for one element
    (same operation order; ``math.log`` is the C library ``log`` that the C++ scorer also calls).
    """
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    nf = float(n)
    return 2.0 * (math.log(nf - 1.0) + EULER_GAMMA) - 2.0 * (nf - 1.0) / nf


# ---------------------------------------------------------------------------------------------------
# In-memory model
# ---------------------------------------------------------------------------------------------------


_INT32_MIN: Final = -(2**31)
_INT32_MAX: Final = 2**31 - 1


def _frozen_array(values: npt.ArrayLike, dtype: type[np.generic]) -> npt.NDArray[np.generic]:
    """Copy ``values`` into a read-only 1-D array of ``dtype``.

    numpy's array-to-array casts wrap silently (``int64 -> int32``) and truncate (``float -> int``), so
    integer fields must arrive as integers within int32 range; anything else is a format error rather than
    a silently different model.
    """
    source = np.asarray(values)
    if source.ndim != 1:
        raise ModelFormatError("tree arrays must be one-dimensional")
    if dtype is np.int32 and source.size:
        if source.dtype.kind not in "iu":
            raise ModelFormatError("tree index arrays must have an integer dtype")
        if int(source.min()) < _INT32_MIN or int(source.max()) > _INT32_MAX:
            raise ModelFormatError("tree index out of int32 range")
    elif dtype is np.float64 and source.size and source.dtype.kind not in "iuf":
        raise ModelFormatError("tree value arrays must be numeric")
    array = np.array(source, dtype=dtype, copy=True)
    array.setflags(write=False)
    return array


@dataclass(frozen=True, slots=True, eq=False)
class Tree:
    """One decision tree in structure-of-arrays form (node ``i`` is index ``i`` of every array).

    Arrays are copied on construction and made read-only, so a validated model cannot be mutated later.
    """

    feature: npt.NDArray[np.int32]
    threshold: npt.NDArray[np.float64]
    left: npt.NDArray[np.int32]
    right: npt.NDArray[np.int32]
    value: npt.NDArray[np.float64]

    def __post_init__(self) -> None:
        object.__setattr__(self, "feature", _frozen_array(self.feature, np.int32))
        object.__setattr__(self, "threshold", _frozen_array(self.threshold, np.float64))
        object.__setattr__(self, "left", _frozen_array(self.left, np.int32))
        object.__setattr__(self, "right", _frozen_array(self.right, np.int32))
        object.__setattr__(self, "value", _frozen_array(self.value, np.float64))
        n = self.feature.shape[0]
        if not (self.threshold.shape[0] == self.left.shape[0] == self.right.shape[0] == self.value.shape[0] == n):
            raise ModelFormatError("tree arrays must all have the same length")

    @property
    def n_nodes(self) -> int:
        return int(self.feature.shape[0])

    def same_as(self, other: Tree) -> bool:
        """Exact structural and bitwise equality (``-0.0`` and ``0.0`` compare equal, as in the format)."""
        return (
            np.array_equal(self.feature, other.feature)
            and np.array_equal(self.threshold, other.threshold)
            and np.array_equal(self.left, other.left)
            and np.array_equal(self.right, other.right)
            and np.array_equal(self.value, other.value)
        )


@dataclass(frozen=True, slots=True, eq=False)
class TreeModel:
    """A validated-on-demand tree ensemble (see :meth:`validate`).

    ``calibration`` is ``None`` or ``(x_breakpoints, y_breakpoints)``. ``aggregation`` defaults to the value
    implied by ``kind`` and is kept as a field only so that a parsed file is represented faithfully.
    """

    kind: Kind
    feature_names: tuple[str, ...]
    trees: tuple[Tree, ...]
    base_score: float = 0.0
    max_samples: int = 0
    calibration: tuple[tuple[float, ...], tuple[float, ...]] | None = None
    aggregation: Aggregation | None = field(default=None)

    def __post_init__(self) -> None:
        object.__setattr__(self, "feature_names", tuple(self.feature_names))
        object.__setattr__(self, "trees", tuple(self.trees))
        object.__setattr__(self, "base_score", float(self.base_score))
        if isinstance(self.max_samples, bool) or not isinstance(self.max_samples, int | np.integer):
            raise ModelFormatError("max_samples must be an integer")
        object.__setattr__(self, "max_samples", int(self.max_samples))
        if self.calibration is not None:
            xs, ys = self.calibration
            object.__setattr__(self, "calibration", (tuple(float(v) for v in xs), tuple(float(v) for v in ys)))
        if self.aggregation is None:
            object.__setattr__(self, "aggregation", AGGREGATION_FOR_KIND.get(self.kind))

    @property
    def n_features(self) -> int:
        return len(self.feature_names)

    @property
    def n_trees(self) -> int:
        return len(self.trees)

    def validate(self) -> None:
        """Raise :class:`ModelFormatError` unless every structural and semantic rule holds."""
        _validate_header(self)
        _validate_calibration(self)
        if not 1 <= len(self.trees) <= MAX_TREES:
            raise ModelFormatError(f"tree count must be within 1..{MAX_TREES}")
        for tree in self.trees:
            _validate_tree(tree, self.kind, self.n_features)
        # Last: every value is known to be finite here. The negated form also rejects a NaN bound.
        if not output_bound(self) <= MAX_OUTPUT_BOUND:
            raise ModelFormatError("worst-case model output exceeds the output bound")

    def same_as(self, other: TreeModel) -> bool:
        """Exact equality of every field and every tree array."""
        return (
            self.kind == other.kind
            and self.feature_names == other.feature_names
            and self.aggregation == other.aggregation
            and self.base_score == other.base_score
            and self.max_samples == other.max_samples
            and self.calibration == other.calibration
            and len(self.trees) == len(other.trees)
            and all(a.same_as(b) for a, b in zip(self.trees, other.trees, strict=True))
        )


def _validate_header(model: TreeModel) -> None:
    if model.kind not in AGGREGATION_FOR_KIND:
        raise ModelFormatError("unknown model kind")
    if model.aggregation != AGGREGATION_FOR_KIND[model.kind]:
        raise ModelFormatError("aggregation does not match model kind")
    if not 1 <= len(model.feature_names) <= MAX_FEATURES:
        raise ModelFormatError(f"feature count must be within 1..{MAX_FEATURES}")
    for name in model.feature_names:
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise ModelFormatError("feature names must match [a-z][a-z0-9_]{0,63}")
    if len(set(model.feature_names)) != len(model.feature_names):
        raise ModelFormatError("duplicate feature name")
    if not math.isfinite(model.base_score):
        raise ModelFormatError("base_score must be finite")
    if model.kind != "gb" and model.base_score != 0.0:
        raise ModelFormatError("base_score must be 0 for rf and iforest")
    if model.kind == "iforest":
        if not 2 <= model.max_samples <= MAX_SAMPLES_LIMIT:
            raise ModelFormatError("iforest max_samples must be within 2..2147483647")
    elif model.max_samples != 0:
        raise ModelFormatError("max_samples must be 0 for rf and gb")


def _validate_calibration(model: TreeModel) -> None:
    if model.calibration is None:
        return
    if model.kind not in CALIBRATION_KINDS:
        raise ModelFormatError("calibration is only defined for rf and gb")
    xs, ys = model.calibration
    if len(xs) != len(ys):
        raise ModelFormatError("calibration x and y must have the same length")
    if not 1 <= len(xs) <= MAX_CALIBRATION_POINTS:
        raise ModelFormatError(f"calibration must have 1..{MAX_CALIBRATION_POINTS} breakpoints")
    for x, y in zip(xs, ys, strict=True):
        if not (math.isfinite(x) and math.isfinite(y)):
            raise ModelFormatError("calibration breakpoints must be finite")
        if not 0.0 <= y <= 1.0:
            raise ModelFormatError("calibration y must lie in [0, 1]")
    for i in range(len(xs) - 1):
        if not xs[i] < xs[i + 1]:
            raise ModelFormatError("calibration x must be strictly increasing")
        if not ys[i] <= ys[i + 1]:
            raise ModelFormatError("calibration y must be non-decreasing")
        if not math.isfinite((ys[i + 1] - ys[i]) / (xs[i + 1] - xs[i])):
            raise ModelFormatError("calibration segment slope overflows")


def _validate_tree(tree: Tree, kind: str, n_features: int) -> None:
    n = tree.n_nodes
    if not 1 <= n <= MAX_NODES_PER_TREE:
        raise ModelFormatError(f"node count must be within 1..{MAX_NODES_PER_TREE}")
    feature, threshold, left, right, value = tree.feature, tree.threshold, tree.left, tree.right, tree.value
    ids = np.arange(n, dtype=np.int64)
    leaf = feature == -1
    internal = ~leaf
    if np.any(internal & ((feature < 0) | (feature >= n_features))):
        raise ModelFormatError("internal node feature index out of range")
    if np.any(leaf & ((left != -1) | (right != -1))):
        raise ModelFormatError("leaf node must have left = right = -1")
    if np.any(leaf & (threshold != 0.0)):
        raise ModelFormatError("leaf node threshold must be 0")
    if not np.all(np.isfinite(threshold)):
        raise ModelFormatError("non-finite threshold")
    if not np.all(np.isfinite(value)):
        raise ModelFormatError("non-finite node value")
    li = left.astype(np.int64)
    ri = right.astype(np.int64)
    if np.any(internal & ((li <= ids) | (ri <= ids))):
        raise ModelFormatError("child index must be greater than its parent")
    if np.any(internal & ((li >= n) | (ri >= n))):
        raise ModelFormatError("child index out of range")
    if np.any(internal & (li == ri)):
        raise ModelFormatError("left and right child must differ")
    parents = np.bincount(np.concatenate([li[internal], ri[internal]]), minlength=n)
    if parents[0] != 0 or np.any(parents[1:] != 1):
        raise ModelFormatError("every non-root node must have exactly one parent")
    if kind == "rf" and np.any((value < 0.0) | (value > 1.0)):
        raise ModelFormatError("rf node values must lie in [0, 1]")
    if kind == "iforest" and np.any(value < 0.0):
        raise ModelFormatError("iforest node values must be non-negative")


def output_bound(model: TreeModel) -> float:
    """Static worst-case magnitude ``W`` of every output of ``model`` (MODEL_FORMAT.md, "Output bound").

    ``W = |base_score| + sum_t (2 * I_t + 1) * M_t`` with ``I_t`` the number of internal nodes of tree ``t`` and
    ``M_t`` the largest ``|value|`` over *all* its nodes. For every input, the raw accumulator is bounded by
    ``|base| + sum M_t``, the bias likewise, and the sum of absolute Saabas contributions by ``sum 2 I_t M_t``
    (a root-to-leaf path has at most ``I_t`` edges, each adding ``|v_child - v_node| <= 2 M_t``); every partial
    sum is bounded too. Inputs only select branches (the float32 cast may map a finite input to +-inf, which is
    merely compared), so ``W`` holds for all of them.

    Evaluated with exactly the binary64 operations of ``paycheck::pctree::output_bound`` - one rounded multiply
    and one rounded add per tree, in tree order; ``max`` of absolute values and the integer scale are exact - so
    the Python and C++ parsers reach the same verdict bit for bit. A huge value overflows ``W`` to ``inf``,
    which the caller's ``W <= MAX_OUTPUT_BOUND`` test rejects.
    """
    bound = abs(model.base_score)
    for tree in model.trees:
        internal = int(np.count_nonzero(tree.feature >= 0))
        largest = float(np.max(np.abs(tree.value)))
        bound = bound + float(2 * internal + 1) * largest
    return bound


# ---------------------------------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------------------------------


def _f(value: float) -> str:
    # repr() is the shortest string that round-trips through float()/strtod (IEEE-754 binary64).
    return repr(float(value))


def write_pctree(model: TreeModel) -> str:
    """Serialise ``model`` to canonical PCTREE/1 text (validates first; never writes an invalid file).

    Floats use ``repr()`` so ``parse_pctree(write_pctree(m))`` reproduces every value bit for bit.
    """
    model.validate()
    lines: list[str] = [MAGIC, f"kind {model.kind}", f"n_features {model.n_features}"]
    lines.extend(f"feature {i} {name}" for i, name in enumerate(model.feature_names))
    lines.append(f"aggregation {model.aggregation}")
    lines.append(f"base_score {_f(model.base_score)}")
    lines.append(f"max_samples {model.max_samples}")
    if model.calibration is None:
        lines.append("calibration none 0")
    else:
        xs, ys = model.calibration
        lines.append(f"calibration isotonic {len(xs)}")
        lines.extend(f"cal {_f(x)} {_f(y)}" for x, y in zip(xs, ys, strict=True))
    lines.append(f"n_trees {model.n_trees}")
    for t, tree in enumerate(model.trees):
        lines.append(f"tree {t} {tree.n_nodes}")
        lines.extend(
            f"node {i} {f} {_f(th) if f >= 0 else '0.0'} {lc} {rc} {_f(v)}"
            for i, (f, th, lc, rc, v) in enumerate(
                zip(
                    tree.feature.tolist(),
                    tree.threshold.tolist(),
                    tree.left.tolist(),
                    tree.right.tolist(),
                    tree.value.tolist(),
                    strict=True,
                )
            )
        )
    lines.append("end")
    text = "\n".join(lines) + "\n"
    if len(text) > MAX_FILE_BYTES:
        raise ModelFormatError("serialised model exceeds 64 MiB")
    return text


# ---------------------------------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------------------------------


def _parse_float(token: str, line: int) -> float:
    """Convert a token that already matched the float grammar (see module docstring)."""
    if len(token) > MAX_NUMBER_TOKEN:
        raise ModelFormatError("number token too long", line=line)
    value = float(token)
    if not math.isfinite(value):
        raise ModelFormatError("non-finite number", line=line)
    if value == 0.0:
        significand = token.split("e", 1)[0].split("E", 1)[0]
        if any(ch in _NONZERO_DIGITS for ch in significand):
            raise ModelFormatError("number underflows to zero", line=line)
    return value


def _parse_int(token: str, line: int) -> int:
    if len(token.lstrip("-")) > MAX_INT_DIGITS:
        raise ModelFormatError("integer token too long", line=line)
    return int(token)


class _Cursor:
    __slots__ = ("lines", "pos")

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.pos = 0

    @property
    def line_no(self) -> int:
        return self.pos + 1

    def remaining(self) -> int:
        return len(self.lines) - self.pos

    def next(self) -> str:
        if self.pos >= len(self.lines):
            raise ModelFormatError("unexpected end of file", line=self.pos + 1)
        record = self.lines[self.pos]
        self.pos += 1
        return record

    def keyword(self, keyword: str) -> str:
        """Return the single argument of a ``"<keyword> <arg>"`` record."""
        record = self.next()
        head, sep, arg = record.partition(" ")
        if head != keyword or not sep or not arg or " " in arg:
            raise ModelFormatError(f"expected '{keyword} <value>' record", line=self.pos)
        return arg

    def int_keyword(self, keyword: str) -> int:
        arg = self.keyword(keyword)
        if not _INT_RE.fullmatch(arg):
            raise ModelFormatError("malformed integer", line=self.pos)
        return _parse_int(arg, self.pos)


def _split_records(text: str | bytes) -> list[str]:
    if isinstance(text, bytes | bytearray | memoryview):
        raw = bytes(text)
        if len(raw) > MAX_FILE_BYTES:
            raise ModelFormatError("model file exceeds 64 MiB")
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            raise ModelFormatError("model file is not ASCII") from None
    elif isinstance(text, str):
        if len(text) > MAX_FILE_BYTES:
            raise ModelFormatError("model file exceeds 64 MiB")
        if not text.isascii():
            raise ModelFormatError("model file is not ASCII")
    else:
        raise ModelFormatError("model text must be str or bytes")
    if "\r" in text or "\t" in text:
        raise ModelFormatError("carriage returns and tabs are not permitted")
    if not text.endswith("\n"):
        raise ModelFormatError("final record is not newline-terminated")
    return text[:-1].split("\n")


def _check_expected(names: tuple[str, ...], expected: Sequence[str] | int) -> None:
    if isinstance(expected, bool):
        raise TypeError("expected_features must be a feature-name sequence or a count")
    if isinstance(expected, int):
        if len(names) != expected:
            raise ModelFormatError("feature count does not match the expected schema")
        return
    if len(names) != len(expected):
        raise ModelFormatError("feature count does not match the expected schema")
    if tuple(names) != tuple(expected):
        raise ModelFormatError("feature names do not match the expected schema")


def parse_pctree(text: str | bytes, *, expected_features: Sequence[str] | int) -> TreeModel:
    """Parse and fully validate a PCTREE/1 document.

    ``expected_features`` is either the exact feature-name sequence of the serving schema (names and order
    are checked) or, for name-agnostic callers, a feature count. Every input is either rejected with
    :class:`ModelFormatError` or returned as a model that passed :meth:`TreeModel.validate`; parsing work
    and memory are bounded by the 64 MiB input limit (arrays are only allocated for records present).
    """
    if isinstance(expected_features, bool | str | bytes) or not isinstance(expected_features, int | Sequence):
        raise TypeError("expected_features must be a feature-name sequence or a count")
    cur = _Cursor(_split_records(text))
    if cur.next() != MAGIC:
        raise ModelFormatError("bad magic or unsupported version", line=1)
    kind = cur.keyword("kind")
    if kind not in AGGREGATION_FOR_KIND:
        raise ModelFormatError("unknown model kind", line=cur.pos)
    n_features = cur.int_keyword("n_features")
    if not 1 <= n_features <= MAX_FEATURES:
        raise ModelFormatError(f"feature count must be within 1..{MAX_FEATURES}", line=cur.pos)
    expected_count = expected_features if isinstance(expected_features, int) else len(expected_features)
    if n_features != expected_count:
        raise ModelFormatError("feature count does not match the expected schema", line=cur.pos)
    names: list[str] = []
    for i in range(n_features):
        match = _FEATURE_RE.fullmatch(cur.next())
        if match is None or _parse_int(match.group(1), cur.pos) != i:
            raise ModelFormatError("malformed or out-of-order feature record", line=cur.pos)
        names.append(match.group(2))
    aggregation = cur.keyword("aggregation")
    if aggregation not in ("mean", "sum_logit", "iforest"):
        raise ModelFormatError("unknown aggregation", line=cur.pos)
    base_token = cur.keyword("base_score")
    if not _FLOAT_RE.fullmatch(base_token):
        raise ModelFormatError("malformed number", line=cur.pos)
    base_score = _parse_float(base_token, cur.pos)
    max_samples = cur.int_keyword("max_samples")
    if max_samples > MAX_SAMPLES_LIMIT:
        raise ModelFormatError("max_samples out of range", line=cur.pos)
    calibration = _parse_calibration(cur)
    n_trees = cur.int_keyword("n_trees")
    if not 1 <= n_trees <= MAX_TREES:
        raise ModelFormatError(f"tree count must be within 1..{MAX_TREES}", line=cur.pos)
    trees = [_parse_tree(cur, t) for t in range(n_trees)]
    if cur.next() != "end":
        raise ModelFormatError("expected 'end' record", line=cur.pos)
    if cur.remaining() != 0:
        raise ModelFormatError("trailing data after 'end'", line=cur.pos + 1)
    model = TreeModel(
        kind=kind,  # type: ignore[arg-type]
        feature_names=tuple(names),
        trees=tuple(trees),
        base_score=base_score,
        max_samples=max_samples,
        calibration=calibration,
        aggregation=aggregation,  # type: ignore[arg-type]
    )
    model.validate()
    _check_expected(model.feature_names, expected_features)
    return model


def _parse_calibration(cur: _Cursor) -> tuple[tuple[float, ...], tuple[float, ...]] | None:
    record = cur.next()
    parts = record.split(" ")
    if len(parts) != 3 or parts[0] != "calibration" or not _INT_RE.fullmatch(parts[2]):
        raise ModelFormatError("malformed calibration record", line=cur.pos)
    method, count = parts[1], _parse_int(parts[2], cur.pos)
    if method == "none":
        if count != 0:
            raise ModelFormatError("calibration none must declare 0 breakpoints", line=cur.pos)
        return None
    if method != "isotonic":
        raise ModelFormatError("unknown calibration method", line=cur.pos)
    if not 1 <= count <= MAX_CALIBRATION_POINTS:
        raise ModelFormatError(f"calibration must have 1..{MAX_CALIBRATION_POINTS} breakpoints", line=cur.pos)
    if cur.remaining() < count:
        raise ModelFormatError("unexpected end of file", line=cur.pos + 1)
    xs: list[float] = []
    ys: list[float] = []
    for _ in range(count):
        match = _CAL_RE.fullmatch(cur.next())
        if match is None:
            raise ModelFormatError("malformed cal record", line=cur.pos)
        xs.append(_parse_float(match.group(1), cur.pos))
        ys.append(_parse_float(match.group(2), cur.pos))
    return tuple(xs), tuple(ys)


def _parse_tree(cur: _Cursor, index: int) -> Tree:
    match = _TREE_RE.fullmatch(cur.next())
    if match is None:
        raise ModelFormatError("malformed tree record", line=cur.pos)
    if _parse_int(match.group(1), cur.pos) != index:
        raise ModelFormatError("tree records out of order", line=cur.pos)
    n_nodes = _parse_int(match.group(2), cur.pos)
    if not 1 <= n_nodes <= MAX_NODES_PER_TREE:
        raise ModelFormatError(f"node count must be within 1..{MAX_NODES_PER_TREE}", line=cur.pos)
    if cur.remaining() < n_nodes:  # allocate only for records that are actually present
        raise ModelFormatError("unexpected end of file", line=cur.pos + 1)
    feature = np.empty(n_nodes, dtype=np.int32)
    threshold = np.empty(n_nodes, dtype=np.float64)
    left = np.empty(n_nodes, dtype=np.int32)
    right = np.empty(n_nodes, dtype=np.int32)
    value = np.empty(n_nodes, dtype=np.float64)
    for i in range(n_nodes):
        m = _NODE_RE.fullmatch(cur.next())
        if m is None:
            raise ModelFormatError("malformed node record", line=cur.pos)
        node_id, feat, lc, rc = (_parse_int(m.group(g), cur.pos) for g in (1, 2, 4, 5))
        if node_id != i:
            raise ModelFormatError("node records out of order", line=cur.pos)
        if feat >= MAX_FEATURES or lc > MAX_NODES_PER_TREE or rc > MAX_NODES_PER_TREE:
            raise ModelFormatError("node index out of range", line=cur.pos)
        feature[i] = feat
        threshold[i] = _parse_float(m.group(3), cur.pos)
        left[i] = lc
        right[i] = rc
        value[i] = _parse_float(m.group(6), cur.pos)
    return Tree(feature=feature, threshold=threshold, left=left, right=right, value=value)
