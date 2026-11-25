"""Reference scorer for PCTREE/1 models (pure Python + numpy, no scikit-learn, no pickle).

The single-row methods are written as plain scalar loops whose floating-point operation order is
identical to the C++ scorer (``native/include/paycheck/pctree.hpp``); both call the same C library
``exp``/``log``/``exp2``, so the two scorers agree bit for bit (asserted by ``tests/native``). The batch
method vectorises tree traversal with numpy but keeps the same per-row operation order, so it is also
bit-identical to the scalar path.

Evaluation (``T`` trees, ``v_t`` the leaf value reached in tree ``t``, ``c`` the iforest normaliser)
---------------------------------------------------------------------------------------------------
* decision rule: go left iff ``float32(x[f]) <= threshold`` (IEEE round-to-nearest-even, overflow to
  +-inf exactly like numpy's ``astype(float32)``); this is scikit-learn's rule, which casts inputs to
  float32 and compares them with float64 thresholds;
* ``rf``:  ``raw = (((0 + v_0) + v_1) + ...) / T``; probability = raw  (= ``predict_proba``, bit-exact);
* ``gb``:  ``raw = ((base + v_0) + v_1) + ...``; probability = ``1 / (1 + exp(-raw))``
  (= scipy ``expit`` = ``predict_proba``, bit-exact);
* ``iforest``: ``s = ((0 + v_0) + v_1) + ...``; ``raw = s / T`` (mean path length E[h]);
  score = ``exp2(-(s / (T * c(max_samples))))`` (= ``-score_samples`` up to one ulp: scikit-learn uses numpy's
  SIMD ``power``; ``exp2`` rather than ``pow(2, .)`` because LLVM rewrites the latter into the former);
* isotonic calibration (rf/gb) is applied to the probability exactly as ``numpy.interp``; the result is
  finally clamped to [0, 1] (a no-op except for rounding at a segment end, as in scikit-learn's
  ``CalibratedClassifierCV``).

Saabas contributions: walking root -> leaf, ``contrib[f] += value(child) - value(node)`` for each split
feature ``f``; ``bias`` accumulates the root values (starting from ``base_score`` for gb). For rf and
iforest both are divided by ``T`` at the end. Hence ``bias + sum(contrib) == raw`` up to rounding.

Output validation (fail closed)
-------------------------------
Every result is checked before it is returned: a non-finite raw output, bias or contribution, or a final
output outside [0, 1] (NaN included), raises :class:`ModelOutputError`. The parser's output bound
(:func:`paycheck.ml.model_format.output_bound`) makes this impossible for every model that validates; the check
is defence in depth, so that a broken model can never yield a silently saturated probability of 0 or 1 (a raw
output of ``-inf`` gives ``sigmoid = 0.0`` and an Isolation Forest sum of ``+inf`` an anomaly score of exactly
0). The C++ scorer performs the same checks (``PC_ERR_NON_FINITE_OUTPUT``).
"""

from __future__ import annotations

import bisect
import itertools
import math
from collections.abc import Sequence

import numpy as np
import numpy.typing as npt

from paycheck.errors import IntegrityFailure
from paycheck.ml.model_format import TreeModel, average_path_length

__all__ = [
    "ModelOutputError",
    "PyScorer",
    "adversarial_probes",
    "adversarial_values",
    "as_feature_matrix",
    "as_feature_row",
    "check_batch",
    "check_contributions",
    "check_prediction",
    "float32_neighbours",
    "interp_breakpoints",
    "max_abs_difference",
    "round_to_float32",
    "sigmoid",
]

FloatArray = npt.NDArray[np.float64]


class ModelOutputError(IntegrityFailure):
    """A scorer produced a non-finite raw output, bias or contribution, or a final output outside [0, 1].

    Impossible for a model within the PCTREE/1 output bound; raised by both scorers (and checked again by
    :class:`paycheck.ml.serving.BundleModel`) as defence in depth. It is an
    :class:`~paycheck.errors.IntegrityFailure`, so the ingestion workflow records the invoice as
    ``ANALYSIS_FAILED`` (reason ``model_integrity``): re-analysable, never payable, never a silent 0 or 1.
    ``detail`` names the check only, never a value.
    """


def check_prediction(raw: float, final: float) -> tuple[float, float]:
    """``(raw, final)`` unchanged if ``raw`` is finite and ``0 <= final <= 1``; else :class:`ModelOutputError`."""
    if not (math.isfinite(raw) and 0.0 <= final <= 1.0):  # the chained comparison is False for NaN
        raise ModelOutputError(detail="scorer produced a non-finite raw output or a final output outside [0, 1]")
    return raw, final


def check_contributions(contributions: FloatArray, bias: float) -> tuple[FloatArray, float]:
    """``(contributions, bias)`` unchanged if all are finite; else :class:`ModelOutputError`."""
    if not (math.isfinite(bias) and bool(np.isfinite(contributions).all())):
        raise ModelOutputError(detail="scorer produced a non-finite Saabas contribution or bias")
    return contributions, bias


def check_batch(values: FloatArray, *, unit_interval: bool) -> FloatArray:
    """``values`` unchanged if all are finite (and, with ``unit_interval``, in [0, 1]); else ModelOutputError."""
    ok = bool(((values >= 0.0) & (values <= 1.0)).all()) if unit_interval else bool(np.isfinite(values).all())
    if not ok:
        raise ModelOutputError(detail="scorer produced a non-finite or out-of-range batch output")
    return values


def max_abs_difference(a: npt.ArrayLike, b: npt.ArrayLike) -> float:
    """``max |a - b|`` over two equally shaped arrays (or scalars), NaN-aware.

    Any non-finite difference - NaN or an infinity on either side, including ``inf`` on both - and a shape
    mismatch give ``+inf`` instead of disappearing: Python's ``max(0.0, nan)`` is ``0.0``, and ``np.max`` would
    broadcast a ``(1,)`` array against a ``(n,)`` one. Empty arrays differ by 0.
    """
    x = np.asarray(a, dtype=np.float64)
    y = np.asarray(b, dtype=np.float64)
    if x.shape != y.shape:
        return math.inf
    if x.size == 0:
        return 0.0
    with np.errstate(over="ignore", invalid="ignore"):
        gap = float(np.max(np.abs(x - y)))
    return gap if math.isfinite(gap) else math.inf


def round_to_float32(values: FloatArray) -> FloatArray:
    """Return ``values`` rounded to the nearest float32 (as float64), overflowing to +-inf like numpy."""
    with np.errstate(over="ignore"):
        return values.astype(np.float32).astype(np.float64)


def sigmoid(raw: float) -> float:
    """``1 / (1 + exp(-raw))`` with IEEE overflow semantics (``exp`` overflow gives exactly 0.0)."""
    try:
        e = math.exp(-raw)
    except OverflowError:
        return 0.0
    return 1.0 / (1.0 + e)


def interp_breakpoints(p: float, xs: Sequence[float], ys: Sequence[float]) -> float:
    """Piecewise-linear interpolation through ``(xs, ys)``, clamped outside, exactly as ``numpy.interp``.

    Mirrors numpy's ``arr_interp``: ``j`` is the last breakpoint with ``xs[j] <= p``; an exact hit returns
    ``ys[j]``; otherwise ``slope * (p - xs[j]) + ys[j]`` with ``slope = (ys[j+1]-ys[j]) / (xs[j+1]-xs[j])``.
    """
    k = len(xs)
    if k == 1:
        return ys[0]
    j = bisect.bisect_right(xs, p) - 1
    if j < 0:
        return ys[0]
    if j >= k - 1:
        return ys[k - 1]
    if xs[j] == p:
        return ys[j]
    slope = (ys[j + 1] - ys[j]) / (xs[j + 1] - xs[j])
    return slope * (p - xs[j]) + ys[j]


def as_feature_row(x: Sequence[float] | FloatArray, n_features: int) -> FloatArray:
    """Validate one feature row: shape ``(n_features,)``, float64, every value finite (fail closed)."""
    row = np.asarray(x, dtype=np.float64)
    if row.shape != (n_features,):
        raise ValueError(f"expected a feature row of shape ({n_features},)")
    if not np.all(np.isfinite(row)):
        raise ValueError("feature values must be finite")
    return row


def as_feature_matrix(x: Sequence[Sequence[float]] | FloatArray, n_features: int) -> FloatArray:
    """Validate a feature matrix: shape ``(rows, n_features)``, C-contiguous float64, all finite."""
    matrix = np.ascontiguousarray(x, dtype=np.float64)
    if matrix.ndim != 2 or matrix.shape[1] != n_features:
        raise ValueError(f"expected a feature matrix of shape (rows, {n_features})")
    if not np.all(np.isfinite(matrix)):
        raise ValueError("feature values must be finite")
    return matrix


_F32_MAX = float(np.finfo(np.float32).max)
_F32_OVERFLOW_TIE = float.fromhex("0x1.ffffffp+127")  # doubles >= this round to +inf in float32


def float32_neighbours(threshold: float) -> tuple[float, float] | None:
    """``(lo, hi)``: the largest float32 ``<= threshold`` and the smallest float32 ``> threshold``.

    ``lo`` takes the left branch and ``hi`` the right branch under the float32 decision rule. ``None`` when
    the threshold is outside the finite float32 range.
    """
    if not -_F32_MAX < threshold < _F32_MAX:
        return None
    nearest = np.float32(threshold)
    if float(nearest) > threshold:
        lo, hi = np.nextafter(nearest, np.float32(-np.inf)), nearest
    else:
        lo, hi = nearest, np.nextafter(nearest, np.float32(np.inf))
    return float(lo), float(hi)


def adversarial_values(threshold: float) -> list[float]:
    """Inputs that separate a float32-correct scorer from a naive float64 one at ``threshold``.

    The threshold itself and its binary64 neighbours, the two float32 values bracketing it, their midpoint
    (a rounding tie) and the midpoint's binary64 neighbours. Values that would round to +-inf in float32
    are excluded, because scikit-learn rejects them, so every value is usable for sklearn parity.
    """
    values = {threshold, float(np.nextafter(threshold, -np.inf)), float(np.nextafter(threshold, np.inf))}
    bracket = float32_neighbours(threshold)
    if bracket is not None:
        lo, hi = bracket
        mid = (lo + hi) / 2.0
        values |= {lo, hi, mid, float(np.nextafter(mid, -np.inf)), float(np.nextafter(mid, np.inf))}
    return sorted(v for v in values if math.isfinite(v) and abs(v) < _F32_OVERFLOW_TIE)


def _parents(feature: npt.NDArray[np.int32], left: npt.NDArray[np.int32], right: npt.NDArray[np.int32]) -> list[int]:
    parent = [-1] * feature.shape[0]
    for node in np.flatnonzero(feature >= 0).tolist():
        parent[int(left[node])] = node
        parent[int(right[node])] = node
    return parent


def adversarial_probes(model: TreeModel, *, max_nodes: int = 256, n_random: int = 32, seed: int = 0) -> FloatArray:
    """Deterministic probe matrix for parity checks (export vs scikit-learn, native vs Python).

    Rows: zeros, ones, minus ones, ``n_random`` Gaussian rows, and for up to ``max_nodes`` sampled internal
    nodes a *path-directed* row (every ancestor split is satisfied with the float32 value just on the
    correct side, so the probe really reaches that node) varied over :func:`adversarial_values` of the
    node's threshold. Every value is finite and inside the float32 range.
    """
    rng = np.random.default_rng(seed)
    n = model.n_features
    rows: list[FloatArray] = [np.zeros(n), np.ones(n), -np.ones(n)]
    rows.extend(rng.normal(size=(n_random, n)) * 3.0)
    candidates = [(t, int(i)) for t, tree in enumerate(model.trees) for i in np.flatnonzero(tree.feature >= 0)]
    if len(candidates) > max_nodes:
        chosen = np.sort(rng.choice(len(candidates), size=max_nodes, replace=False))
        candidates = [candidates[k] for k in chosen.tolist()]
    parents: dict[int, list[int]] = {}
    for t, node in candidates:
        tree = model.trees[t]
        if t not in parents:
            parents[t] = _parents(tree.feature, tree.left, tree.right)
        path = [node]
        while parents[t][path[-1]] >= 0:
            path.append(parents[t][path[-1]])
        path.reverse()
        base = rng.normal(size=n)
        for ancestor, child in itertools.pairwise(path):
            bracket = float32_neighbours(float(tree.threshold[ancestor]))
            if bracket is not None:
                base[int(tree.feature[ancestor])] = bracket[0] if child == int(tree.left[ancestor]) else bracket[1]
        f = int(tree.feature[node])
        for value in adversarial_values(float(tree.threshold[node])):
            row = base.copy()
            row[f] = value
            rows.append(row)
    return np.ascontiguousarray(np.vstack(rows), dtype=np.float64)


class PyScorer:
    """Evaluates a validated :class:`TreeModel` (validated again on construction)."""

    __slots__ = ("_c", "_cal_x", "_cal_y", "_lists", "_np_trees", "kind", "model", "n_features", "n_trees")

    def __init__(self, model: TreeModel) -> None:
        model.validate()
        self.model = model
        self.kind = model.kind
        self.n_features = model.n_features
        self.n_trees = model.n_trees
        # Python lists make the scalar path fast; numpy arrays drive the vectorised batch path.
        self._lists = tuple(
            (t.feature.tolist(), t.threshold.tolist(), t.left.tolist(), t.right.tolist(), t.value.tolist())
            for t in model.trees
        )
        self._np_trees = tuple(
            (t.feature.astype(np.intp), t.threshold, t.left.astype(np.intp), t.right.astype(np.intp), t.value)
            for t in model.trees
        )
        self._c = average_path_length(model.max_samples) if model.kind == "iforest" else 0.0
        if model.calibration is not None:
            self._cal_x: list[float] | None = list(model.calibration[0])
            self._cal_y: list[float] | None = list(model.calibration[1])
        else:
            self._cal_x = self._cal_y = None

    # ------------------------------------------------------------------------------------------
    # Scalar path (bit-identical to the C++ scorer)
    # ------------------------------------------------------------------------------------------

    def _rounded(self, x: Sequence[float] | FloatArray) -> list[float]:
        return round_to_float32(as_feature_row(x, self.n_features)).tolist()

    def _finish(self, acc: float) -> tuple[float, float]:
        t = float(self.n_trees)
        if self.kind == "iforest":
            return check_prediction(acc / t, math.exp2(-(acc / (t * self._c))))
        if self.kind == "rf":
            raw = acc / t
            p = raw
        else:
            raw = acc
            p = sigmoid(acc)
        if self._cal_x is not None and self._cal_y is not None:
            p = interp_breakpoints(p, self._cal_x, self._cal_y)
        return check_prediction(raw, min(max(p, 0.0), 1.0))  # max(p, 0.0) keeps a NaN p (p is the first argument)

    def predict(self, x: Sequence[float] | FloatArray) -> tuple[float, float]:
        """Return ``(raw, final)`` for one row (see module docstring for the definition per kind).

        Raises :class:`ModelOutputError` instead of returning a non-finite or out-of-range result.
        """
        xr = self._rounded(x)
        acc = self.model.base_score if self.kind == "gb" else 0.0
        for feature, threshold, left, right, value in self._lists:
            n = 0
            f = feature[0]
            while f >= 0:
                n = left[n] if xr[f] <= threshold[n] else right[n]
                f = feature[n]
            acc += value[n]
        return self._finish(acc)

    def contributions(self, x: Sequence[float] | FloatArray) -> tuple[FloatArray, float]:
        """Return ``(contributions, bias)`` (Saabas); ``bias + contributions.sum() == raw`` up to rounding.

        Raises :class:`ModelOutputError` if any contribution or the bias is not finite.
        """
        xr = self._rounded(x)
        contrib = [0.0] * self.n_features
        bias = self.model.base_score if self.kind == "gb" else 0.0
        for feature, threshold, left, right, value in self._lists:
            bias += value[0]
            n = 0
            f = feature[0]
            while f >= 0:
                child = left[n] if xr[f] <= threshold[n] else right[n]
                contrib[f] += value[child] - value[n]
                n = child
                f = feature[n]
        if self.kind != "gb":
            t = float(self.n_trees)
            contrib = [c / t for c in contrib]
            bias /= t
        return check_contributions(np.array(contrib, dtype=np.float64), bias)

    # ------------------------------------------------------------------------------------------
    # Vectorised batch path (same per-row operation order as the scalar path)
    # ------------------------------------------------------------------------------------------

    def _leaf_sums(self, x: Sequence[Sequence[float]] | FloatArray) -> FloatArray:
        """Per-row ``base + sum v_t`` (tree order); :class:`ModelOutputError` if any sum is not finite."""
        matrix = round_to_float32(as_feature_matrix(x, self.n_features))
        rows = matrix.shape[0]
        acc = np.full(rows, self.model.base_score if self.kind == "gb" else 0.0, dtype=np.float64)
        all_rows = np.arange(rows)
        with np.errstate(over="ignore", invalid="ignore"):  # an overflow is reported by check_batch, not a warning
            for feature, threshold, left, right, value in self._np_trees:
                node = np.zeros(rows, dtype=np.intp)
                active = all_rows[feature[node] >= 0]
                while active.size:
                    current = node[active]
                    f = feature[current]
                    go_left = matrix[active, f] <= threshold[current]
                    nxt = np.where(go_left, left[current], right[current])
                    node[active] = nxt
                    active = active[feature[nxt] >= 0]
                acc += value[node]
        return check_batch(acc, unit_interval=False)

    def raw_batch(self, x: Sequence[Sequence[float]] | FloatArray) -> FloatArray:
        """Raw outputs for many rows (rf: mean leaf fraction, gb: log-odds, iforest: mean path length)."""
        acc = self._leaf_sums(x)
        return acc if self.kind == "gb" else acc / float(self.n_trees)

    def predict_batch(self, x: Sequence[Sequence[float]] | FloatArray) -> FloatArray:
        """Final outputs for many rows; equal, row by row, to ``predict(row)[1]`` (and checked the same way)."""
        acc = self._leaf_sums(x)
        t = float(self.n_trees)
        if self.kind == "iforest":
            denominator = t * self._c
            scores = np.fromiter((math.exp2(-(s / denominator)) for s in acc.tolist()), np.float64, acc.shape[0])
            return check_batch(scores, unit_interval=True)
        # libm exp per element (not numpy's SIMD exp) keeps the batch path bit-identical to predict().
        p = acc / t if self.kind == "rf" else np.fromiter((sigmoid(r) for r in acc.tolist()), np.float64, acc.shape[0])
        if self._cal_x is not None and self._cal_y is not None:
            p = np.interp(p, self._cal_x, self._cal_y)
        return check_batch(np.clip(p, 0.0, 1.0), unit_interval=True)
