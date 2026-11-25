"""Operator-facing explanations from Saabas contributions (``ReasonDetail(source="model")``).

A feature's reason code (``FEATURE_SPECS[i].reason``) names its *risky direction*: ``spf_fail`` maps to
SPF_FAIL, but ``dkim_present`` maps to DKIM_MISSING and ``sender_domain_known`` to SENDER_DOMAIN_UNKNOWN,
i.e. the reason describes a *low* value. Tree ensembles can assign a positive contribution to a feature
whose observed value is the safe one (interactions, or the parent node's mixture), and printing
"DKIM missing" for an email that carries a valid DKIM signature would mislead the approver. Therefore:

* only strictly positive contributions (pushing towards fraud) are reported;
* for 0/1 indicator features (``FeatureSpec.binary``) a reason is reported only when the observed value is
  on the risky side given by ``FeatureSpec.risk_polarity``; continuous features are reported on the sign of
  the contribution alone, and the detail string shows the observed value so the operator can judge;
* contributions are aggregated per reason code, ranked by total contribution (ties by code), and the
  top ``k`` are returned.

Detail strings contain feature names, engineered numeric values and contributions only (for example
``"spf_fail=1 (+0.21)"``): never names, addresses, bank details or amounts in money.
"""

from __future__ import annotations

import math
from collections.abc import Collection, Mapping
from types import MappingProxyType
from typing import Final, Literal

from paycheck.contracts import FEATURE_INDEX, FEATURE_SPECS, FeatureSpec, FeatureVector, ReasonCode, ReasonDetail

__all__ = ["BINARY_FEATURES", "POLARITY", "format_value", "model_reasons"]

Polarity = Literal["high", "low", "both"]

# Both tables are derived from the contract (single source of truth): FeatureSpec.risk_polarity and .binary.
POLARITY: Final[Mapping[str, Polarity]] = MappingProxyType({spec.name: spec.risk_polarity for spec in FEATURE_SPECS})
BINARY_FEATURES: Final[frozenset[str]] = frozenset(spec.name for spec in FEATURE_SPECS if spec.binary)


def format_value(value: float) -> str:
    """Compact, locale-free rendering: integers without a fraction, otherwise 3 significant digits."""
    if value.is_integer() and abs(value) < 1e15:
        return str(int(value))
    return f"{value:.3g}"


def _on_risky_side(spec: FeatureSpec, value: float) -> bool:
    """For a 0/1 indicator, whether ``value`` is the risky state; continuous features always qualify."""
    if not spec.binary or spec.risk_polarity == "both":
        return True
    if spec.risk_polarity == "high":
        return value >= 0.5
    return value < 0.5


def model_reasons(
    contributions: Mapping[str, float],
    features: FeatureVector,
    *,
    top_k: int = 5,
    exclude: Collection[ReasonCode] = (),
) -> tuple[ReasonDetail, ...]:
    """Top-``k`` model reasons (see module docstring); codes in ``exclude`` are skipped (e.g. rule hits)."""
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 0:
        raise ValueError("top_k must be a non-negative integer")
    groups: dict[ReasonCode, list[tuple[float, str]]] = {}
    for name, contribution in contributions.items():
        index = FEATURE_INDEX.get(name)
        if index is None:
            raise ValueError("contribution for a feature outside the schema")
        if not math.isfinite(contribution):
            raise ValueError("non-finite contribution")
        spec = FEATURE_SPECS[index]
        reason = spec.reason
        if reason is None or reason in exclude or not contribution > 0.0:
            continue
        if not _on_risky_side(spec, features.values[index]):
            continue
        groups.setdefault(reason, []).append((contribution, name))
    ranked = sorted(groups.items(), key=lambda item: (-sum(c for c, _ in item[1]), item[0].value))
    details = []
    for reason, parts in ranked[:top_k]:
        parts.sort(key=lambda part: (-part[0], part[1]))
        text = "; ".join(
            f"{name}={format_value(features.values[FEATURE_INDEX[name]])} ({contribution:+.3g})" for contribution, name in parts
        )
        details.append(ReasonDetail(code=reason, contribution=sum(c for c, _ in parts), source="model", detail=text))
    return tuple(details)
