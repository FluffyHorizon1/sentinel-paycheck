"""Operator-facing explanations from Saabas contributions (``ReasonDetail(source="model")``).

A feature's reason code (``FEATURE_SPECS[i].reason``) names its *risky direction*: ``spf_fail`` maps to
SPF_FAIL, but ``dkim_present`` maps to DKIM_MISSING and ``sender_domain_known`` to SENDER_DOMAIN_UNKNOWN,
i.e. the reason describes a *low* value. Tree ensembles can assign a positive contribution to a feature
whose observed value is the safe one (interactions, or the parent node's mixture), and printing
"DKIM missing" for an email that carries a valid DKIM signature would mislead the approver. Therefore:

* only strictly positive contributions (pushing towards fraud) are reported;
* for 0/1 indicator features a reason is reported only when the observed value is on the risky side
  (:data:`POLARITY`); continuous features are reported on the sign of the contribution alone, and the
  detail string shows the observed value so the operator can judge;
* contributions are aggregated per reason code, ranked by total contribution (ties by code), and the
  top ``k`` are returned.

Detail strings contain feature names, engineered numeric values and contributions only (for example
``"spf_fail=1 (+0.21)"``): never names, addresses, bank details or amounts in money.
"""

from __future__ import annotations

import math
from collections.abc import Collection, Mapping
from typing import Final, Literal

from paycheck.contracts import FEATURE_INDEX, FEATURE_SPECS, FeatureVector, ReasonCode, ReasonDetail

__all__ = ["BINARY_FEATURES", "POLARITY", "format_value", "model_reasons"]

Polarity = Literal["high", "low", "both"]

# Risky direction of every feature that carries a reason code (tests assert full coverage of FEATURE_SPECS).
POLARITY: Final[dict[str, Polarity]] = {
    **dict.fromkeys(
        (
            "spf_fail", "dmarc_fail", "lookalike_score", "reply_to_mismatch", "return_path_mismatch",
            "display_name_spoof", "free_webmail_sender", "header_anomaly_count", "urgency_score",
            "bank_change_language", "email_missing", "pdf_active_content", "pdf_incremental_updates",
            "pdf_producer_changed", "pdf_metadata_anomaly", "iban_inconsistent", "vat_invalid",
            "vat_mismatch_ledger", "phone_mismatch", "bank_details_changed", "no_active_mandate",
            "mandate_changes_180d", "payee_seen_other_supplier", "amount_near_threshold", "round_amount",
            "invoice_number_anomaly", "duplicate_suspect", "supplier_unmatched", "weekend", "off_hours",
        ),
        "high",
    ),
    **dict.fromkeys(
        (
            "dkim_present", "dkim_aligned_pass", "dmarc_policy_strength", "sender_domain_known", "domain_age_log",
            "days_since_mandate_change_log", "extraction_min_conf", "history_count_log",
        ),
        "low",
    ),
    "amount_robust_z": "both",
    "interval_ratio_log": "both",
}

# 0/1 indicator features (FEATURE_SPECS descriptions beginning "1 if ...").
BINARY_FEATURES: Final[frozenset[str]] = frozenset(
    spec.name for spec in FEATURE_SPECS if spec.description.startswith("1 if ")
)


def format_value(value: float) -> str:
    """Compact, locale-free rendering: integers without a fraction, otherwise 3 significant digits."""
    if value.is_integer() and abs(value) < 1e15:
        return str(int(value))
    return f"{value:.3g}"


def _on_risky_side(name: str, value: float) -> bool:
    if name not in BINARY_FEATURES:
        return True
    polarity = POLARITY.get(name, "high")
    if polarity == "high":
        return value >= 0.5
    if polarity == "low":
        return value < 0.5
    return True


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
        reason = FEATURE_SPECS[index].reason
        if reason is None or reason in exclude or not contribution > 0.0:
            continue
        value = features.values[index]
        if not _on_risky_side(name, value):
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
