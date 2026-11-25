"""Operator-facing, PII-free explanations of individual feature values.

:func:`describe_feature` receives only a feature *name* and its numeric *value*, so by construction it
cannot disclose a bank account, a person, an address or a phone number. Amounts are reported only as an
order-of-magnitude band (an exact amount on a sole trader's invoice is personal data under UK GDPR, and
these strings may be stored in ``assessment_reason.detail`` or shown in reports).
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping

from paycheck.contracts import FEATURE_SPECS
from paycheck.features.builder import NO_MANDATE_CHANGE_DAYS
from paycheck.features.history import MAX_DAYS, clamp

__all__ = ["describe_feature"]

_BINARY: Mapping[str, tuple[str, str]] = {
    "spf_pass": ("SPF passed: the sending server is authorised by the envelope domain.", "SPF did not pass."),
    "spf_fail": (
        "SPF failed or soft-failed: the sending server is not authorised by the envelope domain.",
        "SPF did not fail.",
    ),
    "dkim_present": ("The email carries at least one DKIM signature.", "The email carries no DKIM signature."),
    "dkim_aligned_pass": (
        "A valid DKIM signature is aligned with the visible From domain.",
        "No valid DKIM signature is aligned with the visible From domain.",
    ),
    "dmarc_pass": ("DMARC passed for the visible From domain.", "DMARC did not pass."),
    "dmarc_fail": (
        "DMARC failed: neither SPF nor DKIM authenticated the visible From domain.",
        "DMARC did not fail.",
    ),
    "sender_domain_known": (
        "The email was sent from a domain on file for this supplier.",
        "The email was not sent from a domain on file for this supplier.",
    ),
    "domain_age_unknown": ("The sender domain's registration date could not be determined.", "The sender domain's age is known."),
    "reply_to_mismatch": (
        "Replies would go to a different organisation than the visible sender.",
        "Reply-To matches the sender's organisation.",
    ),
    "return_path_mismatch": (
        "The envelope sender belongs to a different organisation than the From address.",
        "The envelope sender matches the From organisation.",
    ),
    "display_name_spoof": (
        "The display name impersonates a supplier or embeds a different address.",
        "No display-name impersonation detected.",
    ),
    "free_webmail_sender": ("The sender uses a free webmail provider.", "The sender does not use free webmail."),
    "bank_change_language": (
        "The email text announces new or changed bank details.",
        "The email text does not mention a bank change.",
    ),
    "email_missing": ("No original email was supplied with the invoice.", "The original email was supplied."),
    "pdf_active_content": (
        "The PDF contains active content (JavaScript, launch actions, embedded files, XFA or rich media).",
        "No active content was found in the PDF.",
    ),
    "pdf_producer_changed": (
        "The PDF was produced by different software from this supplier's previous invoices.",
        "The PDF producer is consistent with this supplier's history (or there is no history).",
    ),
    "pdf_metadata_anomaly": (
        "PDF creation/modification dates are inconsistent or in the future.",
        "PDF date metadata is consistent.",
    ),
    "ocr_used": ("Text was recovered by OCR rather than from a text layer.", "Text came from the document's text layer."),
    "iban_inconsistent": (
        "The IBAN embeds a different sort code or account number from those printed.",
        "The IBAN is consistent with the printed sort code and account number (or not checkable).",
    ),
    "vat_invalid": ("The VAT number fails HMRC check-digit validation.", "The VAT number is valid or absent."),
    "vat_mismatch_ledger": (
        "The VAT number differs from the supplier's recorded VAT number.",
        "The VAT number matches the ledger (or one of them is absent).",
    ),
    "phone_mismatch": (
        "The invoice prints phone numbers, none of which is on file. Never call them to verify bank details.",
        "Printed phone numbers match the ledger (or none to compare).",
    ),
    "pdf_visual_mismatch": (
        "The PDF's text layer contradicts what is visible on the page (hidden, overprinted or substituted "
        "text). Check the details against the page image, not copied text.",
        "The PDF's text layer matches the visible page (or no visual check applied).",
    ),
    "bank_details_invalid": (
        "Bank details are printed but fail validation, so the payee cannot be checked against the verified mandate.",
        "Printed bank details are valid (or none were printed).",
    ),
    "bank_details_changed": (
        "The payee bank details differ from the verified mandate on file.",
        "The payee bank details match the verified mandate (or cannot be compared).",
    ),
    "no_active_mandate": ("The supplier has no verified bank mandate on file.", "The supplier has a verified bank mandate."),
    "payee_seen_other_supplier": (
        "The destination account is already linked to a different supplier.",
        "The destination account is not linked to another supplier.",
    ),
    "amount_near_threshold": (
        "The amount sits within 10% below the high-value approval threshold.",
        "The amount is not just below the high-value threshold.",
    ),
    "round_amount": ("The amount is a whole multiple of GBP 100.", "The amount is not a round multiple of GBP 100."),
    "invoice_number_anomaly": (
        "The invoice number breaks this supplier's numbering pattern or sequence.",
        "The invoice number fits the supplier's sequence (or there is too little history).",
    ),
    "duplicate_suspect": (
        "An invoice with the same number, or the same amount within 7 days, already exists.",
        "No duplicate invoice number or recent same-amount invoice found.",
    ),
    "supplier_unmatched": (
        "The invoice could not be matched to a supplier on the ledger.",
        "The invoice was matched to a ledger supplier.",
    ),
    "weekend": ("Submitted at the weekend (local time).", "Submitted on a weekday (local time)."),
    "off_hours": ("Submitted outside 07:00-19:00 local time.", "Submitted within 07:00-19:00 local time."),
}


def _approx_days(days: float) -> str:
    if days < 1.0:
        return "less than a day"
    if days < 60.0:
        n = round(days)
        return f"about {n} day{'s' if n != 1 else ''}"
    if days < 730.0:
        return f"about {round(days / 30.44)} months"
    return f"about {round(days / 365.25)} years"


def _amount_band(log10_pounds_plus_one: float) -> str:
    pounds = 10.0 ** clamp(log10_pounds_plus_one, 0.0, 15.0) - 1.0
    if pounds < 1.0:
        return "under GBP 1"
    exponent = math.floor(math.log10(pounds))
    low = 10**exponent
    return f"GBP {low:,}-{10 * low - 1:,}"


def _dmarc_strength(v: float) -> str:
    if v <= 0.0:
        return "The sender domain publishes no enforcing DMARC policy (p=none or no record)."
    return f"DMARC enforcement strength {v:.2f} on a scale from 0 (none) to 1 (reject at 100%)."


def _lookalike(v: float) -> str:
    if v <= 0.0:
        return "No lookalike of a known supplier domain was detected."
    return f"The sender domain imitates a known supplier domain (similarity score {v:.2f} of 1)."


def _domain_age(v: float) -> str:
    if v <= 0.0:
        return "The sender domain's age is unknown or under a day."
    return f"The sender domain was registered {_approx_days(math.expm1(v))} ago."


def _count(one: str, many: str, cap: int) -> Callable[[float], str]:
    """``one``/``many`` are templates with ``{n}``; values at the feature's cap read "n or more"."""

    def describe(v: float) -> str:
        n = max(0, round(v))
        text = (one if n == 1 else many).format(n=f"{n} or more" if n >= cap else str(n))
        return text[0].upper() + text[1:]

    return describe


def _urgency(v: float) -> str:
    return f"Pressure/urgency language score {v:.2f} (0 = none, 1 = strong)."


def _min_conf(v: float) -> str:
    if v <= 0.0:
        return "No bank details were extracted (or they were extracted with zero confidence)."
    return f"Lowest extraction confidence across bank-detail fields: {round(100 * v)}%."


def _mandate_age(v: float) -> str:
    if abs(v - math.log1p(NO_MANDATE_CHANGE_DAYS)) < 1e-9:
        return "No mandate start date is on record (treated as 10 years)."
    return f"The current bank mandate took effect {_approx_days(math.expm1(v))} ago."


def _robust_z(v: float) -> str:
    if v == 0.0:
        return "The amount equals the supplier's median, or there is too little history to compare."
    direction = "above" if v > 0 else "below"
    clipped = " (at least)" if abs(v) >= 10.0 else ""
    return f"The amount is{clipped} {abs(v):.1f} robust standard deviations {direction} this supplier's median."


def _amount_log(v: float) -> str:
    if v <= 0.0:
        return "No invoice amount was extracted (or the amount is zero)."
    return f"The invoice amount is in the {_amount_band(v)} range."


def _interval(v: float) -> str:
    if v == 0.0:
        return "The billing interval is typical, or there is too little history to compare."
    return f"Time since the previous invoice is {math.exp(v):.2f}x this supplier's usual interval."


def _history(v: float) -> str:
    n = max(0, round(math.expm1(v)))
    if n == 0:
        return "There are no prior invoices on record for this supplier."
    return f"{n:,} prior invoice{'' if n == 1 else 's'} on record for this supplier."


def _hour(component: str) -> Callable[[float], str]:
    def describe(v: float) -> str:
        return f"Time-of-day encoding ({component} component of the local hour): {v:+.2f}."

    return describe


_CONTINUOUS: Mapping[str, Callable[[float], str]] = {
    "dmarc_policy_strength": _dmarc_strength,
    "lookalike_score": _lookalike,
    "domain_age_log": _domain_age,
    "header_anomaly_count": _count(
        "{n} structural header anomaly was found.", "{n} structural header anomalies were found.", cap=5
    ),
    "urgency_score": _urgency,
    "pdf_incremental_updates": _count(
        "the PDF was revised {n} time after creation.", "the PDF was revised {n} times after creation.", cap=5
    ),
    "extraction_min_conf": _min_conf,
    "days_since_mandate_change_log": _mandate_age,
    "mandate_changes_180d": _count(
        "{n} bank mandate change in the last 180 days.", "{n} bank mandate changes in the last 180 days.", cap=5
    ),
    "amount_robust_z": _robust_z,
    "amount_log10": _amount_log,
    "interval_ratio_log": _interval,
    "history_count_log": _history,
    "hour_sin": _hour("sine"),
    "hour_cos": _hour("cosine"),
}

_LOG_MAX_DAYS = math.log1p(MAX_DAYS)
_LOG_RATIO_MAX = math.log(MAX_DAYS + 1.0)
# Natural range of each continuous feature: inputs are clamped before rendering, so an out-of-range
# value can neither overflow (expm1/exp/pow) nor print a long digit run.
_RANGES: Mapping[str, tuple[float, float]] = {
    "dmarc_policy_strength": (0.0, 1.0),
    "lookalike_score": (0.0, 1.0),
    "domain_age_log": (0.0, _LOG_MAX_DAYS),
    "header_anomaly_count": (0.0, 5.0),
    "urgency_score": (0.0, 1.0),
    "pdf_incremental_updates": (0.0, 5.0),
    "extraction_min_conf": (0.0, 1.0),
    "days_since_mandate_change_log": (0.0, _LOG_MAX_DAYS),
    "mandate_changes_180d": (0.0, 5.0),
    "amount_robust_z": (-10.0, 10.0),
    "amount_log10": (0.0, 15.0),
    "interval_ratio_log": (-_LOG_RATIO_MAX, _LOG_RATIO_MAX),
    "history_count_log": (0.0, math.log1p(10_000)),
    "hour_sin": (-1.0, 1.0),
    "hour_cos": (-1.0, 1.0),
}

# FeatureSpec.binary decides how a value is rendered: binary features get a present/absent sentence,
# the others a value-dependent template. The tables must partition the schema accordingly.
_SPECS = {spec.name: spec for spec in FEATURE_SPECS}
if _BINARY.keys() != {s.name for s in FEATURE_SPECS if s.binary} or _CONTINUOUS.keys() != {
    s.name for s in FEATURE_SPECS if not s.binary
}:
    raise RuntimeError("describe_feature templates out of sync with FEATURE_SPECS")
if _RANGES.keys() != _CONTINUOUS.keys():
    raise RuntimeError("describe_feature ranges out of sync with the continuous templates")


def describe_feature(name: str, value: float) -> str:
    """Plain-English, PII-free explanation of ``value`` for feature ``name``.

    Raises ``KeyError`` for an unknown feature and ``ValueError`` for a non-finite value.
    """
    spec = _SPECS.get(name)
    if spec is None:
        raise KeyError(f"unknown feature {name!r}")
    if not math.isfinite(value):
        raise ValueError("feature value must be finite")
    if spec.binary:
        present, absent = _BINARY[name]
        return present if value >= 0.5 else absent
    low, high = _RANGES[name]
    return _CONTINUOUS[name](clamp(float(value), low, high))
