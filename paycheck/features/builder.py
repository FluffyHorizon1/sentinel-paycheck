"""Deterministic feature engineering shared by training replay and live scoring.

:func:`build_features` implements :class:`paycheck.interfaces.BuildFeatures`. It is a *pure* function of
its four arguments: no wall clock (time comes only from ``context.submitted_at``), no I/O, no global
state, no randomness. Training replays the corpus through exactly this function, so the model sees the
same distribution offline as it will online (no train/serve skew), and every value is finite so that the
float32 cast performed by the tree scorers (``docs/specs/MODEL_FORMAT.md``) is well defined.

Feature definitions (order and names are fixed by :data:`paycheck.contracts.FEATURE_SPECS`)
-----------------------------------------------------------------------------------------

Email provenance. When ``provenance is None``: ``email_missing = 1``, ``domain_age_unknown = 1``, every
other email feature is 0.

=========================  ==================================================================================
``spf_pass``               ``spf.result == pass``
``spf_fail``               ``spf.result in {fail, softfail}``
``dkim_present``           ``len(dkim) > 0``
``dkim_aligned_pass``      ``dmarc.dkim_aligned``
``dmarc_pass``             ``dmarc.result == pass``
``dmarc_fail``             ``dmarc.result == fail``
``dmarc_policy_strength``  ``w(P) * clamp(pct, 0, 100) / 100`` with ``P = effective_policy`` (``sp=`` for
                           subdomains, RFC 7489 s6.6.3), falling back to ``policy`` when ``None``;
                           ``w(none or missing) = 0``, ``w(quarantine) = 0.5``, ``w(reject) = 1``; "missing"
                           includes ``record_found=False``
``sender_domain_known``    ``matched_supplier_id is not None and matched_supplier_id == history.supplier_id``
``lookalike_score``        ``lookalike.score`` if a lookalike match exists, else 0
``domain_age_log``         ``log1p(clamp(age_days, 0, 36500))``; 0 when the age is unknown
``domain_age_unknown``     ``domain_intel is None or age_days is None``
``reply_to_mismatch``      ``headers.from_reply_to_mismatch``
``return_path_mismatch``   ``headers.return_path_mismatch``
``display_name_spoof``     ``headers.display_name_spoof or headers.display_name_contains_address``
``free_webmail_sender``    ``headers.free_webmail_sender``
``header_anomaly_count``   ``clamp(headers.anomaly_count, 0, 5)``
``urgency_score``          ``headers.urgency_score`` (0..1)
``bank_change_language``   ``headers.bank_change_language``
``email_missing``          0 (an email was supplied)
=========================  ==================================================================================

Document forensics.

===========================  ================================================================================
``pdf_active_content``       ``triage.active_content`` (0 for raster images, which have no triage)
``pdf_incremental_updates``  ``clamp(triage.incremental_updates, 0, 5)``
``pdf_producer_changed``     producer present, ``history.known_pdf_producers`` non-empty, and the producer's
                             *software family* (:func:`~paycheck.features.history.normalise_producer`, which
                             discards versions, build ids and bracketed platform notes) is not a known family
``pdf_metadata_anomaly``     ``ModDate - CreationDate > 1 day`` or ``ModDate < CreationDate`` or either date
                             ``> submitted_at + 1 day`` (each date on its own, so removing CreationDate cannot
                             hide a future ModDate); offset-less PDF dates are read as UTC
``ocr_used``                 ``extraction.ocr_used``
``extraction_min_conf``      minimum ``confidence`` over the SORT_CODE / ACCOUNT_NUMBER / IBAN fields that are
                             present; 0 if none is present
``iban_inconsistent``        ``extraction.iban_consistent is False``
``vat_invalid``              ``extraction.vat_checksum_valid is False``
``vat_mismatch_ledger``      invoice VAT number and ledger VAT number both present and different after
                             :func:`paycheck.banking.normalise_vat_number` (branch suffix dropped)
``phone_mismatch``           the invoice prints phone numbers, the ledger has phone numbers, and no printed
                             number equals a ledger number after E.164 normalisation
``pdf_visual_mismatch``      any of :data:`paycheck.contracts.VISUAL_MISMATCH_FLAGS` (hidden text, overprinted
                             text, text layer contradicting the rendered page) is in ``triage.risk_flags``; 0 for
                             raster images (no triage)
``bank_details_invalid``     a SORT_CODE / ACCOUNT_NUMBER / IBAN field is present with ``validation ==
                             "invalid"``, or such a field is present but ``extraction.bank_details()`` has no
                             canonical account key (nothing usable to compare with the mandate; closes the gap
                             where unparseable details made ``bank_details_changed`` silently 0)
===========================  ================================================================================

Behaviour (supplier ledger). ``priors = history.prior_invoices``; amounts are integer pence.

=================================  ======================================================================
``bank_details_changed``           extracted payee non-empty, an active mandate with a usable account key
                                   exists, and ``not payee.same_account_as(mandate)`` (a GB IBAN and its
                                   embedded sort code/account are the same account)
``no_active_mandate``              no active mandate, or one without a usable account key
``days_since_mandate_change_log``  ``log1p(clamp(days since active_mandate_since, 0, 36500))``, else
                                   ``log1p(3650)``
``mandate_changes_180d``           ``clamp(history.mandate_changes_180d, 0, 5)``
``payee_seen_other_supplier``      ``history.payee_seen_with_other_supplier``
``amount_robust_z``                ``(amount - median) / max(1.4826 MAD, 5 % |median|, 100p)``, clipped to
                                   [-10, 10]; 0 with < 3 priors or no amount
``amount_log10``                   ``log10(amount / 100 + 1)``; 0 if no amount
``amount_near_threshold``          ``0.9 T <= amount < T`` with ``T = context.high_value_threshold_pence``
``round_amount``                   ``amount > 0 and amount % 10000 == 0`` (a whole multiple of GBP 100)
``interval_ratio_log``             ``log((days since last prior + 1) / (median prior interval + 1))``;
                                   0 with < 3 priors
``invoice_number_anomaly``         pattern change vs the dominant prior pattern, regression (<= largest
                                   prior), or forward jump > ``max(100, 20 x median step)``; 0 with < 3
                                   numbered priors (see :func:`~paycheck.features.history.invoice_number_anomaly`)
``duplicate_suspect``              same invoice number (case/space-insensitive) among priors, or a prior with
                                   the same amount submitted within ``min(7 days, 0.5 x median interval)``
                                   before (>= 3 priors; 3 days otherwise) - see
                                   :func:`~paycheck.features.history.duplicate_window`
``history_count_log``              ``log1p(len(priors))``
``supplier_unmatched``             ``history.supplier_id is None``
=================================  ======================================================================

Temporal, from ``context.submitted_at`` converted to ``zoneinfo.ZoneInfo(context.local_timezone)`` (so
BST/GMT transitions are handled by the tz database, not by fixed offsets). ``h = hour + minute / 60``.

==============  =======================================================
``hour_sin``    ``sin(2 pi h / 24)``
``hour_cos``    ``cos(2 pi h / 24)``
``weekend``     local weekday is Saturday or Sunday
``off_hours``   ``not (7 <= h < 19)``: business hours are [07:00, 19:00)
==============  =======================================================

The cyclical (sin, cos) encoding keeps 23:59 and 00:00 adjacent, which a raw hour feature would not
(standard practice for periodic covariates; e.g. Hyndman & Athanasopoulos, "Forecasting: Principles and
Practice", 3rd ed., s7.4 on Fourier terms).

Robustness to untrusted input
-----------------------------
``extraction`` comes from the document sandbox and ``provenance`` from attacker-supplied email, so every
count is clamped, every day count is bounded, and the invoice amount is read with
:meth:`ExtractionResult.amount_pence` (ASCII digits only, at most 15 of them).
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from zoneinfo import ZoneInfo

from paycheck.banking import normalise_vat_number
from paycheck.contracts import (
    FEATURE_NAMES,
    FEATURE_SPECS,
    VISUAL_MISMATCH_FLAGS,
    AuthResult,
    DmarcPolicy,
    ExtractionResult,
    FeatureVector,
    FieldName,
    InvoiceContext,
    PdfTriage,
    ProvenanceReport,
    SupplierHistory,
)
from paycheck.features import history as hist
from paycheck.phone import normalise_phone

__all__ = ["EMAIL_FEATURES", "build_features", "feature_dict"]

EMAIL_FEATURES: tuple[str, ...] = tuple(spec.name for spec in FEATURE_SPECS if spec.group == "email")

#: Day count used for ``days_since_mandate_change_log`` when the mandate start is unknown (10 years).
NO_MANDATE_CHANGE_DAYS = 3650.0
HEADER_ANOMALY_CAP = 5
INCREMENTAL_UPDATE_CAP = 5
MANDATE_CHANGES_CAP = 5
BUSINESS_HOURS = (7.0, 19.0)
_METADATA_TOLERANCE_DAYS = 1.0
_POLICY_WEIGHT: Mapping[DmarcPolicy, float] = {
    DmarcPolicy.NONE: 0.0,
    DmarcPolicy.QUARANTINE: 0.5,
    DmarcPolicy.REJECT: 1.0,
}
_BANK_FIELDS = (FieldName.SORT_CODE, FieldName.ACCOUNT_NUMBER, FieldName.IBAN)
_COMPACT = re.compile(r"[\s.\-]")


def _flag(condition: bool) -> float:
    return 1.0 if condition else 0.0


# ---------------------------------------------------------------------------------------------------
# Email provenance
# ---------------------------------------------------------------------------------------------------


def _email_features(provenance: ProvenanceReport | None, history: SupplierHistory) -> dict[str, float]:
    if provenance is None:
        values = dict.fromkeys(EMAIL_FEATURES, 0.0)
        values["email_missing"] = 1.0
        values["domain_age_unknown"] = 1.0
        return values

    dmarc = provenance.dmarc
    headers = provenance.headers
    policy = dmarc.effective_policy if dmarc.effective_policy is not None else dmarc.policy
    if dmarc.record_found and policy is not None:
        strength = _POLICY_WEIGHT[policy] * hist.clamp(float(dmarc.pct), 0.0, 100.0) / 100.0
    else:
        strength = 0.0

    intel = provenance.domain_intel
    age_days = intel.age_days if intel is not None else None
    lookalike = provenance.lookalike
    matched = provenance.matched_supplier_id
    return {
        "spf_pass": _flag(provenance.spf.result == AuthResult.PASS),
        "spf_fail": _flag(provenance.spf.result in (AuthResult.FAIL, AuthResult.SOFTFAIL)),
        "dkim_present": _flag(len(provenance.dkim) > 0),
        "dkim_aligned_pass": _flag(dmarc.dkim_aligned),
        "dmarc_pass": _flag(dmarc.result == AuthResult.PASS),
        "dmarc_fail": _flag(dmarc.result == AuthResult.FAIL),
        "dmarc_policy_strength": strength,
        "sender_domain_known": _flag(matched is not None and matched == history.supplier_id),
        "lookalike_score": hist.clamp(float(lookalike.score), 0.0, 1.0) if lookalike is not None else 0.0,
        "domain_age_log": math.log1p(hist.clamp(float(age_days), 0.0, hist.MAX_DAYS)) if age_days is not None else 0.0,
        "domain_age_unknown": _flag(age_days is None),
        "reply_to_mismatch": _flag(headers.from_reply_to_mismatch),
        "return_path_mismatch": _flag(headers.return_path_mismatch),
        "display_name_spoof": _flag(headers.display_name_spoof or headers.display_name_contains_address),
        "free_webmail_sender": _flag(headers.free_webmail_sender),
        "header_anomaly_count": hist.clamp(float(headers.anomaly_count), 0.0, HEADER_ANOMALY_CAP),
        "urgency_score": hist.clamp(float(headers.urgency_score), 0.0, 1.0),
        "bank_change_language": _flag(headers.bank_change_language),
        "email_missing": 0.0,
    }


# ---------------------------------------------------------------------------------------------------
# Document forensics
# ---------------------------------------------------------------------------------------------------


def _pdf_metadata_anomaly(triage: PdfTriage | None, context: InvoiceContext) -> bool:
    if triage is None:
        return False
    created, modified = triage.creation_date, triage.mod_date
    if created is not None and modified is not None:
        gap = hist.days_between(modified, created)
        if gap > _METADATA_TOLERANCE_DAYS or gap < 0.0:
            return True
    # Either date in the future counts on its own, so stripping CreationDate cannot hide a future ModDate.
    return any(
        moment is not None and hist.days_between(moment, context.submitted_at) > _METADATA_TOLERANCE_DAYS
        for moment in (created, modified)
    )


def _vat_key(raw: str) -> str:
    return normalise_vat_number(raw) or _COMPACT.sub("", raw).upper()


def _vat_mismatch(extraction: ExtractionResult, ledger_vat: str | None) -> bool:
    field = extraction.fields.get(FieldName.VAT_NUMBER)
    if field is None or not field.value.strip() or ledger_vat is None or not ledger_vat.strip():
        return False
    return _vat_key(field.value) != _vat_key(ledger_vat)


def _phone_key(raw: str) -> str:
    return normalise_phone(raw) or _COMPACT.sub("", raw)


def _phone_mismatch(extraction: ExtractionResult, ledger_phones: tuple[str, ...]) -> bool:
    printed = set(extraction.phone_numbers)
    first = extraction.fields.get(FieldName.PHONE)
    if first is not None:
        printed.add(first.value)
    printed_keys = {_phone_key(p) for p in printed if p.strip()}
    ledger_keys = {_phone_key(p) for p in ledger_phones if p.strip()}
    return bool(printed_keys) and bool(ledger_keys) and printed_keys.isdisjoint(ledger_keys)


def _bank_details_invalid(extraction: ExtractionResult) -> bool:
    present = [extraction.fields[name] for name in _BANK_FIELDS if name in extraction.fields]
    if not present:
        return False
    return any(f.validation == "invalid" for f in present) or extraction.bank_details().canonical_account_key() is None


def _document_features(extraction: ExtractionResult, history: SupplierHistory, context: InvoiceContext) -> dict[str, float]:
    triage = extraction.triage
    confidences = [extraction.fields[name].confidence for name in _BANK_FIELDS if name in extraction.fields]
    return {
        "pdf_active_content": _flag(triage is not None and triage.active_content),
        "pdf_incremental_updates": (
            hist.clamp(float(triage.incremental_updates), 0.0, INCREMENTAL_UPDATE_CAP) if triage is not None else 0.0
        ),
        "pdf_producer_changed": _flag(
            hist.producer_changed(triage.producer if triage is not None else None, history.known_pdf_producers)
        ),
        "pdf_metadata_anomaly": _flag(_pdf_metadata_anomaly(triage, context)),
        "ocr_used": _flag(extraction.ocr_used),
        "extraction_min_conf": hist.clamp(min(confidences), 0.0, 1.0) if confidences else 0.0,
        "iban_inconsistent": _flag(extraction.iban_consistent is False),
        "vat_invalid": _flag(extraction.vat_checksum_valid is False),
        "vat_mismatch_ledger": _flag(_vat_mismatch(extraction, history.ledger_vat_number)),
        "phone_mismatch": _flag(_phone_mismatch(extraction, history.ledger_phone_numbers)),
        "pdf_visual_mismatch": _flag(triage is not None and not VISUAL_MISMATCH_FLAGS.isdisjoint(triage.risk_flags)),
        "bank_details_invalid": _flag(_bank_details_invalid(extraction)),
    }


# ---------------------------------------------------------------------------------------------------
# Behaviour
# ---------------------------------------------------------------------------------------------------


def _behaviour_features(extraction: ExtractionResult, history: SupplierHistory, context: InvoiceContext) -> dict[str, float]:
    payee = extraction.bank_details()
    mandate = history.active_mandate
    has_mandate = mandate is not None and not mandate.is_empty()
    changed = has_mandate and not payee.is_empty() and not payee.same_account_as(mandate)

    if history.active_mandate_since is not None:
        mandate_days = hist.clamp(hist.days_between(context.submitted_at, history.active_mandate_since), 0.0, hist.MAX_DAYS)
    else:
        mandate_days = NO_MANDATE_CHANGE_DAYS

    priors = history.prior_invoices
    amount = extraction.amount_pence()
    threshold = context.high_value_threshold_pence
    number_field = extraction.fields.get(FieldName.INVOICE_NUMBER)
    number = number_field.value if number_field is not None else None
    return {
        "bank_details_changed": _flag(changed),
        "no_active_mandate": _flag(not has_mandate),
        "days_since_mandate_change_log": math.log1p(mandate_days),
        "mandate_changes_180d": hist.clamp(float(history.mandate_changes_180d), 0.0, MANDATE_CHANGES_CAP),
        "payee_seen_other_supplier": _flag(history.payee_seen_with_other_supplier),
        "amount_robust_z": hist.amount_robust_z(amount, [p.amount_pence for p in priors]),
        "amount_log10": math.log10(amount / 100.0 + 1.0) if amount is not None else 0.0,
        "amount_near_threshold": _flag(
            amount is not None and threshold > 0 and 10 * amount >= 9 * threshold and amount < threshold
        ),
        "round_amount": _flag(amount is not None and amount > 0 and amount % 10000 == 0),
        "interval_ratio_log": hist.interval_ratio_log(context.submitted_at, [p.submitted_at for p in priors]),
        "invoice_number_anomaly": _flag(hist.invoice_number_anomaly(number, [p.invoice_number for p in priors])),
        "duplicate_suspect": _flag(hist.duplicate_suspect(number, amount, context.submitted_at, priors)),
        "history_count_log": math.log1p(len(priors)),
        "supplier_unmatched": _flag(history.supplier_id is None),
    }


# ---------------------------------------------------------------------------------------------------
# Temporal
# ---------------------------------------------------------------------------------------------------


def _temporal_features(context: InvoiceContext) -> dict[str, float]:
    submitted = context.submitted_at
    if submitted.tzinfo is None or submitted.utcoffset() is None:
        # A naive timestamp would be read in the host's zone - environment-dependent, so refuse it.
        raise ValueError("context.submitted_at must be timezone-aware")
    local = submitted.astimezone(ZoneInfo(context.local_timezone))
    hour = local.hour + local.minute / 60.0
    angle = 2.0 * math.pi * hour / 24.0
    start, end = BUSINESS_HOURS
    return {
        "hour_sin": math.sin(angle),
        "hour_cos": math.cos(angle),
        "weekend": _flag(local.weekday() >= 5),
        "off_hours": _flag(not (start <= hour < end)),
    }


# ---------------------------------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------------------------------


def feature_dict(
    *,
    provenance: ProvenanceReport | None,
    extraction: ExtractionResult,
    history: SupplierHistory,
    context: InvoiceContext,
) -> dict[str, float]:
    """All features as a ``name -> value`` mapping in :data:`FEATURE_NAMES` order."""
    values: dict[str, float] = {}
    values.update(_email_features(provenance, history))
    values.update(_document_features(extraction, history, context))
    values.update(_behaviour_features(extraction, history, context))
    values.update(_temporal_features(context))
    if values.keys() != set(FEATURE_NAMES):  # a programming error, never a data condition
        raise RuntimeError("feature builder out of sync with FEATURE_SPECS")
    ordered = {name: float(values[name]) for name in FEATURE_NAMES}
    for name, value in ordered.items():
        if not math.isfinite(value):
            raise ValueError(f"feature {name} is not finite")
    return ordered


def build_features(
    *,
    provenance: ProvenanceReport | None,
    extraction: ExtractionResult,
    history: SupplierHistory,
    context: InvoiceContext,
) -> FeatureVector:
    """Build the canonical :class:`FeatureVector` (see the module docstring for every definition)."""
    values = feature_dict(provenance=provenance, extraction=extraction, history=history, context=context)
    return FeatureVector(values=tuple(values.values()))
