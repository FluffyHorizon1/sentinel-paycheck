"""Email-provenance features: one test per definition plus the edge cases called out in the spec."""

from __future__ import annotations

import math

import pytest
from feature_factories import SUPPLIER_ID, dmarc, features, headers, history, provenance

from paycheck.contracts import AuthResult, DkimSignatureOutcome, DmarcPolicy, DomainIntel, LookalikeMatch
from paycheck.features.builder import EMAIL_FEATURES


def test_missing_email_sets_only_the_missing_pattern():
    values = features(provenance_report=None)
    assert values["email_missing"] == 1.0
    assert values["domain_age_unknown"] == 1.0
    others = [name for name in EMAIL_FEATURES if name not in {"email_missing", "domain_age_unknown"}]
    assert all(values[name] == 0.0 for name in others)


def test_genuine_email_baseline():
    values = features()
    assert values["spf_pass"] == 1.0 and values["spf_fail"] == 0.0
    assert values["dkim_present"] == 1.0 and values["dkim_aligned_pass"] == 1.0
    assert values["dmarc_pass"] == 1.0 and values["dmarc_fail"] == 0.0
    assert values["dmarc_policy_strength"] == 1.0
    assert values["sender_domain_known"] == 1.0
    assert values["lookalike_score"] == 0.0
    assert values["domain_age_log"] == pytest.approx(math.log1p(5000))
    assert values["domain_age_unknown"] == 0.0
    assert values["email_missing"] == 0.0


@pytest.mark.parametrize(
    ("result", "spf_pass", "spf_fail"),
    [
        (AuthResult.PASS, 1.0, 0.0),
        (AuthResult.FAIL, 0.0, 1.0),
        (AuthResult.SOFTFAIL, 0.0, 1.0),
        (AuthResult.NEUTRAL, 0.0, 0.0),
        (AuthResult.NONE, 0.0, 0.0),
        (AuthResult.TEMPERROR, 0.0, 0.0),
        (AuthResult.PERMERROR, 0.0, 0.0),
    ],
)
def test_spf_vocabulary(result, spf_pass, spf_fail):
    values = features(provenance_report=provenance(spf=result))
    assert (values["spf_pass"], values["spf_fail"]) == (spf_pass, spf_fail)


def test_dkim_present_but_not_aligned():
    signature = DkimSignatureOutcome(result=AuthResult.FAIL, domain="mailer.example")
    values = features(provenance_report=provenance(dkim=(signature,), dmarc=dmarc(dkim_aligned=False)))
    assert values["dkim_present"] == 1.0
    assert values["dkim_aligned_pass"] == 0.0


def test_no_dkim_signature():
    values = features(provenance_report=provenance(dkim=(), dmarc=dmarc(dkim_aligned=False)))
    assert values["dkim_present"] == 0.0


@pytest.mark.parametrize(
    ("result", "dmarc_pass", "dmarc_fail"),
    [(AuthResult.PASS, 1.0, 0.0), (AuthResult.FAIL, 0.0, 1.0), (AuthResult.NONE, 0.0, 0.0), (AuthResult.TEMPERROR, 0.0, 0.0)],
)
def test_dmarc_result(result, dmarc_pass, dmarc_fail):
    values = features(provenance_report=provenance(dmarc=dmarc(result=result)))
    assert (values["dmarc_pass"], values["dmarc_fail"]) == (dmarc_pass, dmarc_fail)


@pytest.mark.parametrize(
    ("record_found", "policy", "pct", "expected"),
    [
        (False, None, 100, 0.0),
        (True, None, 100, 0.0),
        (True, DmarcPolicy.NONE, 100, 0.0),
        (True, DmarcPolicy.QUARANTINE, 100, 0.5),
        (True, DmarcPolicy.QUARANTINE, 20, 0.1),
        (True, DmarcPolicy.REJECT, 100, 1.0),
        (True, DmarcPolicy.REJECT, 50, 0.5),
        (True, DmarcPolicy.REJECT, 0, 0.0),
        (True, DmarcPolicy.REJECT, 250, 1.0),  # out-of-range pct is clamped
        (False, DmarcPolicy.REJECT, 100, 0.0),  # contradictory outcome: treated as missing (weakest)
    ],
)
def test_dmarc_policy_strength(record_found, policy, pct, expected):
    outcome = dmarc(record_found=record_found, policy=policy, pct=pct)
    assert features(provenance_report=provenance(dmarc=outcome))["dmarc_policy_strength"] == pytest.approx(expected)


@pytest.mark.parametrize(
    ("policy", "subdomain_policy", "effective", "expected"),
    [
        (DmarcPolicy.REJECT, DmarcPolicy.NONE, DmarcPolicy.NONE, 0.0),  # subdomain mail: sp=none applies
        (DmarcPolicy.NONE, DmarcPolicy.REJECT, DmarcPolicy.REJECT, 1.0),  # sp=reject protects the subdomain
        (DmarcPolicy.QUARANTINE, None, None, 0.5),  # effective policy not populated: fall back to p=
        (DmarcPolicy.REJECT, None, DmarcPolicy.QUARANTINE, 0.5),
    ],
)
def test_dmarc_policy_strength_uses_the_effective_policy(policy, subdomain_policy, effective, expected):
    outcome = dmarc(
        from_domain="billing.acme-supplies.example",
        policy=policy,
        subdomain_policy=subdomain_policy,
        effective_policy=effective,
        record_found=True,
        pct=100,
    )
    assert features(provenance_report=provenance(dmarc=outcome))["dmarc_policy_strength"] == pytest.approx(expected)


def test_effective_policy_without_a_record_is_still_missing():
    outcome = dmarc(record_found=False, policy=None, effective_policy=DmarcPolicy.REJECT)
    assert features(provenance_report=provenance(dmarc=outcome))["dmarc_policy_strength"] == 0.0


@pytest.mark.parametrize(
    ("matched", "supplier", "expected"),
    [
        (SUPPLIER_ID, SUPPLIER_ID, 1.0),
        (99, SUPPLIER_ID, 0.0),
        (None, SUPPLIER_ID, 0.0),
        (None, None, 0.0),
        (SUPPLIER_ID, None, 0.0),
    ],
)
def test_sender_domain_known_requires_match_to_this_supplier(matched, supplier, expected):
    values = features(
        provenance_report=provenance(matched_supplier_id=matched),
        supplier_history=history(supplier_id=supplier),
    )
    assert values["sender_domain_known"] == expected


def test_lookalike_score_passthrough():
    match = LookalikeMatch(
        candidate_domain="acme-suppiies.example",
        reference_domain="acme-supplies.example",
        supplier_id=SUPPLIER_ID,
        edit_distance=1,
        similarity=0.95,
        techniques=("homoglyph",),
        score=0.83,
    )
    values = features(provenance_report=provenance(lookalike=match, matched_supplier_id=None))
    assert values["lookalike_score"] == pytest.approx(0.83)
    assert values["sender_domain_known"] == 0.0


@pytest.mark.parametrize(
    ("age", "expected_log", "expected_unknown"),
    [
        (None, 0.0, 1.0),
        (0, 0.0, 0.0),
        (10, math.log1p(10), 0.0),
        (36500, math.log1p(36500), 0.0),
        (10**6, math.log1p(36500), 0.0),  # capped at 100 years
        (-5, 0.0, 0.0),  # registration after arrival is treated as brand new, never as log1p(-5)
    ],
)
def test_domain_age(age, expected_log, expected_unknown):
    values = features(provenance_report=provenance(age_days=age))
    assert values["domain_age_log"] == pytest.approx(expected_log)
    assert values["domain_age_unknown"] == expected_unknown


def test_domain_intel_absent_means_unknown_age():
    values = features(provenance_report=provenance(domain_intel=None))
    assert (values["domain_age_log"], values["domain_age_unknown"]) == (0.0, 1.0)


def test_domain_intel_unknown_source():
    intel = DomainIntel(domain="new.example", age_days=None, source="unknown")
    values = features(provenance_report=provenance(domain_intel=intel))
    assert values["domain_age_unknown"] == 1.0


def test_header_flags_and_caps():
    found = headers(
        from_reply_to_mismatch=True,
        return_path_mismatch=True,
        display_name_contains_address=True,
        free_webmail_sender=True,
        anomaly_count=9,
        urgency_score=0.4,
        bank_change_language=True,
    )
    values = features(provenance_report=provenance(header_findings=found))
    assert values["reply_to_mismatch"] == 1.0
    assert values["return_path_mismatch"] == 1.0
    assert values["display_name_spoof"] == 1.0  # display_name_contains_address alone suffices
    assert values["free_webmail_sender"] == 1.0
    assert values["header_anomaly_count"] == 5.0
    assert values["urgency_score"] == pytest.approx(0.4)
    assert values["bank_change_language"] == 1.0


def test_display_name_spoof_flag_alone():
    values = features(provenance_report=provenance(header_findings=headers(display_name_spoof=True)))
    assert values["display_name_spoof"] == 1.0


def test_negative_anomaly_count_is_clamped():
    values = features(provenance_report=provenance(header_findings=headers(anomaly_count=-3)))
    assert values["header_anomaly_count"] == 0.0
