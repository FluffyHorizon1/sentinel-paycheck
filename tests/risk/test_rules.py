"""Hard-rule table conformance, boundary behaviour and documentation."""

from __future__ import annotations

import paycheck_tests_support as support
import pytest

from paycheck.contracts import FEATURE_NAMES, ReasonCode
from paycheck.risk import HARD_RULES, evaluate_rules

SPEC = {  # rule id: (reason, floor, hold, acknowledgement) - from the PayCheck design
    "R1_BANK_CHANGE": (ReasonCode.BANK_DETAILS_CHANGED, 60, True, True),
    "R2_NO_MANDATE": (ReasonCode.NO_ACTIVE_MANDATE, 50, True, False),
    "R3_DMARC_FAIL_KNOWN_SENDER": (ReasonCode.DMARC_FAIL, 85, True, True),
    "R4_LOOKALIKE": (ReasonCode.LOOKALIKE_DOMAIN, 90, True, True),
    "R5_ACTIVE_CONTENT": (ReasonCode.PDF_ACTIVE_CONTENT, 70, True, False),
    "R6_IBAN_INCONSISTENT": (ReasonCode.IBAN_INCONSISTENT, 85, True, True),
    "R7_MULE_ACCOUNT": (ReasonCode.MULE_ACCOUNT_REUSE, 95, True, True),
    "R8_DUPLICATE": (ReasonCode.DUPLICATE_INVOICE, 70, True, True),
    "R9_LOW_CONFIDENCE": (ReasonCode.OCR_LOW_CONFIDENCE, 40, False, True),
    "R10_SUPPLIER_UNMATCHED": (ReasonCode.SUPPLIER_UNMATCHED, 80, True, False),
    "R11_VAT_INVALID": (ReasonCode.VAT_INVALID, 60, True, False),
    "R12_BANK_DETAILS_INVALID": (ReasonCode.BANK_DETAILS_INVALID, 70, True, True),
    "R13_PDF_VISUAL_MISMATCH": (ReasonCode.PDF_VISUAL_MISMATCH, 85, True, True),
}

TRIGGERS = {
    "R1_BANK_CHANGE": dict(bank_details_changed=1),
    "R2_NO_MANDATE": dict(no_active_mandate=1),
    "R3_DMARC_FAIL_KNOWN_SENDER": dict(dmarc_fail=1, sender_domain_known=1),
    "R4_LOOKALIKE": dict(lookalike_score=0.75),
    "R5_ACTIVE_CONTENT": dict(pdf_active_content=1),
    "R6_IBAN_INCONSISTENT": dict(iban_inconsistent=1),
    "R7_MULE_ACCOUNT": dict(payee_seen_other_supplier=1),
    "R8_DUPLICATE": dict(duplicate_suspect=1),
    "R9_LOW_CONFIDENCE": dict(extraction_min_conf=0.5),
    "R10_SUPPLIER_UNMATCHED": dict(supplier_unmatched=1),
    "R11_VAT_INVALID": dict(vat_invalid=1),
    "R12_BANK_DETAILS_INVALID": dict(bank_details_invalid=1),
    "R13_PDF_VISUAL_MISMATCH": dict(pdf_visual_mismatch=1),
}


def test_rule_table_matches_design() -> None:
    assert {r.rule_id: (r.reason, r.floor, r.hold, r.acknowledgement_required) for r in HARD_RULES} == SPEC
    for rule in HARD_RULES:
        assert set(rule.features) <= set(FEATURE_NAMES)
        doc = rule.predicate.__doc__ or ""
        assert len(doc) > 200, f"{rule.rule_id} must document its fraud pattern and rationale"
        assert rule.rationale and rule.rationale == doc.strip().splitlines()[0]


@pytest.mark.parametrize("rule_id", list(TRIGGERS))
def test_each_rule_fires_alone(rule_id: str) -> None:
    fired = [r.rule_id for r in evaluate_rules(support.vector(**TRIGGERS[rule_id]))]
    assert fired == [rule_id]


def test_baseline_vector_fires_nothing() -> None:
    assert evaluate_rules(support.vector()) == ()


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        (dict(lookalike_score=0.7499999999), []),
        (dict(lookalike_score=0.75), ["R4_LOOKALIKE"]),
        (dict(lookalike_score=1.0), ["R4_LOOKALIKE"]),
        (dict(extraction_min_conf=0.0), []),  # no bank fields extracted: handled by the mandate rules
        (dict(extraction_min_conf=1e-9), ["R9_LOW_CONFIDENCE"]),
        (dict(extraction_min_conf=0.7999999), ["R9_LOW_CONFIDENCE"]),
        (dict(extraction_min_conf=0.8), []),
        (dict(dmarc_fail=1, sender_domain_known=0), []),  # unknown domain: handled by provenance/ML, not R3
        (dict(bank_details_changed=0.4999), []),
        (dict(bank_details_changed=0.5), ["R1_BANK_CHANGE"]),
        (dict(bank_details_changed=2.0), ["R1_BANK_CHANGE"]),  # non-canonical encodings fail closed
    ],
)
def test_boundaries(overrides, expected) -> None:
    assert [r.rule_id for r in evaluate_rules(support.vector(**overrides))] == expected


def test_order_is_by_floor_then_table() -> None:
    fired = evaluate_rules(support.vector(bank_details_changed=1, vat_invalid=1, payee_seen_other_supplier=1,
                                          extraction_min_conf=0.3, pdf_active_content=1, duplicate_suspect=1))
    assert [r.rule_id for r in fired] == ["R7_MULE_ACCOUNT", "R5_ACTIVE_CONTENT", "R8_DUPLICATE", "R1_BANK_CHANGE",
                                          "R11_VAT_INVALID", "R9_LOW_CONFIDENCE"]
    tied = evaluate_rules(support.vector(pdf_visual_mismatch=1, iban_inconsistent=1, dmarc_fail=1, sender_domain_known=1,
                                         bank_details_invalid=1, pdf_active_content=1))
    assert [r.rule_id for r in tied] == ["R3_DMARC_FAIL_KNOWN_SENDER", "R6_IBAN_INCONSISTENT", "R13_PDF_VISUAL_MISMATCH",
                                         "R5_ACTIVE_CONTENT", "R12_BANK_DETAILS_INVALID"]


def test_unusable_payee_cannot_evade_the_mandate_rules() -> None:
    """Printed-but-invalid bank details cannot be compared with the mandate (so R1 cannot fire): R12 holds."""
    fired = {r.rule_id: r for r in evaluate_rules(support.vector(bank_details_invalid=1, bank_details_changed=0))}
    assert set(fired) == {"R12_BANK_DETAILS_INVALID"}
    rule = fired["R12_BANK_DETAILS_INVALID"]
    assert rule.hold and rule.acknowledgement_required and rule.floor >= 60


def test_details_are_pii_free_descriptions() -> None:
    fired = evaluate_rules(support.vector(dmarc_fail=1, sender_domain_known=1, lookalike_score=0.91))
    details = {r.rule_id: r.detail(support.vector(dmarc_fail=1, sender_domain_known=1, lookalike_score=0.91)) for r in fired}
    assert details["R4_LOOKALIKE"] == "R4_LOOKALIKE: lookalike_score=0.91; floor 90, call-back hold, approver acknowledgement"
    assert details["R3_DMARC_FAIL_KNOWN_SENDER"].startswith("R3_DMARC_FAIL_KNOWN_SENDER: dmarc_fail=1, sender_domain_known=1;")
