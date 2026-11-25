"""Lookalike detection: >= 20 attack patterns (true positives), all-pairs false-positive suite, calibration."""

from __future__ import annotations

import itertools

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from provenance_testkit import SME_DOMAINS

from paycheck.provenance.lookalike import (
    HOLD_THRESHOLD,
    REPORT_THRESHOLD,
    classify_single_edit,
    find_lookalike,
    osa_distance,
    skeleton,
)

SUPPLIERS = {"acme-supplies.co.uk": 1, "acme-supplies.com": 1, "harbourside-accounts.co.uk": 2}

# (candidate From domain, technique tag expected among the match's techniques)
ATTACKS = [
    ("acme-suppiies.co.uk", "homoglyph"),  # l -> i
    ("acme-supp1ies.co.uk", "homoglyph"),  # l -> 1
    ("acme-suppl1es.co.uk", "homoglyph"),  # i -> 1
    ("acme-supplles.co.uk", "homoglyph"),  # i -> l
    ("acrne-supplies.co.uk", "homoglyph"),  # m -> rn
    ("acme-suppIies.co.uk", "homoglyph"),  # capital I (case-folded)
    ("\u0430cme-supplies.co.uk", "idn"),  # Cyrillic a (xn--cme-supplies-w9j.co.uk)
    ("acme-suppli\u0435s.co.uk", "mixed_script"),  # Cyrillic e
    ("harboursid\u0435-accounts.co.uk", "idn"),
    ("acme-supplies.co", "tld_swap"),
    ("acme-supplies.uk", "tld_swap"),
    ("acme-supplies.ltd.uk", "tld_swap"),
    ("acme-supplies.org.uk", "tld_swap"),
    ("acmesupplies.co.uk", "hyphenation"),
    ("acme-sup-plies.co.uk", "hyphenation"),
    ("acme-supplies.co.uk.pay-portal.net", "subdomain_embedding"),
    ("acme-supplies.secure-billing.com", "subdomain_embedding"),
    ("acme-supplies-co-uk.invoice-desk.net", "subdomain_embedding"),
    ("acme-supplies-invoices.co.uk", "combosquat"),
    ("acme-supplies-ltd.co.uk", "combosquat"),
    ("secure-acme-supplies.com", "combosquat"),
    ("acmesupplies-billing.com", "combosquat"),
    ("acmesuppliesinvoices.com", "combosquat"),
    ("acme-supplies-uk.net", "combosquat"),
    ("acme-suppiies-invoices.co.uk", "combosquat"),  # combosquat around a typo
    ("acme-suplies.co.uk", "repetition"),  # doubled letter dropped
    ("acmee-supplies.co.uk", "repetition"),
    ("acme-supplise.co.uk", "transposition"),
    ("acme-suppmies.co.uk", "bitsquat"),  # l (0x6c) -> m (0x6d)
    ("acme-svpplies.co.uk", "substitution"),
    ("acme-suppkies.co.uk", "keyboard"),  # l -> k (adjacent key)
    ("harbourside-acounts.co.uk", "typo"),
    ("invoices.acme-suppiies.co.uk", "homoglyph"),  # subdomain of a lookalike
    ("acrne-supplies.net", "homoglyph"),  # homoglyph plus TLD change
]


@pytest.mark.parametrize(("candidate", "technique"), ATTACKS)
def test_attack_patterns_reach_hold_threshold(candidate: str, technique: str) -> None:
    match = find_lookalike(candidate, SUPPLIERS)
    assert match is not None, candidate
    assert match.score >= HOLD_THRESHOLD, (candidate, match)
    assert technique in match.techniques, (candidate, match.techniques)
    assert match.supplier_id in (1, 2)
    assert 0.0 <= match.score <= 1.0 and 0.0 <= match.similarity <= 1.0


def test_attack_suite_size() -> None:
    assert len(ATTACKS) >= 20 and len({t for _, t in ATTACKS}) >= 10


def test_idn_match_details() -> None:
    match = find_lookalike("xn--cme-supplies-w9j.co.uk", SUPPLIERS)
    assert match is not None
    assert match.candidate_domain == "xn--cme-supplies-w9j.co.uk" and match.reference_domain == "acme-supplies.co.uk"
    assert match.skeleton_match and match.edit_distance == 1
    assert {"homoglyph", "idn", "mixed_script"} <= set(match.techniques)


@pytest.mark.parametrize(
    "candidate",
    [
        "acme-supplies.co.uk",
        "ACME-SUPPLIES.CO.UK.",
        "billing.acme-supplies.co.uk",
        "acme-supplies.com",
        "mail.harbourside-accounts.co.uk",
    ],
)
def test_verified_domains_are_never_lookalikes(candidate: str) -> None:
    assert find_lookalike(candidate, SUPPLIERS) is None


def test_another_suppliers_verified_domain_is_not_a_lookalike() -> None:
    directory = {"acme-supplies.co.uk": 1, "acme-supplise.co.uk": 7}  # an (unfortunately named) verified supplier
    assert find_lookalike("acme-supplise.co.uk", directory) is None


def test_false_positive_suite_all_pairs() -> None:
    assert len(SME_DOMAINS) >= 40 and len(set(SME_DOMAINS)) == len(SME_DOMAINS)
    flagged = [
        (candidate, reference, match.score, match.techniques)
        for candidate, reference in itertools.permutations(SME_DOMAINS, 2)
        if (match := find_lookalike(candidate, {reference: 1})) is not None
    ]
    assert flagged == []


def test_false_positive_suite_against_whole_directory() -> None:
    directory = {d: i for i, d in enumerate(SME_DOMAINS)}
    for candidate in SME_DOMAINS:
        assert find_lookalike(candidate, directory) is None  # its own verified domain


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("harbourside-bakery.co.uk", "harbourside-brewery.co.uk"),
        ("north-west-plumbing.co.uk", "north-east-plumbing.co.uk"),
        ("castle-hire.co.uk", "castle-care.co.uk"),
        ("bright-electrical.co.uk", "bright-mechanical.co.uk"),
        ("smith-and-sons.co.uk", "smith-and-daughters.co.uk"),
        ("harbourside.co.uk", "harbourside-brewery.co.uk"),
        ("acme.co.uk", "acne.co.uk"),
        ("lumo.co.uk", "limo.co.uk"),
        ("bloom.co.uk", "blooms.co.uk"),
        ("acid-labs.co.uk", "add-labs.co.uk"),  # i->l must not manufacture "cl"->"d"
    ],
)
def test_hard_negatives_never_force_a_hold(a: str, b: str) -> None:
    """Distinct businesses with overlapping names may be reported (graded feature) but never hold."""
    for candidate, reference in ((a, b), (b, a)):
        match = find_lookalike(candidate, {reference: 1})
        assert match is None or match.score < HOLD_THRESHOLD, (candidate, reference, match)


@pytest.mark.parametrize(
    ("a", "b"), [("plymouth-print.co.uk", "plymouth-paint.co.uk"), ("seaview-dental.co.uk", "seaview-rental.co.uk")]
)
def test_known_ambiguity_single_edit_in_long_word_holds(a: str, b: str) -> None:
    """Documented trade-off: one edit in a long name is indistinguishable from typosquatting by string alone,
    so it holds (the out-of-band callback resolves a genuine business)."""
    match = find_lookalike(a, {b: 1})
    assert match is not None and match.score >= HOLD_THRESHOLD


@pytest.mark.parametrize(
    ("a", "b", "distance"),
    [("kitten", "sitting", 3), ("ca", "ac", 1), ("ca", "abc", 3), ("", "abc", 3), ("same", "same", 0), ("acme", "amce", 1)],
)
def test_osa_distance(a: str, b: str, distance: int) -> None:
    assert osa_distance(a, b) == distance == osa_distance(b, a)


@pytest.mark.parametrize(
    ("candidate", "reference", "tags"),
    [
        ("amce", "acme", ["transposition"]),
        ("acmme", "acme", ["repetition"]),
        ("acm", "acme", ["omission"]),
        ("acmex", "acme", ["insertion"]),
        ("acne", "acme", ["substitution", "keyboard"]),
        ("acmd", "acme", ["substitution", "bitsquat", "keyboard"]),  # e=0x65, d=0x64 and adjacent keys
        ("acmg", "acme", ["substitution", "bitsquat"]),
    ],
)
def test_single_edit_classification(candidate: str, reference: str, tags: list[str]) -> None:
    assert classify_single_edit(candidate, reference) == tags


@pytest.mark.parametrize(
    ("a", "b"),
    [("acme", "\u0430\u0441\u043c\u0435"), ("supplies", "supp1ies"), ("modem", "modern"), ("wave", "vvave"), ("dart", "clart"),
     ("paypal", "\u0440\u0430y\u0440\u0430l"), ("cafe", "caf\u00e9"), ("roof", "r00f"), ("glass", "g1ass")],
)  # fmt: skip
def test_skeleton_equivalences(a: str, b: str) -> None:
    assert skeleton(a) == skeleton(b)


def test_skeleton_distinguishes_unrelated_words() -> None:
    assert skeleton("acid") != skeleton("add")
    assert skeleton("bakery") != skeleton("brewery")


domain_labels = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyz0123456789-\u0430\u0435\u043e\u0440\u0441\u03bf", min_size=1, max_size=30
)


@settings(max_examples=300, deadline=None, database=None, derandomize=True, suppress_health_check=[HealthCheck.too_slow])
@given(label=domain_labels, suffix=st.sampled_from(["co.uk", "com", "uk", "net", "example"]))
def test_scores_are_bounded_and_total(label: str, suffix: str) -> None:
    match = find_lookalike(f"{label}.{suffix}", SUPPLIERS)
    if match is not None:
        assert REPORT_THRESHOLD <= match.score <= 0.99
        assert match.techniques


@settings(max_examples=200, deadline=None, database=None, derandomize=True)
@given(a=st.text(max_size=20), b=st.text(max_size=20))
def test_osa_symmetric_and_bounded(a: str, b: str) -> None:
    d = osa_distance(a, b)
    assert d == osa_distance(b, a)
    assert abs(len(a) - len(b)) <= d <= max(len(a), len(b))
