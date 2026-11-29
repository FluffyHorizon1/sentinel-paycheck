"""Lookalike detection: >= 20 attack patterns (true positives), all-pairs false-positive suite, calibration."""

from __future__ import annotations

import itertools
import json
import time
import unicodedata
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from provenance_testkit import SME_DOMAINS, acme_zone, analyse, build_message, deliver, resolver

from paycheck.contracts import ReasonCode
from paycheck.provenance import confusables_data
from paycheck.provenance.domains import normalise_domain
from paycheck.provenance.lookalike import (
    DOMAIN_PROTOTYPES,
    HOLD_THRESHOLD,
    REPORT_THRESHOLD,
    V1_PROTOTYPE_KEYS,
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


# ---------------------------------------------------------------------------------------------------------------------
# Review finding B10: homoglyphs outside version 1's hand-picked map evaded the hold (full UTS #39 skeleton since 1.3)
# ---------------------------------------------------------------------------------------------------------------------

B10_DOMAINS = [
    "acm\u025b-s\u028bpplies.co.uk",  # PoC: LATIN SMALL LETTER OPEN E, LATIN SMALL LETTER V WITH HOOK (v1: 0.66, no hold)
    "acme-s\u1d1cppl\u026aes.co.uk",  # PoC: LATIN LETTER SMALL CAPITAL U and I (v1: 0.66, no hold)
    "\u0251cm\u025b-s\u028bpplies.co.uk",  # three substitutions (v1: no match at all)
    "acm\u025b-s\u1d1cppl\u026aes.co.uk",  # three substitutions combining both PoCs
]


@pytest.mark.parametrize("candidate", B10_DOMAINS)
def test_b10_latin_script_homoglyphs_are_held(candidate: str) -> None:
    match = find_lookalike(candidate, SUPPLIERS)
    assert match is not None and match.reference_domain == "acme-supplies.co.uk", match
    assert match.score >= HOLD_THRESHOLD and match.skeleton_match
    assert {"homoglyph", "idn"} <= set(match.techniques)


@pytest.mark.parametrize("candidate", B10_DOMAINS)
def test_b10_poc_end_to_end_raises_lookalike_domain(candidate: str) -> None:
    """The reviewer's PoC through analyse_message: the From domain arrives as an A-label in the header."""
    a_label = _a_label(candidate)
    raw = deliver(build_message(from_=f"Acme Supplies Accounts <accounts@{a_label}>"), mail_from=f"accounts@{a_label}")
    report = analyse(raw, resolver(acme_zone(None)))
    assert report.lookalike is not None and report.lookalike.score >= HOLD_THRESHOLD
    assert ReasonCode.LOOKALIKE_DOMAIN in report.reason_codes


def _a_label(domain: str) -> str:
    normalised = normalise_domain(domain)
    assert normalised is not None and normalised.startswith("xn--")
    return normalised


@pytest.mark.parametrize(
    ("candidate", "reference", "mixed"),
    [
        ("\u0430\u0441\u043c\u0435.co.uk", "acme.co.uk", False),  # whole-script Cyrillic
        ("\u0441\u043e\u0440\u0440\u0435\u0433.co.uk", "copper.co.uk", False),  # whole-script Cyrillic (ghe -> r)
        ("\u0440\u0430\u0443\u0440\u0430\u04cf.com", "paypal.com", False),  # whole-script Cyrillic (palochka)
        ("\u0430cme-supplies.co.uk", "acme-supplies.co.uk", True),  # mixed: Cyrillic a
        ("acme-s\u03c5pplies.co.uk", "acme-supplies.co.uk", True),  # mixed: Greek upsilon
        ("acme-suppIies.co.uk", "acme-supplies.co.uk", False),  # ASCII capital I (case-folded by IDNA)
    ],
)
def test_whole_and_mixed_script_confusables_are_held(candidate: str, reference: str, mixed: bool) -> None:
    match = find_lookalike(candidate, {reference: 1})
    assert match is not None and match.score >= HOLD_THRESHOLD and match.skeleton_match, (candidate, match)
    assert ("mixed_script" in match.techniques) is mixed


def test_folded_homoglyphs_plus_one_unlisted_substitution_are_held() -> None:
    """Cyrillic be is confusable with the digit 6 (UTS #39), not b; the Cyrillic ie are e. The raw labels are three
    edits apart (no typo), the skeletons one - scored like that edit, so mixing listed and unlisted homoglyphs
    cannot evade the hold."""
    candidate, reference = "\u0431lu\u0435b\u0435ll-florists.co.uk", "bluebell-florists.co.uk"
    assert osa_distance(candidate.split(".")[0], reference.split(".")[0]) == 3
    match = find_lookalike(candidate, {reference: 1})
    assert match is not None and match.score >= HOLD_THRESHOLD and not match.skeleton_match
    assert {"homoglyph", "typo", "mixed_script"} <= set(match.techniques)


def test_ascii_candidates_are_never_scored_on_skeletons() -> None:
    assert find_lookalike("add-labs.co.uk", {"acid-labs.co.uk": 1}) is None  # skeletons are one edit apart


VERSION_1_CURATED = {
    "\u0430": "a", "\u0431": "b", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e", "\u04bd": "e",
    "\u0433": "r", "\u04bb": "h", "\u043d": "h", "\u0456": "i", "\u0457": "i", "\u0458": "j", "\u043a": "k",
    "\u04cf": "l", "\u043c": "m", "\u043f": "n", "\u043e": "o", "\u0440": "p", "\u051b": "q", "\u0455": "s",
    "\u0442": "t", "\u0443": "y", "\u04af": "y", "\u0445": "x", "\u051d": "w", "\u0448": "w", "\u0475": "v",
    "\u044c": "b", "\u0491": "r", "\u03b1": "a", "\u03b2": "b", "\u03f2": "c", "\u03b5": "e", "\u03b7": "n",
    "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c3": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03bc": "u", "\u03c7": "x", "\u03c9": "w", "\u03b3": "y", "\u03f3": "j", "\u0561": "w",
    "\u0563": "q", "\u0566": "q", "\u0570": "h", "\u0578": "n", "\u057c": "n", "\u057d": "u", "\u0581": "g",
    "\u0585": "o", "\u0131": "i", "\u0269": "i", "\u01c0": "l", "\u0142": "l", "\u00f8": "o", "\u0111": "d",
    "\u0127": "h", "\u0251": "a", "\u0261": "g", "\u1d00": "a", "\u1d04": "c", "\u1d0b": "k", "\u1d0f": "o",
    "\u1d1b": "t", "\u1d22": "z", "\u0280": "r", "\u028f": "y", "\ua731": "s", "\u0185": "b", "\u0180": "b",
}  # fmt: skip  (version 1's hand-picked map, frozen here as a regression oracle)
_V1_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))
_V1_CLASSES = str.maketrans({"0": "o", "1": "l", "i": "l", "5": "s"})


def _version_1_ascii_skeleton(label: str) -> str:
    """Version 1's skeleton on a lower-case LDH label (its map had no ASCII entries; NFKC/NFKD are no-ops here)."""
    for sequence, replacement in _V1_MULTI:
        label = label.replace(sequence, replacement)
    return label.translate(_V1_CLASSES)


# Keys version 1 actually produced where they differ from its map: NFKC ran first, so GREEK LUNATE SIGMA SYMBOL
# became final sigma, case-folded to sigma, which the map sent to "o" (its own "c" entry was never reached).
_VERSION_1_OBSERVED = {"\u03f2": "o"}


@pytest.mark.parametrize("char", [c for c in VERSION_1_CURATED if c != "\u0431"])
def test_every_version_1_homoglyph_still_folds(char: str) -> None:
    expected = _VERSION_1_OBSERVED.get(char, VERSION_1_CURATED[char].translate(_V1_CLASSES))
    assert skeleton(char) == expected, (hex(ord(char)), unicodedata.name(char))


def test_cyrillic_be_follows_uts39() -> None:
    assert skeleton("\u0431") == "6"  # documented: UTS #39 maps it to the digit six; version 1 said b


@settings(max_examples=1500, deadline=None, database=None, derandomize=True, suppress_health_check=[HealthCheck.too_slow])
@given(
    label=st.one_of(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", max_size=40),
        st.text(alphabet="mrnvwcld01i5a-", max_size=24),  # the characters the ASCII folds act on
    )
)
def test_ascii_keys_are_exactly_version_1(label: str) -> None:
    """No ASCII domain (the whole corpus but five emails) can score differently from version 1."""
    assert skeleton(label) == _version_1_ascii_skeleton(label)


def test_domain_prototypes_extend_to_their_whole_confusable_class() -> None:
    """Every character UTS #39 maps to one of the extension prototypes folds to the same ASCII letter."""
    checked = 0
    for source, proto in confusables_data.PROTOTYPES.items():
        if len(proto) == 1 and ord(proto) in DOMAIN_PROTOTYPES:
            char = chr(source)
            if unicodedata.normalize("NFKC", char).casefold() != unicodedata.normalize("NFKC", char):
                continue  # a capital: lower-case forms of it are what occurs in domain names
            expected = DOMAIN_PROTOTYPES[ord(proto)].translate(_V1_CLASSES)  # "i" entries end up in the i/l class
            assert skeleton(char) == expected, (hex(source), unicodedata.name(char, "?"))
            checked += 1
    assert checked >= 60
    assert skeleton("\u025b") == "e" == skeleton("\u03b5")  # LATIN OPEN E shares GREEK EPSILON's class
    assert skeleton("\u00df") == "ss"  # a real sharp s is case-folded before the prototype step


LEDGER_SEED = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "ledger_seed.json"


@pytest.mark.skipif(not LEDGER_SEED.exists(), reason="ledger seed not generated")
def test_corpus_supplier_domains_never_hold_another_supplier() -> None:
    suppliers = json.loads(LEDGER_SEED.read_text(encoding="utf-8"))["suppliers"]
    owner = {domain: index for index, supplier in enumerate(suppliers) for domain in supplier["domains"]}
    held = [
        (a, b, match.score, match.techniques)
        for a, b in itertools.permutations(owner, 2)
        if owner[a] != owner[b] and (match := find_lookalike(a, {b: owner[b]})) is not None and match.score >= HOLD_THRESHOLD
    ]
    assert len(owner) >= 40 and held == []


_FUZZ_CHARS = st.one_of(
    st.sampled_from([chr(c) for c in sorted(confusables_data.PROTOTYPES)]),  # every UTS #39 source
    st.sampled_from(list("abcdefghijklmnopqrstuvwxyz0123456789-")),
    st.sampled_from(["\u0301", "\u0338", "\u200d", "\u200c", "\ufe0f", "\u00ad", "\U000e0041", "\u3164", "\ufdfa"]),
    st.characters(codec="utf-8"),
)


@settings(max_examples=600, deadline=None, database=None, derandomize=True, suppress_health_check=[HealthCheck.too_slow])
@given(label=st.text(_FUZZ_CHARS, min_size=1, max_size=40), suffix=st.sampled_from(["co.uk", "com", "uk", "example"]))
def test_confusable_fuzz_is_total_bounded_and_fast(label: str, suffix: str) -> None:
    started = time.perf_counter()
    key = skeleton(label)
    match = find_lookalike(f"{label}.{suffix}", SUPPLIERS)
    assert time.perf_counter() - started < 0.5
    assert isinstance(key, str)
    if match is not None:
        assert REPORT_THRESHOLD <= match.score <= 0.99 and match.techniques


def test_non_ascii_candidate_against_a_large_directory_is_fast() -> None:
    directory = {f"{domain.split('.')[0]}-{i}.co.uk": i for i in range(16) for domain in SME_DOMAINS}  # ~1,000
    skeleton.cache_clear()
    started = time.perf_counter()
    find_lookalike(B10_DOMAINS[3], directory)
    assert time.perf_counter() - started < 1.0  # ~40 ms measured


# ---------------------------------------------------------------------------------------------------------------------
# Review round 3, finding B3-8: letters that Unicode 16.0/17.0 made confusable with ASCII (not in the 13.0.0 data)
# ---------------------------------------------------------------------------------------------------------------------

THORN, WYNN, SHO, YIWN = chr(0x00FE), chr(0x01BF), chr(0x03F8), chr(0x0582)
B3_8_DOMAINS = [
    f"acme-su{WYNN}{WYNN}lies.co.uk",  # PoC: LATIN LETTER WYNN for p (was 0.66, not held)
    f"acme-su{THORN}{THORN}lies.com",  # PoC: LATIN SMALL LETTER THORN for p, other TLD (was not held)
    f"acme-su{SHO}{SHO}lies.co.uk",  # PoC: GREEK SMALL LETTER SHO for p (was 0.69, not held)
    f"acme-suppl{YIWN}es.co.uk",  # ARMENIAN SMALL LETTER YIWN for i
    f"acme-su{THORN}{WYNN}l{YIWN}es.co.uk",  # all three techniques at once
]


@pytest.mark.parametrize("candidate", B3_8_DOMAINS)
def test_b3_8_unicode_17_confusables_are_held(candidate: str) -> None:
    match = find_lookalike(candidate, SUPPLIERS)
    assert match is not None and match.score >= HOLD_THRESHOLD and match.skeleton_match, (candidate, match)
    assert {"homoglyph", "idn"} <= set(match.techniques)
    raw = deliver(build_message(from_=f"Acme <accounts@{_a_label(candidate)}>"), mail_from=f"accounts@{_a_label(candidate)}")
    assert ReasonCode.LOOKALIKE_DOMAIN in analyse(raw, resolver(acme_zone(None))).reason_codes


# code point -> ASCII key that the Unicode 17.0.0 data yields for it (the 22 round-3 entries of DOMAIN_PROTOTYPES,
# plus class members that reach them through the pinned 13.0.0 data: wynn and Greek sho, Gujarati digit three)
UNICODE_17_KEYS = {
    0x00FE: "p", 0x01BF: "p", 0x03F8: "p", 0x014B: "n", 0x045F: "u", 0x0572: "n", 0x0582: "l", 0x03ED: "o",
    0x2C83: "b", 0x2C8F: "h", 0x2C91: "o", 0x2C93: "l", 0x2C99: "m", 0x2CA1: "n", 0x2CA7: "t", 0x2CA9: "y",
    0x2CCB: "9", 0x2CCF: "p", 0x2CD3: "6", 0x0969: "3", 0x0AE9: "3", 0x0D1F: "s", 0x1004: "c", 0x105A: "c",
    0x17E0: "o",
}  # fmt: skip


@pytest.mark.parametrize("code", sorted(UNICODE_17_KEYS))
def test_unicode_17_prototype_keys(code: int) -> None:
    assert skeleton(chr(code)) == UNICODE_17_KEYS[code], (hex(code), unicodedata.name(chr(code)))


def test_domain_prototypes_never_touch_ascii() -> None:
    # 15 version-1 keys + 22 from review round 3 + 46 completed from the official Unicode 17.0.0 file
    assert len(DOMAIN_PROTOTYPES) == 83 and all(code >= 0x80 for code in DOMAIN_PROTOTYPES)
    assert len(V1_PROTOTYPE_KEYS) == 15 and set(DOMAIN_PROTOTYPES) >= V1_PROTOTYPE_KEYS
    assert all(value.isascii() and len(value) == 1 and (value.isalnum() or value == "-")
               for value in DOMAIN_PROTOTYPES.values())
    assert [code for code, value in DOMAIN_PROTOTYPES.items() if value == "-"] == [0x2CB3, 0x2CBB]


# Code points whose official Unicode 17.0.0 key is plain ASCII and that the pinned 13.0.0 data does not map there
# (the third group of DOMAIN_PROTOTYPES; the complete list is re-derived by `confusables_build compare`).
OFFICIAL_17_KEYS = {
    0x2CB2: "-", 0x2CB3: "-", 0x2CBA: "-", 0x2CBB: "-",  # Coptic dialect-P alef and ni (capital and small)
    0x11DDA: "l", 0x11DE0: "o", 0x11DE1: "l",  # Tolong Siki sign hecaka, digits zero and one
    0x16EA6: "n", 0x16EAA: "l", 0x16EB6: "b", 0x16EC1: "n", 0x16ED1: "b",  # Beria Erfe
    0x1CCD6: "a", 0x1CCDE: "l", 0x1CCE1: "l", 0x1CCEF: "z",  # outlined Latin capitals A, I, L, Z
    0x1CCF0: "o", 0x1CCF1: "l", 0x1CCF5: "s", 0x1CCF9: "9",  # outlined digits 0, 1, 5 (the 5/s class), 9
}  # fmt: skip


@pytest.mark.parametrize("code", sorted(OFFICIAL_17_KEYS))
def test_official_unicode_17_keys(code: int) -> None:
    assert skeleton(chr(code)) == OFFICIAL_17_KEYS[code], hex(code)


@pytest.mark.parametrize("domain", ["acme\u2cbbsupplies.co.uk", "acme\u2cb3supplies.com",
                                    "acme-supp\U0001ccdeies.co.uk"])
def test_look_alikes_known_only_to_unicode_17_are_held(domain: str) -> None:
    match = find_lookalike(domain, SUPPLIERS)
    assert match is not None and match.score >= HOLD_THRESHOLD, domain
    assert find_lookalike("acme-supplies.co.uk", SUPPLIERS) is None  # the genuine domain is no look-alike of itself
