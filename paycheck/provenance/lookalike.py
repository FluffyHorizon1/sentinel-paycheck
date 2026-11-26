"""Lookalike-domain detection: is the From domain imitating a verified supplier domain?

The candidate (From) domain is compared with every verified supplier domain. A candidate whose
Organizational Domain *is* a verified domain (of any supplier) is never a lookalike. Otherwise each pair is
tested for the techniques seen in invoice-redirection fraud and the squatting literature (Agten et al.,
NDSS 2015; Kintis et al., CCS 2017 "combosquatting"; Dinaburg, Black Hat 2011 "bitsquatting"):

=====================  ===================================================================================
technique              test
=====================  ===================================================================================
``homoglyph``          the confusable *skeletons* (below) of the registrable labels are equal; also tagged on
                       a ``typo`` found between the skeletons of a non-ASCII candidate
``idn``/``mixed_script``  candidate label is an IDN (punycode) / mixes scripts (UTS #39 s5.1)
``hyphenation``        labels equal after removing hyphens (``acmesupplies`` vs ``acme-supplies``)
``tld_swap``           same label under a different public suffix (``.com`` for ``.co.uk``)
``typo``               optimal-string-alignment Damerau-Levenshtein distance 1 (2 for long labels), with
                       sub-types ``transposition``, ``repetition``, ``keyboard``, ``bitsquat``,
                       ``substitution``, ``insertion``, ``omission``
``combosquat``         supplier label plus extra tokens (``acme-supplies-invoices``)
``subdomain_embedding``  supplier domain or label used as a subdomain (``acme-supplies.co.uk.pay-portal.net``)
=====================  ===================================================================================

Skeleton
--------
:func:`skeleton` is the comparison key. Every non-ASCII code point goes through the *full* UTS #39 skeleton
(:func:`paycheck.provenance.confusables.uts39_skeleton`: NFD, default-ignorables removed, all 6,311
``confusables.txt`` prototypes, NFD), so whole-script confusables of a supplier label (``acme`` spelt with the
Cyrillic letters U+0430 U+0441 U+043C U+0435), mixed-script ones (a Cyrillic U+0430 in ``acme``) and single-script
ones (Latin extensions such as U+1D1C SMALL CAPITAL U, U+026A SMALL CAPITAL I, U+028B V WITH HOOK) all get the
supplier's key. Steps:

1. NFKC + case folding (the identity on IDNA U-labels, which UTS #46 has already mapped);
2. the UTS #39 skeleton with ASCII left unmapped (``map_ascii=False``; step 5 folds ASCII);
3. :data:`DOMAIN_PROTOTYPES`: fifteen UTS #39 *prototypes* that render like an ASCII letter in a lower-case domain
   name - the small capitals A, B, H, R and T, U+0138 KRA (prototype of Cyrillic ka and Greek kappa), U+028D TURNED
   W (prototype of Cyrillic em), Greek pi, Cyrillic sha, Greek mu, chi and omega, U+0185 TONE SIX, U+00DF SHARP S as
   the prototype of Greek beta, and U+A793 C WITH BAR as the prototype of Greek epsilon. They are the version-1
   curated homoglyphs that UTS #39 maps to such a prototype; keying them on the prototype extends each to its whole
   confusable class (U+025B LATIN SMALL LETTER OPEN E shares Greek epsilon's class, so it folds to ``e`` as epsilon
   did). A second group of 22 keys adds what the Unicode 16.0/17.0 data maps and the pinned 13.0.0 file does not
   (thorn, wynn and Greek sho as ``p``, eng, Cyrillic dzhe, Armenian ghad and yiwn, Coptic small letters, a few
   digits; review round 3, B3-8), and a third group of 46 completes it from the official 17.0.0 file (two Coptic
   letters that render as a hyphen, and letters, digits and symbols first encoded in Unicode 16.0/17.0). With
   them, wherever the official 17.0.0 data gives a code point a plain-ASCII key, the deployed key is the same -
   checked over every code point by ``python -m paycheck.provenance.confusables_build compare``;
4. case folding, NFKD with combining marks removed (diacritic folding - stricter than UTS #39, which keeps marks),
   and removal of ASCII punctuation that a prototype can introduce (U+0491 CYRILLIC GHE WITH UPTURN -> ``r'``;
   never present in an LDH label);
5. the multi-character confusables ``rn->m``, ``vv->w``, ``cl->d`` and then the ASCII look-alike classes ``0->o``,
   ``1->l``, ``i->l``, ``5->s``. Multi-character rules run *before* the class folding so that ``i->l`` cannot
   manufacture a ``cl`` (``acid`` must not equal ``add``).

Among characters that can occur in a domain label, UTS #39 maps only the ASCII ``m->rn``, ``0->O`` and ``1->l``; step 5
contains all three (as ``rn->m``, ``0->o``, ``1->l``), so labels that UTS #39 calls confusable share a key, with one
deliberate exception kept from version 1: the digit ``1`` is folded after the multi-character rules, so ``c1`` keys as
``cl`` while the letters ``cl`` key as ``d`` (an edit of one character, still scored as a typo). Mapping ASCII before
step 5 instead would make ``c1`` equal ``d`` and change the key of about 2 % of random ASCII labels. As it is, the
key of every ASCII label is exactly the version-1 skeleton (``test_lookalike.py`` checks this on random labels), so
ASCII domains - and the ``lookalike_score`` feature for them - score as before. One version-1 equivalence was
dropped because UTS #39 contradicts it with an ASCII prototype: U+0431 CYRILLIC SMALL LETTER BE is confusable with
the digit ``6``, not ``b`` (BE for ``b`` is still a one-character edit, held in names of seven or more characters).

Scoring (``score`` in [0, 1]; downstream, score >= 0.75 forces a hold and an out-of-band callback)
---------------------------------------------------------------------------------------------------
``score = min(0.99, max_t B_t + 0.03 * mixed_script + 0.02 * [two or more technique families])``, where
``B_t`` is a base strength for each detected technique family, lowered by 0.04 when the label technique is
combined with a suffix change. ``L`` is the length of the supplier's registrable label:

* homoglyph: 0.95 (0.97 for IDN); 0.72 for an ASCII-only match on a label of <= 4 characters;
* tld_swap: 0.90 (0.82 for L <= 4); hyphenation: 0.90 (0.70 for L <= 4);
* subdomain_embedding: 0.92 for the full domain, 0.86 for the label (0.65 for L <= 4);
* combosquat: 0.88 when every extra token is a lure word (``invoices``, ``billing``, ``secure``, ``uk``,
  ``ltd``...; 0.70 for L <= 4), 0.84 with a one-edit typo inside, 0.60 for other extra tokens when L >= 8;
* typo, distance 1: "fat-finger" sub-types (transposition, repetition, keyboard-adjacent, bitsquat) 0.90 for
  L >= 7, 0.86 for L 5-6, 0.62 for L <= 4; other edits 0.88 (L >= 10), 0.84 (7-9), 0.70 (5-6), 0.45 (<= 4);
* typo, distance 2: 0.76 for L >= 14, 0.66 for L 10-13, 0.50 for L 7-9;
* for a candidate label with non-ASCII characters, the typo rules are also applied to the two *skeletons*: a label
  that mixes folded homoglyphs with one character UTS #39 does not list (``bluebell`` with Cyrillic BE for ``b`` -
  confusable with ``6``, not ``b`` - and Cyrillic IE for both ``e``) is one edit from the supplier after folding,
  and is scored like that edit. ASCII candidates are never scored on skeletons (``acid``/``add`` would collide).

A typo is only credited when every hyphen-token it changes keeps at least 2/3 of its characters, so
``north-east-plumbing`` vs ``north-west-plumbing`` (a different *word*, not a slip) is not a typo.

Calibration rationale: every pattern that is cheap for an attacker and visually near-identical for a busy
finance clerk scores >= 0.75 (homoglyph, IDN, TLD swap, hyphenation, embedding, lure combosquat, one-edit
typo of a name of 5+ characters); patterns that also arise between *unrelated* legitimate businesses - one
edit in a 4-letter name (``acme``/``acne``), two edits, non-lure extra words - stay below 0.75 and only feed
the model's graded ``lookalike_score`` feature. Matches below 0.5 are not reported. The thresholds are
verified by the true-positive and all-pairs false-positive suites in ``tests/provenance/test_lookalike.py``.
"""

from __future__ import annotations

import functools
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass

from paycheck.contracts import LookalikeMatch
from paycheck.provenance.confusables import uts39_skeleton
from paycheck.provenance.domains import is_idn, is_mixed_script, normalise_domain, org_domain, split_domain, to_unicode

REPORT_THRESHOLD = 0.50
HOLD_THRESHOLD = 0.75  # documented downstream hard-hold threshold (ReasonCode.LOOKALIKE_DOMAIN)

# Domain-context extension (module docstring, step 3): UTS #39 *prototype* -> the ASCII letter it renders like in a
# lower-case domain name. Each entry is a version-1 curated homoglyph (in brackets) that UTS #39 maps to the prototype;
# the entry applies to the prototype's whole confusable class. Keys are non-ASCII, so ASCII labels are unaffected.
DOMAIN_PROTOTYPES: dict[int, str] = {
    0x1D00: "a",  # LATIN LETTER SMALL CAPITAL A           [small capital A]
    0x0299: "b",  # LATIN LETTER SMALL CAPITAL B           [Cyrillic ve]
    0x0185: "b",  # LATIN SMALL LETTER TONE SIX            [Cyrillic soft sign, tone six]
    0x00DF: "b",  # LATIN SMALL LETTER SHARP S as prototype [Greek beta]; a real sharp s is case-folded to "ss" first
    0xA793: "e",  # LATIN SMALL LETTER C WITH BAR          [Greek epsilon]; class also holds Latin open e, lunate epsilon
    0x029C: "h",  # LATIN LETTER SMALL CAPITAL H           [Cyrillic en]
    0x0138: "k",  # LATIN SMALL LETTER KRA                 [Cyrillic ka, Greek kappa, small capital K]
    0x028D: "m",  # LATIN SMALL LETTER TURNED W            [Cyrillic em]; class also holds small capital M
    0x03C0: "n",  # GREEK SMALL LETTER PI                  [Cyrillic pe]
    0x0280: "r",  # LATIN LETTER SMALL CAPITAL R           [small capital R]
    0x1D1B: "t",  # LATIN LETTER SMALL CAPITAL T           [Cyrillic te, Greek tau, small capital T]
    0x03BC: "u",  # GREEK SMALL LETTER MU                  [Greek mu]; class also holds the micro sign
    0x0448: "w",  # CYRILLIC SMALL LETTER SHA              [Cyrillic sha] (Unicode 17.0 data maps it to w as well)
    0x03C9: "w",  # GREEK SMALL LETTER OMEGA               [Greek omega]
    0x03C7: "x",  # GREEK SMALL LETTER CHI                 [Greek chi]
    # Unicode 16.0/17.0 confusables.txt mappings missing from the pinned 13.0.0 file (round 3, finding B3-8): each key
    # is its own 13.0.0 prototype, mapped to the ASCII key its 17.0.0 prototype yields (17.0.0 prototype in brackets).
    # First taken from a third-party transcription of the 17.0.0 file, then verified entry by entry against the
    # official 17.0.0 file (source and digest: paycheck.provenance.confusables, "Version"): all 22 agree, and none
    # makes a match the official data would not make.
    0x00FE: "p",  # LATIN SMALL LETTER THORN               [p]   (class also holds wynn and Greek sho)
    0x014B: "n",  # LATIN SMALL LETTER ENG                 [n + combining vertical line below]
    0x045F: "u",  # CYRILLIC SMALL LETTER DZHE             [u + combining vertical line below]
    0x0572: "n",  # ARMENIAN SMALL LETTER GHAD             [n + combining vertical line below]
    0x0582: "i",  # ARMENIAN SMALL LETTER YIWN             [i]
    0x03ED: "o",  # COPTIC SMALL LETTER SHIMA              [o]
    0x2C83: "b",  # COPTIC SMALL LETTER VIDA               [small capital B]
    0x2C8F: "h",  # COPTIC SMALL LETTER HATE               [small capital H]
    0x2C91: "o",  # COPTIC SMALL LETTER THETHE             [o + combining short stroke overlay]
    0x2C93: "i",  # COPTIC SMALL LETTER IAUDA              [i]
    0x2C99: "m",  # COPTIC SMALL LETTER MI                 [turned w, the prototype of Cyrillic em]
    0x2CA1: "n",  # COPTIC SMALL LETTER PI                 [Greek pi]
    0x2CA7: "t",  # COPTIC SMALL LETTER TAU                [small capital T]
    0x2CA9: "y",  # COPTIC SMALL LETTER UA                 [y]
    0x2CCB: "9",  # COPTIC SMALL LETTER DIALECT-P HORI     [9]
    0x2CCF: "p",  # COPTIC SMALL LETTER OLD COPTIC HA      [p]
    0x2CD3: "6",  # COPTIC SMALL LETTER OLD COPTIC HEI     [6]
    0x0969: "3",  # DEVANAGARI DIGIT THREE                 [3] (class also holds Gujarati digit three)
    0x0D1F: "s",  # MALAYALAM LETTER TTA                   [s]
    0x1004: "c",  # MYANMAR LETTER NGA                     [c]
    0x105A: "c",  # MYANMAR LETTER MON NGA                 [c]
    0x17E0: "o",  # KHMER DIGIT ZERO                       [o]
    # Completed from the official Unicode 17.0.0 confusables.txt (integration, 2026-11-26): the remaining code points
    # whose official key is plain ASCII while the pinned 13.0.0 data has no such mapping. Two Coptic letters render as
    # a hyphen; the rest were first encoded in Unicode 16.0/17.0 (unassigned in Python 3.13's Unicode 15.1 database,
    # so they reach this table as themselves). Official prototype in brackets.
    0x2CB3: "-",  # COPTIC SMALL LETTER DIALECT-P ALEF     [hyphen-minus + combining dot above] (and its capital)
    0x2CBB: "-",  # COPTIC SMALL LETTER DIALECT-P NI       [hyphen-minus] (and its capital)
    0x11DDA: "l",  # TOLONG SIKI SIGN HECAKA               [l]
    0x11DE0: "o",  # TOLONG SIKI DIGIT ZERO                [O]
    0x11DE1: "l",  # TOLONG SIKI DIGIT ONE                 [l]
    0x16EA6: "n",  # BERIA ERFE CAPITAL LETTER HIRDEABO    [Greek capital pi]
    0x16EAA: "l",  # BERIA ERFE CAPITAL LETTER LAKKO       [l]
    0x16EB6: "b",  # BERIA ERFE CAPITAL LETTER UI          [b]
    0x16EC1: "n",  # BERIA ERFE SMALL LETTER HIRDEABO      [Greek pi]
    0x16ED1: "b",  # BERIA ERFE SMALL LETTER UI            [tone six]
    # OUTLINED LATIN CAPITAL LETTER A..Z (U+1CCD6..U+1CCEF) and OUTLINED DIGIT ZERO..NINE (U+1CCF0..U+1CCF9); the
    # official prototypes are the plain capitals and digits, with I -> l, 0 -> O and 1 -> l as for ASCII.
    **{0x1CCD6 + index: letter for index, letter in enumerate("abcdefghljklmnopqrstuvwxyz")},
    **{0x1CCF0 + index: digit for index, digit in enumerate("ol23456789")},
}
# The fifteen version-1 keys (module docstring, step 3). The data-version comparison in
# paycheck.provenance.confusables_build applies only these to another release of confusables.txt, so that what the
# later groups add is measured against the official data rather than assumed.
V1_PROTOTYPE_KEYS = frozenset({
    0x1D00, 0x0299, 0x0185, 0x00DF, 0xA793, 0x029C, 0x0138, 0x028D, 0x03C0, 0x0280, 0x1D1B, 0x03BC, 0x0448, 0x03C9, 0x03C7,
})  # fmt: skip
_DROP_PUNCTUATION = {code: None for code in range(0x21, 0x7F) if not chr(code).isalnum() and chr(code) != "-"}
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))
_CLASSES = str.maketrans({"0": "o", "1": "l", "i": "l", "5": "s"})

LURE_WORDS = frozenset(
    {
        "invoice", "invoices", "invoicing", "billing", "bill", "bills", "pay", "payment", "payments", "remit",
        "remittance", "accounts", "account", "acct", "finance", "financial", "secure", "security", "portal",
        "verify", "verification", "login", "signin", "online", "web", "webmail", "mail", "email", "support",
        "help", "helpdesk", "admin", "hq", "uk", "gb", "co", "com", "org", "net", "ltd", "limited", "plc", "llp",
        "group", "global", "intl", "official", "docs", "document", "documents", "files", "share", "cloud",
        "notice", "update", "updates", "ar", "ap", "sales", "orders",
    }
)  # fmt: skip

_KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")


def _keyboard_neighbours() -> dict[str, frozenset[str]]:
    position = {ch: (r, c) for r, row in enumerate(_KEYBOARD_ROWS) for c, ch in enumerate(row)}
    neighbours: dict[str, frozenset[str]] = {}
    for ch, (r, c) in position.items():
        near = set()
        for dr, dc in ((0, -1), (0, 1), (-1, 0), (-1, 1), (1, -1), (1, 0)):
            rr, cc = r + dr, c + dc
            if 0 <= rr < len(_KEYBOARD_ROWS) and 0 <= cc < len(_KEYBOARD_ROWS[rr]):
                near.add(_KEYBOARD_ROWS[rr][cc])
        neighbours[ch] = frozenset(near)
    return neighbours


_ADJACENT = _keyboard_neighbours()
_LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def skeleton_with(label: str, *, table: Mapping[int, str | None] | None = None,
                  prototypes: Mapping[int, str] | None = None) -> str:
    """:func:`skeleton` with another confusables table and/or prototype set (uncached).

    ``table`` is a non-ASCII translation table from :func:`paycheck.provenance.confusables.translation_for`;
    ``prototypes`` replaces :data:`DOMAIN_PROTOTYPES`. Only the data-version comparison passes either - it must run
    the very pipeline the product uses, not a copy of it.
    """
    folds = DOMAIN_PROTOTYPES if prototypes is None else prototypes
    text = uts39_skeleton(unicodedata.normalize("NFKC", label).casefold(), map_ascii=False, table=table)
    text = text.translate(folds)
    text = unicodedata.normalize("NFKD", text.casefold()).translate(folds)  # e.g. a capital prototype
    text = "".join(ch for ch in text if not unicodedata.combining(ch)).translate(_DROP_PUNCTUATION)
    for sequence, replacement in _MULTI:
        text = text.replace(sequence, replacement)
    return text.translate(_CLASSES)


@functools.lru_cache(maxsize=16384)
def skeleton(label: str) -> str:
    """Confusable comparison key of a (Unicode) label: the UTS #39 skeleton plus the domain-context folds.

    See the module docstring ("Skeleton"). Depends on ``label`` only through ``uts39_skeleton`` of its NFKC case
    fold, so labels that UTS #39 calls confusable always share a key. Total; linear in ``len(label)``.
    """
    return skeleton_with(label)


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment (restricted Damerau-Levenshtein) distance; O(len(a) * len(b))."""
    if a == b:
        return 0
    if not a or not b:
        return len(a) or len(b)
    previous2: list[int] = []
    previous = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        current = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                value = min(value, previous2[j - 2] + 1)
            current[j] = value
        previous2, previous = previous, current
    return previous[-1]


def classify_single_edit(candidate: str, reference: str) -> list[str]:
    """Sub-type tags of a distance-1 edit turning ``reference`` into ``candidate``."""
    tags: list[str] = []
    if len(candidate) == len(reference):
        diffs = [i for i, (x, y) in enumerate(zip(candidate, reference, strict=True)) if x != y]
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            return ["transposition"]
        if len(diffs) == 1:
            x, y = candidate[diffs[0]], reference[diffs[0]]
            tags.append("substitution")
            if x.isascii() and y.isascii():
                flipped = ord(x) ^ ord(y)
                if flipped & (flipped - 1) == 0 and x in _LDH:
                    tags.append("bitsquat")
                if x in _ADJACENT.get(y, frozenset()):
                    tags.append("keyboard")
        return tags
    longer, shorter, kind = (
        (candidate, reference, "insertion") if len(candidate) > len(reference) else (reference, candidate, "omission")
    )
    for i in range(len(longer)):
        if longer[:i] + longer[i + 1 :] == shorter:
            ch = longer[i]
            if (i > 0 and longer[i - 1] == ch) or (i + 1 < len(longer) and longer[i + 1] == ch):
                return ["repetition"]
            return [kind]
    return [kind]


def _typo_plausible(candidate: str, reference: str, distance: int) -> bool:
    c_tokens, r_tokens = candidate.split("-"), reference.split("-")
    if len(c_tokens) == len(r_tokens):
        for c_tok, r_tok in zip(c_tokens, r_tokens, strict=True):
            if c_tok != r_tok and osa_distance(c_tok, r_tok) * 3 > max(len(r_tok), 1):
                return False
        return True
    return distance * 3 <= len(reference)


_FAT_FINGER = frozenset({"transposition", "repetition", "keyboard", "bitsquat"})


def _typo(candidate: str, reference: str, length: int) -> tuple[float, list[str]] | None:
    """Base strength and tags of a plausible 1- or 2-edit typo (module docstring), else ``None``."""
    gap = abs(len(candidate) - len(reference))
    distance = osa_distance(candidate, reference) if gap <= 2 else gap
    if distance not in (1, 2) or not _typo_plausible(candidate, reference, distance):
        return None
    if distance == 1:
        kinds = classify_single_edit(candidate, reference)
        if _FAT_FINGER & set(kinds):
            base = 0.90 if length >= 7 else (0.86 if length >= 5 else 0.62)
        else:
            base = 0.88 if length >= 10 else (0.84 if length >= 7 else (0.70 if length >= 5 else 0.45))
        return base, ["typo", *kinds]
    base = 0.76 if length >= 14 else (0.66 if length >= 10 else (0.50 if length >= 7 else 0.0))
    return (base, ["typo"]) if base else None


def _lure_only(extras: list[str]) -> bool:
    return bool(extras) and all(_word_break(e) for e in extras)


@functools.lru_cache(maxsize=4096)
def _word_break(text: str) -> bool:
    """True if ``text`` is a concatenation of lure words (``ukinvoices``)."""
    if not text or len(text) > 40:
        return False
    ok = [True] + [False] * len(text)
    for end in range(1, len(text) + 1):
        ok[end] = any(ok[start] and text[start:end] in LURE_WORDS for start in range(max(0, end - 12), end))
    return ok[-1]


@dataclass(frozen=True, slots=True)
class Assessment:
    score: float
    techniques: tuple[str, ...]
    distance: int
    similarity: float
    skeleton_match: bool


def _length_band(length: int, short: float, long: float, threshold: int = 4) -> float:
    return short if length <= threshold else long


def assess(candidate: str, reference: str) -> Assessment | None:
    """Score one (candidate, reference) pair of *normalised* domains; ``None`` if not a lookalike."""
    if org_domain(candidate) == org_domain(reference):
        return None
    cp, rp = split_domain(candidate), split_domain(reference)
    if not rp.label or not cp.label:
        return None
    c, r = to_unicode(cp.label), to_unicode(rp.label)
    length = len(r)
    suffix_changed = cp.suffix != rp.suffix
    idn = is_idn(cp.label)
    mixed = is_mixed_script(c)
    families: dict[str, tuple[float, list[str]]] = {}

    def offer(family: str, score: float, tags: list[str], label_change: bool = True) -> None:
        if label_change and suffix_changed:
            score -= 0.04
            tags = [*tags, "tld_swap"]
        if score > families.get(family, (0.0, []))[0]:
            families[family] = (score, tags)

    sk_c, sk_r = skeleton(c), skeleton(r)
    skeleton_match = sk_c == sk_r and c != r
    if skeleton_match:
        base = 0.97 if idn else (0.95 if length > 4 else 0.72)
        offer("homoglyph", base, ["homoglyph", *(["idn"] if idn else []), *(["mixed_script"] if mixed else [])])
    c_flat, r_flat = c.replace("-", ""), r.replace("-", "")
    if c_flat == r_flat and c != r:
        offer("hyphenation", _length_band(length, 0.70, 0.90), ["hyphenation"])
    elif not skeleton_match and skeleton(c_flat) == skeleton(r_flat) and c_flat != r_flat:
        offer("hyphenation", _length_band(length, 0.66, 0.88), ["hyphenation", "homoglyph"])
    if c == r and suffix_changed:
        offer("tld_swap", _length_band(length, 0.82, 0.90), ["tld_swap"], label_change=False)

    if not skeleton_match and c_flat != r_flat and (typo := _typo(c, r, length)) is not None:
        offer("typo", *typo)
    # Non-ASCII candidate: homoglyphs that UTS #39 folds plus edits it does not (module docstring, "typo").
    if (
        not skeleton_match
        and not c.isascii()
        and skeleton(c_flat) != skeleton(r_flat)
        and (folded := _typo(sk_c, sk_r, length)) is not None
    ):
        marks = ["homoglyph", *(["idn"] if idn else []), *(["mixed_script"] if mixed else [])]
        offer("typo", folded[0], [*marks, *folded[1]])

    c_tokens, r_tokens = c.split("-"), r.split("-")
    width = len(r_tokens)
    for start in range(len(c_tokens) - width + 1):
        window = c_tokens[start : start + width]
        extras = c_tokens[:start] + c_tokens[start + width :]
        if not extras:
            continue
        if window == r_tokens:
            if _lure_only(extras):
                offer("combosquat", _length_band(length, 0.70, 0.88), ["combosquat"])
            elif length >= 8:
                offer("combosquat", 0.60, ["combosquat"])
        elif length >= 8 and _lure_only(extras) and osa_distance("-".join(window), r) == 1:
            offer("combosquat", 0.84, ["combosquat", "typo"])
    if c_flat != r_flat and len(r_flat) >= 5:
        prefix_lure = c_flat.startswith(r_flat) and _word_break(c_flat[len(r_flat) :])
        suffix_lure = c_flat.endswith(r_flat) and _word_break(c_flat[: -len(r_flat)])
        if prefix_lure or suffix_lure:  # concatenated combosquat without hyphens ("acmesuppliesinvoices")
            offer("combosquat", 0.88, ["combosquat"])

    sub = [to_unicode(label) for label in cp.subdomain]
    ref_labels = [r, *rp.suffix.split(".")]
    if sub:
        for start in range(len(sub) - len(ref_labels) + 1):
            if sub[start : start + len(ref_labels)] == ref_labels:
                offer("subdomain_embedding", 0.92, ["subdomain_embedding"], label_change=False)
        hyphenated = r + "-" + rp.suffix.replace(".", "-")
        for label in sub:
            if label in (r, hyphenated, r_flat):
                offer("subdomain_embedding", _length_band(length, 0.65, 0.86), ["subdomain_embedding"], label_change=False)
            elif length > 4 and skeleton(label) == sk_r:
                offer("subdomain_embedding", 0.84, ["subdomain_embedding", "homoglyph"], label_change=False)

    if not families:
        return None
    best = max(score for score, _ in families.values())
    score = best + (0.03 if mixed else 0.0) + (0.02 if len(families) >= 2 else 0.0)
    score = round(min(0.99, max(0.0, score)), 4)
    if score < REPORT_THRESHOLD:
        return None
    techniques = sorted({tag for _, tags in families.values() for tag in tags})
    similarity = round(max(0.0, 1.0 - osa_distance(c, r) / max(len(c), len(r), 1)), 4)
    return Assessment(score, tuple(techniques), osa_distance(c, r), similarity, skeleton_match)


def find_lookalike(candidate_domain: str, directory_domains: Mapping[str, int]) -> LookalikeMatch | None:
    """Best lookalike match of ``candidate_domain`` among verified supplier domains, or ``None``.

    ``None`` when the candidate's Organizational Domain is itself a verified domain (exact match or another
    verified domain of any supplier) or nothing scores at least :data:`REPORT_THRESHOLD`.
    """
    candidate = normalise_domain(candidate_domain)
    if candidate is None:
        return None
    references: list[tuple[str, int]] = []
    candidate_org = org_domain(candidate)
    for raw, supplier_id in directory_domains.items():
        ref = normalise_domain(raw) if isinstance(raw, str) else None
        if ref is None:
            continue
        if org_domain(ref) == candidate_org:
            return None
        references.append((ref, supplier_id))
    best: tuple[Assessment, str, int] | None = None
    for ref, supplier_id in sorted(references):
        result = assess(candidate, ref)
        if result is None:
            continue
        if best is None or (result.score, -result.distance) > (best[0].score, -best[0].distance):
            best = (result, ref, supplier_id)
    if best is None:
        return None
    result, ref, supplier_id = best
    return LookalikeMatch(
        candidate_domain=candidate,
        reference_domain=ref,
        supplier_id=supplier_id,
        edit_distance=result.distance,
        similarity=result.similarity,
        skeleton_match=result.skeleton_match,
        techniques=result.techniques,
        score=result.score,
    )
