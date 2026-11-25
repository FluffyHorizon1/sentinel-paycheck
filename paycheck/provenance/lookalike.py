"""Lookalike-domain detection: is the From domain imitating a verified supplier domain?

The candidate (From) domain is compared with every verified supplier domain. A candidate whose
Organizational Domain *is* a verified domain (of any supplier) is never a lookalike. Otherwise each pair is
tested for the techniques seen in invoice-redirection fraud and the squatting literature (Agten et al.,
NDSS 2015; Kintis et al., CCS 2017 "combosquatting"; Dinaburg, Black Hat 2011 "bitsquatting"):

=====================  ===================================================================================
technique              test
=====================  ===================================================================================
``homoglyph``          UTS #39-style confusable *skeletons* of the registrable labels are equal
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
NFKC + case folding, NFKD with combining marks removed (diacritic folding - stricter than UTS #39, which
keeps marks), a curated map of Cyrillic, Greek, Armenian and Latin-extension homoglyphs to Latin
prototypes, then the multi-character confusables ``rn->m``, ``vv->w``, ``cl->d``, and finally the
ASCII look-alike classes ``0->o``, ``1->l``, ``i->l``, ``5->s``. Multi-character rules run *before* the
class folding so that ``i->l`` cannot manufacture an ``cl`` (``acid`` must not equal ``add``).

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
* typo, distance 2: 0.76 for L >= 14, 0.66 for L 10-13, 0.50 for L 7-9.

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
from paycheck.provenance.domains import is_idn, is_mixed_script, normalise_domain, org_domain, split_domain, to_unicode

REPORT_THRESHOLD = 0.50
HOLD_THRESHOLD = 0.75  # documented downstream hard-hold threshold (ReasonCode.LOOKALIKE_DOMAIN)

# Single code point -> Latin prototype (lower case). Sources: Unicode confusables.txt (UTS #39) entries for
# Cyrillic, Greek, Armenian and Latin-extension letters that render like ASCII letters in common fonts.
_CONFUSABLES: dict[str, str] = {
    # Cyrillic
    "\u0430": "a", "\u0431": "b", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e", "\u04bd": "e",
    "\u0433": "r", "\u04bb": "h", "\u043d": "h", "\u0456": "i", "\u0457": "i", "\u0458": "j", "\u043a": "k",
    "\u04cf": "l", "\u043c": "m", "\u043f": "n", "\u043e": "o", "\u0440": "p", "\u051b": "q", "\u0455": "s",
    "\u0442": "t", "\u0443": "y", "\u04af": "y", "\u0445": "x", "\u051d": "w", "\u0448": "w", "\u0475": "v",
    "\u044c": "b", "\u0491": "r",
    # Greek
    "\u03b1": "a", "\u03b2": "b", "\u03f2": "c", "\u03b5": "e", "\u03b7": "n", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c3": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03bc": "u",
    "\u03c7": "x", "\u03c9": "w", "\u03b3": "y", "\u03f3": "j",
    # Armenian
    "\u0561": "w", "\u0563": "q", "\u0566": "q", "\u0570": "h", "\u0578": "n", "\u057c": "n", "\u057d": "u",
    "\u0581": "g", "\u0585": "o",
    # Latin extensions that do not decompose under NFKD
    "\u0131": "i", "\u0269": "i", "\u01c0": "l", "\u0142": "l", "\u00f8": "o", "\u0111": "d", "\u0127": "h",
    "\u0251": "a", "\u0261": "g", "\u1d00": "a", "\u1d04": "c", "\u1d0b": "k", "\u1d0f": "o", "\u1d1b": "t",
    "\u1d22": "z", "\u0280": "r", "\u028f": "y", "\ua731": "s", "\u0185": "b", "\u0180": "b",
}  # fmt: skip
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


@functools.lru_cache(maxsize=16384)
def skeleton(label: str) -> str:
    """UTS #39-style confusable skeleton of a (Unicode) label; see the module docstring."""
    text = unicodedata.normalize("NFKC", label).casefold()
    text = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
    text = "".join(_CONFUSABLES.get(ch, ch) for ch in text)
    for sequence, replacement in _MULTI:
        text = text.replace(sequence, replacement)
    return text.translate(_CLASSES)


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

    distance = osa_distance(c, r) if abs(len(c) - len(r)) <= 2 else abs(len(c) - len(r))
    if not skeleton_match and c_flat != r_flat and distance in (1, 2) and _typo_plausible(c, r, distance):
        if distance == 1:
            kinds = classify_single_edit(c, r)
            fat_finger = bool({"transposition", "repetition", "keyboard", "bitsquat"} & set(kinds))
            if fat_finger:
                base = 0.90 if length >= 7 else (0.86 if length >= 5 else 0.62)
            else:
                base = 0.88 if length >= 10 else (0.84 if length >= 7 else (0.70 if length >= 5 else 0.45))
            offer("typo", base, ["typo", *kinds])
        else:
            base = 0.76 if length >= 14 else (0.66 if length >= 10 else (0.50 if length >= 7 else 0.0))
            if base:
                offer("typo", base, ["typo"])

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
