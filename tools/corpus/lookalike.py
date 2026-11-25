"""Lookalike-domain construction (F1) and the closeness predicates the validator uses.

Techniques follow the measurement literature: typosquatting / cousin domains (Szurdi et al., USENIX Security
2014), combosquatting (Kintis et al., ACM CCS 2017), IDN homographs (Holgers et al., USENIX ATC 2006; UTS #39
confusable skeletons), TLD swaps and "subdomain embedding" (the brand domain placed inside a longer host name
whose registrable part belongs to the attacker). IDN labels are emitted as A-labels (``xn--``), the form that
appears on the wire in ``From:``, ``d=`` and DNS.
"""

from __future__ import annotations

import random

from tools.corpus.spf import registrable_domain

TECHNIQUES = ("typo", "ascii_confusable", "homoglyph_idn", "tld_swap", "combosquat", "subdomain_embed")

# Latin -> visually confusable Cyrillic (UTS #39 confusables.txt maps these back to the Latin letter).
HOMOGLYPHS: dict[str, str] = {
    latin: chr(code)
    for latin, code in (("a", 0x0430), ("c", 0x0441), ("e", 0x0435), ("i", 0x0456), ("j", 0x0458), ("o", 0x043E),
                        ("p", 0x0440), ("s", 0x0455), ("x", 0x0445), ("y", 0x0443))
}
_SKELETON = {v: k for k, v in HOMOGLYPHS.items()}
_ASCII_CONFUSABLE = (("m", "rn"), ("rn", "m"), ("w", "vv"), ("l", "1"), ("o", "0"), ("i", "l"), ("l", "i"), ("d", "cl"))
_COMBO_WORDS = ("invoices", "accounts", "payments", "billing", "finance", "remittance", "ltd", "uk", "group", "secure")
_EMBED_BASES = ("invoice-remit.com", "billing-portal.net", "secure-docs.co", "pay-remit.com", "mail-portal.net",
                "uk-payments.net", "doc-share.info", "remittance-hub.com")
_TLD_SWAPS = {
    "co.uk": ("uk", "com", "org.uk", "co", "ltd.uk", "net"),
    "uk": ("co.uk", "com", "org.uk"),
    "com": ("co.uk", "net", "co", "uk"),
    "design": ("co.uk", "com", "studio"),
}


def split_domain(domain: str) -> tuple[str, str]:
    """``("brand-label", "suffix")`` using the PSL registrable domain."""
    reg = registrable_domain(domain)
    label, _, suffix = reg.partition(".")
    return label, suffix


def to_alabel(unicode_domain: str) -> str:
    return ".".join(part.encode("idna").decode("ascii") if not part.isascii() else part
                    for part in unicode_domain.split("."))


def to_ulabel(domain: str) -> str:
    out = []
    for part in domain.split("."):
        if part.startswith("xn--"):
            try:
                out.append(part.encode("ascii").decode("idna"))
            except UnicodeError:
                out.append(part)
        else:
            out.append(part)
    return ".".join(out)


def skeleton(text: str) -> str:
    """Map known Cyrillic confusables back to Latin (subset of the UTS #39 skeleton transform)."""
    return "".join(_SKELETON.get(ch, ch) for ch in text)


def _typo(label: str, rng: random.Random) -> str:
    letters = [i for i, ch in enumerate(label) if ch.isalpha()]
    op = rng.choice(("omit", "double", "swap", "hyphen", "vowel"))
    i = rng.choice(letters[1:-1] or letters)
    if op == "omit":
        return label[:i] + label[i + 1 :]
    if op == "double":
        return label[:i] + label[i] + label[i:]
    if op == "swap" and i + 1 < len(label) and label[i + 1].isalpha() and label[i] != label[i + 1]:
        return label[:i] + label[i + 1] + label[i] + label[i + 2 :]
    if op == "hyphen":
        return label.replace("-", "", 1) if "-" in label else label[:i] + "-" + label[i:]
    vowels = "aeiou"
    if label[i] in vowels:
        return label[:i] + rng.choice([v for v in vowels if v != label[i]]) + label[i + 1 :]
    return label[:i] + label[i] + label[i:]


def _ascii_confusable(label: str, rng: random.Random) -> str | None:
    options = [(src, dst) for src, dst in _ASCII_CONFUSABLE if src in label]
    if not options:
        return None
    src, dst = rng.choice(options)
    positions = [i for i in range(len(label)) if label.startswith(src, i)]
    pos = rng.choice(positions)
    return label[:pos] + dst + label[pos + len(src) :]


def _homoglyph(label: str, rng: random.Random) -> str | None:
    positions = [i for i, ch in enumerate(label) if ch in HOMOGLYPHS]
    if not positions:
        return None
    pos = rng.choice(positions)
    return label[:pos] + HOMOGLYPHS[label[pos]] + label[pos + 1 :]


def make_lookalike(domain: str, technique: str, rng: random.Random) -> str:
    """One candidate lookalike of ``domain`` using ``technique`` (A-label form, lower case)."""
    label, suffix = split_domain(domain)
    if technique == "typo":
        candidate = f"{_typo(label, rng)}.{suffix}"
    elif technique == "ascii_confusable":
        mutated = _ascii_confusable(label, rng)
        candidate = f"{mutated}.{suffix}" if mutated else f"{_typo(label, rng)}.{suffix}"
    elif technique == "homoglyph_idn":
        mutated = _homoglyph(label, rng)
        candidate = to_alabel(f"{mutated}.{suffix}") if mutated else f"{_typo(label, rng)}.{suffix}"
    elif technique == "tld_swap":
        candidate = f"{label}.{rng.choice(_TLD_SWAPS.get(suffix, ('com', 'net')))}"
    elif technique == "combosquat":
        word = rng.choice(_COMBO_WORDS)
        candidate = f"{label}-{word}.{suffix}" if rng.random() < 0.7 else f"{word}-{label}.{rng.choice((suffix, 'com'))}"
    elif technique == "subdomain_embed":
        base = rng.choice(_EMBED_BASES)
        style = rng.random()
        if style < 0.4:
            candidate = f"{domain}.{base}"
        elif style < 0.7:
            candidate = f"{domain.replace('.', '-')}.{base}"
        else:
            candidate = f"accounts.{label}.{base}"
    else:
        raise ValueError(f"unknown technique {technique!r}")
    return candidate.lower()


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (adjacent transpositions count as one edit)."""
    rows = len(a) + 1
    cols = len(b) + 1
    dist = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        dist[i][0] = i
    for j in range(cols):
        dist[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dist[i][j] = min(dist[i - 1][j] + 1, dist[i][j - 1] + 1, dist[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dist[i][j] = min(dist[i][j], dist[i - 2][j - 2] + 1)
    return dist[-1][-1]


def _ascii_normalise(label: str) -> str:
    return label.replace("rn", "m").replace("vv", "w").replace("1", "l").replace("0", "o").replace("cl", "d").replace("-", "")


def closeness(candidate: str, reference: str) -> str | None:
    """Name of the relation that makes ``candidate`` a lookalike of ``reference`` (``None`` if not close)."""
    if registrable_domain(candidate) == registrable_domain(reference):
        return None  # same organisation, not a lookalike
    cand_label, cand_suffix = split_domain(to_ulabel(candidate))
    ref_label, ref_suffix = split_domain(reference)
    full = to_ulabel(candidate)
    embedded = reference in full or reference.replace(".", "-") in full or f".{ref_label}." in f".{full}."
    if embedded and registrable_domain(candidate) != registrable_domain(reference):
        return "subdomain_embed"
    if skeleton(cand_label) == ref_label and cand_label != ref_label:
        return "homoglyph"
    if cand_label == ref_label and cand_suffix != ref_suffix:
        return "tld_swap"
    if _ascii_normalise(cand_label) == _ascii_normalise(ref_label):
        return "ascii_confusable"
    if damerau_levenshtein(cand_label, ref_label) <= 2:
        return "edit_distance"
    if ref_label in cand_label or ref_label.replace("-", "") in cand_label.replace("-", ""):
        return "combosquat"
    return None
