"""Domain-name normalisation, validation, Organizational Domain discovery and script analysis.

Every provenance check that compares domains (SPF, DMARC alignment, Reply-To / Return-Path comparison,
lookalike detection, the domain registry) goes through this module, so "the same domain" has exactly one
definition. All inputs are treated as hostile: values come from email headers, DNS answers or DKIM tags.

Normal form
-----------
:func:`normalise_domain` returns the lower-case **A-label** form (RFC 5890 s2.3.2.1) with no trailing dot,
after UTS #46 mapping (IDNA2008, non-transitional) of any non-ASCII input. Labels are 1-63 octets, the
name at most 253 octets (RFC 1035 s2.3.4), letters-digits-hyphen only (RFC 1123 s2.1) and the top-level
label must contain a letter (so dotted-quad IP addresses are never mistaken for domains). DNS *query* names
may additionally carry underscores (``_dmarc``, ``_domainkey``, ``_spf``; RFC 8552), see
:func:`normalise_dns_name`.

Organizational Domain
---------------------
RFC 7489 s3.2 defines the Organizational Domain with the Public Suffix List (PSL). We use ``tldextract``'s
bundled PSL snapshot, constructed with ``suffix_list_urls=()`` and ``cache_dir=None`` so that it never
fetches the list over the network and never writes a cache (verified with sockets disabled in
``tests/provenance/test_domains.py``). Two corrections are applied on top of ``tldextract``:

* the PSL algorithm's default rule ``*`` (https://publicsuffix.org/list/ "If no rules match, the prevailing
  rule is '*'") is applied for TLDs missing from the list - ``tldextract`` instead returns an empty suffix,
  which would make ``harbourside-accounts.example`` (RFC 2606 names used by the fixtures) have no
  Organizational Domain at all;
* the PSL *private* section is included (``foo.github.io`` and ``bar.github.io`` are different
  organisations). Treating private suffixes as registrable would let one tenant of a shared hosting
  suffix align with, or hide a Reply-To mismatch behind, another tenant's domain.
"""

from __future__ import annotations

import functools
import threading
import unicodedata
from dataclasses import dataclass

import idna
import tldextract

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63

_LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_LDH_UNDERSCORE = _LDH | {"_"}
_ALPHA = frozenset("abcdefghijklmnopqrstuvwxyz")

# Script combinations that UTS #39 s5.2 ("Highly Restrictive") treats as a single script for the purpose
# of mixed-script detection (Latin may be combined with these CJK script sets).
_ALLOWED_SCRIPT_SETS: tuple[frozenset[str], ...] = (
    frozenset({"Latin", "Han", "Hiragana", "Katakana"}),
    frozenset({"Latin", "Han", "Bopomofo"}),
    frozenset({"Latin", "Han", "Hangul"}),
)

_EXTRACTOR_LOCK = threading.Lock()
_EXTRACTOR: tldextract.TLDExtract | None = None


@dataclass(frozen=True, slots=True)
class DomainParts:
    """A domain split at its public suffix: ``subdomain`` labels, the registrable ``label`` and ``suffix``.

    ``label`` is empty when the domain is itself a public suffix (e.g. ``co.uk``).
    """

    subdomain: tuple[str, ...]
    label: str
    suffix: str

    @property
    def registrable(self) -> str:
        return f"{self.label}.{self.suffix}" if self.label else self.suffix


def _valid_labels(labels: list[str], allowed: frozenset[str]) -> bool:
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL_LENGTH:
            return False
        if not set(label) <= allowed:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
    return True


def _prepare(value: str) -> str | None:
    text = value.strip()
    if not text or len(text) > 4 * MAX_DOMAIN_LENGTH:
        return None
    if text.endswith("."):
        text = text[:-1]
    if not text or any(ch.isspace() or ord(ch) < 0x20 or ch == "\x7f" for ch in text):
        return None
    return text


@functools.lru_cache(maxsize=8192)
def normalise_domain(value: str, *, require_multi_label: bool = True) -> str | None:
    """Return the lower-case A-label form of a *hostname*, or ``None`` if it is not a valid hostname.

    Accepts U-labels (mapped with UTS #46, non-transitional) and A-labels. A trailing root dot is
    removed. ``require_multi_label`` rejects single-label names such as ``localhost``, which can never be
    a legitimate email domain (RFC 5321 s2.3.5).
    """
    text = _prepare(value)
    if text is None:
        return None
    if not text.isascii():
        try:
            text = idna.encode(text, uts46=True, transitional=False).decode("ascii")
        except (idna.IDNAError, UnicodeError, ValueError):
            return None
    text = text.lower()
    if len(text) > MAX_DOMAIN_LENGTH:
        return None
    labels = text.split(".")
    if require_multi_label and len(labels) < 2:
        return None
    if not _valid_labels(labels, _LDH):
        return None
    if not set(labels[-1]) & _ALPHA:  # RFC 1123 s2.1: a TLD is alphabetic, so this is not an IP address
        return None
    return text


def normalise_dns_name(value: str) -> str | None:
    """Return a lower-case ASCII DNS *query* name (underscores allowed), or ``None`` when malformed.

    Used for names built from attacker-controlled data (DKIM ``s=``/``d=``, SPF macro expansions,
    ``_dmarc.`` prefixes) before they reach a resolver. Non-ASCII input is rejected rather than mapped:
    every name we query has already been normalised to A-labels.
    """
    text = _prepare(value)
    if text is None or not text.isascii():
        return None
    text = text.lower()
    if len(text) > MAX_DOMAIN_LENGTH:
        return None
    labels = text.split(".")
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL_LENGTH or not set(label) <= _LDH_UNDERSCORE:
            return None
    return text


def _extractor() -> tldextract.TLDExtract:
    global _EXTRACTOR
    if _EXTRACTOR is None:
        with _EXTRACTOR_LOCK:
            if _EXTRACTOR is None:
                _EXTRACTOR = tldextract.TLDExtract(
                    suffix_list_urls=(),  # never fetch the PSL at runtime
                    cache_dir=None,  # never write a cache file
                    include_psl_private_domains=True,
                )
    return _EXTRACTOR


@functools.lru_cache(maxsize=8192)
def split_domain(domain: str) -> DomainParts:
    """Split a *normalised* domain into subdomain labels, registrable label and public suffix."""
    labels = domain.split(".")
    result = _extractor()(domain)
    suffix = result.suffix
    label = result.domain
    if not suffix:
        # PSL default rule "*": the rightmost label is the public suffix.
        suffix = labels[-1]
        label = labels[-2] if len(labels) >= 2 else ""
        sub = tuple(labels[:-2])
    elif not label:
        sub = ()
    else:
        sub = tuple(result.subdomain.split(".")) if result.subdomain else ()
    # Guard against any disagreement between tldextract's tokenisation and ours.
    expected = ".".join([*sub, label, suffix] if label else [suffix])
    if expected != domain:
        suffix = labels[-1]
        label = labels[-2] if len(labels) >= 2 else ""
        sub = tuple(labels[:-2])
    return DomainParts(subdomain=sub, label=label, suffix=suffix)


def org_domain(domain: str) -> str:
    """RFC 7489 s3.2 Organizational Domain of a normalised domain (the domain itself if it is a suffix)."""
    parts = split_domain(domain)
    return parts.registrable if parts.label else domain


def same_org(a: str | None, b: str | None) -> bool:
    """Relaxed-alignment equality (RFC 7489 s3.1): both normalised domains share an Organizational Domain."""
    if not a or not b:
        return False
    return org_domain(a) == org_domain(b)


def is_subdomain_or_equal(child: str, parent: str) -> bool:
    return child == parent or child.endswith("." + parent)


@functools.lru_cache(maxsize=4096)
def to_unicode(domain: str) -> str:
    """Decode A-labels for display / confusable analysis; undecodable labels are kept verbatim."""
    out = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                out.append(idna.decode(label))
                continue
            except (idna.IDNAError, UnicodeError, ValueError):
                # Not valid IDNA2008, but MUAs may still render the raw Punycode (RFC 3492) decoding. Accept
                # it only if it round-trips and is printable: e.g. "xn--a" decodes to the control U+0080.
                try:
                    decoded = label[4:].encode("ascii").decode("punycode")
                    if decoded.isprintable() and decoded.encode("punycode").decode("ascii") == label[4:]:
                        out.append(decoded)
                        continue
                except (UnicodeError, ValueError):
                    pass
        out.append(label)
    return ".".join(out)


def is_idn(domain: str) -> bool:
    """True if any label is an A-label (``xn--``) - i.e. the domain is displayed with non-ASCII characters."""
    return any(label.startswith("xn--") for label in domain.split("."))


def script_of(ch: str) -> str | None:
    """Coarse Unicode script of a letter (from its character name); ``None`` for non-letters."""
    if not ch.isalpha():
        return None
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "Unknown"
    first = name.split(" ", 1)[0]
    if first == "CJK":
        return "Han"
    return first.title()


def scripts_in(text: str) -> frozenset[str]:
    return frozenset(s for s in (script_of(ch) for ch in text) if s is not None)


def is_mixed_script(text: str) -> bool:
    """UTS #39 s5.1-style mixed-script test for a single label (Common/Inherited characters ignored)."""
    scripts = scripts_in(text)
    if len(scripts) <= 1:
        return False
    return not any(scripts <= allowed for allowed in _ALLOWED_SCRIPT_SETS)


def mixed_script_domain(domain: str) -> bool:
    """True if any label of the (Unicode form of the) domain mixes scripts."""
    return any(is_mixed_script(label) for label in to_unicode(domain).split("."))
