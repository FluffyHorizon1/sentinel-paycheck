"""Domain normalisation, PSL Organizational Domain (offline) and script analysis."""

from __future__ import annotations

import socket

import pytest
import tldextract

from paycheck.provenance.domains import (
    is_idn,
    is_mixed_script,
    mixed_script_domain,
    normalise_dns_name,
    normalise_domain,
    org_domain,
    same_org,
    split_domain,
    to_unicode,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Acme-Supplies.CO.UK", "acme-supplies.co.uk"),
        ("acme-supplies.co.uk.", "acme-supplies.co.uk"),
        ("\u0430cme-supplies.co.uk", "xn--cme-supplies-w9j.co.uk"),
        ("\uff21\uff23\uff2d\uff25.co.uk", "acme.co.uk"),  # full-width forms map to ASCII (UTS #46)
        ("xn--cme-supplies-w9j.co.uk", "xn--cme-supplies-w9j.co.uk"),
        ("a..b.example", None),
        ("-acme.co.uk", None),
        ("acme-.co.uk", None),
        ("acme_x.co.uk", None),
        ("a" * 64 + ".example", None),
        (("a" * 60 + ".") * 5 + "example", None),
        ("192.0.2.1", None),
        ("localhost", None),
        ("acme co.uk", None),
        ("acme.co.uk\x00evil", None),
        ("", None),
        ("\U0001f600.example", None),
    ],
)
def test_normalise_domain(raw: str, expected: str | None) -> None:
    assert normalise_domain(raw) == expected


def test_dns_query_names_allow_underscores_but_not_garbage() -> None:
    assert normalise_dns_name("_DMARC.Acme-Supplies.co.uk.") == "_dmarc.acme-supplies.co.uk"
    assert normalise_dns_name("s1._domainkey.acme.co.uk") == "s1._domainkey.acme.co.uk"
    for bad in ("a b.example", "a..example", "\u0430.example", "x" * 64 + ".example", "a;b.example"):
        assert normalise_dns_name(bad) is None


@pytest.mark.parametrize(
    ("domain", "org"),
    [
        ("acme-supplies.co.uk", "acme-supplies.co.uk"),
        ("billing.mail.acme-supplies.co.uk", "acme-supplies.co.uk"),
        ("sub.acme.ltd.uk", "acme.ltd.uk"),
        ("mx.harbourside-accounts.example", "harbourside-accounts.example"),  # PSL default rule "*"
        ("deep.a.b.example", "b.example"),
        ("foo.bar.github.io", "bar.github.io"),  # PSL private section honoured
        ("co.uk", "co.uk"),  # a public suffix is its own (degenerate) organisational domain
        ("example.com", "example.com"),
    ],
)
def test_org_domain(domain: str, org: str) -> None:
    assert org_domain(domain) == org


def test_split_domain_parts() -> None:
    parts = split_domain("acme-supplies.co.uk.pay-portal.net")
    assert (parts.subdomain, parts.label, parts.suffix) == (("acme-supplies", "co", "uk"), "pay-portal", "net")


def test_same_org() -> None:
    assert same_org("billing.acme.co.uk", "acme.co.uk")
    assert not same_org("a.github.io", "b.github.io")
    assert not same_org(None, "acme.co.uk")


def test_public_suffix_list_works_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """The snapshot-only extractor must never fetch the PSL (verified with sockets disabled)."""

    def deny(*_a: object, **_k: object) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    extractor = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    result = extractor("mail.acme-supplies.co.uk")
    assert (result.domain, result.suffix) == ("acme-supplies", "co.uk")
    split_domain.cache_clear()
    assert org_domain("x.y.acme.ltd.uk") == "acme.ltd.uk"


def test_unicode_helpers() -> None:
    assert to_unicode("xn--cme-supplies-w9j.co.uk") == "\u0430cme-supplies.co.uk"
    assert to_unicode("xn--zz.example") == "xn--zz.example"  # undecodable A-labels are kept verbatim
    assert to_unicode("xn--a.example") == "xn--a.example"  # raw Punycode would yield the control U+0080
    assert is_idn("xn--cme-supplies-w9j.co.uk") and not is_idn("acme-supplies.co.uk")


@pytest.mark.parametrize(
    ("label", "mixed"),
    [
        ("acme", False),
        ("\u0430cme", True),  # Cyrillic a + Latin
        ("\u0430\u0441\u043c\u0435", False),  # whole-script Cyrillic (caught by the skeleton instead)
        ("acme\u03bf", True),  # Greek omicron
        ("tokyo\u6771\u4eac", False),  # Latin + Han is allowed by UTS #39 "highly restrictive"
        ("acme-123", False),
    ],
)
def test_mixed_script(label: str, mixed: bool) -> None:
    assert is_mixed_script(label) is mixed


def test_mixed_script_domain_decodes_punycode() -> None:
    assert mixed_script_domain("xn--cme-supplies-w9j.co.uk")
    assert not mixed_script_domain("acme-supplies.co.uk")
