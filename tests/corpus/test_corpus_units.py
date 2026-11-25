"""Unit tests for the corpus building blocks (no corpus generation; fast)."""

from __future__ import annotations

import random
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal

import dkim
import pytest

from paycheck.banking import BankDetails, gb_vat_checksum_valid, normalise_iban
from paycheck.phone import normalise_phone
from tools.corpus.common import (
    format_date,
    format_money,
    largest_remainder,
    london,
    money_variants,
    rfc5322_date,
    to_london,
)
from tools.corpus.content import compute_totals
from tools.corpus.dkim_support import FixtureDns, frozen_dkim_clock, install_ed25519_adapter, verify_signatures
from tools.corpus.identities import (
    DRAMA_RANGES,
    AccountFactory,
    PhoneAllocator,
    bank_for_code,
    corrupt_vat_number,
    format_phone,
    is_drama_number,
    make_vat_number,
)
from tools.corpus.lookalike import TECHNIQUES, closeness, make_lookalike, skeleton, to_ulabel
from tools.corpus.spf import check_spf, evaluate_dmarc, registrable_domain

# RFC 8463 Appendix A (Ed25519 key from RFC 8032 section 7.1 test 1).
RFC8463_MESSAGE = (
    "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n"
    " d=football.example.com; i=@football.example.com;\r\n"
    " q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n"
    " subject : date : message-id : from : subject : date;\r\n"
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n"
    " b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r\n"
    " Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r\n"
    "From: Joe SixPack <joe@football.example.com>\r\n"
    "To: Suzie Q <suzie@shopping.example.net>\r\n"
    "Subject: Is dinner ready?\r\n"
    "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n"
    "Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n"
    "\r\n"
    "Hi.\r\n"
    "\r\n"
    "We lost the game.  Are you hungry yet?\r\n"
    "\r\n"
    "Joe.\r\n"
).encode("ascii")
RFC8463_ZONE = {"version": 1, "records": {
    "brisbane._domainkey.football.example.com": {"TXT": ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="]},
}}
RFC8463_SEED = b"nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
RFC8463_B = "/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11BusFa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw=="


def test_ed25519_adapter_verifies_rfc8463_vector() -> None:
    install_ed25519_adapter()
    assert verify_signatures(RFC8463_MESSAGE, FixtureDns(RFC8463_ZONE)) == [True]
    tampered = RFC8463_MESSAGE.replace(b"hungry", b"angry!")
    assert verify_signatures(tampered, FixtureDns(RFC8463_ZONE)) == [False]


def test_ed25519_adapter_reproduces_rfc8463_signature_bytes() -> None:
    install_ed25519_adapter()
    unsigned = RFC8463_MESSAGE[RFC8463_MESSAGE.index(b"From: Joe"):]
    with frozen_dkim_clock(1528637909):
        header = dkim.sign(unsigned, b"brisbane", b"football.example.com", RFC8463_SEED,
                           identity=b"@football.example.com", canonicalize=(b"relaxed", b"relaxed"),
                           signature_algorithm=b"ed25519-sha256",
                           include_headers=[b"from", b"to", b"subject", b"date", b"message-id", b"from", b"subject",
                                            b"date"])
    compact = b"".join(header.split())
    assert b"t=1528637909" in compact
    assert f"b={RFC8463_B}".encode() in compact


def test_frozen_clock_is_restored() -> None:
    original = dkim.time
    with frozen_dkim_clock(1):
        assert dkim.time.time() == 1.0
    assert dkim.time is original


def test_fixture_dns_semantics() -> None:
    dns = FixtureDns({"version": 1, "records": {"Example.CO.UK": {"TXT": ["v=spf1 -all"]}}, "servfail": ["flaky.example"]})
    assert dns.query("example.co.uk.", "TXT") == ("ok", ("v=spf1 -all",))
    assert dns.query("EXAMPLE.co.uk", "MX") == ("nodata", ())
    assert dns.query("missing.example", "TXT") == ("nxdomain", ())
    assert dns.query("flaky.example", "TXT") == ("servfail", ())


SPF_ZONE = {"version": 1, "records": {
    "pass.co.uk": {"TXT": ["v=spf1 ip4:192.0.2.10 include:_spf.esp.example -all"]},
    "_spf.esp.example": {"TXT": ["v=spf1 ip4:198.51.100.64/27 ip6:2001:db8:4d::/48 -all"]},
    "soft.co.uk": {"TXT": ["v=spf1 a:mail.soft.co.uk ~all"]},
    "mail.soft.co.uk": {"A": ["203.0.113.5"]},
    "mx.co.uk": {"TXT": ["v=spf1 mx ?all"], "MX": ["10 mx1.mx.co.uk"]},
    "mx1.mx.co.uk": {"A": ["192.0.2.77"]},
    "dup.co.uk": {"TXT": ["v=spf1 -all", "v=spf1 include:_spf.esp.example ~all", "verification=abc"]},
    "redirect.co.uk": {"TXT": ["v=spf1 redirect=pass.co.uk"]},
    "nospf.co.uk": {"TXT": ["something-else"]},
}}


@pytest.mark.parametrize(("ip", "domain", "expected"), [
    ("192.0.2.10", "pass.co.uk", "pass"),
    ("198.51.100.70", "pass.co.uk", "pass"),
    ("2001:db8:4d::25", "pass.co.uk", "pass"),
    ("203.0.113.9", "pass.co.uk", "fail"),
    ("203.0.113.5", "soft.co.uk", "pass"),
    ("203.0.113.6", "soft.co.uk", "softfail"),
    ("192.0.2.77", "mx.co.uk", "pass"),
    ("192.0.2.78", "mx.co.uk", "neutral"),
    ("198.51.100.70", "dup.co.uk", "permerror"),
    ("192.0.2.10", "redirect.co.uk", "pass"),
    ("192.0.2.10", "nospf.co.uk", "none"),
    ("192.0.2.10", "absent.co.uk", "none"),
])
def test_spf_evaluator(ip: str, domain: str, expected: str) -> None:
    assert check_spf(FixtureDns(SPF_ZONE), ip, domain).result == expected


def test_dmarc_alignment_and_org_fallback() -> None:
    zone = dict(SPF_ZONE)
    zone["records"] = dict(SPF_ZONE["records"], **{
        "_dmarc.pass.co.uk": {"TXT": ["v=DMARC1; p=reject; adkim=s"]},
    })
    dns = FixtureDns(zone)
    spf_pass = check_spf(dns, "192.0.2.10", "pass.co.uk")
    spf_fail = check_spf(dns, "203.0.113.9", "pass.co.uk")
    assert evaluate_dmarc(dns, "pass.co.uk", spf_pass, []) == ("pass", "reject")
    assert evaluate_dmarc(dns, "pass.co.uk", spf_fail, ["pass.co.uk"]) == ("pass", "reject")
    # adkim=s: a signature from a subdomain is not aligned; subdomain From falls back to the org record.
    assert evaluate_dmarc(dns, "pass.co.uk", spf_fail, ["mail.pass.co.uk"]) == ("fail", "reject")
    assert evaluate_dmarc(dns, "billing.pass.co.uk", spf_fail, [])[0] == "fail"
    assert evaluate_dmarc(dns, "soft.co.uk", spf_fail, []) == ("none", None)


@pytest.mark.parametrize("technique", TECHNIQUES)
def test_lookalikes_are_close_but_different(technique: str) -> None:
    rng = random.Random(7)
    for reference in ("brackenridge-office.co.uk", "kingsmere-software.com", "lanternhosting.uk", "marisolortega.design"):
        candidate = make_lookalike(reference, technique, rng)
        assert candidate.isascii() and candidate == candidate.lower()
        assert registrable_domain(candidate) != registrable_domain(reference)
        assert closeness(candidate, reference) is not None, (technique, candidate)


def test_homoglyph_lookalike_uses_alabel_and_matches_skeleton() -> None:
    candidate = make_lookalike("fenwick-fm.co.uk", "homoglyph_idn", random.Random(3))
    assert candidate.startswith("xn--")
    label = to_ulabel(candidate).split(".")[0]
    assert not label.isascii()
    assert skeleton(label) == "fenwick-fm"


def test_closeness_rejects_unrelated_domains() -> None:
    assert closeness("northwind-recruitment.co.uk", "brackenridge-office.co.uk") is None
    assert closeness("brackenridge-office.co.uk", "brackenridge-office.co.uk") is None


def test_vat_numbers_have_valid_check_digits_and_corruption_breaks_them() -> None:
    rng = random.Random(11)
    for scheme in ("97", "9755"):
        for _ in range(200):
            vat = make_vat_number(rng, scheme)
            assert gb_vat_checksum_valid(vat)
            assert not gb_vat_checksum_valid(corrupt_vat_number(vat, rng))


def test_accounts_have_valid_consistent_ibans() -> None:
    factory = AccountFactory(random.Random(5))
    seen = set()
    for _ in range(300):
        account = factory.new(bank_for_code("TMBR"), "ACME LTD")
        assert normalise_iban(account.iban) == account.iban
        details = BankDetails.from_raw(sort_code=account.sort_code, account_number=account.account_number, iban=account.iban)
        assert details.iban_consistent_with_domestic() is True
        assert (account.sort_code, account.account_number) not in seen
        seen.add((account.sort_code, account.account_number))


def test_phone_numbers_come_from_ofcom_drama_ranges() -> None:
    allocator = PhoneAllocator(random.Random(9))
    for drama in DRAMA_RANGES:
        number = allocator.allocate(drama.key)
        assert is_drama_number(number)
        for style in ("national", "intl_paren", "intl"):
            assert normalise_phone(format_phone(number, style)) == number
    assert format_phone("+441134960123") == "0113 496 0123"
    assert format_phone("+442079460123") == "020 7946 0123"
    assert format_phone("+447700900123") == "07700 900123"
    assert not is_drama_number("+441134961000")
    assert not is_drama_number("+442071234567")


def test_uk_civil_time_matches_zoneinfo() -> None:
    zoneinfo = pytest.importorskip("zoneinfo")
    try:
        tz = zoneinfo.ZoneInfo("Europe/London")
    except zoneinfo.ZoneInfoNotFoundError:  # pragma: no cover - host without tz database
        pytest.skip("no tz database")
    moment = datetime(2024, 1, 1, tzinfo=UTC)
    while moment < datetime(2027, 1, 1, tzinfo=UTC):
        assert to_london(moment).utcoffset() == moment.astimezone(tz).utcoffset(), moment
        moment += timedelta(hours=7)
    # Spring-forward gap moves forward; autumn fold resolves to BST (zoneinfo fold=0).
    gap = london(date(2026, 3, 29), datetime.min.time().replace(hour=1, minute=30))
    assert gap.isoformat() == "2026-03-29T02:30:00+01:00"
    assert london(date(2025, 10, 26), datetime.min.time().replace(hour=1, minute=30)).utcoffset() == timedelta(hours=1)


def test_presentation_formats() -> None:
    assert format_money(131250, "pound") == "£1,312.50"
    assert format_money(131250, "gbp") == "GBP 1312.50"
    assert format_money(131250, "plain") == "1,312.50"
    assert "1312.50" in money_variants(131250)
    day = date(2025, 4, 1)
    assert [format_date(day, s) for s in ("dmy_slash", "long", "dmy_mon", "iso")] == \
        ["01/04/2025", "1 April 2025", "01-Apr-2025", "2025-04-01"]
    stamp = london(day, datetime.min.time().replace(hour=9, minute=31, second=7))
    assert rfc5322_date(stamp) == "Tue, 01 Apr 2025 09:31:07 +0100"


def test_vat_arithmetic_adds_up() -> None:
    from tools.corpus.content import LineItem

    items = [LineItem("a", Decimal("37.5"), 1850, 20, 69375), LineItem("b", Decimal(2), 1850, 0, 3700)]
    totals = compute_totals(items)
    assert totals.net_pence == 73075
    assert totals.vat_pence == 13875
    assert totals.gross_pence == totals.net_pence + totals.vat_pence


def test_largest_remainder_is_exact() -> None:
    alloc = largest_remainder(17, {"a": 1.0, "b": 1.0, "c": 1.0})
    assert sum(alloc.values()) == 17
    assert max(alloc.values()) - min(alloc.values()) <= 1
