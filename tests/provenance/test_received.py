"""Received-header parsing (Postfix/Exim/Exchange/Gmail/Sendmail/qmail) and the trust-boundary search."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime

import pytest

from paycheck.provenance.message import HeaderField
from paycheck.provenance.received import find_boundary, is_internal, parse_received

BOUNDARY = ("mx.harbourside-accounts.example",)


def field(value: str, index: int = 0, name: str = "Received") -> HeaderField:
    return HeaderField(index=index, name=name, lname=name.lower(), value=value)


@pytest.mark.parametrize(
    ("value", "ip", "helo", "by", "style"),
    [
        (  # Postfix
            "from mail.acme-supplies.co.uk (mail.acme-supplies.co.uk [192.0.2.10]) by mx.harbourside-accounts.example "
            "(Postfix) with ESMTPS id 4XyZ for <ap@harbourside-accounts.example>; Tue, 01 Apr 2025 09:30:05 +0100 (BST)",
            "192.0.2.10", "mail.acme-supplies.co.uk", "mx.harbourside-accounts.example", "postfix",
        ),
        (  # Postfix, unknown rDNS, IPv6
            "from helo.example (unknown [IPv6:2001:db8::25]) by mx.harbourside-accounts.example (Postfix) with ESMTP id 1; "
            "Tue, 01 Apr 2025 09:30:05 +0000",
            "2001:db8::25", "helo.example", "mx.harbourside-accounts.example", "postfix",
        ),
        (  # Exim, verified rDNS with port and differing HELO
            "from mail.acme-supplies.co.uk ([192.0.2.10]:41234 helo=smtp.acme-supplies.co.uk) by mx.harbourside-accounts.example "
            "with esmtps (TLS1.3) tls TLS_AES_256_GCM_SHA384 (Exim 4.96) (envelope-from <bounce@acme-supplies.co.uk>) "
            "id 1tXyZ-000123-AB for ap@harbourside-accounts.example; Tue, 01 Apr 2025 09:30:05 +0100",
            "192.0.2.10", "smtp.acme-supplies.co.uk", "mx.harbourside-accounts.example", "exim",
        ),
        (  # Exim, no rDNS
            "from [203.0.113.66] (port=50123 helo=mailer.example) by mx.harbourside-accounts.example with esmtp (Exim 4.96) "
            "id 1; Tue, 01 Apr 2025 09:30:05 +0100",
            "203.0.113.66", "mailer.example", "mx.harbourside-accounts.example", "exim",
        ),
        (  # Exchange on-premises: bare address in the comment
            "from EXCH02.acme.local (198.51.100.20) by mx.harbourside-accounts.example (198.51.100.1) with Microsoft SMTP "
            "Server (TLS) id 15.0.1497.2; Tue, 1 Apr 2025 08:30:05 +0000",
            "198.51.100.20", None, "mx.harbourside-accounts.example", "postfix",
        ),
        (  # Exchange Online outbound
            "from EUR05-AM6-obe.outbound.protection.outlook.com (mail-am6eur05on2101.outbound.protection.outlook.com "
            "[40.107.22.101]) by mx.harbourside-accounts.example (Postfix) with ESMTPS id 4X; Tue, 1 Apr 2025 08:30:05 +0000",
            "40.107.22.101", "eur05-am6-obe.outbound.protection.outlook.com", "mx.harbourside-accounts.example", "postfix",
        ),
        (  # Gmail (rDNS with trailing dot)
            "from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.harbourside-accounts.example "
            "with SMTPS id a1sor for <ap@harbourside-accounts.example> (Google Transport Security);"
            " Tue, 01 Apr 2025 01:30:05 -0700 (PDT)",
            "209.85.220.41", "mail-sor-f41.google.com", "mx.harbourside-accounts.example", "postfix",
        ),
        (  # Sendmail with "may be forged"
            "from helo.example (rdns.example [192.0.2.44] (may be forged)) by mx.harbourside-accounts.example "
            "(8.15.2/8.15.2) with ESMTPS id 51T9UCk1012345; Tue, 1 Apr 2025 09:30:05 +0100",
            "192.0.2.44", "helo.example", "mx.harbourside-accounts.example", "postfix",
        ),
        (  # qmail
            "from unknown (HELO mail.acme-supplies.co.uk) (192.0.2.10) by mx.harbourside-accounts.example with SMTP; "
            "1 Apr 2025 08:30:05 -0000",
            "192.0.2.10", "mail.acme-supplies.co.uk", "mx.harbourside-accounts.example", "qmail",
        ),
    ],
)  # fmt: skip
def test_mta_styles(value: str, ip: str, helo: str | None, by: str, style: str) -> None:
    hop = parse_received(field(value))
    assert hop.client_ip == ipaddress.ip_address(ip)
    assert hop.by_host == by
    assert hop.style == style
    if helo is not None:
        assert hop.helo == helo
    assert hop.timestamp is not None and hop.timestamp.tzinfo is not None


def test_exchange_on_prem_helo_and_envelope() -> None:
    exim = parse_received(
        field(
            "from h.example ([192.0.2.1]) by mx.example (Exim) (envelope-from <b@acme.co.uk>) id 1;"
            " Tue, 1 Apr 2025 08:30:05 +0000"
        )
    )
    assert exim.envelope_from == "b@acme.co.uk"


class TestHeloInjection:
    """The HELO argument is attacker-chosen; the address must come from the MTA's TCP-info comment."""

    def test_postfix_helo_address_literal(self) -> None:
        hop = parse_received(
            field(
                "from [192.0.2.10] (unknown [203.0.113.66]) by mx.harbourside-accounts.example (Postfix);"
                " Tue, 1 Apr 2025 08:30:05 +0000"
            )
        )
        assert hop.client_ip == ipaddress.ip_address("203.0.113.66")
        assert hop.helo is None  # an address literal is not a HELO domain identity

    def test_helo_containing_fake_comment_without_spaces(self) -> None:
        hop = parse_received(
            field(
                "from x(unknown[192.0.2.10]) (unknown [203.0.113.66]) by mx.harbourside-accounts.example;"
                " Tue, 1 Apr 2025 08:30:05 +0000"
            )
        )
        assert hop.client_ip == ipaddress.ip_address("203.0.113.66")

    def test_exim_helo_literal(self) -> None:
        hop = parse_received(
            field(
                "from [203.0.113.66] (port=1 helo=[192.0.2.10]) by mx.harbourside-accounts.example;"
                " Tue, 1 Apr 2025 08:30:05 +0000"
            )
        )
        assert hop.client_ip == ipaddress.ip_address("203.0.113.66")
        assert hop.helo is None

    def test_helo_named_like_a_keyword(self) -> None:
        hop = parse_received(
            field("from by (unknown [203.0.113.66]) by mx.harbourside-accounts.example; Tue, 1 Apr 2025 08:30:05 +0000")
        )
        assert hop.by_host == "mx.harbourside-accounts.example"
        assert hop.client_ip == ipaddress.ip_address("203.0.113.66")


def test_local_submission_has_no_client() -> None:
    hop = parse_received(
        field("by mx.harbourside-accounts.example (Postfix, from userid 1000) id ABC; Tue, 1 Apr 2025 08:30:05 +0000")
    )
    assert hop.client_ip is None and hop.by_host == "mx.harbourside-accounts.example"


@pytest.mark.parametrize(
    "value", ["", ";;;", "from", "from (((((", "by", "(" * 1000, "from a (b [999.1.1.1]) by c; d", "x" * 10000]
)
def test_garbage_never_raises(value: str) -> None:
    parse_received(field(value))


def test_internal_ranges_exclude_documentation_networks() -> None:
    for internal in ("127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.1.1", "::1", "fd00::1", "fe80::1"):
        assert is_internal(ipaddress.ip_address(internal))
    for external in ("192.0.2.10", "198.51.100.7", "203.0.113.5", "2001:db8::1", "8.8.8.8"):
        assert not is_internal(ipaddress.ip_address(external))  # unlike ipaddress.is_private


def _received(client: str, by: str = "mx.harbourside-accounts.example", helo: str = "h.example") -> str:
    return f"from {helo} (rdns.example [{client}]) by {by} (Postfix) with ESMTP id 1; Tue, 1 Apr 2025 08:30:05 +0000"


class TestBoundary:
    def test_topmost_boundary_header_wins_over_forged_copies(self) -> None:
        headers = [
            field("x", 0, "Return-Path"),
            field(_received("203.0.113.66"), 1),
            field(_received("192.0.2.10"), 2),  # forged by the sender: claims our MTA accepted it from the supplier
        ]
        boundary = find_boundary(headers, BOUNDARY)
        assert boundary.hop is not None and boundary.hop.client_ip == ipaddress.ip_address("203.0.113.66")
        assert boundary.trusted_index == 1 and boundary.received_count == 2

    def test_internal_reinjection_chain_is_followed(self) -> None:
        headers = [
            field(_received("127.0.0.1", helo="localhost"), 0),
            field(_received("10.0.0.5", helo="filter.internal"), 1),
            field(_received("192.0.2.10"), 2),
            field(_received("198.51.100.99", by="mail.acme-supplies.co.uk"), 3),
        ]
        # 10.0.0.5 re-injects as well: followed only when configured (round 3, B3-2: the default is loopback only)
        boundary = find_boundary(headers, BOUNDARY, reinjection_clients=("127.0.0.0/8", "10.0.0.5"))
        assert boundary.hop.client_ip == ipaddress.ip_address("192.0.2.10")
        assert (boundary.trusted_index, boundary.internal_hops) == (2, 2)
        assert boundary.anomaly is not None and "2 re-injection hop(s)" in boundary.anomaly  # every descent is flagged
        default = find_boundary(headers, BOUNDARY)
        assert default.hop is None and default.anomaly is not None and "internal client 10.0.0.5" in default.anomaly

    def test_reinjection_must_lead_to_the_same_host(self) -> None:
        headers = [field(_received("127.0.0.1"), 0), field(_received("192.0.2.10", by="relay.attacker.example"), 1)]
        boundary = find_boundary(headers, BOUNDARY)
        assert boundary.hop is None and boundary.trusted_index is None  # a loopback address is never the SMTP client
        assert boundary.anomaly is not None and "not by the same host" in boundary.anomaly

    def test_documentation_range_client_is_external(self) -> None:
        headers = [field(_received("192.0.2.10"), 0), field(_received("203.0.113.1"), 1)]
        assert find_boundary(headers, BOUNDARY).hop.client_ip == ipaddress.ip_address("192.0.2.10")

    def test_no_boundary(self) -> None:
        boundary = find_boundary([field(_received("192.0.2.10", by="other.example"), 0)], BOUNDARY)
        assert boundary.hop is None and boundary.trusted_index is None and boundary.received_count == 1

    def test_boundary_host_comparison_is_normalised(self) -> None:
        boundary = find_boundary([field(_received("192.0.2.10", by="MX.Harbourside-Accounts.EXAMPLE."), 0)], BOUNDARY)
        assert boundary.hop is not None

    def test_timestamp(self) -> None:
        boundary = find_boundary([field(_received("192.0.2.10"), 0)], BOUNDARY)
        assert boundary.hop.timestamp == datetime(2025, 4, 1, 8, 30, 5, tzinfo=UTC)
