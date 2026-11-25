"""Trusted-proxy client resolution (rightmost untrusted hop), network labels and rate-limit keys."""

from __future__ import annotations

import pytest

from paycheck.auth.network import MAX_FORWARDED_HOPS, TrustedProxies, network_label, parse_address, rate_limit_key
from paycheck.errors import ConfigurationError

PROXIES = TrustedProxies(["10.0.0.0/8", "192.0.2.10", "2001:db8:ffff::/48"])


@pytest.mark.parametrize(
    ("peer", "headers", "expected"),
    [
        ("203.0.113.9", ["198.51.100.23"], "203.0.113.9"),                    # untrusted peer: header ignored
        ("10.0.0.5", [], "10.0.0.5"),                                          # trusted peer, no header
        ("10.0.0.5", ["198.51.100.23"], "198.51.100.23"),                     # one proxy
        ("10.0.0.5", ["1.1.1.1, 198.51.100.23"], "198.51.100.23"),            # client-prepended entry ignored
        ("10.0.0.5", ["198.51.100.23, 192.0.2.10"], "198.51.100.23"),         # two proxies
        ("10.0.0.5", ["198.51.100.23", "192.0.2.10"], "198.51.100.23"),       # repeated header, in order
        ("10.0.0.5", ["10.1.1.1, 10.2.2.2"], "10.1.1.1"),                      # all trusted: leftmost
        ("10.0.0.5", ["198.51.100.23, not-an-ip"], "10.0.0.5"),               # garbage behind a proxy: stop
        ("10.0.0.5", ["[2001:db8::7]:443"], "2001:db8::7"),
        ("10.0.0.5", ["198.51.100.23:51000"], "198.51.100.23"),
        ("10.0.0.5", ["::ffff:198.51.100.23"], "198.51.100.23"),               # IPv4-mapped IPv6
        ("2001:db8:ffff::1", ["2001:db8:1:2::3"], "2001:db8:1:2::3"),
        ("::ffff:10.0.0.5", ["198.51.100.23"], "198.51.100.23"),               # mapped peer is still trusted
        ("testclient", ["198.51.100.23"], "testclient"),                       # non-IP peers verbatim
        (None, ["198.51.100.23"], "unknown"),
    ],
)
def test_rightmost_untrusted_hop(peer, headers, expected):
    assert PROXIES.client_address(peer, headers) == expected


def test_nothing_is_trusted_by_default():
    assert not TrustedProxies([])
    assert TrustedProxies([]).client_address("10.0.0.5", ["198.51.100.23"]) == "10.0.0.5"


def test_only_a_bounded_number_of_hops_is_examined():
    chain = ", ".join(["10.9.9.9"] * (MAX_FORWARDED_HOPS + 50) + ["198.51.100.23"])
    assert PROXIES.client_address("10.0.0.5", [chain]) == "198.51.100.23"
    all_trusted = ", ".join(["203.0.113.1"] + ["10.9.9.9"] * (MAX_FORWARDED_HOPS + 5))
    assert PROXIES.client_address("10.0.0.5", [all_trusted]) == "10.9.9.9"  # leftmost examined hop


@pytest.mark.parametrize("entry", ["not-a-network", "10.0.0.0/33", "0.0.0.0/0", "::/0", ""])
def test_invalid_or_universal_trust_fails_closed(entry):
    with pytest.raises(ConfigurationError):
        TrustedProxies([entry])


def test_network_labels_and_rate_limit_keys():
    assert network_label("198.51.100.23") == "198.51.100.0/24"
    assert network_label("2001:db8:1234:5678::9") == "2001:db8:1234::/48"
    assert network_label("testclient") is None and network_label(None) is None
    assert rate_limit_key("198.51.100.23") == "198.51.100.23"
    assert rate_limit_key("2001:db8:1:2::3") == rate_limit_key("2001:db8:1:2:ffff::9") == "2001:db8:1:2::/64"
    assert rate_limit_key("testclient") == "testclient"
    assert parse_address("fe80::1%eth0") == parse_address("fe80::1")
    assert parse_address("x" * 100) is None and parse_address("[2001:db8::1") is None
