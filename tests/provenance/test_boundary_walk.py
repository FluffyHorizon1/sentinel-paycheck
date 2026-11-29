"""Review finding B4: the trust boundary is the first ``Received`` field below our *internal* hops, never a field
found further down by skipping unknown hosts (an external spoof passed SPF and DMARC through an unlisted MX)."""

from __future__ import annotations

import ipaddress

import pytest
from provenance_testkit import (
    ACME,
    BOUNDARY,
    SEALER,
    acme_zone,
    analyse,
    build_message,
    deliver,
    resolver,
    rsa_key,
    rsa_txt,
    sealed_delivery,
    sealer_zone,
    sign,
)

from paycheck.config import settings_from_env
from paycheck.contracts import AuthResult, ReasonCode
from paycheck.provenance.message import HeaderField
from paycheck.provenance.received import find_boundary

R = ReasonCode
MX2 = "mx2.harbourside-accounts.example"  # a real second MX that nobody listed in boundary_mta_hosts
MAILSTORE = "mailstore.harbourside-accounts.example"  # our final-delivery host behind the boundary
FILTER = "filter.harbourside-accounts.example"
FORGED = (  # written by the attacker below the genuine top field: "our MX accepted this from the supplier"
    "Received: from mail.acme-supplies.co.uk (mail.acme-supplies.co.uk [192.0.2.10])\r\n"
    f"\tby {BOUNDARY} (Postfix) with ESMTPS id FAKE1; Tue, 01 Apr 2025 09:29:00 +0100"
)
INTERNAL_HOP = (
    f"Received: from {BOUNDARY} ({BOUNDARY} [10.20.0.5])\r\n\tby {MAILSTORE} (Dovecot) with LMTP id q1w2e3\r\n"
    "\tfor <ap@harbourside-accounts.example>; Tue, 01 Apr 2025 09:30:07 +0100"
)
LENIENT = {"arc_trusted_sealers": (SEALER,)}
STRICT = {"arc_trusted_sealers": (SEALER,), "provenance_trust_mode": "arc-required"}


def field(value: str, index: int) -> HeaderField:
    return HeaderField(index=index, name="Received", lname="received", value=value)


def hop(client: str, by: str) -> str:
    return f"from h.example (rdns.example [{client}]) by {by} (Postfix) with ESMTP id 1; Tue, 1 Apr 2025 08:30:05 +0000"


def trace(*hops: tuple[str, str]) -> list[HeaderField]:
    return [field(hop(client, by), index) for index, (client, by) in enumerate(hops)]


# --------------------------------------------------------------------------------------------- find_boundary


class TestWalk:
    def test_unlisted_topmost_host_means_no_boundary(self) -> None:
        boundary = find_boundary(trace(("203.0.113.66", MX2), ("192.0.2.10", BOUNDARY)), (BOUNDARY,))
        assert (boundary.hop, boundary.trusted_index, boundary.received_count) == (None, None, 2)
        assert boundary.anomaly == (
            f"topmost Received field is by {MX2}, which is in neither boundary_mta_hosts nor internal_mta_hosts"
        )

    def test_internal_hosts_are_skipped_from_the_top(self) -> None:
        headers = trace(("10.0.0.2", MAILSTORE), ("10.0.0.3", FILTER), ("203.0.113.66", BOUNDARY), ("192.0.2.10", BOUNDARY))
        boundary = find_boundary(headers, (BOUNDARY,), (MAILSTORE, FILTER))
        assert boundary.hop is not None and boundary.hop.client_ip == ipaddress.ip_address("203.0.113.66")
        assert (boundary.trusted_index, boundary.skipped_internal, boundary.anomaly) == (2, 2, None)

    def test_without_the_internal_list_the_same_trace_has_no_boundary(self) -> None:
        headers = trace(("10.0.0.2", MAILSTORE), ("203.0.113.66", BOUNDARY))
        boundary = find_boundary(headers, (BOUNDARY,))
        assert boundary.hop is None and boundary.anomaly is not None and MAILSTORE in boundary.anomaly

    def test_internal_hosts_only_count_contiguously_from_the_top(self) -> None:
        # an internal name *below* an unknown host was written by whoever wrote everything below that host
        headers = trace(("203.0.113.66", MX2), ("10.0.0.2", MAILSTORE), ("192.0.2.10", BOUNDARY))
        assert find_boundary(headers, (BOUNDARY,), (MAILSTORE,)).hop is None
        headers = trace(("10.0.0.2", MAILSTORE), ("203.0.113.66", MX2), ("192.0.2.10", BOUNDARY))
        boundary = find_boundary(headers, (BOUNDARY,), (MAILSTORE,))
        assert boundary.hop is None and boundary.skipped_internal == 1
        assert boundary.anomaly is not None and boundary.anomaly.startswith(f"Received field 2 from the top is by {MX2}")

    def test_a_boundary_host_is_never_skipped_as_internal(self) -> None:
        headers = trace(("203.0.113.66", BOUNDARY), ("192.0.2.10", BOUNDARY))
        boundary = find_boundary(headers, (BOUNDARY,), (BOUNDARY, MAILSTORE))  # misconfigured: listed twice
        assert boundary.hop is not None and boundary.hop.client_ip == ipaddress.ip_address("203.0.113.66")

    def test_topmost_field_without_by_host(self) -> None:
        headers = [field("from x (y [203.0.113.66]); Tue, 1 Apr 2025 08:30:05 +0000", 0), field(hop("192.0.2.10", BOUNDARY), 1)]
        boundary = find_boundary(headers, (BOUNDARY,))
        assert boundary.hop is None and boundary.anomaly is not None and "no 'by' host" in boundary.anomaly

    def test_only_internal_fields(self) -> None:
        boundary = find_boundary(trace(("10.0.0.2", MAILSTORE), ("10.0.0.3", MAILSTORE)), (BOUNDARY,), (MAILSTORE,))
        assert boundary.hop is None and boundary.anomaly == "no boundary MTA Received field below 2 internal_mta_hosts field(s)"

    def test_no_trace_at_all_is_absent_without_anomaly(self) -> None:
        boundary = find_boundary([], (BOUNDARY,), (MAILSTORE,))
        assert (boundary.hop, boundary.anomaly, boundary.received_count) == (None, None, 0)

    def test_reinjection_walk_still_applies_below_internal_hops(self) -> None:
        headers = trace(("10.0.0.2", MAILSTORE), ("127.0.0.1", BOUNDARY), ("203.0.113.66", BOUNDARY), ("192.0.2.10", BOUNDARY))
        boundary = find_boundary(headers, (BOUNDARY,), (MAILSTORE,))
        assert boundary.hop is not None and boundary.hop.client_ip == ipaddress.ip_address("203.0.113.66")
        assert (boundary.trusted_index, boundary.internal_hops, boundary.skipped_internal) == (2, 1, 1)
        assert boundary.anomaly == f"boundary reached through 1 re-injection hop(s) by {BOUNDARY} (client 127.0.0.1)"

    def test_host_lists_are_normalised(self) -> None:
        headers = trace(("10.0.0.2", MAILSTORE), ("203.0.113.66", BOUNDARY))
        boundary = find_boundary(headers, (BOUNDARY.upper() + ".",), (" " + MAILSTORE.upper() + ".",))
        assert boundary.hop is not None and boundary.skipped_internal == 1

    def test_scan_limit_still_applies(self) -> None:
        headers = trace(*[("10.0.0.2", MAILSTORE)] * 30, ("203.0.113.66", BOUNDARY))
        boundary = find_boundary(headers, (BOUNDARY,), (MAILSTORE,))
        assert boundary.hop is None and boundary.anomaly == "no boundary MTA Received field below 25 internal_mta_hosts field(s)"


class TestReinjection:
    """Round 3, finding B3-2: an internal-looking boundary client is not a licence to trust the field below."""

    def test_snat_address_means_no_boundary(self) -> None:
        # behind a source-NAT load balancer the MX records 10.20.30.40 for every sender; the field below is forged
        boundary = find_boundary(trace(("10.20.30.40", BOUNDARY), ("192.0.2.10", BOUNDARY)), (BOUNDARY,))
        assert boundary.hop is None and boundary.trusted_index is None and boundary.internal_hops == 0
        assert boundary.anomaly is not None and boundary.anomaly.startswith(
            f"boundary Received field by {BOUNDARY} records the internal client 10.20.30.40, which is not in reinjection_clients"
        )
        assert "PROXY protocol or XCLIENT" in boundary.anomaly

    @pytest.mark.parametrize("client", ["10.20.30.40", "172.16.9.9", "192.168.1.7", "169.254.1.1", "fd00::25", "fe80::1"])
    def test_every_internal_range_is_refused_by_default(self, client: str) -> None:
        literal = f"IPv6:{client}" if ":" in client else client
        assert find_boundary(trace((literal, BOUNDARY), ("192.0.2.10", BOUNDARY)), (BOUNDARY,)).hop is None

    def test_loopback_descends_by_default_and_is_flagged(self) -> None:
        boundary = find_boundary(trace(("127.0.0.1", BOUNDARY), ("203.0.113.66", BOUNDARY)), (BOUNDARY,))
        assert boundary.hop is not None and boundary.hop.client_ip == ipaddress.ip_address("203.0.113.66")
        assert boundary.internal_hops == 1 and boundary.anomaly is not None

    def test_empty_setting_refuses_loopback_too(self) -> None:
        boundary = find_boundary(trace(("127.0.0.1", BOUNDARY), ("203.0.113.66", BOUNDARY)), (BOUNDARY,), (), ())
        assert boundary.hop is None and boundary.anomaly is not None and "internal client 127.0.0.1" in boundary.anomaly

    def test_configured_client_descends_only_into_the_same_host(self) -> None:
        clients = ("127.0.0.0/8", "10.20.30.0/24")
        same = find_boundary(trace(("10.20.30.40", BOUNDARY), ("203.0.113.66", BOUNDARY)), (BOUNDARY, MX2), (), clients)
        assert same.hop is not None and same.hop.client_ip == ipaddress.ip_address("203.0.113.66")
        other = find_boundary(trace(("10.20.30.40", BOUNDARY), ("192.0.2.10", MX2)), (BOUNDARY, MX2), (), clients)
        assert other.hop is None and other.anomaly is not None and "not by the same host" in other.anomaly  # MX2 is listed

    def test_filter_field_between_reinjection_and_reception_is_passed_when_listed(self) -> None:
        headers = trace(("127.0.0.1", BOUNDARY), ("127.0.0.1", "localhost"), ("203.0.113.66", BOUNDARY))  # amavis-style
        boundary = find_boundary(headers, (BOUNDARY,), ("localhost",))
        assert boundary.hop is not None and boundary.hop.client_ip == ipaddress.ip_address("203.0.113.66")
        assert (boundary.trusted_index, boundary.internal_hops) == (2, 1)
        assert find_boundary(headers, (BOUNDARY,)).hop is None  # the filter's own field must be listed

    def test_reinjection_without_a_field_below_and_depth_limit(self) -> None:
        assert find_boundary(trace(("127.0.0.1", BOUNDARY)), (BOUNDARY,)).hop is None
        deep = find_boundary(trace(*[("127.0.0.1", BOUNDARY)] * 7, ("203.0.113.66", BOUNDARY)), (BOUNDARY,))
        assert deep.hop is None and deep.anomaly == f"more than 5 re-injection hops by {BOUNDARY}"

    def test_unusable_setting_entries_are_dropped(self) -> None:
        headers = trace(("10.20.30.40", BOUNDARY), ("192.0.2.10", BOUNDARY))
        for entries in (("0.0.0.0/0",), ("::/0",), ("not-a-network",), ("10.20.30.40/33",)):
            assert find_boundary(headers, (BOUNDARY,), (), entries).hop is None, entries


# --------------------------------------------------------------------------------------------- end to end


def spoof(**deliver_kwargs: object) -> bytes:
    """The reviewer's PoC: unsigned mail claiming the supplier, sent from the attacker's own server, with a forged
    boundary field below whatever our receiving host writes on top."""
    message = build_message(subject="Invoice ACM-1044")
    kwargs: dict[str, object] = {"client_ip": "203.0.113.66", "helo": "attacker.example", "rdns": "unknown",
                                 "mail_from": "accounts@acme-supplies.co.uk", "below": [FORGED], **deliver_kwargs}  # fmt: skip
    return deliver(message, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("mode", [{}, STRICT], ids=["uploaded-headers", "arc-required"])
def test_b4_spoof_through_an_unlisted_receiving_host_is_not_authenticated(mode: dict) -> None:
    report = analyse(spoof(boundary=MX2), resolver(acme_zone(None)), **mode)
    assert report.spf.result is AuthResult.NONE and report.spf.client_ip is None and report.spf.dns_lookups == 0
    assert report.spf.explanation.startswith(f"trust boundary unknown: topmost Received field is by {MX2}")
    assert report.dmarc.result is AuthResult.FAIL and not report.dmarc.spf_aligned  # p=reject supplier: spoof exposed
    assert report.headers.boundary_trust == "absent" and report.headers.anomaly_count >= 1
    assert {R.DMARC_FAIL, R.HEADER_ANOMALY, R.DKIM_MISSING} <= set(report.reason_codes)
    assert R.SPF_FAIL not in report.reason_codes  # SPF was not evaluated at all: no address is trusted


def test_b4_spoof_through_listed_hosts_fails_on_the_real_address() -> None:
    control = analyse(spoof(), resolver(acme_zone(None)))  # through the listed MX (the reviewer's control)
    assert (control.spf.result, control.spf.client_ip, control.dmarc.result) == (AuthResult.FAIL, "203.0.113.66", AuthResult.FAIL)
    listed = analyse(spoof(boundary=MX2), resolver(acme_zone(None)), boundary_mta_hosts=(BOUNDARY, MX2))
    assert (listed.spf.result, listed.spf.client_ip, listed.dmarc.result) == (AuthResult.FAIL, "203.0.113.66", AuthResult.FAIL)
    assert R.SPF_FAIL in listed.reason_codes and R.HEADER_ANOMALY not in listed.reason_codes


def genuine_with_final_delivery() -> tuple[bytes, object]:
    key = rsa_key(2048)
    raw = deliver(sign(build_message(), key=key), above=[INTERNAL_HOP])  # Return-Path, mailstore field, boundary field
    return raw, resolver(acme_zone(rsa_txt(key)))


def test_internal_final_delivery_hop_is_skipped_when_listed() -> None:
    raw, zone = genuine_with_final_delivery()
    report = analyse(raw, zone, internal_mta_hosts=(MAILSTORE,))
    assert (report.spf.result, report.spf.client_ip, report.dmarc.result) == (AuthResult.PASS, "192.0.2.10", AuthResult.PASS)
    assert report.headers.anomaly_count == 0 and report.reason_codes == ()


def test_unlisted_internal_hop_fails_closed_but_dkim_still_authenticates() -> None:
    raw, zone = genuine_with_final_delivery()
    report = analyse(raw, zone)  # internal_mta_hosts not configured: the top field is by an unknown host
    assert report.spf.result is AuthResult.NONE and report.headers.boundary_trust == "absent"
    assert report.dmarc.result is AuthResult.PASS and report.dmarc.dkim_aligned  # aligned DKIM is boundary-independent
    assert R.HEADER_ANOMALY in report.reason_codes and R.DMARC_FAIL not in report.reason_codes


def _with_internal_hop(raw: bytes) -> bytes:
    """Our final-delivery host prepends its field after the boundary MTA sealed the message (below Return-Path)."""
    head, sep, rest = raw.partition(b"\r\n")
    return head + sep + INTERNAL_HOP.encode() + b"\r\n" + rest


def sealer_key():
    return rsa_key(2048, "sealer")


def sealed_zone() -> object:
    records = acme_zone(rsa_txt(rsa_key(2048)))
    records.update(sealer_zone(sealer_key()))
    return resolver(records)


@pytest.mark.parametrize("mode", [LENIENT, STRICT], ids=["uploaded-headers", "arc-required"])
def test_arc_seal_is_bound_to_the_boundary_below_listed_internal_hops(mode: dict) -> None:
    raw = _with_internal_hop(sealed_delivery(build_message(), key=sealer_key()))  # no DKIM: SPF carries DMARC
    report = analyse(raw, sealed_zone(), internal_mta_hosts=(MAILSTORE,), **mode)
    assert report.headers.boundary_trust == "sealed" and report.headers.anomaly_count == 0
    assert (report.spf.result, report.spf.client_ip, report.dmarc.result) == (AuthResult.PASS, "192.0.2.10", AuthResult.PASS)
    unlisted = analyse(raw, sealed_zone(), **mode)  # a valid seal does not stand in for a recognised boundary field
    assert unlisted.headers.boundary_trust == "absent" and unlisted.spf.result is AuthResult.NONE
    assert unlisted.dmarc.result is AuthResult.FAIL and R.HEADER_ANOMALY in unlisted.reason_codes


def test_seal_contradiction_is_still_detected_below_internal_hops() -> None:
    results = f"iprev=pass policy.iprev=203.0.113.66; spf=fail smtp.mailfrom=bounce@{ACME}"
    honest = sealed_delivery(build_message(), key=sealer_key(), client_ip="203.0.113.66", helo="vps.example",
                             rdns="vps.example", seal={"results": results})  # fmt: skip
    edited = _with_internal_hop(honest).replace(b"[203.0.113.66]", b"[192.0.2.10]")  # insider rewrites the boundary
    report = analyse(edited, sealed_zone(), internal_mta_hosts=(MAILSTORE,), **LENIENT)
    assert report.headers.boundary_trust == "uploaded" and report.spf.result is AuthResult.NONE
    assert report.spf.explanation == "boundary Received contradicts the ARC seal"
    assert report.dmarc.result is AuthResult.FAIL and R.HEADER_ANOMALY in report.reason_codes


def test_internal_mta_hosts_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYCHECK_ENV", "test")  # never the production checks, whatever the CI environment holds
    monkeypatch.delenv("PAYCHECK_INTERNAL_MTA_HOSTS", raising=False)
    assert settings_from_env().internal_mta_hosts == ()
    monkeypatch.setenv("PAYCHECK_INTERNAL_MTA_HOSTS", f" {MAILSTORE}, {FILTER} ,")
    assert settings_from_env().internal_mta_hosts == (MAILSTORE, FILTER)


@pytest.mark.parametrize("mode", [{}, STRICT], ids=["uploaded-headers", "arc-required"])
def test_b3_2_spoof_through_a_snat_front_end_is_not_authenticated(mode: dict) -> None:
    """The round-3 PoC: the MX sits behind a source-NAT load balancer, so its genuine field records 10.20.30.40; the
    walk used to descend into the forged field below and SPF and DMARC passed for the supplier."""
    report = analyse(spoof(client_ip="10.20.30.40"), resolver(acme_zone(None)), **mode)
    assert report.spf.result is AuthResult.NONE and report.spf.client_ip is None and report.spf.dns_lookups == 0
    assert "records the internal client 10.20.30.40" in report.spf.explanation
    assert report.dmarc.result is AuthResult.FAIL and report.headers.boundary_trust == "absent"
    assert {R.DMARC_FAIL, R.HEADER_ANOMALY} <= set(report.reason_codes)


def test_b3_2_configured_reinjection_is_followed_and_flagged() -> None:
    key = rsa_key(2048)
    reinjected = (
        f"Received: from localhost (localhost [127.0.0.1])\r\n\tby {BOUNDARY} (Postfix) with ESMTP id 4XyZ99xyz\r\n"
        "\tfor <ap@harbourside-accounts.example>; Tue, 01 Apr 2025 09:30:06 +0100"
    )
    raw = deliver(sign(build_message(), key=key), above=[reinjected])
    report = analyse(raw, resolver(acme_zone(rsa_txt(key))))
    assert (report.spf.result, report.spf.client_ip, report.dmarc.result) == (AuthResult.PASS, "192.0.2.10", AuthResult.PASS)
    assert report.headers.anomaly_count == 1 and report.reason_codes == (R.HEADER_ANOMALY,)  # every descent is visible
    assert "boundary reached through 1 re-injection hop(s)" in report.spf.explanation
    refused = analyse(raw, resolver(acme_zone(rsa_txt(key))), reinjection_clients=())
    assert refused.spf.result is AuthResult.NONE and refused.headers.boundary_trust == "absent"
    assert refused.dmarc.result is AuthResult.PASS  # aligned DKIM does not depend on the boundary


def test_reinjection_clients_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYCHECK_ENV", "test")
    monkeypatch.delenv("PAYCHECK_REINJECTION_CLIENTS", raising=False)
    assert settings_from_env().reinjection_clients == ("127.0.0.0/8", "::1/128")
    monkeypatch.setenv("PAYCHECK_REINJECTION_CLIENTS", "127.0.0.0/8, 10.20.30.5")
    assert settings_from_env().reinjection_clients == ("127.0.0.0/8", "10.20.30.5")
    monkeypatch.setenv("PAYCHECK_REINJECTION_CLIENTS", "")
    assert settings_from_env().reinjection_clients == ()
