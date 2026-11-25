"""Threat T43 end to end: uploaded ``.eml`` files, ARC-sealed boundary evidence and ``provenance_trust_mode``."""

from __future__ import annotations

import dkim
import pytest
from provenance_testkit import (
    ACME,
    ARC_SELECTOR,
    BOUNDARY,
    SEALER,
    SIGN_TIME,
    acme_zone,
    analyse,
    build_message,
    deliver,
    ed25519_key,
    resolver,
    rsa_key,
    rsa_txt,
    sealed_delivery,
    sealer_zone,
    sign,
)

from paycheck.contracts import AuthResult, ReasonCode
from paycheck.interfaces import DnsAnswer
from paycheck.provenance.dns import FixtureResolver

R = ReasonCode
PASS, FAIL, NONE = AuthResult.PASS, AuthResult.FAIL, AuthResult.NONE
LENIENT = {"arc_trusted_sealers": (SEALER,)}  # provenance_trust_mode defaults to "uploaded-headers"
STRICT = {"arc_trusted_sealers": (SEALER,), "provenance_trust_mode": "arc-required"}
NOT_SEALED = "boundary headers not sealed"


def sealer_key():
    return rsa_key(2048, "sealer")


def signed_message(**kwargs: object) -> bytes:
    return sign(build_message(**kwargs), key=rsa_key(2048))  # type: ignore[arg-type]


def zone(*sealer_keys) -> FixtureResolver:
    records = acme_zone(rsa_txt(rsa_key(2048)))
    for key in sealer_keys or (sealer_key(),):
        records.update(sealer_zone(key))
    return resolver(records)


def strip_arc(raw: bytes) -> bytes:
    return b"\r\n".join(line for line in raw.split(b"\r\n") if not line.lower().startswith(b"arc-"))


class Recording:
    def __init__(self, inner: FixtureResolver) -> None:
        self.inner, self.names = inner, []

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        self.names.append(name)
        return self.inner.query(name, rdtype)


def test_forged_unsealed_boundary_in_arc_required_mode_gives_spf_none() -> None:
    # An uploaded .eml whose Return-Path and boundary Received claim the supplier's own mail server. There is
    # no DKIM signature (the forger has no key), so SPF is the only route to a DMARC pass.
    forged = deliver(build_message())
    lenient = analyse(forged, zone(), **LENIENT)
    assert (lenient.spf.result, lenient.dmarc.result, lenient.headers.boundary_trust) == (PASS, PASS, "uploaded")  # T43

    strict = analyse(forged, zone(), **STRICT)
    assert strict.spf.result is NONE and strict.spf.explanation == NOT_SEALED
    assert (strict.spf.client_ip, strict.spf.domain, strict.spf.dns_lookups) == (None, None, 0)
    assert strict.dmarc.result is FAIL and not strict.dmarc.spf_aligned
    assert R.DMARC_FAIL in strict.reason_codes and strict.headers.boundary_trust == "uploaded"


def test_dmarc_still_passes_through_aligned_dkim_when_unsealed() -> None:
    report = analyse(deliver(signed_message()), zone(), **STRICT)
    assert report.spf.result is NONE and report.spf.explanation == NOT_SEALED
    assert report.dmarc.result is PASS and report.dmarc.dkim_aligned and not report.dmarc.spf_aligned


@pytest.mark.parametrize("mode", [LENIENT, STRICT], ids=["uploaded-headers", "arc-required"])
def test_valid_seal_spf_evaluated(mode: dict) -> None:
    report = analyse(sealed_delivery(build_message(), key=sealer_key()), zone(), **mode)  # no DKIM at all
    assert report.headers.boundary_trust == "sealed"
    assert (report.spf.result, report.spf.client_ip, report.spf.domain) == (PASS, "192.0.2.10", ACME)
    assert "boundary A-R spf=pass" in report.spf.explanation  # corroborated by the sealed AAR
    assert report.dmarc.result is PASS and report.dmarc.spf_aligned  # SPF is trustworthy again
    assert report.headers.anomaly_count == 0


def test_ed25519_seal_end_to_end() -> None:
    key = ed25519_key(bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"))
    report = analyse(sealed_delivery(signed_message(), key=key), zone(key), **STRICT)
    assert report.headers.boundary_trust == "sealed" and report.spf.result is PASS


def test_dkim_arc_sign_seal_end_to_end() -> None:
    pytest.importorskip("authres")  # dkimpy's ARC signer needs it (see test_arc.py)
    auth = f"Authentication-Results: {BOUNDARY}; iprev=pass policy.iprev=192.0.2.10; spf=pass smtp.mailfrom=bounce@{ACME}"
    message = deliver(signed_message(), mail_from=None, above=[auth])
    lines = dkim.arc_sign(
        message, ARC_SELECTOR.encode(), SEALER.encode(), sealer_key().pem, BOUNDARY.encode(), timestamp=SIGN_TIME + 5
    )
    raw = f"Return-Path: <bounce@{ACME}>\r\n".encode() + b"".join(lines) + message
    report = analyse(raw, zone(), **STRICT)
    assert report.headers.boundary_trust == "sealed"
    assert (report.spf.result, report.spf.client_ip, report.dmarc.result) == (PASS, "192.0.2.10", PASS)
    assert report.headers.untrusted_auth_results_ignored == 1  # the unsealed copy of the same results


@pytest.mark.parametrize(
    "tamper",
    [
        lambda r: r + b"\r\nPlease note our new bank details: 12-34-56 87654321\r\n",
        lambda r: r.replace(b"policy.iprev=192.0.2.10", b"policy.iprev=192.0.2.11"),
        lambda r: r.replace(b"Subject: Invoice ACM-1043", b"Subject: Urgent - Invoice ACM-1043"),
        lambda r: r.replace(b"cv=none", b"cv=pass"),
    ],
    ids=["body", "sealed-aar", "signed-header", "seal-tag"],
)
def test_tampered_sealed_message_is_not_sealed(tamper) -> None:
    raw = tamper(sealed_delivery(signed_message(), key=sealer_key()))
    report = analyse(raw, zone(), **STRICT)
    assert report.headers.boundary_trust == "uploaded"
    assert report.spf.result is NONE and report.spf.explanation == NOT_SEALED


def test_received_rewritten_after_sealing_is_caught_in_both_modes() -> None:
    # The insider variant of T43: a fraudster's message is genuinely received and sealed (our MTA saw the real
    # address and SPF failure); the insider then edits the boundary Received to an address the supplier's
    # SPF record authorises. The seal does not cover Received - only the sealed AAR binding catches this.
    results = f"iprev=pass policy.iprev=203.0.113.66; spf=fail smtp.mailfrom=bounce@{ACME}"
    honest = sealed_delivery(
        build_message(),
        key=sealer_key(),
        client_ip="203.0.113.66",
        helo="vps.example",
        rdns="vps.example",
        seal={"results": results},
    )
    report = analyse(honest, zone(), **STRICT)
    assert report.headers.boundary_trust == "sealed" and report.spf.result is FAIL and R.SPF_FAIL in report.reason_codes

    edited = honest.replace(b"[203.0.113.66]", b"[192.0.2.10]")
    for mode, explanation in ((LENIENT, "boundary Received contradicts the ARC seal"), (STRICT, NOT_SEALED)):
        report = analyse(edited, zone(), **mode)
        assert report.headers.boundary_trust == "uploaded"
        assert (report.spf.result, report.spf.client_ip, report.spf.explanation) == (NONE, None, explanation)
        assert report.dmarc.result is FAIL and R.HEADER_ANOMALY in report.reason_codes
    unsealed = analyse(strip_arc(edited), zone(), **LENIENT)
    assert unsealed.spf.result is PASS and unsealed.dmarc.result is PASS  # what the edit buys without a seal


@pytest.mark.parametrize("mode", [LENIENT, STRICT], ids=["uploaded-headers", "arc-required"])
def test_sealed_envelope_beats_a_rewritten_return_path(mode: dict) -> None:
    # Sent through a shared platform that the supplier's SPF record authorises, with the platform customer's own
    # MAIL FROM; the Return-Path written at delivery is then edited to the supplier's domain.
    results = "iprev=pass policy.iprev=198.51.100.7; spf=none smtp.mailfrom=bounce@fraud-mailer.example"
    raw = sealed_delivery(
        build_message(),
        key=sealer_key(),
        client_ip="198.51.100.7",
        helo="o7.mta.mailhost.example",
        rdns="o7.mta.mailhost.example",
        mail_from=f"bounce@{ACME}",
        seal={"results": results},
    )
    report = analyse(raw, zone(), **mode)
    assert report.headers.boundary_trust == "sealed"
    assert (report.spf.domain, report.spf.result) == ("fraud-mailer.example", NONE)
    assert report.dmarc.result is FAIL and not report.dmarc.spf_aligned
    assert report.headers.return_path_mismatch  # the sealed envelope is the one compared with From
    unsealed = analyse(strip_arc(raw), zone(), **LENIENT)
    assert unsealed.spf.result is PASS and unsealed.dmarc.result is PASS


def test_untrusted_sealer_costs_no_lookups() -> None:
    other = rsa_key(1024, "list-sealer")
    raw = sealed_delivery(signed_message(), key=other, seal={"domain": "lists.example", "selector": "l1"})
    recording = Recording(
        resolver({**acme_zone(rsa_txt(rsa_key(2048))), **sealer_zone(other, domain="lists.example", selector="l1")})
    )
    report = analyse(raw, recording, **STRICT)
    assert report.headers.boundary_trust == "uploaded" and report.spf.explanation == NOT_SEALED
    assert not any("_domainkey.lists.example" in name for name in recording.names)
    assert analyse(raw, zone(), arc_trusted_sealers=(), provenance_trust_mode="arc-required").headers.boundary_trust == "uploaded"


def test_forged_seal_claiming_our_sealer_costs_one_lookup() -> None:
    raw = sealed_delivery(signed_message(), key=rsa_key(2048, "forger"))  # right d=, wrong key
    recording = Recording(zone())
    report = analyse(raw, recording, **STRICT)
    assert report.headers.boundary_trust == "uploaded"
    assert sum(1 for name in recording.names if name.endswith(f"_domainkey.{SEALER}")) == 1


@pytest.mark.parametrize(
    "seal",
    [
        {"authserv_id": "mx.elsewhere.example"},  # sealed, but not our authserv-id
        {"results": f"spf=pass smtp.mailfrom=bounce@{ACME}"},  # no client address recorded
        {"results": "iprev=pass policy.iprev=192.0.2.10; iprev=pass policy.iprev=192.0.2.11"},  # ambiguous
    ],
    ids=["authserv-id", "no-address", "two-addresses"],
)
def test_seal_that_does_not_bind_the_trace(seal: dict) -> None:
    raw = sealed_delivery(signed_message(), key=sealer_key(), seal=seal)
    strict = analyse(raw, zone(), **STRICT)
    assert strict.headers.boundary_trust == "uploaded" and strict.spf.explanation == NOT_SEALED
    lenient = analyse(raw, zone(), **LENIENT)
    assert lenient.headers.boundary_trust == "uploaded" and lenient.spf.result is PASS  # version-1 behaviour


def test_seal_applied_after_internal_reinjection_is_unbound_not_tampered() -> None:
    results = f"iprev=pass policy.iprev=127.0.0.1; spf=pass smtp.mailfrom=bounce@{ACME}"
    raw = sealed_delivery(signed_message(), key=sealer_key(), seal={"results": results})
    report = analyse(raw, zone(), **STRICT)
    assert report.headers.boundary_trust == "uploaded" and report.spf.explanation == NOT_SEALED
    assert report.headers.anomaly_count == 0  # misconfiguration, not evidence of an edited trace


def test_smtp_remote_ip_also_binds() -> None:
    results = f"iprev=pass smtp.remote-ip=192.0.2.10; spf=pass smtp.mailfrom=bounce@{ACME}"
    report = analyse(sealed_delivery(signed_message(), key=sealer_key(), seal={"results": results}), zone(), **STRICT)
    assert report.headers.boundary_trust == "sealed" and report.spf.result is PASS


def test_absent_boundary() -> None:
    for mode in (LENIENT, STRICT):
        report = analyse(signed_message(), zone(), **mode)
        assert report.headers.boundary_trust == "absent" and report.spf.result is NONE
        assert report.spf.explanation.startswith("envelope sender unknown")


def test_uploaded_headers_mode_keeps_version_1_behaviour() -> None:
    raw = deliver(signed_message())
    for overrides in ({}, LENIENT):
        report = analyse(raw, zone(), **overrides)
        assert report.headers.boundary_trust == "uploaded"
        assert (report.spf.result, report.spf.client_ip, report.dmarc.result) == (PASS, "192.0.2.10", PASS)


def test_arc_required_ignores_boundary_authentication_results_without_an_anomaly() -> None:
    auth = f"Authentication-Results: {BOUNDARY}; spf=pass smtp.mailfrom=bounce@{ACME}; dkim=pass header.d={ACME}"
    plain, with_ar = deliver(signed_message()), deliver(signed_message(), above=[auth])
    strict = analyse(with_ar, zone(), **STRICT)
    assert strict.headers.untrusted_auth_results_ignored == 1
    assert strict.headers.anomaly_count == analyse(plain, zone(), **STRICT).headers.anomaly_count == 0
    assert "boundary A-R" not in strict.spf.explanation
    lenient = analyse(with_ar, zone(), **LENIENT)
    assert lenient.headers.untrusted_auth_results_ignored == 0 and "boundary A-R spf=pass" in lenient.spf.explanation


def test_arrival_time_comes_from_the_seal() -> None:
    raw = sealed_delivery(signed_message(), key=sealer_key(), received_at="Sat, 01 Mar 2025 09:30:05 +0000")
    sealed = analyse(raw, zone(), **STRICT)  # Received date edited a month back; the seal's t= is authentic
    assert sealed.headers.boundary_trust == "sealed" and abs(sealed.headers.date_skew_hours) < 0.1
    unsealed = analyse(strip_arc(raw), zone())
    assert unsealed.headers.date_skew_hours > 24 and R.HEADER_ANOMALY in unsealed.reason_codes


def test_header_heuristics_still_read_the_unsealed_trace() -> None:
    # Message-ID corroboration by the boundary HELO and the Date-skew reference are heuristics over sender-written
    # values: arc-required mode keeps them (else every genuine upload would look anomalous); only SPF loses trust.
    raw = deliver(signed_message(message_id="<1043@relay.pinecrest-hosting.example>"), helo="relay.pinecrest-hosting.example")
    for mode in (LENIENT, STRICT):
        report = analyse(raw, zone(), **mode)
        assert not report.headers.message_id_domain_mismatch and report.headers.anomaly_count == 0
    assert analyse(raw, zone(), **STRICT).spf.explanation == NOT_SEALED


def test_sealed_helo_takes_precedence() -> None:
    results = (
        f"iprev=pass policy.iprev=192.0.2.10; spf=pass smtp.mailfrom=bounce@{ACME} smtp.helo=relay.pinecrest-hosting.example"
    )
    message = signed_message(message_id="<1043@relay.pinecrest-hosting.example>")
    raw = sealed_delivery(message, key=sealer_key(), helo="mail.acme-supplies.co.uk", seal={"results": results})
    report = analyse(raw, zone(), **STRICT)
    assert report.headers.boundary_trust == "sealed" and not report.headers.message_id_domain_mismatch
