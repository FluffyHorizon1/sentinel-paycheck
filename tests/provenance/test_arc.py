"""ARC chain validation (RFC 8617 s5.2): structure, tampering, keys, time, bounds, and dkimpy cross-checks.

Seals come from the testkit's independent RFC 8617 sealer (:func:`provenance_testkit.arc_seal`) and, when the
``authres`` package that dkimpy needs for signing is installed, from ``dkim.arc_sign`` itself.
"""

from __future__ import annotations

import importlib.util
import time
from datetime import UTC, datetime, timedelta

import dkim
import pytest
from provenance_testkit import (
    ACME,
    ARC_SELECTOR,
    BOUNDARY,
    NOW,
    SEALER,
    SIGN_TIME,
    acme_zone,
    arc_seal,
    build_message,
    deliver,
    ed25519_key,
    ed25519_txt,
    resolver,
    rsa_key,
    rsa_txt,
    sealer_zone,
    sign,
)

from paycheck.config import settings_for_tests
from paycheck.interfaces import DnsAnswer
from paycheck.provenance.arc import MAX_ARC_DNS_QUERIES, claimed_sealer, verify_arc
from paycheck.provenance.dns import FixtureResolver
from paycheck.provenance.message import parse_message

ED_SEALER_SECRET = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")  # RFC 8032 s7.1 test 2


def sealer_key():
    return rsa_key(2048, "sealer")


def delivered() -> bytes:
    """A DKIM-signed supplier message as our boundary MTA holds it at sealing time (no Return-Path yet)."""
    return deliver(sign(build_message(), key=rsa_key(2048)), mail_from=None)


def zone(*keys) -> FixtureResolver:
    records = acme_zone(rsa_txt(rsa_key(2048)))
    for key in keys or (sealer_key(),):
        records.update(sealer_zone(key))
    return resolver(records)


def forwarder(message: bytes, j: int = 1) -> tuple[bytes, object]:
    """Seal ``message`` as an upstream intermediary (Ed25519 key: deterministic and cheap)."""
    key = ed25519_key(bytes([j]) * 32)
    return arc_seal(message, key=key, domain=f"forwarder{j}.example", selector="fwd", authserv_id=f"mx.forwarder{j}.example"), key


def forwarder_zone(*indices: int) -> dict:
    return {f"fwd._domainkey.forwarder{j}.example": {"TXT": [ed25519_txt(ed25519_key(bytes([j]) * 32))]} for j in indices}


class Recording:
    def __init__(self, inner: FixtureResolver) -> None:
        self.inner, self.names = inner, []

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        self.names.append(name)
        return self.inner.query(name, rdtype)


def tamper_b(raw: bytes, field: bytes) -> bytes:
    """Change one character in the middle of the b= value of the first ``field`` line."""
    start = raw.index(field + b":")
    b_tag = raw.index(b" b=", start) + 3
    end = raw.index(b"\r\n", b_tag)
    middle = (b_tag + end) // 2
    replacement = b"A" if raw[middle : middle + 1] != b"A" else b"B"
    return raw[:middle] + replacement + raw[middle + 1 :]


class TestValidChains:
    def test_rsa_seal(self) -> None:
        verdict = verify_arc(arc_seal(delivered(), key=sealer_key()), zone(), now=NOW)
        assert (verdict.status, verdict.instances, verdict.sealer, verdict.sealed_at) == ("pass", 1, SEALER, SIGN_TIME + 5)
        assert verdict.aar is not None and verdict.aar.authserv_id == BOUNDARY
        assert dict(verdict.aar.first("iprev").properties)["policy.iprev"] == "192.0.2.10"

    def test_ed25519_seal(self) -> None:
        key = ed25519_key(ED_SEALER_SECRET)
        verdict = verify_arc(arc_seal(delivered(), key=key), zone(key), now=NOW)
        assert (verdict.status, verdict.sealer) == ("pass", SEALER)

    def test_two_instance_chain(self) -> None:
        upstream, _ = forwarder(delivered())
        raw = arc_seal(upstream, key=sealer_key())
        verdict = verify_arc(raw, resolver({**acme_zone(None), **sealer_zone(sealer_key()), **forwarder_zone(1)}), now=NOW)
        assert (verdict.status, verdict.instances, verdict.sealer) == ("pass", 2, SEALER)
        assert verdict.aar.authserv_id == BOUNDARY  # the most recent set's AAR, not the forwarder's

    def test_sets_are_ordered_by_instance_not_position(self) -> None:
        upstream, _ = forwarder(delivered())
        raw = arc_seal(upstream, key=sealer_key())
        lines = raw.split(b"\r\n")
        reordered = b"\r\n".join(lines[3:6] + lines[0:3] + lines[6:])  # instance 1 above instance 2
        zone_ = resolver({**acme_zone(None), **sealer_zone(sealer_key()), **forwarder_zone(1)})
        assert verify_arc(reordered, zone_, now=NOW).status == "pass"  # RFC 8617 s5.1.1 orders by instance

    def test_ams_without_c_tag_means_simple_simple(self) -> None:
        raw = arc_seal(delivered(), key=sealer_key(), ams_canonicalization=None)
        assert b"; c=" not in raw.split(b"\r\n")[1]
        assert verify_arc(raw, zone(), now=NOW).status == "pass"  # RFC 6376 s3.5 default, as RFC 8617 s4.1.2 imports

    def test_replay_long_after_sealing_uses_the_given_time(self) -> None:
        raw = arc_seal(delivered(), key=sealer_key())
        assert verify_arc(raw, zone(), now=NOW + timedelta(days=3650)).status == "pass"

    def test_unsealed_message(self) -> None:
        assert verify_arc(delivered(), zone(), now=NOW).status == "none"


class TestTampering:
    def raw(self) -> bytes:
        return arc_seal(delivered(), key=sealer_key())

    def test_body_appended(self) -> None:
        raw = self.raw() + b"\r\nNew bank details: sort code 12-34-56, account 87654321\r\n"
        verdict = verify_arc(raw, zone(), now=NOW)
        assert verdict.status == "fail" and "ARC-Message-Signature" in verdict.reason

    def test_signed_header_changed(self) -> None:
        raw = self.raw().replace(b"Subject: Invoice ACM-1043", b"Subject: Invoice ACM-1044")
        assert verify_arc(raw, zone(), now=NOW).status == "fail"

    def test_sealed_client_address_changed(self) -> None:
        raw = self.raw().replace(b"policy.iprev=192.0.2.10", b"policy.iprev=192.0.2.99")
        verdict = verify_arc(raw, zone(), now=NOW)
        assert verdict.status == "fail" and "ARC-Seal i=1" in verdict.reason

    def test_seal_signature_changed(self) -> None:
        assert verify_arc(tamper_b(self.raw(), b"ARC-Seal"), zone(), now=NOW).status == "fail"

    def test_lower_instance_changed(self) -> None:
        upstream, _ = forwarder(delivered())
        raw = arc_seal(upstream, key=sealer_key()).replace(b"mx.forwarder1.example;", b"mx.forwarder9.example;")
        zone_ = resolver({**acme_zone(None), **sealer_zone(sealer_key()), **forwarder_zone(1)})
        assert verify_arc(raw, zone_, now=NOW).status == "fail"

    def test_unsealed_received_field_is_not_covered(self) -> None:
        # the reason for the AAR binding in paycheck.provenance.trust: editing the trace keeps the seal valid
        raw = self.raw().replace(b"[192.0.2.10]", b"[203.0.113.66]")
        assert verify_arc(raw, zone(), now=NOW).status == "pass"


def _seal_lines(raw: bytes) -> list[bytes]:
    return raw.split(b"\r\n")


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda r: b"\r\n".join(line for line in _seal_lines(r) if not line.startswith(b"ARC-Message-Signature")), "one AAR"),
        (lambda r: _seal_lines(r)[0] + b"\r\n" + r, "one AAR"),  # duplicate ARC-Seal
        (lambda r: r.replace(b" i=1;", b" i=2;", 3), "continuous"),
        (lambda r: r.replace(b" i=1;", b" i=51;", 3), "outside 1..50"),
        (lambda r: r.replace(b" i=1;", b" i=0;", 3), "outside 1..50"),
        (lambda r: r.replace(b"ARC-Seal: i=1; cv=none;", b"ARC-Seal: cv=none; i=1;"), "leading instance"),
    ],
    ids=["missing-ams", "duplicate-as", "gap", "instance-51", "instance-0", "instance-not-leading"],
)
def test_structure_violations(mutate, reason: str) -> None:
    raw = mutate(arc_seal(delivered(), key=sealer_key()))
    verdict = verify_arc(raw, zone(), now=NOW)
    assert verdict.status == "fail" and reason in verdict.reason


@pytest.mark.parametrize(
    ("seal_kwargs", "reason"),
    [
        ({"cv": "pass"}, "invalid cv="),  # i=1 must say none
        ({"cv": "fail"}, "cv=fail"),  # step 2
        ({"seal_extra": {"h": "from:subject"}}, "h= or bh="),  # s4.1.3: h= MUST yield fail
        ({"seal_extra": {"bh": "AAAA"}}, "h= or bh="),
        ({"algorithm": "rsa-sha1"}, "unacceptable signature algorithm"),  # RFC 8301 s3.1
        ({"t": int(NOW.timestamp()) + 86400}, "future"),
    ],
)
def test_seal_tag_violations(seal_kwargs: dict, reason: str) -> None:
    verdict = verify_arc(arc_seal(delivered(), key=sealer_key(), **seal_kwargs), zone(), now=NOW)
    assert verdict.status == "fail" and reason in verdict.reason


def test_second_instance_must_report_pass() -> None:
    upstream, _ = forwarder(delivered())
    raw = arc_seal(upstream, key=sealer_key(), cv="none")
    zone_ = resolver({**acme_zone(None), **sealer_zone(sealer_key()), **forwarder_zone(1)})
    verdict = verify_arc(raw, zone_, now=NOW)
    assert verdict.status == "fail" and "ARC-Seal i=2 has an invalid cv=" in verdict.reason


@pytest.mark.parametrize(
    ("signed", "reason"),
    [
        (("from", "subject", "arc-authentication-results"), "signs ARC header fields"),
        (("subject", "date"), "From not signed"),
    ],
)
def test_ams_coverage_rules(signed: tuple[str, ...], reason: str) -> None:
    verdict = verify_arc(arc_seal(delivered(), key=sealer_key(), signed=signed), zone(), now=NOW)
    assert verdict.status == "fail" and reason in verdict.reason


class TestKeys:
    def test_key_below_1024_bits(self) -> None:
        weak = rsa_key(768, "weak-sealer")
        verdict = verify_arc(arc_seal(delivered(), key=weak), zone(weak), now=NOW)
        assert verdict.status == "fail" and "below 1024 bits" in verdict.reason

    @pytest.mark.parametrize(("servfail", "status"), [(True, "servfail"), (False, "nxdomain")])
    def test_dns_failures_are_permanent(self, servfail: bool, status: str) -> None:
        name = f"{ARC_SELECTOR}._domainkey.{SEALER}"
        zone_ = resolver(acme_zone(None), servfail=[name] if servfail else [])
        verdict = verify_arc(arc_seal(delivered(), key=sealer_key()), zone_, now=NOW)
        assert verdict.status == "fail" and f"key lookup failed ({status})" in verdict.reason  # RFC 8617 s5.2.1

    def test_revoked_key(self) -> None:
        zone_ = resolver({**acme_zone(None), f"{ARC_SELECTOR}._domainkey.{SEALER}": {"TXT": ["v=DKIM1; k=rsa; p="]}})
        verdict = verify_arc(arc_seal(delivered(), key=sealer_key()), zone_, now=NOW)
        assert verdict.status == "fail" and "revoked" in verdict.reason

    def test_key_type_must_match_algorithm(self) -> None:
        ed = ed25519_key(ED_SEALER_SECRET)
        zone_ = resolver({**acme_zone(None), **sealer_zone(ed)})  # Ed25519 key published, RSA seal
        assert verify_arc(arc_seal(delivered(), key=sealer_key()), zone_, now=NOW).status == "fail"


class TestBounds:
    def test_key_lookups_are_capped(self) -> None:
        raw = delivered()
        for j in range(1, 8):
            raw, _ = forwarder(raw, j)
        raw = arc_seal(raw, key=sealer_key())  # 8 sets, 8 distinct keys
        recording = Recording(resolver({**acme_zone(None), **sealer_zone(sealer_key()), **forwarder_zone(*range(1, 8))}))
        verdict = verify_arc(raw, recording, now=NOW)
        assert verdict.status == "fail" and len(recording.names) <= MAX_ARC_DNS_QUERIES

    def test_forged_seal_costs_at_most_two_lookups(self) -> None:
        forged = tamper_b(arc_seal(delivered(), key=sealer_key()), b"ARC-Seal")
        recording = Recording(zone())
        assert verify_arc(forged, recording, now=NOW).status == "fail"
        assert len(recording.names) == 1  # AMS and AS share the sealer key; checked newest first

    def test_oversized_arc_fields(self) -> None:
        raw = arc_seal(delivered(), key=sealer_key(), results="spf=pass x.y=" + "a" * 300_000)
        verdict = verify_arc(raw, zone(), now=NOW)
        assert verdict.status == "fail" and "size bound" in verdict.reason

    def test_garbage_never_raises(self) -> None:
        for raw in (b"", b"\x00\xff" * 50, b"ARC-Seal: i=1\r\n\r\n", b"ARC-Seal: i=1; cv=none; d=x; s=y; a=rsa-sha256; b=!!\r\n"):
            assert verify_arc(raw, zone(), now=NOW).status in ("none", "fail")


def test_claimed_sealer_is_the_highest_instance() -> None:
    upstream, _ = forwarder(delivered())
    sealed = arc_seal(upstream, key=sealer_key(), domain="Harbourside-Accounts.Example")
    headers = parse_message(sealed, settings_for_tests()).headers
    assert claimed_sealer(headers) == SEALER
    assert claimed_sealer(parse_message(upstream, settings_for_tests()).headers) == "forwarder1.example"
    assert claimed_sealer(parse_message(delivered(), settings_for_tests()).headers) is None


class TestDkimpyArcAssumptions:
    """Pin the dkimpy 1.1.8 ARC behaviours that verify_arc compensates for (fails loudly if dkimpy changes)."""

    @staticmethod
    def dnsfunc(*keys):
        records = {f"{ARC_SELECTOR}._domainkey.{SEALER}.": rsa_txt(sealer_key())}
        for name, txt in keys:
            records[name] = txt

        def lookup(name: bytes, timeout: int = 5) -> bytes | None:
            value = records.get(name.decode())
            return value.encode() if value else None

        return lookup

    def test_arc_verify_agrees_on_rsa_chains(self) -> None:
        raw = arc_seal(delivered(), key=sealer_key())
        assert dkim.arc_verify(raw, dnsfunc=self.dnsfunc())[0] == dkim.CV_Pass
        assert dkim.arc_verify(raw + b"appended\r\n", dnsfunc=self.dnsfunc())[0] == dkim.CV_Fail
        assert verify_arc(raw + b"appended\r\n", zone(), now=NOW).status == "fail"

    def test_arc_verify_rejects_ed25519(self) -> None:
        key = ed25519_key(ED_SEALER_SECRET)
        raw = arc_seal(delivered(), key=key)
        lookup = self.dnsfunc((f"{ARC_SELECTOR}._domainkey.{SEALER}.", ed25519_txt(key)))
        cv, _, reason = dkim.arc_verify(raw, dnsfunc=lookup)
        assert cv == dkim.CV_Fail and "unknown signature algorithm" in reason
        assert verify_arc(raw, zone(key), now=NOW).status == "pass"  # RFC 8617 imports RFC 8463

    def test_arc_verify_checks_t_against_the_wall_clock(self) -> None:
        future = int(time.time()) + 3 * 86400
        raw = arc_seal(delivered(), key=sealer_key(), t=future)
        assert dkim.arc_verify(raw, dnsfunc=self.dnsfunc())[0] == dkim.CV_Fail
        assert verify_arc(raw, zone(), now=datetime.fromtimestamp(future + 60, UTC)).status == "pass"

    def test_arc_verify_selects_seal_fields_by_position(self) -> None:
        rsa_fwd = rsa_key(1024, "forwarder")  # dkimpy cannot verify Ed25519 sets at all
        upstream = arc_seal(delivered(), key=rsa_fwd, domain="forwarder1.example", selector="fwd")
        lines = arc_seal(upstream, key=sealer_key()).split(b"\r\n")
        in_order = b"\r\n".join(lines)
        reordered = b"\r\n".join(lines[3:6] + lines[0:3] + lines[6:])
        lookup = self.dnsfunc(("fwd._domainkey.forwarder1.example.", rsa_txt(rsa_fwd)))
        assert dkim.arc_verify(in_order, dnsfunc=lookup)[0] == dkim.CV_Pass
        assert dkim.arc_verify(reordered, dnsfunc=lookup)[0] == dkim.CV_Fail
        zone_ = resolver(
            {**acme_zone(None), **sealer_zone(sealer_key()), "fwd._domainkey.forwarder1.example": {"TXT": [rsa_txt(rsa_fwd)]}}
        )
        assert verify_arc(reordered, zone_, now=NOW).status == "pass"

    def test_arc_verify_defaults_a_missing_ams_c_to_relaxed(self) -> None:
        raw = arc_seal(delivered(), key=sealer_key(), ams_canonicalization=None)  # signed simple/simple
        assert dkim.arc_verify(raw, dnsfunc=self.dnsfunc())[0] == dkim.CV_Fail
        assert verify_arc(raw, zone(), now=NOW).status == "pass"

    def test_arc_verify_has_no_instance_limit(self) -> None:
        key = rsa_key(1024, "forwarder")
        raw = delivered()
        for _ in range(51):
            raw = arc_seal(raw, key=key, domain="forwarder1.example", selector="fwd")
        lookup = self.dnsfunc(("fwd._domainkey.forwarder1.example.", rsa_txt(key)))
        assert dkim.arc_verify(raw, dnsfunc=lookup)[0] == dkim.CV_Pass
        zone_ = resolver({**acme_zone(None), "fwd._domainkey.forwarder1.example": {"TXT": [rsa_txt(key)]}})
        verdict = verify_arc(raw, zone_, now=NOW)
        assert verdict.status == "fail" and "outside 1..50" in verdict.reason  # RFC 8617 s4.2.1, s5.2 step 1

    def test_arc_verify_hides_dns_failures(self) -> None:
        raw = arc_seal(delivered(), key=sealer_key())
        cv, results, _ = dkim.arc_verify(raw, dnsfunc=lambda name, timeout=5: None)
        assert cv == dkim.CV_Fail and results[0]["ams-valid"] is False  # no temperror/permerror distinction

    def test_arc_sign_requires_authres(self) -> None:
        if importlib.util.find_spec("authres") is not None:
            pytest.skip("authres is installed: dkimpy can sign ARC sets in this environment")
        with pytest.raises(NameError):
            dkim.arc_sign(delivered(), ARC_SELECTOR.encode(), SEALER.encode(), sealer_key().pem, BOUNDARY.encode())

    def test_arc_sign_hard_codes_rsa_sha256(self) -> None:
        pytest.importorskip("authres")
        message = deliver(
            sign(build_message(), key=rsa_key(2048)),
            mail_from=None,
            above=[f"Authentication-Results: {BOUNDARY}; spf=pass smtp.mailfrom=acme-supplies.co.uk"],
        )
        lines = dkim.arc_sign(
            message,
            ARC_SELECTOR.encode(),
            SEALER.encode(),
            sealer_key().pem,
            BOUNDARY.encode(),
            signature_algorithm=b"ed25519-sha256",
        )
        assert b"a=rsa-sha256" in lines[0] and b"ed25519" not in b"".join(lines)


def test_dkimpy_arc_sign_seal_verifies() -> None:
    pytest.importorskip("authres")
    auth = f"Authentication-Results: {BOUNDARY}; iprev=pass policy.iprev=192.0.2.10; spf=pass smtp.mailfrom=bounce@{ACME}"
    message = deliver(sign(build_message(), key=rsa_key(2048)), mail_from=None, above=[auth])
    lines = dkim.arc_sign(
        message, ARC_SELECTOR.encode(), SEALER.encode(), sealer_key().pem, BOUNDARY.encode(), timestamp=SIGN_TIME + 5
    )
    verdict = verify_arc(b"".join(lines) + message, zone(), now=NOW)
    assert (verdict.status, verdict.sealer, verdict.aar.authserv_id) == ("pass", SEALER, BOUNDARY)
    assert dict(verdict.aar.first("iprev").properties)["policy.iprev"] == "192.0.2.10"
