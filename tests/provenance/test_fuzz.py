"""Property-based robustness: analyse_message and every sub-parser are total on hostile input.

``analyse_message`` may raise only ``PayloadTooLarge``. The fuzzers also assert that no stage guard fired
(the orchestrator logs a warning when one does), so the defensive fallbacks are never masking a bug.
Examples are derandomised for reproducible CI runs and no example database is written to the repository.
"""

from __future__ import annotations

import logging

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from provenance_testkit import (
    NOW,
    SEALER,
    acme_zone,
    analyse,
    build_message,
    genuine_message,
    resolver,
    rsa_key,
    rsa_txt,
    sealed_delivery,
    sealer_zone,
    sign,
)

from paycheck.contracts import ProvenanceReport
from paycheck.errors import PayloadTooLarge
from paycheck.provenance.arc import verify_arc
from paycheck.provenance.authres import parse_authentication_results
from paycheck.provenance.dmarc import parse_record as parse_dmarc
from paycheck.provenance.dns import FixtureResolver
from paycheck.provenance.language import analyse_language
from paycheck.provenance.lookalike import find_lookalike
from paycheck.provenance.message import HeaderField, parse_address_list
from paycheck.provenance.received import parse_received
from paycheck.provenance.spf import check_spf

FUZZ = settings(
    max_examples=300,
    deadline=None,
    database=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large, HealthCheck.function_scoped_fixture],
)
GENUINE, GENUINE_ZONE = genuine_message()

HOSTILE = [
    b"\r\n", b"\r\n ", b"\n", b":", b"<", b">", b"(", b")", b'"', b"\\", b"=?utf-8?b?", b"=?utf-8?q?", b"?=", b"@", b",",
    b";", b"\x00", b"\xff\xfe", b"--", b"--b--", b"boundary=b", b"From: ", b"From: a@evil.example, b@acme-supplies.co.uk",
    b"DKIM-Signature: v=1; a=rsa-sha256; d=acme-supplies.co.uk; s=s2026; h=from; bh=AAAA; b=AAAA\r\n",
    b"Received: from x (y [192.0.2.10]) by mx.harbourside-accounts.example; Tue, 1 Apr 2025 08:30:05 +0000\r\n",
    b"Authentication-Results: mx.harbourside-accounts.example; spf=pass; dkim=pass\r\n",
    b"Content-Type: multipart/mixed; boundary=b\r\n", b"Content-Transfer-Encoding: base64\r\n", b"(" * 64, b"%{", b"\t",
    b"Return-Path: <>\r\n", b"Reply-To: x@gmail.com\r\n", b"xn--", b"\xe2\x80\xae", "\u0430".encode(),
    b"\r", b"<a@b.example>:", b"Return-Path: <x@y.example>\rX: <>", b">:<",
]  # fmt: skip


@pytest.fixture
def guard_log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.WARNING, logger="paycheck.provenance")
    return caplog


def _assert_valid(report: ProvenanceReport, caplog: pytest.LogCaptureFixture) -> None:
    ProvenanceReport.model_validate_json(report.model_dump_json())
    fired = [r.getMessage() for r in caplog.records if r.name == "paycheck.provenance"]
    caplog.clear()
    assert not fired, fired


@FUZZ
@given(data=st.binary(max_size=4096))
def test_arbitrary_bytes_never_raise(data: bytes, guard_log: pytest.LogCaptureFixture) -> None:
    _assert_valid(analyse(data, GENUINE_ZONE), guard_log)


@FUZZ
@given(data=st.binary(max_size=1200))
def test_only_payload_too_large_escapes(data: bytes) -> None:
    if len(data) > 1000:
        with pytest.raises(PayloadTooLarge):
            analyse(data, GENUINE_ZONE, max_eml_bytes=1000)
    else:
        analyse(data, GENUINE_ZONE, max_eml_bytes=1000)


mutation = st.tuples(
    st.sampled_from(["insert", "replace", "delete", "duplicate_line", "truncate"]),
    st.floats(min_value=0.0, max_value=1.0, allow_nan=False),
    st.sampled_from(HOSTILE) | st.binary(min_size=1, max_size=8),
)


def _mutate(raw: bytes, ops: list[tuple[str, float, bytes]]) -> bytes:
    for op, where, payload in ops:
        pos = int(where * len(raw))
        if op == "insert":
            raw = raw[:pos] + payload + raw[pos:]
        elif op == "replace":
            raw = raw[:pos] + payload + raw[pos + len(payload) :]
        elif op == "delete":
            raw = raw[:pos] + raw[pos + len(payload) * 4 :]
        elif op == "duplicate_line":
            lines = raw.split(b"\r\n")
            index = min(int(where * len(lines)), len(lines) - 1)
            lines.insert(index, lines[index])
            raw = b"\r\n".join(lines)
        else:
            raw = raw[: max(pos, 1)]
    return raw


@FUZZ
@given(ops=st.lists(mutation, min_size=1, max_size=6))
def test_mutated_valid_emails_never_raise(ops: list[tuple[str, float, bytes]], guard_log: pytest.LogCaptureFixture) -> None:
    _assert_valid(analyse(_mutate(GENUINE, ops), GENUINE_ZONE), guard_log)


SEALED = sealed_delivery(sign(build_message(), key=rsa_key(2048)), key=rsa_key(2048, "sealer"))
SEALED_ZONE = resolver({**acme_zone(rsa_txt(rsa_key(2048))), **sealer_zone(rsa_key(2048, "sealer"))})
ARC_HOSTILE = [
    b" i=", b"i=1;", b"i=2;", b"i=51;", b"i=0;", b"cv=pass", b"cv=fail", b"; h=from", b"; bh=AAAA", b"a=ed25519-sha256",
    b"policy.iprev=198.51.100.1", b"smtp.remote-ip=", b"[203.0.113.66]", b"smtp.mailfrom=x@evil.example",
    b"ARC-Seal: i=1; cv=none; a=rsa-sha256; d=harbourside-accounts.example; s=arc2026; b=AAAA\r\n",
    b"ARC-Message-Signature: i=1; a=rsa-sha256; d=harbourside-accounts.example; s=x; h=from; bh=AAAA; b=AAAA\r\n",
    b"ARC-Authentication-Results: i=1; mx.harbourside-accounts.example; iprev=pass policy.iprev=192.0.2.66\r\n",
]  # fmt: skip
arc_mutation = st.tuples(
    st.sampled_from(["insert", "replace", "delete", "duplicate_line", "truncate"]),
    st.floats(min_value=0.0, max_value=1.0, allow_nan=False),
    st.sampled_from(ARC_HOSTILE + HOSTILE) | st.binary(min_size=1, max_size=8),
)


@FUZZ
@given(ops=st.lists(arc_mutation, min_size=1, max_size=4))
def test_mutated_sealed_emails_never_raise_or_unbind(
    ops: list[tuple[str, float, bytes]], guard_log: pytest.LogCaptureFixture
) -> None:
    report = analyse(_mutate(SEALED, ops), SEALED_ZONE, arc_trusted_sealers=(SEALER,), provenance_trust_mode="arc-required")
    _assert_valid(report, guard_log)
    if report.headers.boundary_trust == "sealed":  # no mutation may make SPF use an address other than the sealed one
        assert report.spf.client_ip == "192.0.2.10"
    else:
        assert report.spf.client_ip is None


@FUZZ
@given(data=st.binary(max_size=2048), prefix=st.sampled_from(ARC_HOSTILE))
def test_arc_validator_is_total(data: bytes, prefix: bytes) -> None:
    assert verify_arc(prefix + data, SEALED_ZONE, now=NOW).status in ("none", "fail", "pass")


header_text = st.text(alphabet=st.characters(codec="utf-8", exclude_categories=("Cs",)), max_size=300) | st.builds(
    lambda parts: "".join(parts),
    st.lists(st.sampled_from([t.decode("latin-1") for t in HOSTILE] + ["a", "b.example", " "]), max_size=40),
)


@FUZZ
@given(value=header_text)
def test_address_parser_is_total(value: str) -> None:
    result = parse_address_list(value)
    assert all("@" in m.address and m.domain == m.domain.lower() for m in result.mailboxes)


@FUZZ
@given(value=header_text)
def test_received_and_authres_parsers_are_total(value: str) -> None:
    parse_received(HeaderField(0, "Received", "received", value))
    parse_authentication_results(HeaderField(0, "Authentication-Results", "authentication-results", value))


def _pair_terms(parts: list[str]) -> str:
    """Glue fragments pairwise ("include:" + "x.example") so records mix valid and broken terms."""
    return "v=spf1 " + " ".join(parts[i] + (parts[i + 1] if i + 1 < len(parts) else "") for i in range(0, len(parts), 2))


spf_terms = st.lists(
    st.sampled_from(
        [
            "a",
            "mx",
            "ptr",
            "all",
            "-all",
            "~all",
            "?all",
            "+all",
            "include:",
            "exists:",
            "redirect=",
            "exp=",
            "ip4:",
            "ip6:",
            "a:",
            "mx:",
            "%{d}",
            "%{i}",
            "%{l1r-}",
            "%{ir}.%{v}",
            "%%",
            "%-",
            "%_",
            "/24",
            "//64",
            "192.0.2.10",
            "2001:db8::1",
            "x.example",
            "loop.example",
            ".",
            "%",
            "{",
            "=",
            ":",
            "moo=",
        ]
    ),
    max_size=12,
).map(_pair_terms)


@FUZZ
@given(record=spf_terms, include_record=spf_terms)
def test_spf_evaluator_is_total(record: str, include_record: str) -> None:
    import ipaddress

    zone = FixtureResolver(
        {
            "example.com": {"TXT": [record], "A": ["192.0.2.10"], "MX": ["10 mx.example.com"]},
            "x.example": {"TXT": [include_record]},
            "loop.example": {"TXT": ["v=spf1 include:loop.example"]},
            "mx.example.com": {"A": ["192.0.2.11"]},
        }
    )
    result = check_spf(ipaddress.ip_address("192.0.2.10"), "user@example.com", "h.example.com", zone, now=NOW)
    assert result.dns_lookups <= 11 and result.void_lookups <= 3
    result.outcome()


@FUZZ
@given(record=header_text, body=header_text)
def test_dmarc_language_lookalike_are_total(record: str, body: str) -> None:
    parse_dmarc("v=DMARC1; " + record)
    findings = analyse_language(record, body)
    assert 0.0 <= findings.urgency_score <= 1.0
    find_lookalike(record.strip()[:80] or "x", {"acme-supplies.co.uk": 1})
