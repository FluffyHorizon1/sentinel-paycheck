"""analyse_message end to end: fraud scenarios, header spoofing, A-R injection, reason codes, robustness."""

from __future__ import annotations

import hashlib
import socket
from datetime import UTC, datetime
from typing import ClassVar

import pytest
from provenance_testkit import (
    ACME,
    BOUNDARY,
    DIRECTORY,
    NOW,
    acme_zone,
    analyse,
    build_message,
    deliver,
    genuine_message,
    resolver,
    rsa_key,
    rsa_txt,
    sign,
)

from paycheck.config import settings_for_tests
from paycheck.contracts import REASON_CATALOG, AuthResult, DomainIntel, ProvenanceReport, ReasonCode, Severity
from paycheck.errors import PayloadTooLarge
from paycheck.interfaces import AnalyseMessage, DnsAnswer, SupplierDirectory
from paycheck.provenance import ANALYSER_VERSION, analyse_message
from paycheck.provenance.dns import FixtureResolver
from paycheck.provenance.registry import FixtureRegistry

R = ReasonCode
FORGED_AR = (
    f"Authentication-Results: {BOUNDARY}; spf=pass smtp.mailfrom=acme-supplies.co.uk;"
    " dkim=pass header.d=acme-supplies.co.uk; dmarc=pass"
)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*_a: object, **_k: object) -> None:
        raise AssertionError("network access attempted")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, deny)


def test_matches_the_interface_protocol() -> None:
    implementation: AnalyseMessage = analyse_message  # static conformance; runtime smoke below
    raw, zone = genuine_message()
    assert isinstance(implementation(raw, directory=DIRECTORY, resolver=zone, registry=FixtureRegistry(),
                                     settings=settings_for_tests(), now=NOW), ProvenanceReport)  # fmt: skip


def test_genuine_supplier_email(no_network: None) -> None:
    raw, zone = genuine_message()
    report = analyse(raw, zone)
    assert report.message_sha256 == hashlib.sha256(raw).hexdigest()
    assert report.analyser_version == ANALYSER_VERSION and report.analysed_at == NOW
    assert (report.spf.result, report.spf.client_ip, report.spf.domain) == (AuthResult.PASS, "192.0.2.10", ACME)
    assert [s.result for s in report.dkim] == [AuthResult.PASS]
    assert report.dmarc.result is AuthResult.PASS and report.dmarc.spf_aligned and report.dmarc.dkim_aligned
    assert report.matched_supplier_id == 1 and report.lookalike is None
    assert report.domain_intel is not None and report.domain_intel.age_days and report.domain_intel.age_days > 4000
    assert report.headers.anomaly_count == 0 and report.headers.received_hops == 1
    assert report.reason_codes == ()


def test_lookalike_bec_with_mandate_change() -> None:
    """F1: cousin domain, fully authenticated *as itself*, recently registered, bank-change pretext."""
    attacker = rsa_key(2048, "attacker")
    message = build_message(
        from_="Acme Supplies Accounts <accounts@acme-suppiies.co.uk>",
        subject="URGENT: change of bank details",
        message_id="<x1@acme-suppiies.co.uk>",
        body="Please note our bank details have changed. Kindly pay today; I'm in a meeting so do not call.\r\n",
    )
    raw = deliver(
        sign(message, key=attacker, domain="acme-suppiies.co.uk"),
        client_ip="203.0.113.66",
        helo="mail.acme-suppiies.co.uk",
        rdns="mail.acme-suppiies.co.uk",
        mail_from="accounts@acme-suppiies.co.uk",
    )
    zone = resolver(acme_zone(rsa_txt(rsa_key(2048)), extra={
        "acme-suppiies.co.uk": {"TXT": ["v=spf1 ip4:203.0.113.66 -all"]},
        "s2026._domainkey.acme-suppiies.co.uk": {"TXT": [rsa_txt(attacker)]},
        "_dmarc.acme-suppiies.co.uk": {"TXT": ["v=DMARC1; p=none"]},
    }))  # fmt: skip
    report = analyse(raw, zone)
    assert report.spf.result is AuthResult.PASS and report.dkim[0].result is AuthResult.PASS
    assert report.dmarc.result is AuthResult.PASS  # authentication is not legitimacy
    assert report.lookalike is not None and report.lookalike.score >= 0.75 and report.lookalike.supplier_id == 1
    assert report.domain_intel.age_days == 12
    for code in (R.LOOKALIKE_DOMAIN, R.NEW_DOMAIN, R.SENDER_DOMAIN_UNKNOWN, R.DMARC_WEAK_POLICY, R.DISPLAY_NAME_SPOOF,
                 R.URGENCY_LANGUAGE, R.BANK_CHANGE_LANGUAGE):  # fmt: skip
        assert code in report.reason_codes, code
    assert R.DMARC_FAIL not in report.reason_codes and report.matched_supplier_id is None


def test_exact_domain_spoof_from_attacker_infrastructure() -> None:
    """F2: From is the genuine domain but the mail comes from the attacker's server, unsigned."""
    raw = deliver(
        build_message(), client_ip="203.0.113.66", helo="evil.example", rdns="unknown", mail_from="accounts@acme-supplies.co.uk"
    )
    report = analyse(raw, resolver(acme_zone(rsa_txt(rsa_key(2048)))))
    assert report.spf.result is AuthResult.FAIL and report.dmarc.result is AuthResult.FAIL
    assert {R.SPF_FAIL, R.DKIM_MISSING, R.DMARC_FAIL} <= set(report.reason_codes)
    assert report.matched_supplier_id == 1  # the visible domain is the supplier's: authentication failed


def test_forged_authentication_results_are_ignored_and_counted() -> None:
    raw = deliver(build_message(), client_ip="203.0.113.66", mail_from="accounts@acme-supplies.co.uk", below=[FORGED_AR])
    report = analyse(raw, resolver(acme_zone(None)))
    assert report.spf.result is AuthResult.FAIL and report.dmarc.result is AuthResult.FAIL
    assert report.headers.untrusted_auth_results_ignored == 1 and report.headers.anomaly_count >= 1
    assert R.HEADER_ANOMALY in report.reason_codes
    assert "A-R" not in report.spf.explanation


def test_forged_authentication_results_without_boundary_are_untrusted() -> None:
    raw = (FORGED_AR + "\r\n").encode() + build_message()
    report = analyse(raw, resolver(acme_zone(None)))
    assert report.headers.untrusted_auth_results_ignored == 1
    assert report.spf.result is AuthResult.NONE and report.dmarc.result is AuthResult.FAIL


def test_trusted_authentication_results_are_corroboration_only() -> None:
    trusted = f"Authentication-Results: {BOUNDARY}; spf=pass smtp.mailfrom=bounce@acme-supplies.co.uk"
    foreign = "Authentication-Results: other-mta.example; dkim=pass header.d=acme-supplies.co.uk"
    key = rsa_key(2048)
    raw = deliver(sign(build_message(), key=key), above=[trusted, foreign])
    report = analyse(raw, resolver(acme_zone(rsa_txt(key))))
    assert report.headers.untrusted_auth_results_ignored == 1
    assert "boundary A-R spf=pass" in report.spf.explanation
    assert R.HEADER_ANOMALY in report.reason_codes  # the foreign field claims pass


def test_trusted_ar_does_not_override_computed_failure() -> None:
    trusted = f"Authentication-Results: {BOUNDARY}; spf=pass smtp.mailfrom=accounts@acme-supplies.co.uk; dmarc=pass"
    raw = deliver(build_message(), client_ip="203.0.113.66", mail_from="accounts@acme-supplies.co.uk", above=[trusted])
    report = analyse(raw, resolver(acme_zone(None)))
    assert report.spf.result is AuthResult.FAIL and report.dmarc.result is AuthResult.FAIL


def test_forged_boundary_received_below_the_real_one() -> None:
    forged = (
        "Received: from mail.acme-supplies.co.uk (mail.acme-supplies.co.uk [192.0.2.10])"
        f" by {BOUNDARY} (Postfix); Tue, 01 Apr 2025 09:29:00 +0100"
    )
    raw = deliver(build_message(), client_ip="203.0.113.66", mail_from="accounts@acme-supplies.co.uk", below=[forged])
    report = analyse(raw, resolver(acme_zone(None)))
    assert report.spf.client_ip == "203.0.113.66" and report.spf.result is AuthResult.FAIL
    assert report.headers.received_hops == 2


def test_return_path_below_boundary_is_not_the_envelope() -> None:
    message = deliver(build_message(), mail_from=None, below=["Return-Path: <bounce@acme-supplies.co.uk>"])
    report = analyse(message, resolver(acme_zone(None)))
    assert report.spf.result is AuthResult.NONE and "envelope sender unknown" in report.spf.explanation


def test_mailing_list_hard_negative() -> None:
    """Benign but unauthenticated: a list re-sends with a footer, breaking DKIM, from its own IP."""
    key = rsa_key(2048)
    signed = sign(build_message(), key=key) + b"\r\n--\r\nYou received this via the suppliers@lists.example list.\r\n"
    raw = deliver(
        signed, client_ip="198.18.0.25", helo="lists.example", rdns="lists.example", mail_from="suppliers-bounces@lists.example"
    )
    report = analyse(raw, resolver(acme_zone(rsa_txt(key), extra={"lists.example": {"TXT": ["v=spf1 ip4:198.18.0.25 -all"]}})))
    assert report.spf.result is AuthResult.PASS and report.spf.domain == "lists.example"
    assert report.dkim[0].result is AuthResult.FAIL
    assert {R.DKIM_FAIL, R.DMARC_FAIL, R.RETURN_PATH_MISMATCH} <= set(report.reason_codes)


class TestHeaderSpoofing:
    def _report(self, **kwargs: object):
        raw, zone = genuine_message(**kwargs)
        return analyse(raw, zone)

    def test_multiple_from_headers(self) -> None:
        key = rsa_key(2048)
        message = build_message(extra_headers=["From: Acme <attacker@evil.example>"])
        report = analyse(deliver(sign(message, key=key)), resolver(acme_zone(rsa_txt(key))))
        assert report.headers.multiple_from and report.dmarc.result is AuthResult.PERMERROR
        assert report.matched_supplier_id is None and R.HEADER_ANOMALY in report.reason_codes
        # Both From fields were signed (h= lists "from" twice), so DKIM verifies - yet DMARC must still refuse
        # to authenticate an ambiguous author (RFC 7489 s6.6.1). Post-signing injection: see test_dkim.py.
        assert report.dkim[0].result is AuthResult.PASS and R.DMARC_FAIL in report.reason_codes

    def test_from_with_two_mailboxes(self) -> None:
        report = self._report(from_="accounts@acme-supplies.co.uk, attacker@evil.example")
        assert report.dmarc.result is AuthResult.PERMERROR and report.headers.anomaly_count >= 1
        assert report.matched_supplier_id is None

    def test_display_name_embeds_a_different_address(self) -> None:
        message = build_message(from_='"accounts@acme-supplies.co.uk" <payments@evil.example>')
        report = analyse(deliver(message, mail_from="payments@evil.example"), resolver(acme_zone(None)))
        assert report.headers.display_name_contains_address and report.headers.display_name_spoof
        assert report.headers.from_domain == "evil.example" and R.DISPLAY_NAME_SPOOF in report.reason_codes

    def test_unquoted_address_display_name_parser_differential(self) -> None:
        raw = deliver(
            build_message(from_="accounts@acme-supplies.co.uk <payments@evil.example>"), mail_from="payments@evil.example"
        )
        report = analyse(raw, resolver(acme_zone(None)))
        assert report.headers.display_name_spoof and report.dmarc.result is AuthResult.PERMERROR
        assert report.matched_supplier_id is None

    def test_supplier_name_from_free_webmail(self) -> None:
        raw = deliver(
            build_message(from_="Acme Supplies <acme.supplies.accounts@gmail.com>", message_id="<x@mail.gmail.com>"),
            client_ip="209.85.220.41",
            helo="mail-sor-f41.google.com",
            rdns="mail-sor-f41.google.com",
            mail_from="acme.supplies.accounts@gmail.com",
        )
        directory = SupplierDirectory(domains={**DIRECTORY.domains, "gmail.com": 9}, names=DIRECTORY.names)
        report = analyse(raw, resolver(acme_zone(None)), directory=directory)
        assert report.headers.free_webmail_sender and report.headers.display_name_spoof
        assert report.matched_supplier_id is None  # a shared consumer domain never identifies a supplier
        assert {R.FREE_WEBMAIL, R.DISPLAY_NAME_SPOOF, R.SENDER_DOMAIN_UNKNOWN} <= set(report.reason_codes)
        assert not report.headers.message_id_domain_mismatch  # Gmail-generated Message-ID is expected

    def test_homoglyph_display_name(self) -> None:
        raw = deliver(
            build_message(from_="Acme Suppl1es <billing@payments-desk.example>"), mail_from="billing@payments-desk.example"
        )
        assert analyse(raw, resolver(acme_zone(None))).headers.display_name_spoof

    def test_genuine_display_name_is_not_spoof(self) -> None:
        assert not self._report(from_="Acme Office Supplies Ltd <accounts@acme-supplies.co.uk>").headers.display_name_spoof

    def test_reply_to_gmail(self) -> None:
        report = self._report(extra_headers=["Reply-To: acme.accounts@gmail.com"])
        assert report.headers.from_reply_to_mismatch and report.headers.reply_to_domain == "gmail.com"
        assert R.REPLY_TO_MISMATCH in report.reason_codes

    def test_reply_to_same_organisation(self) -> None:
        assert not self._report(
            extra_headers=["Reply-To: Accounts <ledger@billing.acme-supplies.co.uk>"]
        ).headers.from_reply_to_mismatch

    def test_return_path_mismatch(self) -> None:
        key = rsa_key(2048)
        raw = deliver(sign(build_message(), key=key), mail_from="bounce@bulk-mailer.example")
        report = analyse(raw, resolver(acme_zone(rsa_txt(key))))
        assert report.headers.return_path_mismatch and report.headers.return_path_domain == "bulk-mailer.example"
        assert R.RETURN_PATH_MISMATCH in report.reason_codes
        assert report.dmarc.result is AuthResult.PASS  # DKIM still aligns

    def test_null_return_path_is_not_a_mismatch(self) -> None:
        key = rsa_key(2048)
        raw = deliver(sign(build_message(), key=key), mail_from="")
        report = analyse(
            raw, resolver(acme_zone(rsa_txt(key), extra={"mail.acme-supplies.co.uk": {"TXT": ["v=spf1 ip4:192.0.2.10 -all"]}}))
        )
        assert not report.headers.return_path_mismatch and report.headers.return_path_domain is None
        assert report.spf.result is AuthResult.PASS and report.spf.domain == "mail.acme-supplies.co.uk"  # HELO identity

    @pytest.mark.parametrize(
        ("message_id", "mismatch"),
        [("<AM6PR04MB1234.1@AM6PR04MB1234.eurprd04.prod.outlook.com>", False), ("<1@acme-supplies.co.uk>", False),
         ("<1@mail.acme-supplies.co.uk>", False), ("<1@random-host.example>", True), ("<no-at-sign>", True)],
    )  # fmt: skip
    def test_message_id_domain(self, message_id: str, mismatch: bool) -> None:
        assert self._report(message_id=message_id).headers.message_id_domain_mismatch is mismatch

    @pytest.mark.parametrize("message_id", ["<1@localhost>", "<1@WIN-8ED31570.local>", "<1@mailer.internal>", "<1@host.lan>"])
    def test_host_local_message_id_is_anomalous(self, message_id: str) -> None:
        assert self._report(message_id=message_id).headers.message_id_domain_mismatch

    def test_message_id_corroborated_by_sending_infrastructure(self) -> None:
        """An ESP's Message-ID is consistent when the ESP is the trusted HELO identity or a verifying d=."""
        key = rsa_key(2048)
        message = build_message(message_id="<abc.123@o17.mta.mailhost.example>")
        via_helo = deliver(sign(message, key=key), client_ip="198.51.100.25", helo="o17.mta.mailhost.example")
        assert not analyse(via_helo, resolver(acme_zone(rsa_txt(key)))).headers.message_id_domain_mismatch
        esp = rsa_key(2048, "esp")
        dual = sign(sign(message, key=key), key=esp, domain="mailhost.example")
        zone = resolver(acme_zone(rsa_txt(key), extra={"s2026._domainkey.mailhost.example": {"TXT": [rsa_txt(esp)]}}))
        assert not analyse(deliver(dual), zone).headers.message_id_domain_mismatch
        unrelated = deliver(sign(build_message(message_id="<1@bulk-sender.example>"), key=key))
        assert analyse(unrelated, resolver(acme_zone(rsa_txt(key)))).headers.message_id_domain_mismatch

    def test_missing_date_and_message_id_and_skew(self) -> None:
        report = self._report(date_=None, message_id=None)
        assert report.headers.anomaly_count == 2 and report.headers.date_skew_hours is None
        skewed = self._report(date_="Mon, 24 Mar 2025 09:30:00 +0000")
        assert skewed.headers.date_skew_hours is not None and skewed.headers.date_skew_hours < -24
        assert skewed.headers.anomaly_count == 1

    def test_idn_from_domain(self) -> None:
        raw = deliver(
            build_message(from_="Acme <accounts@xn--cme-supplies-w9j.co.uk>"), mail_from="accounts@xn--cme-supplies-w9j.co.uk"
        )
        report = analyse(raw, resolver(acme_zone(None)))
        assert report.headers.idn_from_domain and report.headers.mixed_script_from_domain
        assert report.lookalike is not None and report.lookalike.score >= 0.95

    def test_mailsploit_encoded_address(self) -> None:
        raw = deliver(build_message(from_="=?utf-8?b?YWNjb3VudHNAYWNtZS1zdXBwbGllcy5jby51aw==?==?utf-8?Q?=00?=@evil.example"),
                      mail_from="x@evil.example")  # fmt: skip
        report = analyse(raw, resolver(acme_zone(None)))
        assert report.headers.from_domain == "evil.example"
        assert report.headers.display_name_contains_address and report.headers.display_name_spoof


FUZZ_CULPRIT = (
    b"Return-Path: <bounce@acme-lies.\xcco.uk>\rReturn-Path: <>\r\nReturn-Path: <bounce@acme-lies.\xcco.uk>\rReturn-Path: <>\r\n"
    b"ail.acme-suppll#\x18\x11G\xc5.uk (mail.acme-supplies.co.uk [192.0.2.10])\r\n"
    b"ail.acme-suppll#\x18\x11G\xc5.uk (mail.acme-supplies.co.uk [192.0.2.10])\r\n"
    b"\tby mx.harbourside-accounts.example (Postfix) with ESMTPS id 4XyZ12abc\r\n"
    b"\tfor <ap@harbourside-accounts.example>; Tue, 01 Apr 2025 09:30:05 +0100\r\n"
    b"DKIM-Signature: v=1; a=rs\r\nDKIM-Signature: v=1; a=rs"
)


class TestRobustness:
    def test_fuzzer_found_infinite_loop_regression(self) -> None:
        """437-byte input that looped forever (and grew memory) in the address tokenizer before the fix."""
        import time

        started = time.perf_counter()
        analyse(FUZZ_CULPRIT, FixtureResolver())
        assert time.perf_counter() - started < 1.0

    def test_garbage_yields_fail_closed_report(self) -> None:
        report = analyse(b"\x00\xffthis is not an email\x01" * 20, FixtureResolver())
        assert report.spf.result is AuthResult.NONE and report.dmarc.result is AuthResult.PERMERROR
        assert report.dkim == () and report.matched_supplier_id is None and report.domain_intel is None
        assert R.HEADER_ANOMALY in report.reason_codes and report.headers.anomaly_count >= 3

    def test_empty_message(self) -> None:
        assert R.HEADER_ANOMALY in analyse(b"", FixtureResolver()).reason_codes

    def test_payload_too_large(self) -> None:
        with pytest.raises(PayloadTooLarge):
            analyse(b"x" * 2048, FixtureResolver(), max_eml_bytes=1024)

    def test_non_bytes_rejected(self) -> None:
        with pytest.raises(TypeError):
            analyse("From: a@b.example\r\n\r\n", FixtureResolver())  # type: ignore[arg-type]

    def test_bytearray_and_naive_now(self) -> None:
        raw, zone = genuine_message()
        report = analyse(bytearray(raw), zone, now=NOW.replace(tzinfo=None))
        assert report.analysed_at.tzinfo is not None and report.dmarc.result is AuthResult.PASS

    def test_resolver_exceptions_fail_closed(self) -> None:
        class Broken:
            def query(self, name: str, rdtype: str) -> DnsAnswer:
                raise RuntimeError("resolver bug")

        raw, _ = genuine_message()
        report = analyse(raw, Broken())  # type: ignore[arg-type]
        assert report.spf.result is AuthResult.TEMPERROR
        assert report.dkim[0].result is AuthResult.TEMPERROR and report.dmarc.result is AuthResult.TEMPERROR
        assert R.DKIM_FAIL in report.reason_codes

    def test_registry_failure_is_unknown_age(self) -> None:
        class Broken:
            def lookup(self, domain: str, *, now: datetime) -> DomainIntel:
                raise OSError("rdap down")

        raw, zone = genuine_message()
        report = analyse(raw, zone, registry=Broken())
        assert report.domain_intel is not None and report.domain_intel.source == "unknown"

    def test_deterministic(self) -> None:
        raw, zone = genuine_message()
        first, second = analyse(raw, zone), analyse(raw, zone)
        assert first.model_dump() == second.model_dump()

    def test_dns_temperror_from_servfail_fixture(self) -> None:
        raw, _ = genuine_message()
        zone = resolver(acme_zone(rsa_txt(rsa_key(2048))), servfail=(ACME, f"_dmarc.{ACME}"))
        report = analyse(raw, zone)
        assert report.spf.result is AuthResult.TEMPERROR and report.dmarc.result is AuthResult.TEMPERROR

    def test_dmarc_temperror_has_its_own_reason_code(self) -> None:
        """A transient failure of the _dmarc lookup leaves the message unauthenticated, and says so (DMARC_TEMPERROR),
        instead of reporting nothing. Unsigned, so not even DKIM vouches for it."""
        raw = deliver(build_message())
        report = analyse(raw, resolver(acme_zone(None), servfail=(f"_dmarc.{ACME}",)))
        assert report.spf.result is AuthResult.PASS and report.dmarc.result is AuthResult.TEMPERROR
        assert R.DMARC_TEMPERROR in report.reason_codes
        assert R.DMARC_FAIL not in report.reason_codes and R.DMARC_WEAK_POLICY not in report.reason_codes
        # The feature builder is unchanged: it reads dmarc_pass = dmarc_fail = 0 and policy strength 0 from these.
        assert not report.dmarc.record_found and report.dmarc.policy is None and report.dmarc.effective_policy is None
        assert REASON_CATALOG[R.DMARC_TEMPERROR].severity is Severity.MEDIUM

    def test_no_dmarc_temperror_for_other_results(self) -> None:
        raw, zone = genuine_message()
        assert R.DMARC_TEMPERROR not in analyse(raw, zone).reason_codes
        spoofed = deliver(build_message(), client_ip="203.0.113.66", mail_from="accounts@acme-supplies.co.uk")
        codes = analyse(spoofed, resolver(acme_zone(None))).reason_codes
        assert R.DMARC_FAIL in codes and R.DMARC_TEMPERROR not in codes

    def test_reason_codes_follow_enum_order(self) -> None:
        raw = (FORGED_AR + "\r\n").encode() + build_message(
            from_="Acme Supplies <x@gmail.com>", extra_headers=["Reply-To: y@evil.example"]
        )
        codes = analyse(raw, FixtureResolver()).reason_codes
        order = list(ReasonCode)
        assert list(codes) == sorted(codes, key=order.index) and len(codes) >= 4

    def test_report_is_json_serialisable_and_bounded(self) -> None:
        long_name = "A" * 5000
        raw, zone = genuine_message(from_=f'"{long_name}" <accounts@acme-supplies.co.uk>')
        report = analyse(raw, zone)
        assert len(report.headers.from_display_name or "") <= 256
        ProvenanceReport.model_validate_json(report.model_dump_json())

    def test_no_network_in_fixture_mode(self, no_network: None) -> None:
        raw = deliver(build_message(from_="x <a@unknown-domain.example>"), mail_from="a@unknown-domain.example")
        analyse(raw, FixtureResolver())


def test_registry_receives_org_domain_and_arrival_time() -> None:
    calls: list[tuple[str, datetime]] = []

    class Recording:
        def lookup(self, domain: str, *, now: datetime) -> DomainIntel:
            calls.append((domain, now))
            return DomainIntel(domain=domain, source="unknown")

    raw, zone = genuine_message(from_="Acme <accounts@billing.acme-supplies.co.uk>")
    analyse(raw, zone, registry=Recording(), now=datetime(2025, 4, 1, 8, 31, tzinfo=UTC))
    assert calls == [(ACME, datetime(2025, 4, 1, 8, 31, tzinfo=UTC))]


class TestResourceBounds:
    """Hostile *structure* (floods of fields) must stay cheap: every loop over attacker data is bounded."""

    _RECEIVED = "from " + "h " * 1500 + "(x [192.0.2.1]) by other.example; Tue, 1 Apr 2025 08:30:05 +0000"
    _CLAIMS = f"{BOUNDARY}; " + "; ".join(f"spf=pass smtp.mailfrom=a{i}.example" for i in range(200))[:4000]
    FLOODS: ClassVar[dict[str, tuple[str, str, bool]]] = {
        # id: (field name, value, field is covered by the test signature's h= list)
        "from": ("From", ", ".join(f'"n{i} (c(d))" <a{i}@x{i}.example>' for i in range(60))[:4000], True),
        "reply-to": ("Reply-To", ", ".join(f"r{i}@x{i}.example" for i in range(150))[:4000], False),
        "received": ("Received", _RECEIVED, False),
        "a-r-claims": ("Authentication-Results", _CLAIMS, False),
        "a-r-long": ("Authentication-Results", "x; " + "a" * 8000, False),
        "filler": ("X-Filler", "a " * 1900, False),
    }

    @pytest.mark.parametrize("flood", list(FLOODS))
    def test_header_floods_are_cheap(self, flood: str) -> None:
        import time

        name, value, signed = self.FLOODS[flood]
        raw, zone = genuine_message()
        count = min(450, (2 * 1024 * 1024 - len(raw)) // (len(name) + len(value) + 4))
        message = "".join(f"{name}: {value}\r\n" for _ in range(count)).encode() + raw
        started = time.perf_counter()
        report = analyse(message, zone)
        assert time.perf_counter() - started < 1.5  # ~50-150 ms measured; generous for shared CI machines
        # unsigned junk never affects DKIM; a flood of *signed* field names fails closed (size bound)
        if signed:
            assert report.dkim[0].result is not AuthResult.PASS
        else:
            assert report.dkim[0].result is AuthResult.PASS

    def test_boundary_must_be_near_the_top(self) -> None:
        raw, zone = genuine_message()
        junk = "".join(
            f"Received: from relay{i}.example (relay{i}.example [198.51.100.{i}]) by relay{i}.example; x\r\n" for i in range(30)
        )
        report = analyse(junk.encode() + raw, zone)
        assert report.spf.result is AuthResult.NONE  # a boundary field below 25 others cannot be ours

    def test_ignored_authentication_results_are_counted_not_parsed(self) -> None:
        raw, zone = genuine_message()
        forged = "".join(f"Authentication-Results: other{i}.example; dkim=pass\r\n" for i in range(300))
        report = analyse(raw.replace(b"Received:", forged.encode() + b"Received:", 1), zone)
        assert report.headers.untrusted_auth_results_ignored == 300 and R.HEADER_ANOMALY in report.reason_codes


def test_from_aligned_signature_wins_the_verification_budget() -> None:
    key, junk_key = rsa_key(2048), rsa_key(2048, "attacker")
    message = sign(build_message(), key=key)
    for i in range(6):
        message = sign(message, key=junk_key, domain=f"junk{i}.example")
    report = analyse(deliver(message), resolver(acme_zone(rsa_txt(key))))
    assert len(report.dkim) == 5
    assert any(s.domain == ACME and s.result is AuthResult.PASS for s in report.dkim)
    assert report.dmarc.dkim_aligned


class TestSupplierAddressMatch:
    """``SupplierDirectory.addresses``: exact verified sender addresses (sole traders on webmail)."""

    SOLE_TRADER = SupplierDirectory(
        domains=DIRECTORY.domains,
        names={**DIRECTORY.names, "jo bloggs plumbing": 7},
        addresses={"jo.bloggs.plumbing@gmail.com": 7},
    )

    def _gmail(self, address: str, display: str = "Jo Bloggs Plumbing") -> bytes:
        return deliver(
            build_message(from_=f"{display} <{address}>", message_id="<abc@mail.gmail.com>"),
            client_ip="209.85.220.41",
            helo="mail-sor-f41.google.com",
            rdns="mail-sor-f41.google.com",
            mail_from=address,
        )

    def test_sole_trader_on_webmail_is_matched_by_exact_address(self) -> None:
        report = analyse(self._gmail("Jo.Bloggs.Plumbing@gmail.com"), resolver(acme_zone(None)), directory=self.SOLE_TRADER)
        assert report.matched_supplier_id == 7 and R.SENDER_DOMAIN_UNKNOWN not in report.reason_codes
        assert not report.headers.display_name_spoof  # the supplier's own name on its own verified address
        assert report.headers.free_webmail_sender and R.FREE_WEBMAIL in report.reason_codes  # still disclosed

    @pytest.mark.parametrize(
        "address", ["jo.bloggs.plumbing.accounts@gmail.com", "jobloggsplumbing@gmail.com", "jo.bloggs.plumbing+x@gmail.com"]
    )
    def test_other_mailboxes_on_the_same_webmail_domain_are_not(self, address: str) -> None:
        report = analyse(self._gmail(address), resolver(acme_zone(None)), directory=self.SOLE_TRADER)
        assert report.matched_supplier_id is None
        assert {R.SENDER_DOMAIN_UNKNOWN, R.DISPLAY_NAME_SPOOF} <= set(report.reason_codes)

    def test_webmail_domain_entries_still_never_match(self) -> None:
        directory = SupplierDirectory(domains={**DIRECTORY.domains, "gmail.com": 9}, names={}, addresses={})
        report = analyse(self._gmail("jo.bloggs.plumbing@gmail.com"), resolver(acme_zone(None)), directory=directory)
        assert report.matched_supplier_id is None

    def test_spoofed_webmail_address_is_matched_but_fails_dmarc(self) -> None:
        # The match says who the message claims to be from; authenticity is DMARC's verdict (gmail.com: p=none here).
        zone = resolver(acme_zone(None, extra={"_dmarc.gmail.com": {"TXT": ["v=DMARC1; p=none"]}}))
        raw = deliver(build_message(from_="Jo Bloggs Plumbing <jo.bloggs.plumbing@gmail.com>"), mail_from="x@evil.example")
        report = analyse(raw, zone, directory=self.SOLE_TRADER)
        assert report.matched_supplier_id == 7 and report.dmarc.result is AuthResult.FAIL
        assert R.DMARC_FAIL in report.reason_codes


class TestSupplierFor:
    """Unit tests of the matching rule (``paycheck.provenance._supplier_for``)."""

    @staticmethod
    def mailbox(address: str):
        from paycheck.provenance.message import parse_address_list

        return parse_address_list(address).mailboxes[0]

    def match(self, address: str, **directory: object) -> int | None:
        from paycheck.provenance import _supplier_for

        return _supplier_for(self.mailbox(address), SupplierDirectory(**directory))  # type: ignore[arg-type]

    def test_domain_match_by_organizational_domain(self) -> None:
        assert self.match("ap@billing.acme-supplies.co.uk", domains={ACME: 1}) == 1

    def test_address_match_with_idn_domain_in_either_form(self) -> None:
        assert self.match("jo@xn--bckerei-5wa.example", addresses={"jo@bäckerei.example": 3}) == 3
        assert self.match("Jo@bäckerei.example", addresses={"jo@xn--bckerei-5wa.example": 3}) == 3

    def test_address_consistent_with_domain(self) -> None:
        assert self.match("accounts@acme-supplies.co.uk", domains={ACME: 1}, addresses={"accounts@acme-supplies.co.uk": 1}) == 1

    def test_address_resolves_a_shared_domain(self) -> None:
        directory = {"domains": {ACME: 1, "billing.acme-supplies.co.uk": 2}, "addresses": {"ap@acme-supplies.co.uk": 2}}
        assert self.match("ap@acme-supplies.co.uk", **directory) == 2
        assert self.match("other@acme-supplies.co.uk", **directory) is None  # two suppliers share the domain

    def test_address_conflicting_with_domain_is_no_match(self) -> None:
        assert (
            self.match("accounts@acme-supplies.co.uk", domains={ACME: 1}, addresses={"accounts@acme-supplies.co.uk": 2}) is None
        )

    def test_none_and_non_conforming_directory(self) -> None:
        from paycheck.provenance import _supplier_for

        class Legacy:  # a directory object predating ``addresses``
            domains: ClassVar[dict[str, int]] = {ACME: 1}

        assert _supplier_for(None, DIRECTORY) is None
        assert _supplier_for(self.mailbox("ap@acme-supplies.co.uk"), Legacy()) == 1  # type: ignore[arg-type]


class CountingZone:
    """Upstream query counter (what the per-message budget must bound)."""

    def __init__(self, inner: FixtureResolver) -> None:
        self.inner, self.queries = inner, 0

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        self.queries += 1
        return self.inner.query(name, rdtype)


def _costly_spf_zone() -> dict:
    """``costly.example``: 10 ``mx`` mechanisms x 10 MX hosts - 111 lookups, within RFC 7208's limits."""
    zone = acme_zone(rsa_txt(rsa_key(2048)))
    mx = " ".join(f"mx:m{i}.costly.example" for i in range(10))
    zone["costly.example"] = {"TXT": [f"v=spf1 {mx} -all"]}
    for i in range(10):
        zone[f"m{i}.costly.example"] = {"MX": [f"10 h{i}-{j}.costly.example" for j in range(10)]}
        for j in range(10):
            zone[f"h{i}-{j}.costly.example"] = {"A": [f"198.18.{i}.{j + 1}"]}
    return zone


class TestDnsBudget:
    def test_expensive_spf_cannot_starve_dmarc(self) -> None:
        # Spoofed supplier From, attacker-chosen MAIL FROM with a maximally expensive SPF record and a forged
        # supplier DKIM signature: DMARC must still be evaluated (fail), not degrade to temperror.
        forged = sign(build_message(), key=rsa_key(2048, "attacker"))
        raw = deliver(forged, client_ip="203.0.113.66", mail_from="x@costly.example")
        zone = CountingZone(resolver(_costly_spf_zone()))
        report = analyse(raw, zone)
        assert report.spf.result is AuthResult.TEMPERROR  # its share of the budget ran out
        assert report.dkim[0].result is AuthResult.FAIL  # the key lookup still happened
        assert report.dmarc.result is AuthResult.FAIL and R.DMARC_FAIL in report.reason_codes
        assert zone.queries <= settings_for_tests().dns_max_queries_per_message

    @pytest.mark.parametrize("budget", [10, 40, 200])
    def test_budget_setting_is_enforced_per_message(self, budget: int) -> None:
        raw = deliver(sign(build_message(), key=rsa_key(2048)), client_ip="203.0.113.66", mail_from="x@costly.example")
        for _ in range(2):  # each message gets a fresh budget
            zone = CountingZone(resolver(_costly_spf_zone()))
            report = analyse(raw, zone, dns_max_queries_per_message=budget)
            assert zone.queries <= budget
            assert report.dkim[0].result is AuthResult.PASS and report.dmarc.result is AuthResult.PASS
        assert report.spf.result is (AuthResult.FAIL if budget == 200 else AuthResult.TEMPERROR)

    def test_genuine_mail_fits_the_default_budget(self) -> None:
        raw, zone = genuine_message()
        counting = CountingZone(zone)
        report = analyse(raw, counting)
        assert report.spf.result is AuthResult.PASS and counting.queries <= 10
