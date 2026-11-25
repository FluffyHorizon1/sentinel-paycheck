"""DNS resolvers: fixture semantics (FIXTURES.md), the per-message budget wrapper and LiveResolver bounds."""

from __future__ import annotations

import json
import socket

import dns.exception
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from paycheck.config import settings_for_tests
from paycheck.errors import ConfigurationError
from paycheck.interfaces import DnsAnswer, DnsResolver
from paycheck.provenance import dns as pdns
from paycheck.provenance.dns import CountingResolver, FixtureResolver, LiveResolver, resolver_from_settings

DOC = {
    "version": 1,
    "records": {
        "acme-supplies.co.uk": {
            "TXT": ["v=spf1 ip4:192.0.2.10 include:_spf.mailhost.example -all"],
            "MX": ["10 mx.acme-supplies.co.uk"],
            "A": ["192.0.2.10"],
        },
        "s2026._domainkey.acme-supplies.co.uk": {"TXT": ["v=DKIM1; k=rsa; p=MIIBIjANBg"]},
        "_dmarc.acme-supplies.co.uk": {"TXT": ["v=DMARC1; p=reject; adkim=r; aspf=r"]},
        "empty.example": {"A": []},
    },
    "servfail": ["flaky-dns.example", "acme-supplies.co.uk.servfail.example"],
}


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)


class TestFixtureResolver:
    def test_protocol(self) -> None:
        assert isinstance(FixtureResolver.from_dict(DOC), DnsResolver)

    def test_answers_records_in_order(self) -> None:
        r = FixtureResolver.from_dict(DOC)
        assert r.query("acme-supplies.co.uk", "TXT") == DnsAnswer(
            "ok", ("v=spf1 ip4:192.0.2.10 include:_spf.mailhost.example -all",)
        )
        assert r.query("acme-supplies.co.uk", "MX").records == ("10 mx.acme-supplies.co.uk",)
        assert r.query("acme-supplies.co.uk", "A").records == ("192.0.2.10",)

    @pytest.mark.parametrize("name", ["ACME-Supplies.CO.UK", "acme-supplies.co.uk.", " acme-supplies.co.uk "])
    def test_case_insensitive_and_trailing_dot(self, name: str) -> None:
        assert FixtureResolver.from_dict(DOC).query(name, "TXT").status == "ok"

    def test_absent_name_is_nxdomain(self) -> None:
        assert FixtureResolver.from_dict(DOC).query("nope.example", "TXT") == DnsAnswer("nxdomain")

    def test_present_without_type_is_nodata(self) -> None:
        r = FixtureResolver.from_dict(DOC)
        assert r.query("acme-supplies.co.uk", "AAAA") == DnsAnswer("nodata")
        assert r.query("empty.example", "A") == DnsAnswer("nodata")

    def test_servfail_list(self) -> None:
        r = FixtureResolver.from_dict(DOC)
        assert r.query("FLAKY-DNS.example.", "TXT").status == "servfail"
        assert r.query("_dmarc.flaky-dns.example", "TXT").status == "nxdomain"  # exact names only

    def test_servfail_takes_precedence_over_records(self) -> None:
        r = FixtureResolver({"x.example": {"TXT": ["a"]}}, servfail=["x.example"])
        assert r.query("x.example", "TXT").status == "servfail"

    def test_txt_values_are_already_joined_strings(self) -> None:
        r = FixtureResolver({"x.example": {"TXT": ["v=spf1 " + "ip4:192.0.2.1 " * 40 + "-all"]}})
        assert len(r.query("x.example", "TXT").records) == 1

    def test_from_path(self, tmp_path) -> None:
        path = tmp_path / "dns_zone.json"
        path.write_text(json.dumps(DOC), encoding="utf-8")
        assert FixtureResolver.from_path(path).query("_dmarc.acme-supplies.co.uk", "TXT").status == "ok"

    @pytest.mark.parametrize(
        "doc",
        [
            {"version": 2, "records": {}},
            {"version": 1, "records": []},
            {"version": 1, "records": {"x.example": {"SRV": ["0 0 5060 sip.example"]}}},
            {"version": 1, "records": {"x.example": {"A": ["not-an-ip"]}}},
            {"version": 1, "records": {"x.example": {"A": ["2001:db8::1"]}}},
            {"version": 1, "records": {"x.example": {"MX": ["mx.example"]}}},
            {"version": 1, "records": {"x.example": {"TXT": "v=spf1 -all"}}},
            {"version": 1, "records": {"x.example": {"TXT": [1]}}},
            {"version": 1, "records": {}, "servfail": "x.example"},
        ],
    )
    def test_malformed_fixture_is_a_configuration_error(self, doc: dict) -> None:
        with pytest.raises(ConfigurationError):
            FixtureResolver.from_dict(doc)

    def test_invalid_json_file(self, tmp_path) -> None:
        path = tmp_path / "zone.json"
        path.write_bytes(b"{not json")
        with pytest.raises(ConfigurationError):
            FixtureResolver.from_path(path)

    def test_missing_file(self, tmp_path) -> None:
        with pytest.raises(ConfigurationError):
            FixtureResolver.from_path(tmp_path / "absent.json")

    def test_fixture_mode_never_touches_the_network(self, no_network: None) -> None:
        r = FixtureResolver.from_dict(DOC)
        for rdtype in ("TXT", "A", "AAAA", "MX"):
            r.query("acme-supplies.co.uk", rdtype)
            r.query("unknown.example", rdtype)


class _Raising:
    def query(self, name: str, rdtype: str) -> DnsAnswer:
        raise RuntimeError("boom")


class _Garbage:
    def __init__(self, answer: object) -> None:
        self.answer = answer

    def query(self, name: str, rdtype: str) -> object:
        return self.answer


class TestCountingResolver:
    def test_counts_and_memoises(self) -> None:
        c = CountingResolver(FixtureResolver.from_dict(DOC))
        for _ in range(3):
            assert c.query("acme-supplies.co.uk", "TXT").status == "ok"
        c.query("ACME-SUPPLIES.co.uk.", "TXT")
        assert (c.queries, c.cache_hits) == (1, 3)

    def test_query_budget_fails_closed(self) -> None:
        c = CountingResolver(FixtureResolver.from_dict(DOC), max_queries=2)
        c.query("a.example", "A")
        c.query("b.example", "A")
        assert c.query("acme-supplies.co.uk", "TXT").status == "servfail"
        assert c.exhausted
        assert c.query("a.example", "A").status == "nxdomain"  # cached answers remain available

    def test_time_budget(self) -> None:
        clock = iter([0.0, 0.0, 11.0, 11.0])
        c = CountingResolver(FixtureResolver.from_dict(DOC), time_budget_s=10.0, clock=lambda: next(clock))
        assert c.query("acme-supplies.co.uk", "TXT").status == "ok"
        assert c.query("_dmarc.acme-supplies.co.uk", "TXT").status == "servfail"
        assert c.exhausted

    def test_inner_exception_becomes_servfail(self) -> None:
        assert CountingResolver(_Raising()).query("x.example", "TXT").status == "servfail"


class TestStageResolver:
    """Per-stage views: shared cache and message budget, a reservation for later stages, own time budget."""

    def test_reservation_keeps_queries_for_later_stages(self) -> None:
        c = CountingResolver(FixtureResolver.from_dict(DOC), max_queries=10, time_budget_s=None)
        spf = c.stage(reserve=7)
        answers = [spf.query(f"h{i}.example", "A").status for i in range(5)]
        assert answers == ["nxdomain", "nxdomain", "nxdomain", "servfail", "servfail"]
        assert (spf.queries, c.queries, c.exhausted) == (3, 3, True)
        dmarc = c.stage()  # the reserved 7 lookups are still there
        assert [dmarc.query(f"_dmarc{i}.example", "TXT").status for i in range(7)] == ["nxdomain"] * 7
        assert dmarc.query("one-too-many.example", "TXT").status == "servfail"
        assert c.queries == 10

    def test_stage_cap_and_shared_cache(self) -> None:
        c = CountingResolver(FixtureResolver.from_dict(DOC), max_queries=40, time_budget_s=None)
        c.query("acme-supplies.co.uk", "TXT")
        arc = c.stage(max_queries=1)
        assert arc.query("acme-supplies.co.uk", "TXT").status == "ok"  # cached: free
        assert arc.query("a.example", "A").status == "nxdomain"
        assert arc.query("b.example", "A").status == "servfail"  # its own cap of one upstream query
        assert c.stage().query("b.example", "A").status == "nxdomain"  # not cached as servfail

    def test_stage_time_budget_starts_with_the_stage(self) -> None:
        ticks = iter([0.0, 100.0, 100.0, 100.0, 125.0])
        c = CountingResolver(FixtureResolver.from_dict(DOC), time_budget_s=None, clock=lambda: next(ticks))
        stage = c.stage(time_budget_s=20.0)  # created at t=100
        assert stage.query("a.example", "A").status == "nxdomain"  # t=100
        assert stage.query("b.example", "A").status == "nxdomain"  # t=100
        assert stage.query("c.example", "A").status == "servfail"  # t=125 > 120

    def test_stage_time_budgets_follow_the_dns_timeout(self) -> None:
        assert pdns.stage_time_budget(settings_for_tests(), spf=True) == 20.0  # RFC 7208 s4.6.4 minimum
        assert pdns.stage_time_budget(settings_for_tests()) == 10.0
        assert pdns.stage_time_budget(settings_for_tests(dns_timeout_s=10.0)) == 40.0  # two queries, one retry each

    @pytest.mark.parametrize(
        ("answer", "expected"),
        [
            ("not an answer", "servfail"),
            (DnsAnswer("weird"), "servfail"),  # type: ignore[arg-type]
            (DnsAnswer("ok", ()), "nodata"),
            (DnsAnswer("ok", ("x" * 20000,)), "servfail"),
            (DnsAnswer("ok", tuple(str(i) for i in range(100))), "servfail"),
            (DnsAnswer("nxdomain", ("leak",)), "nxdomain"),
        ],
    )
    def test_malformed_answers_are_sanitised(self, answer: object, expected: str) -> None:
        result = CountingResolver(_Garbage(answer)).query("x.example", "TXT")  # type: ignore[arg-type]
        assert result.status == expected
        if expected != "ok":
            assert result.records == ()


def _answer(text: str, qname: str, rdtype: str) -> dns.resolver.Answer:
    response = dns.message.from_text(text)
    return dns.resolver.Answer(dns.name.from_text(qname), dns.rdatatype.from_text(rdtype), dns.rdataclass.IN, response)


def _response(qname: str, rdtype: str, answers: list[str]) -> str:
    return "\n".join(
        ["id 1", "opcode QUERY", "rcode NOERROR", "flags QR RD RA", ";QUESTION", f"{qname} IN {rdtype}", ";ANSWER", *answers]
    )


class _StubDnspython:
    """Stands in for dns.resolver.Resolver so LiveResolver.query() can be exercised without a network."""

    def __init__(self, outcomes: list[object]) -> None:
        self.outcomes = outcomes
        self.calls: list[tuple[str, str, dict]] = []
        self.timeout = self.lifetime = None
        self.search = ["corp.example"]
        self.use_search_by_default = True
        self.retry_servfail = True

    def use_edns(self, *args: object) -> None:
        self.edns = args

    def resolve(self, qname: str, rdtype: str, **kwargs: object) -> object:
        self.calls.append((qname, rdtype, dict(kwargs)))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class TestLiveResolver:
    def test_construction_applies_bounds_without_network(self, no_network: None) -> None:
        live = LiveResolver(nameservers=["192.0.2.53"])
        inner = live._resolver
        assert (inner.timeout, inner.lifetime) == (2.0, 2.0)
        assert inner.search == [] and inner.use_search_by_default is False
        assert inner.nameservers == ["192.0.2.53"]
        assert live.retries == 1 and live.max_cname_chain == 8

    @pytest.mark.parametrize("kwargs", [{"timeout_s": 0}, {"timeout_s": 60}, {"retries": 9}])
    def test_rejects_unbounded_configuration(self, kwargs: dict) -> None:
        with pytest.raises(ConfigurationError):
            LiveResolver(nameservers=["192.0.2.53"], **kwargs)

    def test_invalid_names_are_never_sent(self, no_network: None) -> None:
        stub = _StubDnspython([])
        live = LiveResolver(resolver=stub)
        for name in ("a..b.example", "x" * 64 + ".example", "bad name.example", "\u00fcn\u00efcode.example", ""):
            assert live.query(name, "TXT").status == "nxdomain"
        assert stub.calls == []

    def test_query_disables_search_and_uses_absolute_names(self) -> None:
        stub = _StubDnspython([_answer(_response("x.example.", "A", ["x.example. 300 IN A 192.0.2.1"]), "x.example.", "A")])
        live = LiveResolver(resolver=stub)
        assert live.query("x.example", "A") == DnsAnswer("ok", ("192.0.2.1",))
        qname, _rdtype, kwargs = stub.calls[0]
        assert qname == "x.example." and kwargs["search"] is False and kwargs["raise_on_no_answer"] is False
        assert stub.search == [] and stub.use_search_by_default is False

    def test_one_retry_on_timeout_then_servfail(self) -> None:
        stub = _StubDnspython([dns.exception.Timeout(), dns.exception.Timeout()])
        assert LiveResolver(resolver=stub).query("x.example", "TXT").status == "servfail"
        assert len(stub.calls) == 2

    def test_retry_can_succeed(self) -> None:
        ok = _answer(_response("x.example.", "TXT", ['x.example. 300 IN TXT "v=spf1 " "-all"']), "x.example.", "TXT")
        stub = _StubDnspython([dns.exception.Timeout(), ok])
        assert LiveResolver(resolver=stub).query("x.example", "TXT").records == ("v=spf1 -all",)

    @pytest.mark.parametrize(
        ("error", "status"),
        [
            (dns.resolver.NXDOMAIN(), "nxdomain"),
            (dns.resolver.NoNameservers(), "servfail"),
            (dns.resolver.YXDOMAIN(), "servfail"),
            (OSError("unreachable"), "servfail"),
        ],
    )
    def test_error_mapping(self, error: BaseException, status: str) -> None:
        assert LiveResolver(resolver=_StubDnspython([error])).query("x.example", "TXT").status == status

    def test_convert_txt_mx_and_nodata(self) -> None:
        live = LiveResolver(resolver=_StubDnspython([]))
        mx = _answer(_response("x.example.", "MX", ["x.example. 300 IN MX 10 Mail.X.Example."]), "x.example.", "MX")
        assert live.convert(mx, "MX").records == ("10 mail.x.example",)
        nodata = _answer(_response("x.example.", "TXT", []), "x.example.", "TXT")
        assert live.convert(nodata, "TXT").status == "nodata"

    @pytest.mark.parametrize(("links", "status"), [(8, "ok"), (9, "servfail")])
    def test_cname_chain_limit(self, links: int, status: str) -> None:
        names = [f"c{i}.example." for i in range(links + 1)]
        rrs = [f"{names[i]} 300 IN CNAME {names[i + 1]}" for i in range(links)] + [f"{names[-1]} 300 IN A 192.0.2.7"]
        answer = _answer(_response(names[0], "A", rrs), names[0], "A")
        assert LiveResolver(resolver=_StubDnspython([])).convert(answer, "A").status == status

    def test_oversized_rrset_is_servfail(self) -> None:
        rrs = [f"x.example. 300 IN A 192.0.2.{i}" for i in range(1, 70)]
        answer = _answer(_response("x.example.", "A", rrs), "x.example.", "A")
        assert LiveResolver(resolver=_StubDnspython([])).convert(answer, "A").status == "servfail"


class TestResolverFromSettings:
    def test_fixture_mode(self, tmp_path) -> None:
        path = tmp_path / "dns_zone.json"
        path.write_text(json.dumps(DOC), encoding="utf-8")
        resolver = resolver_from_settings(settings_for_tests(dns_mode="fixture", dns_fixture_path=path))
        assert isinstance(resolver, FixtureResolver)

    def test_fixture_mode_requires_path(self) -> None:
        with pytest.raises(ConfigurationError):
            resolver_from_settings(settings_for_tests(dns_mode="fixture", dns_fixture_path=None))

    def test_live_mode_builds_live_resolver(self, monkeypatch: pytest.MonkeyPatch) -> None:
        built: list[dict[str, object]] = []
        monkeypatch.setattr(pdns, "LiveResolver", lambda **kwargs: built.append(kwargs) or "live-resolver")
        assert resolver_from_settings(settings_for_tests(dns_mode="live")) == "live-resolver"
        assert built == [{"nameservers": None, "timeout_s": 2.0}]  # () = system configuration

    def test_live_mode_uses_configured_nameservers_and_timeout(self) -> None:
        settings = settings_for_tests(dns_mode="live", dns_nameservers=("127.0.0.53", "::1"), dns_timeout_s=1.5)
        live = resolver_from_settings(settings)
        assert isinstance(live, LiveResolver)
        assert live._resolver.nameservers == ["127.0.0.53", "::1"]
        assert (live.timeout_s, live._resolver.timeout, live._resolver.lifetime) == (1.5, 1.5, 1.5)

    def test_invalid_nameserver_is_a_configuration_error(self) -> None:
        with pytest.raises(ConfigurationError):
            resolver_from_settings(settings_for_tests(dns_mode="live", dns_nameservers=("resolver.example",)))
