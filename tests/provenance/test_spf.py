"""SPF (RFC 7208): Appendix A vectors, s7.4 macro examples, processing limits, error propagation, syntax."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime

import pytest

from paycheck.contracts import AuthResult
from paycheck.provenance.dns import CountingResolver, FixtureResolver
from paycheck.provenance.spf import _SpfAbort, _State, check_spf, expand_macros, parse_record

NOW = datetime(2025, 4, 1, 8, 31, tzinfo=UTC)
P, F, N, NONE, TE, PE, SF = (AuthResult.PASS, AuthResult.FAIL, AuthResult.NEUTRAL, AuthResult.NONE,
                            AuthResult.TEMPERROR, AuthResult.PERMERROR, AuthResult.SOFTFAIL)  # fmt: skip

# RFC 7208 Appendix A zone (PTR records omitted: PayCheck never evaluates ptr)
APPENDIX_A = {
    "example.com": {"MX": ["10 mail-a.example.com", "20 mail-b.example.com"], "A": ["192.0.2.10", "192.0.2.11"]},
    "amy.example.com": {"A": ["192.0.2.65"]},
    "bob.example.com": {"A": ["192.0.2.66"]},
    "mail-a.example.com": {"A": ["192.0.2.129"]},
    "mail-b.example.com": {"A": ["192.0.2.130"]},
    "www.example.com": {"A": ["192.0.2.10", "192.0.2.11"]},
    "example.org": {"MX": ["10 mail-c.example.org"]},
    "mail-c.example.org": {"A": ["192.0.2.140"]},
}


def zone(extra: dict | None = None, *, record: str | None = None, servfail: tuple[str, ...] = ()) -> FixtureResolver:
    records = {k: dict(v) for k, v in APPENDIX_A.items()}
    if record is not None:
        records["example.com"]["TXT"] = [record]
    for name, rrsets in (extra or {}).items():
        records.setdefault(name, {}).update(rrsets)
    return FixtureResolver(records, servfail)


def spf(
    resolver, ip: str = "192.0.2.10", mail_from: str | None = "user@example.com", helo: str | None = "mail.example.com", **kw
):
    return check_spf(ipaddress.ip_address(ip), mail_from, helo, resolver, now=NOW, **kw)


@pytest.mark.parametrize(
    ("record", "ip", "expected"),
    [
        ("v=spf1 +all", "192.0.2.200", P),
        ("v=spf1 a -all", "192.0.2.10", P),
        ("v=spf1 a -all", "192.0.2.11", P),
        ("v=spf1 a -all", "192.0.2.12", F),
        ("v=spf1 a:example.org -all", "192.0.2.140", F),  # example.org has no A records
        ("v=spf1 mx -all", "192.0.2.129", P),
        ("v=spf1 mx -all", "192.0.2.130", P),
        ("v=spf1 mx -all", "192.0.2.10", F),
        ("v=spf1 mx:example.org -all", "192.0.2.140", P),
        ("v=spf1 mx mx:example.org -all", "192.0.2.129", P),
        ("v=spf1 mx mx:example.org -all", "192.0.2.130", P),
        ("v=spf1 mx mx:example.org -all", "192.0.2.140", P),
        ("v=spf1 mx/30 mx:example.org/30 -all", "192.0.2.131", P),
        ("v=spf1 mx/30 mx:example.org/30 -all", "192.0.2.143", P),
        ("v=spf1 mx/30 mx:example.org/30 -all", "192.0.2.150", F),
        ("v=spf1 ip4:192.0.2.128/28 -all", "192.0.2.65", F),
        ("v=spf1 ip4:192.0.2.128/28 -all", "192.0.2.129", P),
    ],
)
def test_appendix_a1_simple_examples(record: str, ip: str, expected: AuthResult) -> None:
    assert spf(zone(record=record), ip).result is expected


def test_appendix_a1_ptr_is_never_evaluated() -> None:
    """RFC 7208 s5.5 'do not use': PayCheck treats ptr as non-matching (fail closed for "+ptr")."""
    result = spf(zone(record="v=spf1 ptr -all"), "192.0.2.65")
    assert result.result is F  # RFC would pass via valid reverse DNS; PayCheck never trusts PTR
    assert "ptr mechanism not evaluated" in result.explanation
    assert result.dns_lookups == 1  # still counted towards the 10-term limit


def test_appendix_a2_include_and_redirect() -> None:
    r = zone(
        {
            "example.org": {"TXT": ["v=spf1 include:example.com include:example.net -all"]},
            "example.com": {"TXT": ["v=spf1 a -all"]},
            "example.net": {"TXT": ["v=spf1 ip4:198.51.100.0/24 -all"]},
            "la.example.org": {"TXT": ["v=spf1 redirect=example.org"]},
        }
    )
    assert spf(r, "192.0.2.10", "u@example.org").result is P
    assert spf(r, "198.51.100.9", "u@example.org").result is P
    assert spf(r, "203.0.113.1", "u@example.org").result is F
    redirected = spf(r, "198.51.100.9", "u@la.example.org")
    # redirect + include:example.com + its "a" + include:example.net = 4 DNS-querying terms
    assert (redirected.result, redirected.dns_lookups) == (P, 4)


@pytest.mark.parametrize(
    ("sender", "ip", "expected"),
    [
        ("mary@example.com", "203.0.113.9", P),
        ("fred+spam@example.com", "203.0.113.9", P),  # %{l1r+}: "+tag" stripped
        ("joel@example.com", "192.168.15.15", P),
        ("joel@example.com", "192.168.15.17", F),
        ("eve@example.com", "203.0.113.9", F),
    ],
)
def test_appendix_a3_dnsbl_style_macros(sender: str, ip: str, expected: AuthResult) -> None:
    r = zone(
        {
            "example.com": {"TXT": ["v=spf1 mx include:mobile-users._spf.%{d} include:remote-users._spf.%{d} -all"]},
            "mobile-users._spf.example.com": {"TXT": ["v=spf1 exists:%{l1r+}.%{d}"]},
            "remote-users._spf.example.com": {"TXT": ["v=spf1 exists:%{ir}.%{l1r+}.%{d}"]},
            "mary.mobile-users._spf.example.com": {"A": ["127.0.0.2"]},
            "fred.mobile-users._spf.example.com": {"A": ["127.0.0.2"]},
            "15.15.168.192.joel.remote-users._spf.example.com": {"A": ["127.0.0.2"]},
            "16.15.168.192.joel.remote-users._spf.example.com": {"A": ["127.0.0.2"]},
        }
    )
    assert spf(r, ip, sender).result is expected


def test_appendix_a4_ptr_under_negation_fails_closed() -> None:
    r = zone(
        {
            "example.com": {"TXT": ["v=spf1 -include:ip4._spf.%{d} -include:ptr._spf.%{d} +all"]},
            "ip4._spf.example.com": {"TXT": ["v=spf1 -ip4:192.0.2.0/24 +all"]},
            "ptr._spf.example.com": {"TXT": ["v=spf1 -ptr +all"]},
        }
    )
    # A full implementation passes 192.0.2.65 when its reverse DNS validates; without PTR it must not pass.
    assert spf(r, "192.0.2.65").result is F
    assert spf(r, "203.0.113.1").result is F


def test_nonmonotone_ptr_dependency_downgrades_pass() -> None:
    result = spf(zone(record="v=spf1 -ptr +all"), "192.0.2.65")
    assert result.result is N and "downgraded" in result.explanation


def test_plus_ptr_before_matching_ip4_still_passes() -> None:
    assert spf(zone(record="v=spf1 ptr ip4:192.0.2.65 -all"), "192.0.2.65").result is P


def _state(ip: str = "192.0.2.3") -> _State:
    return _State(ipaddress.ip_address(ip), "strong-bad@email.example.com", "strong-bad", "email.example.com",
                  "mx.example.org", "receiver.example", NOW, FixtureResolver())  # fmt: skip


@pytest.mark.parametrize(
    ("macro", "expansion"),
    [
        ("%{s}", "strong-bad@email.example.com"), ("%{o}", "email.example.com"), ("%{d}", "email.example.com"),
        ("%{d4}", "email.example.com"), ("%{d3}", "email.example.com"), ("%{d2}", "example.com"), ("%{d1}", "com"),
        ("%{dr}", "com.example.email"), ("%{d2r}", "example.email"), ("%{l}", "strong-bad"), ("%{l-}", "strong.bad"),
        ("%{lr}", "strong-bad"), ("%{lr-}", "bad.strong"), ("%{l1r-}", "strong"),
        ("%{ir}.%{v}._spf.%{d2}", "3.2.0.192.in-addr._spf.example.com"),
        ("%{lr-}.lp._spf.%{d2}", "bad.strong.lp._spf.example.com"),
        ("%{lr-}.lp.%{ir}.%{v}._spf.%{d2}", "bad.strong.lp.3.2.0.192.in-addr._spf.example.com"),
        ("%{ir}.%{v}.%{l1r-}.lp._spf.%{d2}", "3.2.0.192.in-addr.strong.lp._spf.example.com"),
        ("%{d2}.trusted-domains.example.net", "example.com.trusted-domains.example.net"),
    ],
)  # fmt: skip
def test_rfc7208_s7_4_expansion_examples(macro: str, expansion: str) -> None:
    assert expand_macros(macro, _state(), "email.example.com") == expansion


def test_rfc7208_s7_4_ipv6_example() -> None:
    expected = "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com"
    assert expand_macros("%{ir}.%{v}._spf.%{d2}", _state("2001:db8::cb01"), "email.example.com") == expected


def test_macro_specials_escaping_and_exp_letters() -> None:
    st = _state()
    assert expand_macros("%%%_%-", st, "d.example") == "% %20"
    assert expand_macros("%{S}", st, "d.example") == "strong-bad%40email.example.com"
    assert expand_macros("%{h}", st, "d.example") == "mx.example.org"
    assert expand_macros("%{c} %{r} %{t}", st, "d.example", exp=True) == f"192.0.2.3 receiver.example {int(NOW.timestamp())}"
    assert expand_macros("%{c}", _state("2001:db8::cb01"), "d", exp=True) == "2001:db8::cb01"
    for bad in ("%{c}", "%{r}", "%{t}"):
        with pytest.raises(_SpfAbort):
            expand_macros(bad, st, "d.example")


MACRO_SYNTAX_ERRORS = [
    "v=spf1 a:%{d0}.example.com -all",
    "v=spf1 a:%(ir).example.com -all",
    "v=spf1 a:x%.example.com -all",
    "v=spf1 exists:%{c}.example.com -all",
    "v=spf1 a:%{x}.example.com -all",
]


@pytest.mark.parametrize("record", MACRO_SYNTAX_ERRORS)
def test_macro_syntax_errors_are_permerror(record: str) -> None:
    assert spf(zone(record=record)).result is PE


def test_long_expansion_is_truncated_from_the_left() -> None:
    long_local = ".".join(["a" * 60] * 4)
    r = zone({"example.com": {"TXT": ["v=spf1 exists:%{l}.%{l}.x.example.com -all"]}})
    result = spf(r, "192.0.2.1", f"{long_local}@example.com")
    assert result.result is F and result.void_lookups == 1  # truncated name was queried, no crash


class TestLimits:
    def _chain(self, n: int) -> dict:
        records = {f"i{k}.example": {"TXT": [f"v=spf1 include:i{k + 1}.example"]} for k in range(n)}
        records[f"i{n}.example"] = {"TXT": ["v=spf1 ip4:192.0.2.10 -all"]}
        records["example.com"] = {"TXT": ["v=spf1 include:i1.example -all"]}
        return records

    def test_ten_dns_terms_are_allowed(self) -> None:
        result = spf(zone(self._chain(10)))
        assert (result.result, result.dns_lookups) == (P, 10)

    def test_eleventh_dns_term_is_permerror(self) -> None:
        result = spf(zone(self._chain(11)))
        assert result.result is PE and "10 DNS" in result.explanation

    def test_flat_record_over_limit(self) -> None:
        terms = " ".join(f"a:h{i}.example" for i in range(11))
        extra = {f"h{i}.example": {"A": ["198.51.100.1"]} for i in range(11)}
        assert spf(zone(extra, record=f"v=spf1 {terms} -all")).result is PE

    def test_terms_after_a_match_are_not_counted(self) -> None:
        terms = " ".join(f"a:h{i}.example" for i in range(15))
        assert spf(zone(record=f"v=spf1 ip4:192.0.2.10 {terms} -all")).result is P

    def test_two_void_lookups_allowed_third_is_permerror(self) -> None:
        assert spf(zone(record="v=spf1 a:nx1.example a:nx2.example -all")).result is F
        result = spf(zone(record="v=spf1 a:nx1.example a:nx2.example exists:nx3.example -all"))
        assert (result.result, result.void_lookups) == (PE, 3)

    def test_mx_with_more_than_ten_names(self) -> None:
        mx = {"many.example": {"MX": [f"{i} mx{i}.example" for i in range(11)]}}
        assert spf(zone(mx, record="v=spf1 mx:many.example -all")).result is PE

    def test_redirect_loop(self) -> None:
        r = zone(
            {"example.com": {"TXT": ["v=spf1 redirect=loop.example"]}, "loop.example": {"TXT": ["v=spf1 redirect=example.com"]}}
        )
        assert spf(r).result is PE

    def test_include_loop(self) -> None:
        r = zone({"example.com": {"TXT": ["v=spf1 include:example.com -all"]}})
        assert spf(r).result is PE

    def test_per_message_budget_exhaustion_is_temperror(self) -> None:
        budget = CountingResolver(zone(self._chain(10)), max_queries=4)
        assert spf(budget).result is TE


class TestPropagation:
    @pytest.mark.parametrize(
        ("target", "expected"),
        [
            ({"inc.example": {"TXT": ["v=spf1 ip4:192.0.2.10 -all"]}}, P),
            ({"inc.example": {"TXT": ["v=spf1 -all"]}}, F),  # include of fail = not match -> continue to -all
            ({"inc.example": {"TXT": ["v=spf1 ~all"]}}, F),
            ({"inc.example": {"TXT": ["v=spf1 bogus -all"]}}, PE),
            ({"inc.example": {"A": ["192.0.2.1"]}}, PE),  # none -> permerror (s5.2)
            ({}, PE),  # nxdomain -> none -> permerror
        ],
    )
    def test_include_result_table(self, target: dict, expected: AuthResult) -> None:
        assert spf(zone({**target, "example.com": {"TXT": ["v=spf1 include:inc.example -all"]}})).result is expected

    def test_include_temperror(self) -> None:
        r = zone({"example.com": {"TXT": ["v=spf1 include:inc.example -all"]}}, servfail=("inc.example",))
        assert spf(r).result is TE

    def test_mechanism_dns_error_is_temperror(self) -> None:
        assert spf(zone(record="v=spf1 a:flaky.example -all", servfail=("flaky.example",))).result is TE

    def test_initial_servfail_and_nxdomain(self) -> None:
        assert spf(zone(servfail=("example.com",))).result is TE
        assert spf(zone(), mail_from="user@unregistered.example").result is NONE

    def test_redirect_to_domain_without_record_is_permerror(self) -> None:
        assert spf(zone(record="v=spf1 redirect=norecord.example")).result is PE

    def test_redirect_ignored_when_all_present(self) -> None:
        r = zone({"example.com": {"TXT": ["v=spf1 redirect=other.example ?all"]}, "other.example": {"TXT": ["v=spf1 +all"]}})
        assert spf(r).result is N


class TestRecords:
    def test_multiple_spf_records(self) -> None:
        r = zone({"example.com": {"TXT": ["v=spf1 +all", "v=spf1 -all", "google-site-verification=x"]}})
        assert spf(r).result is PE

    @pytest.mark.parametrize(
        ("records", "expected"), [(["v=spf10 +all"], NONE), (["V=SPF1 +all"], P), (["v=spf1"], N), (["spf1 +all"], NONE)]
    )
    def test_record_selection(self, records: list[str], expected: AuthResult) -> None:
        assert spf(zone({"example.com": {"TXT": records}})).result is expected

    @pytest.mark.parametrize(
        "record",
        [
            "v=spf1 foo -all", "v=spf1 ip4:300.1.1.1 -all", "v=spf1 ip4:192.0.2.0/33 -all", "v=spf1 a/33 -all",
            "v=spf1 a//129 -all", "v=spf1 ip6:2001:db8::/129 -all", "v=spf1 ip4:192.0.02.1 -all", "v=spf1 ip4 -all",
            "v=spf1 include -all", "v=spf1 all:x", "v=spf1 redirect=a.example redirect=b.example",
            "v=spf1 exp=a.example exp=b.example -all", "v=spf1 a:example -all", "v=spf1 -all bad%macro=x",
            "v=spf1 ip4:192.0.2.10 -all \x01",
        ],
    )  # fmt: skip
    def test_syntax_errors_are_permerror(self, record: str) -> None:
        assert spf(zone(record=record)).result is PE

    def test_syntax_error_after_matching_mechanism(self) -> None:
        """s4.6: the whole record is validated before evaluation."""
        assert spf(zone(record="v=spf1 ip4:192.0.2.10 nonsense -all")).result is PE

    def test_unknown_modifier_ignored(self) -> None:
        assert spf(zone(record="v=spf1 ip4:192.0.2.10 moo=%{d}.example -all")).result is P

    def test_qualifiers(self) -> None:
        assert spf(zone(record="v=spf1 ~all")).result is SF
        assert spf(zone(record="v=spf1 ?all")).result is N
        assert spf(zone(record="v=spf1 -ip4:192.0.2.10 +all")).result is F

    def test_parse_record_structure(self) -> None:
        record = parse_record("v=spf1 a:%{d}.example/24//64 mx ip6:2001:db8::/32 redirect=x.example exp=e.%{d}")
        assert [d.name for d in record.directives] == ["a", "mx", "ip6"]
        assert (record.directives[0].cidr4, record.directives[0].cidr6) == (24, 64)
        assert record.redirect == "x.example" and not record.has_all


class TestIdentities:
    def test_null_mail_from_uses_helo(self) -> None:
        r = zone({"mail.example.com": {"TXT": ["v=spf1 ip4:192.0.2.10 -all"]}})
        result = spf(r, mail_from="", helo="mail.example.com")
        assert (result.result, result.domain) == (P, "mail.example.com")

    def test_null_mail_from_without_helo(self) -> None:
        assert spf(zone(), mail_from="", helo=None).result is NONE

    def test_unknown_inputs_fail_closed_to_none(self) -> None:
        assert check_spf(None, "u@example.com", None, zone(), now=NOW).result is NONE
        assert spf(zone(), mail_from=None).result is NONE
        assert spf(zone(), mail_from="u@not a domain").result is NONE

    def test_sender_without_local_part_is_postmaster(self) -> None:
        r = zone(
            {"example.com": {"TXT": ["v=spf1 exists:%{l}.users.example -all"]}, "postmaster.users.example": {"A": ["127.0.0.2"]}}
        )
        assert spf(r, mail_from="example.com").result is P

    def test_ipv6(self) -> None:
        r = zone({"example.com": {"TXT": ["v=spf1 ip6:2001:db8:1::/48 a -all"], "AAAA": ["2001:db8:2::25"]}})
        assert spf(r, "2001:db8:1::99").result is P
        assert spf(r, "2001:db8:2::25").result is P
        assert spf(r, "2001:db8:3::1").result is F

    def test_ipv4_mapped_ipv6_is_ipv4(self) -> None:
        assert spf(zone(record="v=spf1 ip4:192.0.2.10 -all"), "::ffff:192.0.2.10").result is P

    def test_percent_p_dependency_downgrades_pass(self) -> None:
        r = zone(
            {"example.com": {"TXT": ["v=spf1 exists:%{p}.allow.example -all"]}, "unknown.allow.example": {"A": ["127.0.0.2"]}}
        )
        assert spf(r).result is N


class TestExplanation:
    def test_exp_is_computed_but_never_persisted(self) -> None:
        r = zone(
            {
                "example.com": {"TXT": ["v=spf1 -all exp=explain._spf.%{d}"]},
                "explain._spf.example.com": {"TXT": ["%{i} is not one of %{d}'s designated mail servers (%{c} at %{r})."]},
            }
        )
        result = spf(r, "192.0.2.99", receiver="mx.harbourside-accounts.example")
        assert result.result is F
        assert result.sender_explanation == (
            "192.0.2.99 is not one of example.com's designated mail servers (192.0.2.99 at mx.harbourside-accounts.example)."
        )
        assert "designated" not in result.outcome().explanation

    @pytest.mark.parametrize("txt", [[], ["a", "b"], ["bad %macro"]])
    def test_broken_exp_means_no_explanation(self, txt: list[str]) -> None:
        extra = {"example.com": {"TXT": ["v=spf1 -all exp=explain.example.com"]}}
        if txt:
            extra["explain.example.com"] = {"TXT": txt}
        result = spf(zone(extra))
        assert result.result is F and result.sender_explanation is None

    def test_outcome_contract(self) -> None:
        outcome = spf(zone(record="v=spf1 a -all")).outcome()
        assert outcome.result is P and outcome.client_ip == "192.0.2.10" and outcome.domain == "example.com"
        assert outcome.dns_lookups == 1 and outcome.void_lookups == 0
