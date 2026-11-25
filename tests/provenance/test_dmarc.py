"""DMARC (RFC 7489): discovery, record parsing, relaxed/strict alignment matrix, error handling."""

from __future__ import annotations

import pytest

from paycheck.contracts import AuthResult, DkimSignatureOutcome, DmarcPolicy, SpfOutcome
from paycheck.provenance.dmarc import aligned, evaluate_dmarc, parse_record
from paycheck.provenance.dns import CountingResolver, FixtureResolver

P, F, N, TE, PE = AuthResult.PASS, AuthResult.FAIL, AuthResult.NONE, AuthResult.TEMPERROR, AuthResult.PERMERROR


def spf(result: AuthResult = P, domain: str | None = "acme-supplies.co.uk") -> SpfOutcome:
    return SpfOutcome(result=result, domain=domain)


def sig(result: AuthResult = P, domain: str | None = "acme-supplies.co.uk") -> DkimSignatureOutcome:
    return DkimSignatureOutcome(result=result, domain=domain)


def run(
    from_domain: str | None,
    records: dict,
    *,
    spf_outcome: SpfOutcome | None = None,
    dkim=(),
    ambiguous: bool = False,
    servfail=(),
):
    resolver = FixtureResolver(records, servfail)
    return evaluate_dmarc(
        from_domain, from_ambiguous=ambiguous, spf=spf_outcome or spf(AuthResult.NONE, None), dkim=tuple(dkim), resolver=resolver
    )


def policy(record: str, at: str = "_dmarc.acme-supplies.co.uk") -> dict:
    return {at: {"TXT": [record]}}


@pytest.mark.parametrize(
    ("from_domain", "spf_domain", "dkim_domain", "mode", "spf_aligned", "dkim_aligned"),
    [
        ("acme-supplies.co.uk", "acme-supplies.co.uk", "acme-supplies.co.uk", "r", True, True),
        ("acme-supplies.co.uk", "bounce.acme-supplies.co.uk", "mail.acme-supplies.co.uk", "r", True, True),
        ("acme-supplies.co.uk", "bounce.acme-supplies.co.uk", "mail.acme-supplies.co.uk", "s", False, False),
        ("acme-supplies.co.uk", "acme-supplies.co.uk", "acme-supplies.co.uk", "s", True, True),
        ("news.acme-supplies.co.uk", "acme-supplies.co.uk", "acme-supplies.co.uk", "r", True, True),
        ("news.acme-supplies.co.uk", "acme-supplies.co.uk", "acme-supplies.co.uk", "s", False, False),
        ("acme-supplies.co.uk", "sendgrid.net", "sendgrid.net", "r", False, False),
        ("acme-supplies.co.uk", "acme-supplies.com", "acme-suppiies.co.uk", "r", False, False),
        ("a.github.io", "b.github.io", "b.github.io", "r", False, False),  # PSL private suffix: different orgs
    ],
)
def test_alignment_matrix(
    from_domain: str, spf_domain: str, dkim_domain: str, mode: str, spf_aligned: bool, dkim_aligned: bool
) -> None:
    record = f"v=DMARC1; p=reject; adkim={mode}; aspf={mode}"
    records = {**policy(record, f"_dmarc.{from_domain}")}
    outcome = run(from_domain, records, spf_outcome=spf(P, spf_domain), dkim=[sig(P, dkim_domain)]).outcome
    assert (outcome.spf_aligned, outcome.dkim_aligned) == (spf_aligned, dkim_aligned)
    assert outcome.result is (P if spf_aligned or dkim_aligned else F)
    assert (outcome.spf_alignment, outcome.dkim_alignment) == (mode, mode)


def test_alignment_requires_pass() -> None:
    outcome = run(
        "acme-supplies.co.uk",
        policy("v=DMARC1; p=reject"),
        spf_outcome=spf(AuthResult.SOFTFAIL),
        dkim=[sig(F), sig(AuthResult.POLICY)],
    ).outcome
    assert (outcome.result, outcome.spf_aligned, outcome.dkim_aligned) == (F, False, False)


def test_any_aligned_passing_signature_suffices() -> None:
    outcome = run("acme-supplies.co.uk", policy("v=DMARC1; p=reject"), dkim=[sig(P, "mailhost.example"), sig(F), sig(P)]).outcome
    assert outcome.result is P and outcome.dkim_aligned


def test_subdomain_uses_org_record_and_sp() -> None:
    evaluation = run("news.acme-supplies.co.uk", policy("v=DMARC1; p=reject; sp=quarantine; pct=50"), dkim=[sig(P)])
    outcome = evaluation.outcome
    assert (outcome.from_domain, outcome.org_domain, outcome.record_found) == (
        "news.acme-supplies.co.uk",
        "acme-supplies.co.uk",
        True,
    )
    assert (outcome.policy, outcome.subdomain_policy, outcome.pct) == (DmarcPolicy.REJECT, DmarcPolicy.QUARANTINE, 50)
    assert evaluation.record_domain == "acme-supplies.co.uk"
    assert evaluation.effective_policy is DmarcPolicy.QUARANTINE
    assert (outcome.record_domain, outcome.effective_policy) == ("acme-supplies.co.uk", DmarcPolicy.QUARANTINE)


def test_subdomain_record_takes_precedence() -> None:
    records = {**policy("v=DMARC1; p=reject"), **policy("v=DMARC1; p=none", "_dmarc.news.acme-supplies.co.uk")}
    evaluation = run("news.acme-supplies.co.uk", records, dkim=[sig(P)])
    assert evaluation.outcome.policy is DmarcPolicy.NONE and evaluation.record_domain == "news.acme-supplies.co.uk"
    assert evaluation.effective_policy is DmarcPolicy.NONE
    assert evaluation.outcome.record_domain == "news.acme-supplies.co.uk"


def test_subdomain_without_sp_inherits_p() -> None:
    outcome = run("news.acme-supplies.co.uk", policy("v=DMARC1; p=reject"), dkim=[sig(P)]).outcome
    assert (outcome.record_domain, outcome.subdomain_policy, outcome.effective_policy) == (
        "acme-supplies.co.uk",
        None,
        DmarcPolicy.REJECT,
    )


def test_org_domain_record_applies_p_not_sp_to_itself() -> None:
    outcome = run("acme-supplies.co.uk", policy("v=DMARC1; p=quarantine; sp=reject"), dkim=[sig(P)]).outcome
    assert (outcome.record_domain, outcome.effective_policy) == ("acme-supplies.co.uk", DmarcPolicy.QUARANTINE)


def test_no_record_has_no_record_domain() -> None:
    outcome = run("acme-supplies.co.uk", {}).outcome
    assert (outcome.record_domain, outcome.effective_policy) == (None, None)


def test_missing_record_is_none() -> None:
    outcome = run("acme-supplies.co.uk", {}, spf_outcome=spf(P), dkim=[sig(P)]).outcome
    assert (outcome.result, outcome.record_found, outcome.policy) == (N, False, None)
    assert outcome.spf_aligned and outcome.dkim_aligned  # still reported for information


def test_p_none_still_evaluates_alignment() -> None:
    evaluation = run("acme-supplies.co.uk", policy("v=DMARC1; p=none"), spf_outcome=spf(F))
    assert evaluation.outcome.result is F and evaluation.effective_policy is DmarcPolicy.NONE


def test_multiple_records_means_no_policy_without_org_fallback() -> None:
    records = {
        "_dmarc.news.acme-supplies.co.uk": {"TXT": ["v=DMARC1; p=reject", "v=DMARC1; p=none"]},
        **policy("v=DMARC1; p=reject"),
    }
    outcome = run("news.acme-supplies.co.uk", records, dkim=[sig(P)]).outcome
    assert (outcome.result, outcome.record_found) == (N, False)


def test_non_dmarc_records_are_discarded_before_counting() -> None:
    records = {"_dmarc.acme-supplies.co.uk": {"TXT": ["v=spf1 -all", "some verification token", "v=DMARC1; p=quarantine"]}}
    assert run("acme-supplies.co.uk", records, dkim=[sig(P)]).outcome.policy is DmarcPolicy.QUARANTINE


def test_record_not_starting_with_v_falls_back_to_org() -> None:
    records = {"_dmarc.news.acme-supplies.co.uk": {"TXT": ["p=none; v=DMARC1"]}, **policy("v=DMARC1; p=reject")}
    assert run("news.acme-supplies.co.uk", records, dkim=[sig(P)]).outcome.policy is DmarcPolicy.REJECT


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=DMARC1; p=reject", (DmarcPolicy.REJECT, None, 100, "r", "r")),
        ("v=DMARC1;p=quarantine;sp=none;adkim=s;aspf=s;pct=25", (DmarcPolicy.QUARANTINE, DmarcPolicy.NONE, 25, "s", "s")),
        ("v=dmarc1; P=Reject", (DmarcPolicy.REJECT, None, 100, "r", "r")),  # lenient: only adds enforcement
        ("v=DMARC1; rua=mailto:d@acme.example; p=reject", (DmarcPolicy.REJECT, None, 100, "r", "r")),
        ("v=DMARC1; p=reject; pct=150; adkim=x; aspf=", (DmarcPolicy.REJECT, None, 100, "r", "r")),  # defaults
        ("v=DMARC1; p=bogus; rua=mailto:dmarc@acme.example", (DmarcPolicy.NONE, None, 100, "r", "r")),  # s6.6.3 step 6
        ("v=DMARC1; p=reject; sp=bogus; rua=mailto:dmarc@acme.example", (DmarcPolicy.NONE, None, 100, "r", "r")),
        ("v=DMARC1; p=reject; unknown=1; fo=1", (DmarcPolicy.REJECT, None, 100, "r", "r")),
    ],
)
def test_record_parsing(record: str, expected: tuple) -> None:
    parsed = parse_record(record)
    assert parsed is not None
    assert (parsed.policy, parsed.subdomain_policy, parsed.pct, parsed.adkim, parsed.aspf) == expected


@pytest.mark.parametrize(
    "record", ["v=DMARC1; p=bogus", "v=DMARC1", "v=DMARC1; p=reject; sp=bogus", "v=DMARC1; p=bogus; rua=not a uri"]
)
def test_invalid_records_are_ignored(record: str) -> None:
    assert parse_record(record) is None
    assert run("acme-supplies.co.uk", policy(record), dkim=[sig(P)]).outcome.result is N


def test_dns_failure_is_temperror() -> None:
    assert run("acme-supplies.co.uk", {}, servfail=("_dmarc.acme-supplies.co.uk",)).outcome.result is TE
    org_failure = run("news.acme-supplies.co.uk", {}, servfail=("_dmarc.acme-supplies.co.uk",))
    assert org_failure.outcome.result is TE


def test_ambiguous_or_missing_from_is_permerror() -> None:
    evaluation = run("acme-supplies.co.uk", policy("v=DMARC1; p=reject"), dkim=[sig(P)], ambiguous=True)
    assert evaluation.outcome.result is PE
    assert evaluation.outcome.policy is DmarcPolicy.REJECT  # policy is still reported
    assert run(None, {}).outcome.result is PE


def test_ambiguous_from_stays_permerror_when_dns_fails() -> None:
    """Several From mailboxes are a permanent error that no DNS answer changes; a sender must not be able to have
    it reported as a temporary failure by choosing a first mailbox whose _dmarc lookup fails."""
    evaluation = run("flaky-dns.example", {}, servfail=("_dmarc.flaky-dns.example",), ambiguous=True)
    assert evaluation.outcome.result is PE and not evaluation.outcome.record_found
    assert run("flaky-dns.example", {}, servfail=("_dmarc.flaky-dns.example",)).outcome.result is TE


def test_query_count() -> None:
    counted = CountingResolver(FixtureResolver(policy("v=DMARC1; p=reject")))
    evaluate_dmarc("acme-supplies.co.uk", from_ambiguous=False, spf=spf(), dkim=(), resolver=counted)
    assert counted.queries == 1
    counted = CountingResolver(FixtureResolver(policy("v=DMARC1; p=reject")))
    evaluate_dmarc("a.b.acme-supplies.co.uk", from_ambiguous=False, spf=spf(), dkim=(), resolver=counted)
    assert counted.queries == 2  # the From domain, then the Organizational Domain - never the intermediate name


def test_aligned_helper_rejects_invalid_identifiers() -> None:
    assert not aligned(None, "acme-supplies.co.uk", "r")
    assert not aligned("not a domain", "acme-supplies.co.uk", "r")
    assert aligned("ACME-Supplies.co.uk.", "acme-supplies.co.uk", "s")
