"""Integration with the synthetic corpus (``tools/corpus``): verdicts must match ``expectations.jsonl``.

Skipped when the corpus has not been generated. Compares, for every delivered email, the SPF result, client
address and identity, per-signature DKIM verdicts, aligned-DKIM, DMARC result and policy, From/Reply-To
domains and the number of untrusted Authentication-Results fields; then checks the lookalike calibration
(every lookalike-class fraud holds, no other email does).
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from paycheck.config import settings_for_tests
from paycheck.contracts import AuthResult, ReasonCode
from paycheck.interfaces import SupplierDirectory
from paycheck.provenance import analyse_message
from paycheck.provenance.dmarc import aligned
from paycheck.provenance.dns import FixtureResolver
from paycheck.provenance.lookalike import HOLD_THRESHOLD
from paycheck.provenance.registry import FixtureRegistry

DATA = Path(__file__).resolve().parents[2] / "data"
CORPUS = DATA / "corpus"
pytestmark = pytest.mark.skipif(not (CORPUS / "expectations.jsonl").exists(), reason="corpus not generated")


@pytest.fixture(scope="module")
def corpus_results() -> list[tuple[dict, dict, object]]:
    manifest = [json.loads(line) for line in (CORPUS / "manifest.jsonl").read_text(encoding="utf-8").splitlines()]
    expected = {
        row["id"]: row["email"]
        for row in (json.loads(line) for line in (CORPUS / "expectations.jsonl").read_text(encoding="utf-8").splitlines())
    }
    seed = json.loads((DATA / "fixtures/ledger_seed.json").read_text(encoding="utf-8"))
    domains: dict[str, int] = {}
    names: dict[str, int] = {}
    for supplier_id, supplier in enumerate(seed["suppliers"], start=1):
        for domain in supplier["domains"]:
            domains[domain] = supplier_id
        for name in (supplier.get("legal_name"), supplier.get("trading_name")):
            if name:
                names[name.casefold()] = supplier_id
    directory = SupplierDirectory(domains=domains, names=names)
    resolver = FixtureResolver.from_path(DATA / "fixtures/dns_zone.json")
    registry = FixtureRegistry.from_path(DATA / "fixtures/domain_registry.json")
    settings = settings_for_tests()
    results = []
    for row in manifest:
        if not row.get("email"):
            continue
        raw = (CORPUS / row["email"]).read_bytes()
        report = analyse_message(
            raw,
            directory=directory,
            resolver=resolver,
            registry=registry,
            settings=settings,
            now=datetime.fromisoformat(row["submitted_at"]),
        )
        results.append((row, expected[row["id"]], report))
    return results


def test_authentication_verdicts_match_expectations(corpus_results) -> None:
    mismatches = []
    for row, exp, report in corpus_results:
        from_domain = report.headers.from_domain
        ours = {
            "spf": report.spf.result.value,
            "client_ip": report.spf.client_ip,
            "mail_from_domain": report.spf.domain,
            "dkim": [(s.domain, s.selector, s.algorithm, s.result.value) for s in report.dkim],
            "dkim_aligned_pass": from_domain is not None
            and any(s.result is AuthResult.PASS and aligned(s.domain, from_domain, "r") for s in report.dkim),
            "dmarc": report.dmarc.result.value,
            "dmarc_policy": report.dmarc.policy.value if report.dmarc.policy else None,
            "from_domain": from_domain,
            "reply_to_domain": report.headers.reply_to_domain,
            "untrusted_auth_results": report.headers.untrusted_auth_results_ignored,
        }
        theirs = {key: exp.get(key) for key in ours}
        theirs["dkim"] = [(d["d"], d["s"], d["a"], d["result"]) for d in exp["dkim"]]
        for key in ours:
            if ours[key] != theirs[key]:
                mismatches.append((row["id"], row["scenario"], key, ours[key], theirs[key]))
    assert len(corpus_results) > 0
    assert mismatches == []


def test_lookalike_calibration_on_corpus(corpus_results) -> None:
    held = {row["id"] for row, _, report in corpus_results if ReasonCode.LOOKALIKE_DOMAIN in report.reason_codes}
    lookalike_fraud = {row["id"] for row, _, _ in corpus_results if row["fraud_class"] == "LOOKALIKE_DOMAIN"}
    assert lookalike_fraud and lookalike_fraud <= held  # every lookalike attack is held...
    assert held <= lookalike_fraud  # ...and nothing else is
    for row, _, report in corpus_results:
        if row["id"] in lookalike_fraud:
            assert report.lookalike is not None and report.lookalike.score >= HOLD_THRESHOLD


def test_reports_are_fail_closed_and_bounded(corpus_results) -> None:
    for row, _, report in corpus_results:
        if row["label"] == "BENIGN":
            assert ReasonCode.DISPLAY_NAME_SPOOF not in report.reason_codes, row["id"]
        assert len(report.dkim) <= 5
        # every corpus email has a boundary Received field and none is ARC-sealed (threat T43: unverifiable upload)
        assert report.headers.boundary_trust == "uploaded", row["id"]


def test_every_email_lists_its_invoice_attachment(corpus_results) -> None:
    """Finding F9: the email can vouch for its invoice only if the invoice is one of its attachments."""
    missing = [row["id"] for row, _, report in corpus_results if row["document_sha256"] not in report.attachment_sha256]
    assert missing == []
    assert all(len(report.attachment_sha256) == 1 for _, _, report in corpus_results)  # one invoice per corpus email
