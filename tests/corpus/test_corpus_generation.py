"""Integration tests: generate a small corpus (n=60), validate it, and check each fraud class's mechanics.

The corpus is generated once per session (two runs sharing one DKIM key cache, for the determinism test).
Copying the repository's cached keys, when present, avoids generating RSA keys during the test run.
"""

from __future__ import annotations

import io
import json
import shutil
from datetime import datetime
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

import pytest

from paycheck.contracts import FraudClass
from tools.corpus.generate import Generator
from tools.corpus.lookalike import closeness
from tools.corpus.spf import registrable_domain
from tools.corpus.tamper import count_revisions, original_revision
from tools.corpus.validate import Validator

SEED = 20261125
N = 60
REPO_KEYS = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "keys"


def _generate(out: Path, keys: Path) -> None:
    Generator(SEED, N, out, keys).run()


@pytest.fixture(scope="session")
def corpus_runs(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    keys = tmp_path_factory.mktemp("keys")
    if REPO_KEYS.is_dir():
        for pem in REPO_KEYS.glob("*.pem"):
            shutil.copy2(pem, keys / pem.name)
    first = tmp_path_factory.mktemp("run1")
    second = tmp_path_factory.mktemp("run2")
    _generate(first, keys)
    _generate(second, keys)
    return first, second


@pytest.fixture(scope="session")
def corpus(corpus_runs: tuple[Path, Path]) -> Path:
    return corpus_runs[0]


@pytest.fixture(scope="session")
def rows(corpus: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (corpus / "corpus" / "manifest.jsonl").read_text(encoding="utf-8").splitlines()]


@pytest.fixture(scope="session")
def expectations(corpus: Path) -> dict[str, dict[str, Any]]:
    lines = (corpus / "corpus" / "expectations.jsonl").read_text(encoding="utf-8").splitlines()
    return {e["id"]: e for e in map(json.loads, lines)}


def _headers(raw: bytes) -> list[tuple[str, str]]:
    head = raw.split(b"\r\n\r\n", 1)[0].decode("ascii")
    fields: list[tuple[str, str]] = []
    for line in head.split("\r\n"):
        if line[:1] in (" ", "\t"):
            fields[-1] = (fields[-1][0], fields[-1][1] + " " + line.strip())
        else:
            name, _, value = line.partition(":")
            fields.append((name.strip().lower(), value.strip()))
    return fields


def test_validator_passes(corpus: Path) -> None:
    report = Validator(corpus).run()
    assert report.failures == []
    assert sum(report.checks.values()) > 2000


def test_class_counts_and_chronology(rows: list[dict[str, Any]]) -> None:
    assert len(rows) == N
    counts = {cls.value: sum(1 for r in rows if r["fraud_class"] == cls.value) for cls in FraudClass}
    assert counts == {"BENIGN": 50, "LOOKALIKE_DOMAIN": 2, "SPOOFED_DOMAIN": 2, "VENDOR_ACCOUNT_TAKEOVER": 2,
                      "DOCUMENT_TAMPERING": 2, "DUPLICATE_OR_INFLATED": 2}
    stamps = [r["submitted_at"] for r in rows]
    assert stamps == sorted(stamps, key=datetime.fromisoformat)


def test_generation_is_byte_identical(corpus_runs: tuple[Path, Path]) -> None:
    first, second = corpus_runs
    for rel in ("corpus/SHA256SUMS", "corpus/manifest.jsonl", "corpus/expectations.jsonl", "fixtures/dns_zone.json",
                "fixtures/ledger_seed.json", "fixtures/domain_registry.json"):
        assert (first / rel).read_bytes() == (second / rel).read_bytes(), rel
    docs = sorted((first / "corpus" / "documents").iterdir())
    assert docs and all(p.read_bytes() == (second / "corpus" / "documents" / p.name).read_bytes() for p in docs)


def test_f4_documents_contain_incremental_updates(corpus: Path, rows: list[dict[str, Any]]) -> None:
    from pypdf import PdfReader

    tampered = [r for r in rows if r["fraud_class"] == "DOCUMENT_TAMPERING"]
    assert tampered
    for row in tampered:
        data = (corpus / "corpus" / row["document"]).read_bytes()
        assert count_revisions(data) >= 2
        latest = PdfReader(io.BytesIO(data))
        first = PdfReader(io.BytesIO(original_revision(data)))
        assert latest.metadata["/Producer"] != first.metadata["/Producer"]
        assert latest.metadata["/ModDate"] > first.metadata["/CreationDate"]
        assert row["truth"]["bank_changed"] is True


def test_f2_email_carries_untrusted_authentication_results(corpus: Path, rows: list[dict[str, Any]],
                                                          expectations: dict[str, dict[str, Any]]) -> None:
    spoofs = [r for r in rows if r["fraud_class"] == "SPOOFED_DOMAIN"]
    injected = 0
    for row in spoofs:
        fields = _headers((corpus / "corpus" / row["email"]).read_bytes())
        names = [n for n, _ in fields]
        boundary = names.index("received")
        ar = [i for i, n in enumerate(names) if n == "authentication-results"]
        assert all(i > boundary for i in ar), "an Authentication-Results field sits above the boundary Received"
        exp = expectations[row["id"]]["email"]
        assert exp["spf"] in ("fail", "softfail") and exp["dmarc"] in ("fail", "none") and not exp["dkim_aligned_pass"]
        if ar:
            injected += 1
            assert "dmarc=pass" in fields[ar[0]][1] or "dkim=pass" in fields[ar[0]][1]
    assert injected >= 1


def test_f1_domain_differs_but_is_close(rows: list[dict[str, Any]], expectations: dict[str, dict[str, Any]],
                                        corpus: Path) -> None:
    ledger = json.loads((corpus / "fixtures" / "ledger_seed.json").read_text(encoding="utf-8"))
    supplier_domains = {d for s in ledger["suppliers"] for d in s["domains"]}
    by_key = {s["key"]: s for s in ledger["suppliers"]}
    lookalikes = [r for r in rows if r["fraud_class"] == "LOOKALIKE_DOMAIN"]
    assert lookalikes
    for row in lookalikes:
        exp = expectations[row["id"]]["email"]
        domain = exp["from_domain"]
        reference = by_key[row["supplier_key"]]["domains"][0]
        assert registrable_domain(domain) not in supplier_domains
        assert closeness(domain, reference) is not None
        assert exp["spf"] == "pass" and exp["dkim_aligned_pass"] and exp["dmarc"] in ("pass", "none")
        registry = json.loads((corpus / "fixtures" / "domain_registry.json").read_text(encoding="utf-8"))["domains"]
        assert registrable_domain(domain) in registry


def test_f3_authenticates_and_redirects_payment(rows: list[dict[str, Any]], expectations: dict[str, dict[str, Any]]) -> None:
    takeovers = [r for r in rows if r["fraud_class"] == "VENDOR_ACCOUNT_TAKEOVER"]
    assert takeovers
    accounts = {}
    for row in takeovers:
        exp = expectations[row["id"]]["email"]
        assert exp["dkim_aligned_pass"] and exp["dmarc"] in ("pass", "none")
        assert row["truth"]["bank_changed"] is True
        accounts.setdefault((row["truth"]["sort_code"], row["truth"]["account_number"]), set()).add(row["supplier_key"])
    assert any(len(suppliers) >= 2 for suppliers in accounts.values()), "mule account not reused across suppliers"


def test_f5_has_no_bank_change(rows: list[dict[str, Any]]) -> None:
    dupes = [r for r in rows if r["fraud_class"] == "DUPLICATE_OR_INFLATED"]
    assert dupes and all(not r["truth"]["bank_changed"] for r in dupes)
    by_hash = {}
    for row in rows:
        if row["scenario"] == "duplicate_same_bytes":
            assert row["document_sha256"] in by_hash
        by_hash.setdefault(row["document_sha256"], row["id"])


def test_benign_hard_negatives_break_the_expected_mechanism(rows: list[dict[str, Any]],
                                                           expectations: dict[str, dict[str, Any]]) -> None:
    by_scenario: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_scenario.setdefault(row["scenario"], []).append(row)
    for row in by_scenario["forwarded_spf_fail"]:
        exp = expectations[row["id"]]["email"]
        assert exp["spf"] in ("fail", "softfail") and exp["dkim_aligned_pass"] and exp["dmarc"] in ("pass", "none")
    for scenario in ("footer_added_after_signing", "subject_tagged_by_list"):
        for row in by_scenario[scenario]:
            exp = expectations[row["id"]]["email"]
            assert exp["spf"] == "pass" and all(s["result"] == "fail" for s in exp["dkim"])
            assert exp["dmarc"] in ("pass", "none")
    for row in by_scenario["genuine_bank_change"]:
        assert row["truth"]["bank_changed"] is True and row["callback_outcome"] == "CONFIRMED"
    assert any(r["email"] is None and r["label"] == "BENIGN" for r in rows)
    assert any(r["media_type"] != "application/pdf" for r in rows)


def test_emails_parse_cleanly(corpus: Path, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        if not row["email"]:
            continue
        raw = (corpus / "corpus" / row["email"]).read_bytes()
        assert len(raw) <= 2 * 1024 * 1024
        message = BytesParser(policy=policy.default).parsebytes(raw)
        assert not message.defects
        assert _headers(raw)[0][0] == "return-path"
        assert "by mx.harbourside-accounts.example" in _headers(raw)[1][1]


def test_ledger_seed_shape(corpus: Path) -> None:
    ledger = json.loads((corpus / "fixtures" / "ledger_seed.json").read_text(encoding="utf-8"))
    assert ledger["client"]["boundary_mta"] == "mx.harbourside-accounts.example"
    assert 38 <= len(ledger["suppliers"]) <= 45
    new = [s for s in ledger["suppliers"] if not s["history"]]
    assert new and all(s["profile"]["onboarded_on"] for s in new)
    for supplier in ledger["suppliers"]:
        for key in ("cadence_days", "amount_median_pence", "amount_sigma", "invoice_prefix", "next_invoice_seq",
                    "pdf_producer", "sender", "display_name", "dkim_selector", "dmarc", "template"):
            assert key in supplier["profile"]
    dmarc = [s["profile"]["dmarc"] for s in ledger["suppliers"]]
    assert dmarc.count(None) >= 3 and dmarc.count("reject") >= 15


def test_validator_detects_tampering_with_the_corpus(corpus: Path, tmp_path: Path, rows: list[dict[str, Any]]) -> None:
    copy = tmp_path / "copy"
    shutil.copytree(corpus, copy)
    victim = next(r for r in rows if r["email"])
    path = copy / "corpus" / victim["email"]
    data = path.read_bytes()
    path.write_bytes(data.replace(b"Subject: ", b"Subject: x", 1))
    report = Validator(copy).run()
    assert any("sha256" in failure for failure in report.failures)
    assert any("DKIM" in failure for failure in report.failures)


@pytest.mark.slow
def test_scans_are_ocr_legible(corpus: Path) -> None:
    pytest.importorskip("pytesseract")
    if shutil.which("tesseract") is None:
        pytest.skip("tesseract binary not installed")
    report = Validator(corpus, ocr=10).run()
    assert report.stats["ocr"]["rate"] >= 0.9
