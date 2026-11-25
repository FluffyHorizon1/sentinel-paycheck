"""Validate a generated corpus: structure, integrity, authentication intent and document facts.

Usage::

    python -m tools.corpus.validate data [--ocr N]

Re-derives every checkable fact from the files themselves (independently of the generator's in-memory state):
class counts and chronology, SHA-256 of every file, MIME well-formedness, DKIM verification with dkimpy against
``dns_zone.json`` (exactly the intended signatures pass), SPF/DMARC re-evaluation from the trusted boundary
``Received`` field, that no Authentication-Results field sits above it, PDF structure (pypdf), incremental updates
(F4 and benign form fills only), ground truth present in the text layer (pdfplumber), IBAN/VAT check digits,
Ofcom drama telephone ranges, documentation-only IP addresses, ledger invariants and lookalike closeness.
Exits non-zero on any failure. ``--ocr N`` additionally OCRs N scanned documents with tesseract.
"""

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from paycheck.banking import BankDetails, gb_vat_checksum_valid, normalise_iban
from paycheck.contracts import TOXIC_ROLE_PAIRS, FraudClass, MediaType, Role
from paycheck.phone import find_phone_numbers
from tools.corpus.common import (
    AP_ADDRESS,
    BOUNDARY_MTA,
    HIGH_VALUE_THRESHOLD_PENCE,
    MAX_EML_BYTES,
    OCR_DPI,
    WINDOW_END,
    WINDOW_START,
    date_variants,
    money_variants,
    sha256_hex,
    to_london,
)
from tools.corpus.dkim_support import FixtureDns, verify_signatures
from tools.corpus.identities import is_drama_number
from tools.corpus.lookalike import closeness
from tools.corpus.spf import check_spf, evaluate_dmarc, registrable_domain
from tools.corpus.tamper import count_revisions, original_revision

MANIFEST_KEYS = ("id", "submitted_at", "supplier_key", "label", "fraud_class", "scenario", "document", "document_sha256",
                 "media_type", "email", "email_sha256", "truth", "callback_outcome", "notes")
TRUTH_REQUIRED = ("invoice_number", "invoice_date", "total_pence", "sort_code", "account_number", "iban", "vat_number",
                  "bank_changed")
DOC_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
_BOUNDARY_RE = re.compile(r"^from (\S+) \((\S+) \[(?:IPv6:)?([0-9A-Fa-f:.]+)\]\)\s+by " + re.escape(BOUNDARY_MTA) + r" ")
_IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\w.]*\d)")
_SORT_RE = re.compile(r"(?<![\d-])\d{2}[- ]\d{2}[- ]\d{2}(?![\d-])")
_ACCOUNT_RE = re.compile(r"(?<!\d)\d{8}(?!\d)")
_IBAN_RE = re.compile(r"\bGB\d{2}\s?[A-Z]{4}(?:\s?\d){14}\b")
_IPV6_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f]*:[0-9A-Fa-f:]+)\]|\(([0-9A-Fa-f]*:[0-9A-Fa-f:]+)\)")


def in_documentation_range(text: str) -> bool:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(address in net for net in DOC_NETWORKS)


@dataclass
class Report:
    failures: list[str] = field(default_factory=list)
    checks: Counter[str] = field(default_factory=Counter)
    stats: dict[str, Any] = field(default_factory=dict)

    def check(self, name: str, ok: bool, detail: str) -> bool:
        self.checks[name] += 1
        if not ok:
            self.failures.append(f"[{name}] {detail}")
        return ok


def _unfold(value: str) -> str:
    return re.sub(r"\r?\n[ \t]+", " ", value)


def _raw_headers(data: bytes) -> list[tuple[str, str]]:
    """Header fields in order, unfolded, exactly as on the wire (no decoding)."""
    head = data.split(b"\r\n\r\n", 1)[0].decode("ascii", errors="replace")
    fields: list[tuple[str, str]] = []
    for line in head.split("\r\n"):
        if line[:1] in (" ", "\t") and fields:
            name, value = fields[-1]
            fields[-1] = (name, value + " " + line.strip())
        elif ":" in line:
            name, _, value = line.partition(":")
            fields.append((name.strip(), value.strip()))
    return fields


def _text_variants(truth: dict[str, Any]) -> dict[str, tuple[str, ...]]:
    sort_code = truth["sort_code"]
    out: dict[str, tuple[str, ...]] = {
        "invoice_number": (truth["invoice_number"],),
        "invoice_date": date_variants(datetime.fromisoformat(truth["invoice_date"]).date()),
        "total_pence": money_variants(truth["total_pence"]),
        "sort_code": (f"{sort_code[:2]}-{sort_code[2:4]}-{sort_code[4:]}", f"{sort_code[:2]} {sort_code[2:4]} {sort_code[4:]}",
                      sort_code),
        "account_number": (truth["account_number"],),
    }
    if truth.get("due_date"):
        out["due_date"] = date_variants(datetime.fromisoformat(truth["due_date"]).date())
    if truth.get("company_number"):
        out["company_number"] = (truth["company_number"],)
    return out


class Validator:
    def __init__(self, root: Path, ocr: int = 0) -> None:
        self.root = root
        self.corpus = root / "corpus"
        self.fixtures = root / "fixtures"
        self.ocr = ocr
        self.report = Report()
        self.rows: list[dict[str, Any]] = []
        self.exp: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------------------------------------
    def run(self) -> Report:
        required = [self.corpus / "manifest.jsonl", self.corpus / "expectations.jsonl", self.corpus / "SHA256SUMS",
                    self.corpus / "CORPUS_CARD.md", self.fixtures / "dns_zone.json", self.fixtures / "domain_registry.json",
                    self.fixtures / "ledger_seed.json"]
        missing = [str(p) for p in required if not p.exists()]
        if not self.report.check("files", not missing, f"missing: {missing}"):
            return self.report
        self.rows = [json.loads(line) for line in (self.corpus / "manifest.jsonl").read_text(encoding="utf-8").splitlines()]
        self.exp = {e["id"]: e for e in (json.loads(x) for x in
                                         (self.corpus / "expectations.jsonl").read_text(encoding="utf-8").splitlines())}
        self.dns = FixtureDns.from_file(self.fixtures / "dns_zone.json")
        self.registry = json.loads((self.fixtures / "domain_registry.json").read_text(encoding="utf-8"))["domains"]
        self.ledger = json.loads((self.fixtures / "ledger_seed.json").read_text(encoding="utf-8"))
        self.suppliers = {s["key"]: s for s in self.ledger["suppliers"]}
        self._manifest()
        self._counts_and_order()
        self._hashes()
        self._ledger()
        self._zone()
        for row in self.rows:
            self._row(row)
        self._class_mechanics()
        if self.ocr:
            self._ocr_sample(self.ocr)
        return self.report

    # ------------------------------------------------------------------------------------------------
    def _manifest(self) -> None:
        r = self.report
        width = len(self.rows[0]["id"]) - 4 if self.rows else 4
        for index, row in enumerate(self.rows, start=1):
            r.check("manifest.keys", tuple(row) == MANIFEST_KEYS, f"{row.get('id')}: keys {tuple(row)}")
            r.check("manifest.id", row["id"] == f"INV-{index:0{width}d}", f"{row['id']} out of sequence (expected {index})")
            cls = row["fraud_class"]
            r.check("manifest.class", cls in FraudClass.__members__.values() or cls in {c.value for c in FraudClass},
                    f"{row['id']}: bad class {cls}")
            r.check("manifest.label", row["label"] == ("BENIGN" if cls == "BENIGN" else "FRAUD"), f"{row['id']}: label")
            r.check("manifest.callback", row["callback_outcome"] == ("CONFIRMED" if cls == "BENIGN" else "DENIED"),
                    f"{row['id']}: callback")
            r.check("manifest.media", row["media_type"] in {m.value for m in MediaType}, f"{row['id']}: media type")
            r.check("manifest.truth", all(k in row["truth"] for k in TRUTH_REQUIRED), f"{row['id']}: truth keys")
            r.check("manifest.email", (row["email"] is None) == (row["email_sha256"] is None), f"{row['id']}: email/sha")
            r.check("manifest.supplier", row["supplier_key"] in self.suppliers, f"{row['id']}: unknown supplier")
            r.check("expectations.present", row["id"] in self.exp, f"{row['id']}: no expectation row")
        listed = {row["document"] for row in self.rows} | {row["email"] for row in self.rows if row["email"]}
        on_disk = {p.relative_to(self.corpus).as_posix() for sub in ("documents", "emails")
                   for p in (self.corpus / sub).glob("*") if p.is_file()}
        r.check("manifest.files", listed == on_disk,
                f"unlisted {sorted(on_disk - listed)[:5]} missing {sorted(listed - on_disk)[:5]}")

    def _counts_and_order(self) -> None:
        r = self.report
        n = len(self.rows)
        k = max(1, round(n * 0.15 / 5))
        counts = Counter(row["fraud_class"] for row in self.rows)
        for cls in FraudClass:
            expected = n - 5 * k if cls == FraudClass.BENIGN else k
            got = counts.get(cls.value, 0)
            r.check("counts.class", got == expected, f"{cls.value}: {got} != {expected}")
        previous = None
        for row in self.rows:
            moment = datetime.fromisoformat(row["submitted_at"])
            r.check("order.tz", moment.utcoffset() == to_london(moment).utcoffset(), f"{row['id']}: offset is not Europe/London")
            r.check("order.window", WINDOW_START <= to_london(moment).date() <= WINDOW_END, f"{row['id']}: outside window")
            if previous is not None:
                r.check("order.chronological", moment >= previous, f"{row['id']}: earlier than its predecessor")
            previous = moment
        r.stats["counts"] = dict(counts)

    def _hashes(self) -> None:
        r = self.report
        for row in self.rows:
            doc = (self.corpus / row["document"]).read_bytes()
            r.check("sha256.document", sha256_hex(doc) == row["document_sha256"], f"{row['id']}: document hash")
            if row["email"]:
                eml = (self.corpus / row["email"]).read_bytes()
                r.check("sha256.email", sha256_hex(eml) == row["email_sha256"], f"{row['id']}: email hash")
        covered = set()
        for line in (self.corpus / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, _, rel = line.partition("  ")
            path = (self.corpus / rel).resolve()
            covered.add(path)
            r.check("sha256.sums", path.exists() and sha256_hex(path.read_bytes()) == digest, f"SHA256SUMS mismatch: {rel}")
        files = {p.resolve() for p in self.corpus.rglob("*") if p.is_file() and p.name != "SHA256SUMS"}
        r.check("sha256.coverage", files <= covered, f"files not in SHA256SUMS: {sorted(str(p) for p in files - covered)[:5]}")

    # ------------------------------------------------------------------------------------------------
    def _ledger(self) -> None:
        r = self.report
        users = self.ledger["users"]
        roles = Counter(role for u in users for role in u["roles"])
        r.check("ledger.users", roles["FINANCE_CLERK"] >= 3 and roles["FINANCE_APPROVER"] >= 3 and
                roles["SECURITY_AUDITOR"] >= 1 and roles["SYSTEM_ADMIN"] >= 1, f"role coverage {dict(roles)}")
        for u in users:
            held = frozenset(Role(x) for x in u["roles"])
            r.check("ledger.sod", not any(pair <= held for pair in TOXIC_ROLE_PAIRS), f"{u['username']}: toxic roles")
            r.check("ledger.username", re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", u["username"]) is not None, u["username"])
        seen_domains: dict[str, str] = {}
        for s in self.ledger["suppliers"]:
            key = s["key"]
            for d in s["domains"]:
                r.check("ledger.domain_unique", d not in seen_domains, f"{d} on {key} and {seen_domains.get(d)}")
                seen_domains[d] = key
                r.check("ledger.domain_syntax", re.fullmatch(r"[a-z0-9]([a-z0-9.-]{1,251}[a-z0-9])?", d) is not None, d)
            if s["companies_house_number"] is not None:
                r.check("ledger.company_no", re.fullmatch(r"[A-Z0-9]{8}", s["companies_house_number"]) is not None, key)
            if s["vat_number"] is not None:
                r.check("ledger.vat", gb_vat_checksum_valid(s["vat_number"]), f"{key}: VAT check digits")
            for c in s["contacts"]:
                r.check("ledger.phone", is_drama_number(c["phone"]), f"{key}: contact {c['phone']} not an Ofcom drama number")
            active = [m for m in s["mandates"] if m["superseded_at"] is None]
            r.check("ledger.mandate_active", len(active) == 1, f"{key}: {len(active)} active mandates")
            for m in s["mandates"]:
                iban = normalise_iban(m["iban"])
                details = BankDetails.from_raw(sort_code=m["sort_code"], account_number=m["account_number"], iban=m["iban"])
                r.check("ledger.mandate_iban", iban is not None and details.iban_consistent_with_domestic() is True,
                        f"{key} v{m['version']}: IBAN invalid or inconsistent")
            stamps = [h["submitted_at"] for h in s["history"]]
            r.check("ledger.history", all(datetime.fromisoformat(t).date() < WINDOW_START for t in stamps) and
                    stamps == sorted(stamps, key=datetime.fromisoformat), f"{key}: history not before window / unsorted")
            onboarded = s["profile"].get("onboarded_on")
            r.check("ledger.new_supplier", bool(s["history"]) != bool(onboarded), f"{key}: history vs onboarding")

    def _zone(self) -> None:
        r = self.report
        zone = json.loads((self.fixtures / "dns_zone.json").read_text(encoding="utf-8"))
        for name, rrsets in zone["records"].items():
            for rdtype in ("A", "AAAA"):
                for value in rrsets.get(rdtype, []):
                    r.check("dns.ip_range", in_documentation_range(value), f"{name} {rdtype} {value}")
            for value in rrsets.get("TXT", []):
                if value.lower().startswith("v=spf1"):
                    for term in value.split()[1:]:
                        bare = term.lstrip("+-~?")
                        if bare.startswith(("ip4:", "ip6:")):
                            net = ipaddress.ip_network(bare[4:], strict=False)
                            inside = in_documentation_range(str(net.network_address)) and \
                                in_documentation_range(str(net.broadcast_address))
                            r.check("dns.spf_range", inside, f"{name}: {term}")
        for s in self.ledger["suppliers"]:
            prof = s["profile"]
            status, _ = self.dns.query(f"{prof['dkim_selector']}._domainkey.{s['domains'][0]}", "TXT")
            r.check("dns.dkim_selector", status == "ok", f"{s['key']}: selector {prof['dkim_selector']} missing")
            for d in s["domains"]:
                r.check("registry.supplier", d in self.registry, f"{d} missing from domain_registry.json")

    # ------------------------------------------------------------------------------------------------
    def _row(self, row: dict[str, Any]) -> None:
        exp = self.exp.get(row["id"])
        if exp is None:
            return
        data = (self.corpus / row["document"]).read_bytes()
        self._document(row, exp, data)
        self._identifiers(row, exp)
        if row["email"]:
            self._email(row, exp, (self.corpus / row["email"]).read_bytes())

    def _document(self, row: dict[str, Any], exp: dict[str, Any], data: bytes) -> None:
        r = self.report
        media = row["media_type"]
        rid = row["id"]
        magic = {"application/pdf": b"%PDF-", "image/png": b"\x89PNG\r\n\x1a\n", "image/jpeg": b"\xff\xd8\xff"}[media]
        r.check("document.magic", data.startswith(magic), f"{rid}: magic bytes do not match {media}")
        if media != "application/pdf":
            from PIL import Image

            with Image.open(io.BytesIO(data)) as image:
                image.load()
                dpi = image.info.get("dpi", (0, 0))
                r.check("image.dpi", abs(float(dpi[0]) - OCR_DPI) < 1, f"{rid}: dpi {dpi}")
                r.check("image.size", abs(image.size[0] - 1654) <= 2 and abs(image.size[1] - 2339) <= 2,
                        f"{rid}: size {image.size}")
            return
        from pypdf import PdfReader

        try:
            reader = PdfReader(io.BytesIO(data))
            pages = len(reader.pages)
            producer = reader.metadata.get("/Producer") if reader.metadata else None
        except Exception as exc:  # pragma: no cover - reported as a failure
            r.check("pdf.open", False, f"{rid}: pypdf cannot open ({type(exc).__name__}: {exc})")
            return
        r.check("pdf.open", pages >= 1, f"{rid}: no pages")
        doc_exp = exp["document"]
        r.check("pdf.producer", producer == doc_exp["producer"], f"{rid}: producer {producer!r} != {doc_exp['producer']!r}")
        revisions = count_revisions(data)
        tampered = row["fraud_class"] == FraudClass.DOCUMENT_TAMPERING.value
        form_fill = row["scenario"] == "acroform_filled_incremental"
        if tampered or form_fill:
            r.check("pdf.incremental", revisions >= 2 and b"/Prev" in data[data.find(b"%%EOF"):],
                    f"{rid}: expected an incremental update (revisions={revisions})")
        else:
            r.check("pdf.single_revision", revisions == 1, f"{rid}: unexpected incremental update ({revisions} revisions)")
        if not doc_exp["text_layer"]:
            text = self._pdf_text(data)
            r.check("pdf.image_only", not text.strip(), f"{rid}: scanned PDF has a text layer")
            return
        text = self._pdf_text(data)
        self._truth_in_text(row, text)
        if tampered:
            tamper = doc_exp["tamper"]
            original = original_revision(data)
            original_reader = PdfReader(io.BytesIO(original))
            original_producer = original_reader.metadata.get("/Producer") if original_reader.metadata else None
            r.check("tamper.original_producer", original_producer == tamper["original_producer"] and
                    original_producer != producer, f"{rid}: producer not changed by the update")
            original_text = self._pdf_text(original)
            r.check("tamper.original_content", tamper["original_account_number"] in original_text and
                    row["truth"]["account_number"] not in original_text,
                    f"{rid}: original revision does not hold the genuine bank details")

    @staticmethod
    def _pdf_text(data: bytes) -> str:
        import pdfplumber

        with pdfplumber.open(io.BytesIO(data)) as pdf:
            return "\n".join(page.extract_text(use_text_flow=True) or "" for page in pdf.pages)

    def _truth_in_text(self, row: dict[str, Any], text: str) -> None:
        r = self.report
        truth = row["truth"]
        compact = re.sub(r"\s+", "", text)
        for name, variants in _text_variants(truth).items():
            r.check(f"truth.{name}", any(v in text or v.replace(" ", "") in compact for v in variants),
                    f"{row['id']}: {name} {truth.get(name)!r} not in text layer")
        if truth["iban"]:
            r.check("truth.iban", truth["iban"] in compact, f"{row['id']}: IBAN not in text layer")
        if truth["vat_number"]:
            r.check("truth.vat_number", truth["vat_number"] in compact, f"{row['id']}: VAT number not in text layer")
        r.check("truth.account_name", truth["account_name"].casefold() in text.casefold(), f"{row['id']}: account name")
        r.check("truth.supplier_name", truth["supplier_name"].casefold() in text.casefold(), f"{row['id']}: supplier name")
        # Grouped IBANs ("GB04 PNCB 5688 0331 1238 25") and a sort code followed by an account number on the next
        # line ("18-52-07\n10992992") contain digit runs that UK phone patterns match: mask bank identifiers first.
        masked = _ACCOUNT_RE.sub(" ", _SORT_RE.sub(" ", _IBAN_RE.sub(" ", text)))
        phones = find_phone_numbers(masked)
        r.check("truth.phone", truth["phone"] in phones, f"{row['id']}: phone {truth['phone']} not found ({phones})")
        r.check("phone.drama_doc", all(is_drama_number(p) for p in phones), f"{row['id']}: non-drama phone in document {phones}")

    def _identifiers(self, row: dict[str, Any], exp: dict[str, Any]) -> None:
        r = self.report
        truth = row["truth"]
        rid = row["id"]
        r.check("truth.sort_format", re.fullmatch(r"\d{6}", truth["sort_code"]) is not None, f"{rid}: sort code")
        r.check("truth.account_format", re.fullmatch(r"\d{8}", truth["account_number"]) is not None, f"{rid}: account")
        if truth["iban"]:
            r.check("iban.mod97", normalise_iban(truth["iban"]) == truth["iban"], f"{rid}: IBAN fails MOD-97")
        details = BankDetails.from_raw(sort_code=truth["sort_code"], account_number=truth["account_number"], iban=truth["iban"])
        consistent = details.iban_consistent_with_domestic()
        r.check("iban.consistency", consistent == exp["document"]["iban_consistent"], f"{rid}: IBAN consistency")
        intended_inconsistent = (row["fraud_class"] in ("VENDOR_ACCOUNT_TAKEOVER", "DOCUMENT_TAMPERING"))
        r.check("iban.inconsistent_only_when_intended", consistent is not False or intended_inconsistent,
                f"{rid}: IBAN inconsistent outside F3/F4")
        if truth["vat_number"]:
            valid = gb_vat_checksum_valid(truth["vat_number"])
            r.check("vat.expected", valid == exp["document"]["vat_valid"], f"{rid}: VAT validity")
            r.check("vat.invalid_only_when_intended", valid or row["fraud_class"] in ("LOOKALIKE_DOMAIN", "SPOOFED_DOMAIN"),
                    f"{rid}: invalid VAT outside F1/F2")
        r.check("phone.drama_truth", is_drama_number(truth["phone"]), f"{rid}: truth phone not a drama number")

    # ------------------------------------------------------------------------------------------------
    def _email(self, row: dict[str, Any], exp: dict[str, Any], data: bytes) -> None:
        r = self.report
        rid = row["id"]
        r.check("email.size", len(data) <= MAX_EML_BYTES, f"{rid}: {len(data)} bytes")
        message = BytesParser(policy=policy.default).parsebytes(data)
        assert isinstance(message, EmailMessage)
        defects = list(message.defects) + [d for part in message.walk() for d in part.defects]
        r.check("email.parse", not defects, f"{rid}: MIME defects {defects}")
        for name in ("From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Return-Path"):
            r.check("email.headers", message.get(name) is not None, f"{rid}: missing {name}")
        fields = _raw_headers(data)
        r.check("email.return_path_first", fields[0][0].lower() == "return-path", f"{rid}: Return-Path not first")
        received = [(i, v) for i, (n, v) in enumerate(fields) if n.lower() == "received"]
        if not r.check("email.boundary", bool(received), f"{rid}: no Received"):
            return
        boundary_index, boundary = received[0]
        match = _BOUNDARY_RE.match(boundary)
        if not r.check("email.boundary", match is not None and f"for <{AP_ADDRESS}>" in boundary,
                       f"{rid}: topmost Received not from {BOUNDARY_MTA}"):
            return
        assert match is not None
        client_ip = match.group(3)
        r.check("email.boundary_ip", in_documentation_range(client_ip), f"{rid}: connecting IP {client_ip}")
        ar_above = [n for n, _ in fields[:boundary_index] if n.lower() == "authentication-results"]
        r.check("email.no_trusted_ar", not ar_above, f"{rid}: Authentication-Results above the boundary")
        for _, value in received:
            for ip in _IPV4_RE.findall(value):
                r.check("email.received_ipv4", in_documentation_range(ip), f"{rid}: {ip} in Received")
            for a, b in _IPV6_RE.findall(value):
                ip6 = a or b
                if ip6.count(":") >= 2:
                    r.check("email.received_ipv6", in_documentation_range(ip6), f"{rid}: {ip6} in Received")
        attachments = [p for p in message.iter_attachments()]
        if r.check("email.attachment", len(attachments) == 1, f"{rid}: {len(attachments)} attachments"):
            payload = attachments[0].get_payload(decode=True)
            r.check("email.attachment_is_document", isinstance(payload, bytes) and sha256_hex(payload) == row["document_sha256"],
                    f"{rid}: attachment differs from the manifest document")
        body = message.get_body(preferencelist=("plain",))
        text = body.get_content() if body is not None else ""
        r.check("phone.drama_email", all(is_drama_number(p) for p in find_phone_numbers(text)),
                f"{rid}: non-drama phone number in email body")
        e = exp["email"]
        if not r.check("email.expectation", e is not None, f"{rid}: email without expectation"):
            return
        # DKIM, exactly as intended
        verdicts = verify_signatures(data, self.dns)
        intended = [s["result"] == "pass" for s in e["dkim"]]
        r.check("dkim.intent", verdicts == intended, f"{rid}: DKIM {verdicts} != intended {intended}")
        # SPF from the trusted boundary Received and the envelope sender
        return_path = (message.get("Return-Path") or "").strip("<> ")
        mail_from_domain = return_path.rsplit("@", 1)[-1].lower()
        spf = check_spf(self.dns, client_ip, mail_from_domain)
        r.check("spf.intent", spf.result == e["spf"] and client_ip == e["client_ip"], f"{rid}: SPF {spf.result} != {e['spf']}")
        from_domain = message["From"].addresses[0].domain.lower()
        passing = [s["d"] for s, ok in zip(e["dkim"], verdicts, strict=False) if ok and s["d"]]
        dmarc, _ = evaluate_dmarc(self.dns, from_domain, spf, passing)
        r.check("dmarc.intent", dmarc == e["dmarc"], f"{rid}: DMARC {dmarc} != {e['dmarc']}")
        ar_count = sum(1 for n, _ in fields if n.lower() == "authentication-results")
        r.check("email.untrusted_ar", ar_count == e["untrusted_auth_results"], f"{rid}: A-R count")
        registrable = registrable_domain(from_domain)
        entry = self.registry.get(registrable)
        if r.check("registry.from_domain", entry is not None, f"{rid}: {registrable} not in domain_registry.json"):
            r.check("registry.age", datetime.fromisoformat(entry["registered_on"]).date() <=
                    datetime.fromisoformat(row["submitted_at"]).date(), f"{rid}: domain registered after use")

    # ------------------------------------------------------------------------------------------------
    def _class_mechanics(self) -> None:
        r = self.report
        supplier_domains = {d for s in self.ledger["suppliers"] for d in s["domains"]}
        by_id = {row["id"]: row for row in self.rows}
        seen_hashes: dict[str, str] = {}
        seen_numbers: set[tuple[str, str]] = set()
        mule_suppliers: dict[str, set[str]] = {}
        for row in self.rows:
            cls = row["fraud_class"]
            e = self.exp[row["id"]]
            em = e["email"]
            rid = row["id"]
            if cls != "BENIGN" and cls != "DUPLICATE_OR_INFLATED":
                r.check("fraud.bank_changed", row["truth"]["bank_changed"], f"{rid}: fraud without bank change")
            if cls == "LOOKALIKE_DOMAIN" and em:
                domain = em["from_domain"]
                reference = self.suppliers[row["supplier_key"]]["domains"][0]
                r.check("f1.not_supplier", registrable_domain(domain) not in supplier_domains, f"{rid}: {domain}")
                r.check("f1.close", closeness(domain, reference) is not None, f"{rid}: {domain} not close to {reference}")
                r.check("f1.auth", em["spf"] == "pass" and em["dkim_aligned_pass"] and em["dmarc"] in ("pass", "none"),
                        f"{rid}: lookalike not authenticated")
            if cls == "SPOOFED_DOMAIN" and em:
                r.check("f2.exact_domain", em["from_domain"] in supplier_domains, f"{rid}: not the supplier's own domain")
                r.check("f2.auth", em["spf"] in ("fail", "softfail") and not em["dkim_aligned_pass"] and
                        em["dmarc"] in ("fail", "none"), f"{rid}: spoof authenticates")
            if cls in ("VENDOR_ACCOUNT_TAKEOVER",) and em:  # SPF may be permerror/neutral for misconfigured suppliers
                r.check("f3.auth", em["dkim_aligned_pass"] and em["dmarc"] in ("pass", "none") and em["spf"] != "fail",
                        f"{rid}: account takeover should authenticate")
            if cls == "VENDOR_ACCOUNT_TAKEOVER":
                key = row["truth"]["sort_code"] + row["truth"]["account_number"]
                mule_suppliers.setdefault(key, set()).add(row["supplier_key"])
            if cls == "DUPLICATE_OR_INFLATED":
                r.check("f5.no_bank_change", not row["truth"]["bank_changed"], f"{rid}: F5 changes bank details")
                if row["scenario"] == "duplicate_same_bytes":
                    r.check("f5.same_bytes", row["document_sha256"] in seen_hashes, f"{rid}: no earlier identical document")
                if row["scenario"] == "duplicate_same_number":
                    r.check("f5.same_number", (row["supplier_key"], row["truth"]["invoice_number"]) in seen_numbers,
                            f"{rid}: no earlier invoice with the same number")
                if row["scenario"] == "threshold_avoidance":
                    total = row["truth"]["total_pence"]
                    r.check("f5.threshold", HIGH_VALUE_THRESHOLD_PENCE * 0.95 <= total < HIGH_VALUE_THRESHOLD_PENCE,
                            f"{rid}: {total} not just below the threshold")
            seen_hashes.setdefault(row["document_sha256"], rid)
            seen_numbers.add((row["supplier_key"], row["truth"]["invoice_number"]))
        f3 = sum(1 for row in self.rows if row["fraud_class"] == "VENDOR_ACCOUNT_TAKEOVER")
        if f3 >= 2:
            r.check("f3.mule_reuse", any(len(v) >= 2 for v in mule_suppliers.values()), "no mule account reused across suppliers")
        f2_ar = [row for row in self.rows if row["fraud_class"] == "SPOOFED_DOMAIN" and self.exp[row["id"]]["email"] and
                 self.exp[row["id"]]["email"]["untrusted_auth_results"]]
        r.check("f2.injected_ar", bool(f2_ar), "no F2 message carries an injected Authentication-Results header")
        del by_id

    # ------------------------------------------------------------------------------------------------
    def _ocr_sample(self, count: int) -> None:
        import pypdfium2 as pdfium
        import pytesseract
        from PIL import Image

        scanned = [row for row in self.rows if self.exp[row["id"]]["document"]["scan"]][:count]
        hits = total = 0
        for row in scanned:
            data = (self.corpus / row["document"]).read_bytes()
            if row["media_type"] == "application/pdf":
                doc = pdfium.PdfDocument(data)
                image = doc[0].render(scale=OCR_DPI / 72).to_pil()
                doc.close()
            else:
                image = Image.open(io.BytesIO(data))
            text = pytesseract.image_to_string(image)
            compact = re.sub(r"\s+", "", text)
            truth = row["truth"]
            for value in (truth["account_number"], truth["invoice_number"].replace(" ", "")):
                total += 1
                hits += value in compact
            total += 1
            hits += any(v.replace(" ", "") in compact for v in money_variants(truth["total_pence"]))
        rate = hits / total if total else 1.0
        self.report.stats["ocr"] = {"documents": len(scanned), "fields": total, "recovered": hits, "rate": round(rate, 3)}
        self.report.check("ocr.legible", rate >= 0.9, f"OCR recovered only {hits}/{total} key fields")


def _summary(report: Report) -> Iterable[str]:
    yield f"checks run: {sum(report.checks.values())} across {len(report.checks)} rules"
    for key, value in report.stats.items():
        yield f"{key}: {value}"
    if report.failures:
        yield f"FAILURES ({len(report.failures)}):"
        yield from (f"  {f}" for f in report.failures[:200])
    else:
        yield "all checks passed"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a generated PayCheck corpus.")
    parser.add_argument("root", type=Path, help="directory containing fixtures/ and corpus/ (e.g. data)")
    parser.add_argument("--ocr", type=int, default=0, help="OCR this many scanned documents with tesseract")
    args = parser.parse_args(argv)
    report = Validator(args.root, ocr=args.ocr).run()
    for line in _summary(report):
        print(line)
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())
