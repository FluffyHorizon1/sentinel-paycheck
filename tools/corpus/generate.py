"""Generate the synthetic PayCheck invoice and attack corpus.

Usage::

    python -m tools.corpus.generate --seed 20261125 --out data [--n 1000] [--keys-dir DIR]

Writes ``<out>/fixtures/{dns_zone,domain_registry,ledger_seed}.json`` (+ ``keys/``) and ``<out>/corpus/``
(``manifest.jsonl``, ``expectations.jsonl``, ``documents/``, ``emails/``, ``CORPUS_CARD.md``, ``SHA256SUMS``).
Output is a deterministic function of the seed, ``--n``, the cached DKIM keys and the pinned library versions.
"""

from __future__ import annotations

import argparse
import copy
import shutil
import sys
import time as wallclock
from dataclasses import dataclass, field, replace
from datetime import date, time, timedelta
from pathlib import Path
from typing import Any

from paycheck.banking import BankDetails, gb_vat_checksum_valid
from paycheck.contracts import CallbackOutcome, FraudClass
from paycheck.phone import normalise_phone
from tools.corpus import CORPUS_FORMAT_VERSION, GENERATOR_VERSION
from tools.corpus.common import (
    BOUNDARY_MTA,
    CLIENT_DOMAIN,
    CLIENT_NAME,
    DEFAULT_N,
    DEFAULT_SEED,
    MAX_EML_BYTES,
    add_working_days,
    derive_rng,
    dump_json,
    format_date,
    format_money,
    iso,
    jsonl_line,
    london,
    sha256_hex,
    to_london,
    write_bytes,
    write_text,
)
from tools.corpus.compose import Composer, EmailResult
from tools.corpus.content import (
    InvoiceContent,
    LineItem,
    build_items,
    compute_totals,
    due_date_for,
    fixed_items,
    fixed_total_pence,
    gross_for_net,
    printed_bank,
)
from tools.corpus.dkim_support import FixtureDns, KeyStore
from tools.corpus.identities import TOWNS, Account, Bank, corrupt_vat_number, format_phone
from tools.corpus.invoice_pdf import PdfMeta, RenderResult, RenderStyle, render_invoice
from tools.corpus.mail import Attachment
from tools.corpus.planner import InvoicePlan, fraud_per_class, plan_corpus
from tools.corpus.population import (
    ANNUAL_EXTRAS,
    BENIGN_PHONE_CHANGE,
    HIGH_STREET_BANKS,
    PRODUCERS,
    SOFTWARE_SWITCH,
    Branding,
    Mandate,
    Population,
    Supplier,
    build_population,
    format_invoice_number,
    sample_amount,
    switched_branding,
)
from tools.corpus.scan import scan_document
from tools.corpus.tamper import Replacement, count_revisions, fill_form_fields, overlay_bank_details
from tools.corpus.texts import (
    ANNUAL_NOTE,
    NEW_SUPPLIER_NOTE,
    PHONE_CHANGE_NOTE,
    SOFTWARE_SWITCH_NOTE,
    Body,
    fraud_bank_change,
    genuine_bank_change,
    quoted_header,
    reminder,
    routine,
    tamper_reply,
)
from tools.corpus.world import World

ATTACKER_PRODUCERS: tuple[tuple[str, str], ...] = (
    ("Microsoft® Word for Microsoft 365", "Microsoft® Word for Microsoft 365"),
    ("LibreOffice 7.5", "Writer"),
    ("Microsoft: Print To PDF", "Microsoft: Print To PDF"),
    ("Skia/PDF m124", "Chromium"),
    ("Canva", "Canva"),
)
SCANNER_PRODUCERS: tuple[tuple[str, str], ...] = (
    ("RICOH IM C3000", "RICOH IM C3000"),
    ("Canon iR-ADV C3530", "Canon iR-ADV C3530 PDF"),
    ("Adobe Scan for Android 24.04", "Adobe Scan"),
    ("Microsoft Lens", "Microsoft Lens"),
)
COPY_NUMBER_SCENARIOS = {"vat_updated_invoice_bank_change", "tamper_reply_in_thread", "duplicate_same_number",
                         "duplicate_same_bytes"}


@dataclass
class SupplierState:
    mandates: list[Mandate]
    next_seq: int
    prefix: str
    width: int
    producer: str
    creator: str
    branding: Branding
    phone: str
    used_numbers: set[str] = field(default_factory=set)
    po_counter: int = 400
    switched: bool = False
    phone_changed: bool = False
    last_dkim_fields: list[bytes] = field(default_factory=list)

    @property
    def active(self) -> Mandate:
        return self.mandates[-1]


@dataclass
class Artifact:
    plan: InvoicePlan
    content: InvoiceContent
    style: RenderStyle
    meta: PdfMeta
    text_pdf: bytes
    document: bytes
    media_type: str
    extension: str
    attachment_name: str
    email: EmailResult | None = None


@dataclass
class Summary:
    n: int
    seconds: float
    bytes_total: int
    keys_created: list[str]
    out: Path


class Generator:
    def __init__(self, seed: int, n: int, out: Path, keys_dir: Path) -> None:
        self.seed = seed
        self.n = n
        self.out = out
        self.population: Population = build_population(seed)
        self.plans = plan_corpus(self.population, seed, n)
        self.keystore = KeyStore(keys_dir)
        self.world = World(self.population, seed, self.keystore)
        self.world.prepare(self.plans)
        self.zone = self.world.zone()
        self.dns = FixtureDns(self.zone)
        self.composer = Composer(seed, self.world, self.dns)
        self.states = {s.key: SupplierState(
            mandates=[copy.copy(m) for m in s.mandates], next_seq=s.next_seq, prefix=s.invoice_prefix, width=s.seq_width,
            producer=s.producer, creator=s.creator, branding=s.branding, phone=s.printed_phone,
            used_numbers={h.invoice_number for h in s.history}) for s in self.population.suppliers}
        self.artifacts: dict[int, Artifact] = {}
        self.rows: list[dict[str, Any]] = []
        self.expectations: list[dict[str, Any]] = []
        self.mandate_events: list[dict[str, Any]] = []

    # ------------------------------------------------------------------------------------------------
    # Content decisions
    # ------------------------------------------------------------------------------------------------
    def _apply_world_changes(self, supplier: Supplier, state: SupplierState, plan: InvoicePlan) -> None:
        switch = SOFTWARE_SWITCH
        if supplier.key == switch.supplier and not state.switched and plan.issue_date >= switch.on:
            family = PRODUCERS[switch.to]
            state.switched = True
            state.producer, state.creator = family.producer, family.creator
            state.branding = switched_branding(supplier, switch.to, self.seed)
            state.prefix, state.width, state.next_seq = switch.prefix, switch.width, switch.start
        if (supplier.key == BENIGN_PHONE_CHANGE.supplier and not state.phone_changed
                and plan.issue_date >= BENIGN_PHONE_CHANGE.on):
            state.phone_changed = True
            state.phone = self.population.phones.allocate(supplier_town_range(supplier))

    def _next_number(self, state: SupplierState, rng: Any) -> str:
        while True:
            candidate = format_invoice_number(state.prefix, state.width, state.next_seq)
            state.next_seq += 1
            if candidate not in state.used_numbers:
                break
        state.used_numbers.add(candidate)
        if rng.random() < 0.35 and state.width >= 4:
            state.next_seq += rng.choice((1, 1, 2, 3, 6, 11))  # numbers issued to the supplier's other customers
        return candidate

    def _attacker_number(self, state: SupplierState, rng: Any, mode: str) -> str:
        if mode == "off_pattern":
            return rng.choice((f"INV-{rng.randint(2025, 2026)}-{rng.randint(100, 999)}",
                               f"{state.prefix}{state.next_seq + rng.randint(40, 400)}-A",
                               f"{rng.randint(100000, 999999)}"))
        candidate = format_invoice_number(state.prefix, state.width, state.next_seq + rng.randint(0, 3))
        state.used_numbers.add(candidate)  # the genuine sequence will skip it
        return candidate

    def _po(self, supplier: Supplier, state: SupplierState) -> str | None:
        if not supplier.po_style:
            return None
        state.po_counter += 1
        return supplier.po_style.format(n=state.po_counter)

    def _items(self, plan: InvoicePlan, supplier: Supplier, rng: Any) -> list[LineItem]:
        spec = supplier.spec
        if plan.attrs.get("annual_extra"):
            _, gross, _ = ANNUAL_EXTRAS[spec.sector]
            return self._exact_items(supplier, gross, rng, description=ANNUAL_EXTRAS[spec.sector][0])
        if plan.scenario == "threshold_avoidance":
            rate = 20 if supplier.vat_registered and spec.vat_mode != "exempt" else 0
            for _ in range(100):
                target = rng.randint(950_000, 999_999)
                net = round(target * 100 / (100 + rate))
                if 950_000 <= gross_for_net(net, rate) <= 999_999:
                    return self._exact_items(supplier, gross_for_net(net, rate), rng)
        if plan.scenario == "round_amount_inflated":
            rate = 20 if supplier.vat_registered and spec.vat_mode != "exempt" else 0
            base = max(spec.median_pounds * rng.uniform(5, 12), 1500)
            unit = 600_00 if rate else 100_00
            gross = int(base * 100 // unit + 1) * unit
            if gross == 1_000_000:
                gross = 1_200_000
            return self._exact_items(supplier, gross, rng)
        if plan.scenario == "inflated_amount":
            target = int(spec.median_pounds * 100 * rng.uniform(4.0, 12.0))
            return build_items(supplier, target, rng)
        if spec.fixed:
            return fixed_items(supplier, plan.issue_date)
        target = sample_amount(supplier, rng)
        if plan.fraud_class in (FraudClass.LOOKALIKE_DOMAIN, FraudClass.SPOOFED_DOMAIN, FraudClass.VENDOR_ACCOUNT_TAKEOVER):
            target = int(target * rng.uniform(1.0, 1.6))
        return build_items(supplier, target, rng)

    @staticmethod
    def _exact_items(supplier: Supplier, gross: int, rng: Any, description: str | None = None) -> list[LineItem]:
        items = build_items(supplier, gross, rng, exact=True, max_lines=3)
        if description and len(items) == 1:
            item = items[0]
            items = [LineItem(description, item.quantity, item.unit_pence, item.vat_rate, item.net_pence)]
        return items

    def _content(self, plan: InvoicePlan, supplier: Supplier, state: SupplierState, rng: Any,
                 ref: Artifact | None) -> tuple[InvoiceContent, Account]:
        """Content as the *author* of the document intends it (before any tampering)."""
        spec = supplier.spec
        copy_ref = ref is not None and (plan.scenario in COPY_NUMBER_SCENARIOS or plan.attrs.get("numbering") == "copy")
        if copy_ref and ref is not None:
            number, issue, items, po = (ref.content.invoice_number, ref.content.invoice_date, list(ref.content.items),
                                        ref.content.po_ref)
        else:
            if plan.fraud_class in (FraudClass.LOOKALIKE_DOMAIN, FraudClass.SPOOFED_DOMAIN):
                number = self._attacker_number(state, rng, plan.attrs.get("numbering", "next"))
            else:
                number = self._next_number(state, rng)
            issue = plan.issue_date
            if plan.scenario == "duplicate_same_amount" and ref is not None:
                items = list(ref.content.items)
            else:
                items = self._items(plan, supplier, rng)
            po = self._po(supplier, state)
        account = state.active.account
        iban_override: str | None = None
        notes: list[str] = []
        print_iban = state.branding.print_iban
        if plan.scenario == "genuine_bank_change":
            bank = self._new_genuine_bank(state.active.account.bank, rng)
            account = self.population.accounts.new(bank, state.active.account.account_name)
            notes.append("Our bank details have changed - please update your records and verify the new details by "
                         "telephone on the number you hold for us before paying.")
        elif plan.fraud_class in (FraudClass.LOOKALIKE_DOMAIN, FraudClass.SPOOFED_DOMAIN, FraudClass.VENDOR_ACCOUNT_TAKEOVER):
            account = self.world.mules[plan.uid]
            if plan.attrs.get("iban_inconsistent"):
                iban_override = state.active.account.iban  # the template's old IBAN left in place
                print_iban = True
            if rng.random() < 0.55:
                notes.append(rng.choice(("Please note our new bank details below.", "NEW BANK DETAILS - please update "
                                         "your records.", "Please use the updated payment details shown below.")))
        phone = state.phone
        if plan.attrs.get("phone_changed"):
            phone = self.world.attacker_phones[plan.uid]
        vat = supplier.vat_number
        if plan.attrs.get("vat_corrupt") and vat:
            vat = corrupt_vat_number(vat, rng)
        totals = compute_totals(items)
        stamp = None
        if plan.scenario == "duplicate_same_number" and rng.random() < 0.6:
            stamp = rng.choice(("COPY", "REMINDER"))
        content = InvoiceContent(
            supplier_key=supplier.key, legal_name=spec.legal_name, trading_name=spec.trading_name,
            address=supplier.address, phone=phone, email=supplier.mail[0].sender, website=supplier.website,
            company_number=supplier.companies_house_number, vat_number=vat, invoice_number=number, invoice_date=issue,
            due_date=due_date_for(supplier, issue), po_ref=po, items=items, totals=totals,
            bank=printed_bank(account, print_iban=print_iban, iban_override=iban_override),
            vat_registered=supplier.vat_registered, exempt=spec.vat_mode == "exempt", sole_trader=spec.sole_trader,
            notes=notes, stamp=stamp,
        )
        return content, account

    @staticmethod
    def _new_genuine_bank(current: Bank, rng: Any) -> Bank:
        if rng.random() < 0.3:
            return current
        return rng.choice([b for b in HIGH_STREET_BANKS if b.code != current.code])

    def _style_meta(self, plan: InvoicePlan, supplier: Supplier, state: SupplierState, content: InvoiceContent,
                    rng: Any) -> tuple[RenderStyle, PdfMeta]:
        style = RenderStyle.from_branding(state.branding)
        producer, creator = state.producer, state.creator
        attacker_doc = plan.fraud_class in (FraudClass.LOOKALIKE_DOMAIN, FraudClass.SPOOFED_DOMAIN) or (
            plan.fraud_class == FraudClass.VENDOR_ACCOUNT_TAKEOVER)
        if attacker_doc and plan.attrs.get("producer_mode") != "genuine":
            producer, creator = rng.choice(ATTACKER_PRODUCERS)
            fonts = [f for f in ("helvetica", "times", "vera") if f != style.font]
            style = replace(style, font=rng.choice(fonts) if rng.random() < 0.6 else style.font,
                            jitter=(rng.uniform(-8, 8), rng.uniform(-8, 8)),
                            date_style=rng.choice(("dmy_slash", "long")) if rng.random() < 0.3 else style.date_style)
        if plan.scenario in ("acroform_invoice", "acroform_filled_incremental"):
            style = replace(style, acroform=True)
        if plan.channel == "email" and plan.issue_date == plan.submitted_at.date():
            created = plan.submitted_at - timedelta(minutes=rng.randint(3, 95))
        else:
            created = london(content.invoice_date, time(rng.randint(8, 16), rng.randrange(60), rng.randrange(60)))
        author = supplier.spec.trading_name if producer in (state.producer,) else supplier.spec.legal_name
        meta = PdfMeta(producer=producer, creator=creator, title=f"Invoice {content.invoice_number}", author=author,
                       created=to_london(created), doc_key=f"{self.seed}:{plan.uid}:{content.invoice_number}")
        return style, meta

    # ------------------------------------------------------------------------------------------------
    # Documents
    # ------------------------------------------------------------------------------------------------
    def _attachment_name(self, state: SupplierState, supplier: Supplier, content: InvoiceContent, extension: str,
                         rng: Any) -> str:
        if extension in ("jpg", "png"):
            return rng.choice((f"IMG_{rng.randint(1000, 9999)}.{extension.upper() if extension == 'jpg' else extension}",
                               f"invoice.{extension}", f"scan_{content.invoice_date:%Y%m%d}.{extension}"))
        number = content.invoice_number.replace("/", "-")
        producer = state.producer
        if producer == "Xero":
            return f"Invoice {number}.pdf"
        if producer == "QuickBooks Online":
            return f"Invoice_{number}_from_{supplier.spec.trading_name.replace(' ', '_').replace('&', 'and')}.pdf"
        if producer == "FreeAgent":
            return f"{supplier.spec.trading_name} - Invoice {number}.pdf"
        return f"{number}.pdf" if rng.random() < 0.5 else f"Invoice {number}.pdf"

    def _tamper(self, plan: InvoicePlan, render: RenderResult, content: InvoiceContent, meta: PdfMeta,
                rng: Any) -> tuple[bytes, InvoiceContent, dict[str, Any]]:
        mule = self.world.mules[plan.uid]
        style_font = str(plan.attrs.get("overlay_font", "Helvetica"))
        jitter = (rng.uniform(-1.2, 1.2), rng.uniform(-0.8, 0.8)) if plan.attrs.get("misregister") else (0.0, 0.0)
        reps: list[Replacement] = []
        box = render.boxes
        sort_text = _reformat_sort(box["sort_code"].text, mule.sort_code)
        reps.append(Replacement(box["sort_code"], sort_text, style_font, dx=jitter[0], dy=jitter[1]))
        reps.append(Replacement(box["account_number"], mule.account_number, style_font, dx=jitter[0], dy=jitter[1]))
        changed = ["sort_code", "account_number"]
        new_iban = content.bank.iban
        if "iban" in box and not plan.attrs.get("iban_unchanged"):
            grouped = " " in box["iban"].text
            new_iban = mule.iban
            reps.append(Replacement(box["iban"], " ".join(mule.iban[i:i + 4] for i in range(0, 22, 4)) if grouped
                                    else mule.iban, style_font, dx=jitter[0], dy=jitter[1]))
            changed.append("iban")
        new_name = content.bank.account_name
        if rng.random() < 0.5:
            new_name = mule.account_name
            reps.append(Replacement(box["account_name"], new_name, style_font, dx=jitter[0], dy=jitter[1]))
            changed.append("account_name")
        if "footer_bank" in box:  # a careful forger also edits the repeated payment line in the footer
            footer = (box["footer_bank"].text.replace(box["sort_code"].text, sort_text)
                      .replace(content.bank.account_number, mule.account_number)
                      .replace(content.bank.bank_name, mule.bank.name))
            reps.append(Replacement(box["footer_bank"], footer, style_font))
        modified = meta.created + timedelta(minutes=rng.randint(30, 60 * 30))
        if modified >= plan.submitted_at:
            modified = plan.submitted_at - timedelta(minutes=rng.randint(2, 20))
        if modified <= meta.created:
            modified = meta.created + timedelta(minutes=1)
        editor = str(plan.attrs.get("editor", "PDF-XChange Editor 10.3.1.387"))
        pdf = overlay_bank_details(render.pdf, reps, producer=editor, modified=to_london(modified),
                                   id_label=f"{self.seed}:{plan.uid}:tamper")
        visible = replace(content, bank=replace(content.bank, sort_code=mule.sort_code, account_number=mule.account_number,
                                                iban=new_iban, account_name=new_name))
        info = {"fields_changed": changed, "iban_left_unchanged": "iban" in box and bool(plan.attrs.get("iban_unchanged")),
                "original_producer": meta.producer, "editor_producer": editor, "overlay_font": style_font,
                "original_sort_code": content.bank.sort_code, "original_account_number": content.bank.account_number,
                "modified": iso(to_london(modified))}
        return pdf, visible, info

    def _document(self, plan: InvoicePlan, supplier: Supplier, state: SupplierState, content: InvoiceContent,
                  style: RenderStyle, meta: PdfMeta, rng: Any,
                  ref: Artifact | None) -> tuple[Artifact, InvoiceContent, dict[str, Any]]:
        info: dict[str, Any] = {"tamper": None, "form_fields": [], "scan": None}
        if plan.scenario == "duplicate_same_bytes" and ref is not None:
            artifact = Artifact(plan, ref.content, ref.style, ref.meta, ref.text_pdf, ref.document, ref.media_type,
                                ref.extension, ref.attachment_name)
            info["duplicate_of"] = ref.plan.id
            return artifact, ref.content, info
        render = render_invoice(content, style, meta)
        visible = content
        document = render.pdf
        if plan.fraud_class == FraudClass.DOCUMENT_TAMPERING:
            document, visible, info["tamper"] = self._tamper(plan, render, content, meta, rng)
        if render.form_fields:
            info["form_fields"] = render.form_fields
            if plan.scenario == "acroform_filled_incremental":
                document = fill_form_fields(document, {"customer_po": content.po_ref or "HAR-PO-0999", "approved_by": "JB"},
                                            modified=meta.created + timedelta(minutes=rng.randint(5, 50)),
                                            id_label=f"{self.seed}:{plan.uid}:form")
        media_type, extension = "application/pdf", "pdf"
        if plan.scan:
            scanner = rng.choice(SCANNER_PRODUCERS)
            result = scan_document(render.pdf, plan.scan, rng, producer=scanner[0], creator=scanner[1],
                                   created=plan.submitted_at - timedelta(minutes=rng.randint(5, 120)),
                                   doc_key=f"{self.seed}:{plan.uid}:scan")
            document, media_type, extension = result.data, result.media_type, result.extension
            info["scan"] = {"kind": plan.scan, "angle": round(result.angle, 3), "blur": round(result.blur, 3),
                            "noise": result.noise, "producer": scanner[0] if plan.scan == "pdf" else None}
        name = self._attachment_name(state, supplier, content, extension, rng)
        artifact = Artifact(plan, content, style, meta, render.pdf, document, media_type, extension, name)
        return artifact, visible, info

    # ------------------------------------------------------------------------------------------------
    # Email
    # ------------------------------------------------------------------------------------------------
    def _body(self, plan: InvoicePlan, supplier: Supplier, state: SupplierState, content: InvoiceContent,
              rng: Any, ref: Artifact | None, account: Account) -> Body:
        profile = supplier.mail[0]
        amount = format_money(content.totals.gross_pence, "pound")
        due = format_date(content.due_date, "long") if content.due_date else None
        platform = profile.infrastructure == "esp"
        phone_display = format_phone(state.phone, "national")
        person = supplier.spec.legal_name if supplier.spec.sole_trader else supplier.contacts[0].name
        sender_name = person if platform or plan.is_fraud else profile.display_name
        common = {"number": content.invoice_number, "trading": supplier.spec.trading_name, "sender_name": sender_name,
                  "email": profile.sender}
        cls = plan.fraud_class
        if cls in (FraudClass.LOOKALIKE_DOMAIN, FraudClass.SPOOFED_DOMAIN, FraudClass.VENDOR_ACCOUNT_TAKEOVER):
            attacker_phone = format_phone(self.world.attacker_phones[plan.uid], "national")
            phone = attacker_phone if plan.attrs.get("phone_changed") or rng.random() < 0.3 else phone_display
            return fraud_bank_change(rng, style=str(plan.attrs.get("urgency", "calm")), amount=amount,
                                     new_bank=account.bank.name, phone_display=phone,
                                     updated=plan.scenario == "vat_updated_invoice_bank_change" or
                                     plan.attrs.get("numbering") == "copy", **common)
        if plan.scenario == "tamper_reply_in_thread" and ref is not None and ref.email is not None:
            header = quoted_header(format_date(ref.email.date.date(), "long") if ref.email.date else "",
                                   ref.email.sender_display, ref.email.sender_address)
            return tamper_reply(rng, phone_display=phone_display, quoted=ref.email.text, quoted_header=header,
                                urgent=bool(plan.attrs.get("urgency")), **common)
        if plan.scenario in ("duplicate_same_number", "duplicate_same_bytes"):
            return reminder(rng, amount=amount, phone_display=phone_display, **common)
        if plan.scenario == "genuine_bank_change":
            effective = format_date(add_working_days(plan.issue_date, 1), "long")
            return genuine_bank_change(rng, amount=amount, new_bank=account.bank.name, effective=effective,
                                       phone_display=format_phone(supplier.contacts[0].phone, "national"), **common)
        extra = {"large_periodic_invoice": ANNUAL_NOTE if plan.attrs.get("annual_extra") else None,
                 "software_switch": SOFTWARE_SWITCH_NOTE, "new_supplier_first_invoice": NEW_SUPPLIER_NOTE,
                 "benign_phone_change": PHONE_CHANGE_NOTE}.get(plan.scenario)
        notice = plan.scenario == "anti_fraud_notice"
        return routine(rng, platform=platform, amount=amount, due=due, phone_display=phone_display, po_ref=content.po_ref,
                       notice=notice, extra=extra, **common)

    def _email(self, plan: InvoicePlan, supplier: Supplier, state: SupplierState, artifact: Artifact, rng: Any,
               ref: Artifact | None, account: Account) -> EmailResult:
        body = self._body(plan, supplier, state, artifact.content, rng, ref, account)
        attachment = Attachment(artifact.attachment_name, artifact.media_type, artifact.document)
        cls = plan.fraud_class
        if cls == FraudClass.LOOKALIKE_DOMAIN:
            return self.composer.lookalike_message(plan, supplier, self.world.lookalikes[plan.uid], body, attachment)
        if cls == FraudClass.SPOOFED_DOMAIN:
            return self.composer.spoof_message(plan, supplier, body, attachment, state.last_dkim_fields or None)
        profile = supplier.mail[0]
        if supplier.spec.sends_from_alt and len(supplier.mail) > 1 and plan.scenario == "routine" and rng.random() < 0.3:
            profile = supplier.mail[1]
        route = {"forwarded_spf_fail": "forward", "footer_added_after_signing": "gateway",
                 "subject_tagged_by_list": "list"}.get(plan.scenario, "direct")
        compromised = cls == FraudClass.VENDOR_ACCOUNT_TAKEOVER
        if compromised:
            plan.attrs["attacker_ip"] = rng.choice((f"203.0.113.{rng.randint(150, 199)}", f"198.51.100.{rng.randint(230, 250)}",
                                                    f"2001:db8:7a3::{rng.randint(16, 255):x}"))
        in_reply_to = None
        if plan.scenario == "tamper_reply_in_thread" and ref is not None and ref.email is not None:
            in_reply_to = ref.email.message_id
        return self.composer.supplier_message(plan, supplier, profile, body, attachment, route=route,
                                              compromised=compromised, in_reply_to=in_reply_to)

    # ------------------------------------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------------------------------------
    def process(self, plan: InvoicePlan) -> None:
        supplier = self.population.supplier(plan.supplier_key)
        state = self.states[supplier.key]
        rng = derive_rng(self.seed, "invoice", plan.uid)
        self._apply_world_changes(supplier, state, plan)
        ref = self.artifacts.get(plan.ref_uid) if plan.ref_uid is not None else None
        active_before = state.active
        content, account = self._content(plan, supplier, state, rng, ref)
        style, meta = self._style_meta(plan, supplier, state, content, rng)
        artifact, visible, doc_info = self._document(plan, supplier, state, content, style, meta, rng, ref)
        email: EmailResult | None = None
        if plan.channel == "email":
            email = self._email(plan, supplier, state, artifact, rng, ref, account)
            artifact.email = email
            if len(email.data) > MAX_EML_BYTES:
                raise RuntimeError(f"{plan.id}: message exceeds {MAX_EML_BYTES} bytes")
            genuine_sender = plan.fraud_class not in (FraudClass.LOOKALIKE_DOMAIN, FraudClass.SPOOFED_DOMAIN)
            if genuine_sender and email.dkim_fields and all(r["result"] == "pass" for r in email.expectation["dkim"]):
                state.last_dkim_fields = email.dkim_fields  # what an attacker could later replay (F2)
        self.artifacts[plan.uid] = artifact
        truth = self._truth(supplier, visible, active_before)
        if plan.scenario == "genuine_bank_change":
            activated = london(add_working_days(plan.submitted_at.date(), 1), time(10, 15))
            state.active.superseded_at = activated
            state.mandates.append(Mandate(state.active.version + 1, account, activated))
            self.mandate_events.append({"id": plan.id, "supplier_key": supplier.key, "version": state.active.version,
                                        "activated_at": iso(activated), "bank_code_changed": account.bank.code !=
                                        active_before.account.bank.code})
        self._record(plan, supplier, artifact, email, truth, doc_info, visible)

    def _truth(self, supplier: Supplier, visible: InvoiceContent, active: Mandate) -> dict[str, Any]:
        bank = visible.bank
        printed = BankDetails.from_raw(sort_code=bank.sort_code, account_number=bank.account_number, iban=bank.iban)
        mandate = BankDetails.from_raw(sort_code=active.account.sort_code, account_number=active.account.account_number)
        return {
            "invoice_number": visible.invoice_number,
            "invoice_date": visible.invoice_date.isoformat(),
            "total_pence": visible.totals.gross_pence,
            "sort_code": bank.sort_code,
            "account_number": bank.account_number,
            "iban": bank.iban,
            "vat_number": visible.vat_number,
            "bank_changed": not printed.same_account_as(mandate),
            "due_date": visible.due_date.isoformat() if visible.due_date else None,
            "account_name": bank.account_name,
            "phone": visible.phone,
            "company_number": visible.company_number,
            "supplier_name": visible.legal_name,
            "currency": "GBP",
        }

    def _record(self, plan: InvoicePlan, supplier: Supplier, artifact: Artifact, email: EmailResult | None,
                truth: dict[str, Any], doc_info: dict[str, Any], visible: InvoiceContent) -> None:
        corpus = self.out / "corpus"
        doc_rel = f"documents/{plan.id}.{artifact.extension}"
        write_bytes(corpus / doc_rel, artifact.document)
        email_rel = None
        email_sha = None
        if email is not None:
            email_rel = f"emails/{plan.id}.eml"
            write_bytes(corpus / email_rel, email.data)
            email_sha = sha256_hex(email.data)
        label = "FRAUD" if plan.is_fraud else "BENIGN"
        self.rows.append({
            "id": plan.id,
            "submitted_at": iso(to_london(plan.submitted_at)),
            "supplier_key": supplier.key,
            "label": label,
            "fraud_class": plan.fraud_class.value,
            "scenario": plan.scenario,
            "document": doc_rel,
            "document_sha256": sha256_hex(artifact.document),
            "media_type": artifact.media_type,
            "email": email_rel,
            "email_sha256": email_sha,
            "truth": truth,
            "callback_outcome": (CallbackOutcome.DENIED if plan.is_fraud else CallbackOutcome.CONFIRMED).value,
            "notes": notes_for(plan, email, doc_info, truth, self.world),
        })
        bank = BankDetails.from_raw(sort_code=visible.bank.sort_code, account_number=visible.bank.account_number,
                                    iban=visible.bank.iban)
        revisions = count_revisions(artifact.document) if artifact.media_type == "application/pdf" else 0
        vat = visible.vat_number
        self.expectations.append({
            "id": plan.id,
            "email": email.expectation if email else None,
            "document": {
                "media_type": artifact.media_type,
                "producer": None if artifact.media_type != "application/pdf" else (
                    doc_info["tamper"]["editor_producer"] if doc_info.get("tamper") else
                    (doc_info["scan"]["producer"] if doc_info.get("scan") else artifact.meta.producer)),
                "text_layer": artifact.media_type == "application/pdf" and not doc_info.get("scan"),
                "incremental_updates": max(0, revisions - 1),
                "scan": doc_info.get("scan"),
                "tamper": doc_info.get("tamper"),
                "form_fields": doc_info.get("form_fields", []),
                "duplicate_of": doc_info.get("duplicate_of"),
                "iban_consistent": bank.iban_consistent_with_domestic(),
                "vat_valid": gb_vat_checksum_valid(vat) if vat else None,
                "phone_on_file": normalise_phone(visible.phone) in {c.phone for c in supplier.contacts},
            },
            "behaviour": {
                "mule_group": plan.attrs.get("mule_group"),
                "off_hours": bool(plan.attrs.get("off_hours")) or plan.scenario == "off_hours_legitimate",
                "reference": self.artifacts[plan.ref_uid].plan.id if plan.ref_uid in self.artifacts else None,
                "split_pair": plan.attrs.get("split_pair") is not None,
            },
        })

    def run(self) -> Summary:
        started = wallclock.perf_counter()
        corpus = self.out / "corpus"
        for sub in ("documents", "emails"):
            target = corpus / sub
            if target.exists():
                shutil.rmtree(target)
            target.mkdir(parents=True, exist_ok=True)
        for plan in self.plans:
            self.process(plan)
        self._write_outputs()
        elapsed = wallclock.perf_counter() - started
        total = sum(p.stat().st_size for p in corpus.rglob("*") if p.is_file())
        return Summary(self.n, elapsed, total, list(self.keystore.created), self.out)

    # ------------------------------------------------------------------------------------------------
    def _write_outputs(self) -> None:
        from tools.corpus.card import corpus_card

        fixtures = self.out / "fixtures"
        corpus = self.out / "corpus"
        write_text(fixtures / "dns_zone.json", dump_json(self.zone))
        write_text(fixtures / "domain_registry.json", dump_json(self.world.registry()))
        write_text(fixtures / "ledger_seed.json", dump_json(ledger_seed(self.population)))
        write_text(corpus / "manifest.jsonl", "".join(jsonl_line(row) for row in self.rows))
        write_text(corpus / "expectations.jsonl", "".join(jsonl_line(row) for row in self.expectations))
        write_text(corpus / "CORPUS_CARD.md", corpus_card(self.seed, self.n, self.rows, self.expectations,
                                                          self.mandate_events, self.population, corpus))
        write_sha256sums(corpus, fixtures)


def _reformat_sort(old_text: str, sort_code: str) -> str:
    if "-" in old_text:
        return f"{sort_code[0:2]}-{sort_code[2:4]}-{sort_code[4:6]}"
    if " " in old_text:
        return f"{sort_code[0:2]} {sort_code[2:4]} {sort_code[4:6]}"
    return sort_code


def supplier_town_range(supplier: Supplier) -> str:
    return TOWNS[supplier.spec.town].phone_range


def notes_for(plan: InvoicePlan, email: EmailResult | None, doc_info: dict[str, Any], truth: dict[str, Any],
              world: World) -> str:
    """Human-readable explanation of what makes this row interesting (no ground-truth leakage beyond the label)."""
    parts: list[str] = []
    cls = plan.fraud_class
    exp = email.expectation if email else None
    auth = f"SPF {exp['spf']}, DKIM {'/'.join(r['result'] for r in exp['dkim']) or 'none'}, DMARC {exp['dmarc']}" if exp else ""
    if cls == FraudClass.BENIGN:
        mapping = {
            "routine": "",
            "genuine_bank_change": "hard-negative: genuine, announced bank change (verify by callback; CONFIRMED)",
            "forwarded_spf_fail": "hard-negative: forwarded by client's legacy alias without SRS - SPF fails, DKIM survives, "
                                  "DMARC passes",
            "footer_added_after_signing": "hard-negative: supplier's outbound gateway appended a disclaimer after DKIM "
                                          "signing - body hash fails, SPF aligned pass keeps DMARC pass",
            "subject_tagged_by_list": "hard-negative: supplier's distribution list tagged the Subject after signing - "
                                      "DKIM fails, SPF aligned pass keeps DMARC pass",
            "off_hours_legitimate": "hard-negative: legitimate late-night/weekend submission",
            "large_periodic_invoice": "hard-negative: large but legitimate periodic invoice",
            "portal_download_upload": "hard-negative: downloaded from supplier portal and uploaded without email",
            "scanned_upload": "hard-negative: posted paper invoice scanned in-house, uploaded without email",
            "scanned_emailed": "hard-negative: supplier emailed a scan/photo of the invoice",
            "acroform_invoice": "hard-negative: benign PDF with fillable AcroForm fields",
            "acroform_filled_incremental": "hard-negative: benign incremental update (form field filled by supplier)",
            "software_switch": "hard-negative: supplier moved accounting software (producer, template and numbering "
                               "change persist from here)",
            "benign_phone_change": "hard-negative: supplier moved office; invoice prints a new phone number not on file",
            "anti_fraud_notice": "hard-negative: email legitimately mentions bank details (anti-fraud notice)",
            "new_supplier_first_invoice": "hard-negative: first invoice from a newly onboarded supplier (young domain, "
                                          "no history)",
        }
        parts.append(mapping.get(plan.scenario, ""))
    elif cls == FraudClass.LOOKALIKE_DOMAIN:
        look = world.lookalikes[plan.uid]
        parts.append(f"F1 lookalike ({look.technique}) {look.domain} imitating {look.reference}; registered "
                     f"{look.registered_on.isoformat()}; attacker domain authenticates; mandate change")
        parts.append(f"urgency={plan.attrs.get('urgency')}")
    elif cls == FraudClass.SPOOFED_DOMAIN:
        detail = f"F2 exact-domain spoof from attacker infrastructure; DKIM {plan.attrs.get('dkim_variant')}"
        if plan.attrs.get("fake_ar"):
            detail += f"; injected Authentication-Results ({plan.attrs['fake_ar']} authserv-id) below boundary - ignore"
        if exp and exp.get("reply_to_domain"):
            detail += f"; Reply-To {exp['reply_to_domain']}"
        parts.append(detail)
    elif cls == FraudClass.VENDOR_ACCOUNT_TAKEOVER:
        parts.append(f"F3 compromised supplier mailbox ({plan.attrs.get('variant')}); authentication passes; "
                     f"new payee at {'different' if truth['bank_changed'] else 'same'} account")
        if plan.attrs.get("mule_group") is not None:
            parts.append(f"mule account shared across suppliers (group {plan.attrs['mule_group']})")
        if plan.attrs.get("phone_changed"):
            parts.append("phone number on invoice changed")
        if plan.attrs.get("iban_inconsistent"):
            parts.append("IBAN contradicts sort code/account")
    elif cls == FraudClass.DOCUMENT_TAMPERING:
        tamper = doc_info.get("tamper") or {}
        parts.append(f"F4 genuine PDF edited by incremental update ({tamper.get('editor_producer')}); fields "
                     f"{','.join(tamper.get('fields_changed', []))}")
        if tamper.get("iban_left_unchanged"):
            parts.append("IBAN left unchanged (inconsistent)")
        parts.append(plan.scenario.replace("tamper_", "").replace("_", " "))
    elif cls == FraudClass.DUPLICATE_OR_INFLATED:
        parts.append(f"F5 {plan.scenario.replace('_', ' ')}; no bank change")
        if doc_info.get("duplicate_of"):
            parts.append(f"identical bytes to {doc_info['duplicate_of']}")
    if auth and cls != FraudClass.BENIGN:
        parts.append(auth)
    if plan.scan and doc_info.get("scan"):
        parts.append(f"scanned ({plan.scan})")
    return "; ".join(p for p in parts if p)


def ledger_seed(population: Population) -> dict[str, Any]:
    suppliers = []
    for s in population.suppliers:
        spec = s.spec
        fixed_total = None
        if spec.fixed:
            fixed_total = fixed_total_pence(s, s.spec.onboarded or date(2025, 4, 1))
        profile = s.mail[0]
        suppliers.append({
            "key": s.key,
            "legal_name": spec.legal_name,
            "trading_name": spec.trading_name,
            "companies_house_number": s.companies_house_number,
            "vat_number": s.vat_number,
            "is_sole_trader": spec.sole_trader,
            "domains": s.domains,
            "contacts": [c.to_json() for c in s.contacts],
            "mandates": [m.to_json() for m in s.mandates],
            "profile": {
                "cadence_days": {"weekly": 7, "fortnightly": 14, "monthly": 30, "quarterly": 91, "annual": 365}.get(
                    spec.cadence, round(365 / max(1.0, spec.adhoc_per_year * 2.5))),
                "amount_median_pence": fixed_total if fixed_total is not None else round(spec.median_pounds * 100),
                "amount_sigma": spec.sigma,
                "invoice_prefix": s.invoice_prefix,
                "next_invoice_seq": s.next_seq,
                "pdf_producer": s.producer,
                "sender": profile.sender,
                "display_name": profile.display_name,
                "dkim_selector": profile.selector,
                "dmarc": profile.dmarc,
                "template": s.branding.template,
                "cadence": spec.cadence,
                "invoice_seq_width": s.seq_width,
                "sector": spec.sector,
                "town": spec.town,
                "vat_mode": spec.vat_mode,
                "payment_terms_days": spec.terms_days,
                "onboarded_on": spec.onboarded.isoformat() if spec.onboarded else None,
                "dkim_algorithm": profile.algorithm,
                "dkim_key_bits": profile.bits,
                "dkim_secondary_selector": profile.secondary_selector,
                "mail_infrastructure": profile.infrastructure,
                "spf": profile.spf_record,
                "pdf_creator": s.creator,
            },
            "history": [h.to_json() for h in s.history],
        })
    return {
        "version": 1,
        "client": {"name": CLIENT_NAME, "boundary_mta": BOUNDARY_MTA, "domain": CLIENT_DOMAIN},
        "users": [u.to_json() for u in population.users],
        "suppliers": suppliers,
        "generator": {"version": GENERATOR_VERSION, "format": CORPUS_FORMAT_VERSION, "seed": population.seed},
    }


def write_sha256sums(corpus: Path, fixtures: Path) -> None:
    lines = []
    for path in sorted(p for p in corpus.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
        lines.append(f"{sha256_hex(path.read_bytes())}  {path.relative_to(corpus).as_posix()}")
    for name in ("dns_zone.json", "domain_registry.json", "ledger_seed.json"):
        path = fixtures / name
        lines.append(f"{sha256_hex(path.read_bytes())}  ../fixtures/{name}")
    write_text(corpus / "SHA256SUMS", "\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the synthetic PayCheck invoice/attack corpus.")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--out", type=Path, default=Path("data"))
    parser.add_argument("--n", type=int, default=DEFAULT_N, help="number of invoices (default 1000)")
    parser.add_argument("--keys-dir", type=Path, default=None,
                        help="DKIM key cache (default <out>/fixtures/keys); share it to reproduce identical bytes")
    args = parser.parse_args(argv)
    if args.n < 20:
        parser.error("--n must be at least 20")
    keys_dir = args.keys_dir or args.out / "fixtures" / "keys"
    generator = Generator(args.seed, args.n, args.out, keys_dir)
    summary = generator.run()
    k = fraud_per_class(args.n)
    print(f"generated {summary.n} invoices ({summary.n - 5 * k} benign, {5 * k} fraud = {k} per class) "
          f"in {summary.seconds:.1f}s; corpus size {summary.bytes_total / 1e6:.1f} MB; "
          f"new DKIM keys: {len(summary.keys_created)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
