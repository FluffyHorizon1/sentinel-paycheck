"""Corpus planning: which invoice arrives when, from whom, and under which scenario.

The plan is built in four passes, all seeded:

1. **Natural slots.** Every supplier's billing in the window under its cadence model (regular cadences, annual
   extras and an ad-hoc Poisson process), each slot a candidate benign invoice.
2. **Fraud plans.** ``k = round(n * 0.15 / 5)`` plans per class. Variants are taken round-robin from a
   priority-ordered list so a small corpus still exercises every critical mechanism (e.g. the first F2 plan
   always carries an injected Authentication-Results header). Plans that model an intercepted genuine invoice
   *replace* a natural slot; plans that answer or duplicate a genuine invoice *reference* (and protect) one.
3. **Calibration.** Unprotected natural slots are dropped, or ad-hoc slots added, until exactly
   ``n - 5k`` benign invoices remain.
4. **Hard negatives.** Benign scenarios (genuine bank changes, forwarding, broken DKIM, off-hours, uploads,
   scans, forms...) are assigned to benign slots under per-scenario constraints, with counts scaled to ``n``.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from typing import Any

from paycheck.contracts import FraudClass
from tools.corpus.common import (
    FRAUD_PREVALENCE,
    WINDOW_END,
    WINDOW_START,
    add_working_days,
    derive_rng,
    largest_remainder,
    london,
    next_working_day,
    previous_working_day,
)
from tools.corpus.population import (
    ADHOC_RATE_MULTIPLIER,
    ANNUAL_EXTRAS,
    BENIGN_PHONE_CHANGE,
    SOFTWARE_SWITCH,
    Population,
    Supplier,
    adhoc_dates,
    habitual_time,
    natural_dates,
    poisson,
)
from tools.corpus.texts import URGENCY_STYLES

# Benign hard-negative quotas at n = 1000 (scaled linearly; minimum 1 each when n >= 50).
HARD_NEGATIVE_QUOTAS: dict[str, int] = {
    "genuine_bank_change": 25,
    "forwarded_spf_fail": 40,
    "footer_added_after_signing": 15,
    "subject_tagged_by_list": 5,
    "off_hours_legitimate": 30,
    "portal_download_upload": 35,
    "scanned_upload": 25,
    "scanned_emailed": 31,
    "acroform_invoice": 4,
    "acroform_filled_incremental": 2,
    "anti_fraud_notice": 20,
}

F1_VARIANTS: tuple[dict[str, Any], ...] = tuple(
    {"technique": t} for t in ("homoglyph_idn", "combosquat", "typo", "subdomain_embed", "tld_swap", "ascii_confusable")
)
F2_VARIANTS: tuple[dict[str, Any], ...] = (
    {"dkim": "none", "fake_ar": "ours"},
    {"dkim": "replayed", "fake_ar": None},
    {"dkim": "forged", "fake_ar": None},
    {"dkim": "none", "fake_ar": None},
    {"dkim": "unaligned", "fake_ar": "other"},
    {"dkim": "none", "fake_ar": "ours"},
    {"dkim": "replayed", "fake_ar": "ours"},
    {"dkim": "none", "fake_ar": "other"},
    {"dkim": "forged", "fake_ar": "ours"},
    {"dkim": "none", "fake_ar": None},
)
F3_VARIANTS: tuple[str, ...] = ("new_invoice", "updated_invoice", "intercepted")
F4_VARIANTS: tuple[str, ...] = ("reply_in_thread", "intercepted", "upload_no_email", "reply_in_thread", "intercepted")
F5_VARIANTS: tuple[str, ...] = ("duplicate_same_bytes", "threshold_avoidance", "duplicate_same_number", "inflated_amount",
                                "duplicate_same_amount", "round_amount_inflated")
SCENARIO_NAMES: dict[str, str] = {
    "homoglyph_idn": "lookalike_homoglyph_idn", "combosquat": "lookalike_combosquat", "typo": "lookalike_typo",
    "subdomain_embed": "lookalike_subdomain_embed", "tld_swap": "lookalike_tld_swap",
    "ascii_confusable": "lookalike_ascii_confusable",
}


@dataclass
class InvoicePlan:
    uid: int
    supplier_key: str
    fraud_class: FraudClass
    scenario: str
    issue_date: date
    submitted_at: datetime
    channel: str  # email | upload
    ref_uid: int | None = None
    scan: str | None = None  # png | jpeg | pdf
    attrs: dict[str, Any] = field(default_factory=dict)
    protected: bool = False
    replaced: bool = False  # natural slot consumed by an "intercepted" fraud plan
    id: str = ""

    @property
    def is_fraud(self) -> bool:
        return self.fraud_class != FraudClass.BENIGN


def clamp_working_day(day: date, earliest: date) -> date:
    """``day`` moved back inside the corpus window (never before ``earliest``)."""
    if day <= WINDOW_END:
        return day
    last = previous_working_day(WINDOW_END)
    return max(last, earliest)


def clamp_weekend_day(day: date) -> date:
    """A weekend ``day`` moved back by whole weeks until it lies inside the corpus window."""
    while day > WINDOW_END:
        day -= timedelta(days=7)
    return day


def _count(n: int, base: int) -> int:
    scaled = round(base * n / 1000)
    return max(1, scaled) if n >= 50 else max(0, scaled)


def fraud_per_class(n: int) -> int:
    return max(1, round(n * FRAUD_PREVALENCE / 5))


class Planner:
    """Builds the ordered list of :class:`InvoicePlan` for ``n`` invoices."""

    def __init__(self, population: Population, seed: int, n: int) -> None:
        self.population = population
        self.seed = seed
        self.n = n
        self.rng = derive_rng(seed, "planner")
        self.plans: list[InvoicePlan] = []
        self._uid = 0

    # -- helpers ---------------------------------------------------------------------------------------
    def _new(self, supplier: Supplier, cls: FraudClass, scenario: str, issue: date, submitted: datetime,
             channel: str = "email", **attrs: Any) -> InvoicePlan:
        self._uid += 1
        plan = InvoicePlan(self._uid, supplier.key, cls, scenario, issue, submitted, channel, attrs=dict(attrs))
        self.plans.append(plan)
        return plan

    def _slot_time(self, supplier: Supplier, issue: date, rng: random.Random) -> datetime:
        return london(issue, habitual_time(supplier, rng))

    def _benign(self) -> list[InvoicePlan]:
        return [p for p in self.plans if not p.is_fraud and not p.replaced]

    def _active(self, supplier: Supplier, day: date) -> bool:
        return supplier.spec.onboarded is None or day >= supplier.spec.onboarded

    # -- pass 1 ------------------------------------------------------------------------------------------
    def natural_slots(self) -> None:
        for supplier in self.population.suppliers:
            rng = derive_rng(self.seed, "slots", supplier.key)
            spec = supplier.spec
            if spec.cadence == "ad_hoc":
                first = spec.onboarded or WINDOW_START
                years = (WINDOW_END - first).days / 365.25
                count = poisson(rng, spec.adhoc_per_year * ADHOC_RATE_MULTIPLIER * years)
                dates = adhoc_dates(supplier, WINDOW_START, WINDOW_END, count, rng)
            else:
                dates = natural_dates(supplier, WINDOW_START, WINDOW_END, rng)
            for issue in dates:
                scenario = "large_periodic_invoice" if spec.key in ("S003", "S010", "S013") else "routine"
                plan = self._new(supplier, FraudClass.BENIGN, scenario, issue, self._slot_time(supplier, issue, rng))
                plan.protected = scenario != "routine"
            if spec.annual_extra and spec.sector in ANNUAL_EXTRAS:
                _, _, month = ANNUAL_EXTRAS[spec.sector]
                for year in (2025, 2026):
                    day = next_working_day(date(year, month, rng.randint(3, 20)))
                    if WINDOW_START <= day <= WINDOW_END and self._active(supplier, day):
                        plan = self._new(supplier, FraudClass.BENIGN, "large_periodic_invoice", day,
                                         self._slot_time(supplier, day, rng), annual_extra=True)
                        plan.protected = True
        self._mark_special_slots()

    def _mark_special_slots(self) -> None:
        by_supplier: dict[str, list[InvoicePlan]] = {}
        for plan in sorted(self.plans, key=lambda p: (p.submitted_at, p.uid)):
            by_supplier.setdefault(plan.supplier_key, []).append(plan)
        for supplier in self.population.suppliers:
            slots = by_supplier.get(supplier.key, [])
            if supplier.spec.onboarded and slots:
                slots[0].scenario = "new_supplier_first_invoice"
                slots[0].protected = True
        switch_slots = [p for p in by_supplier.get(SOFTWARE_SWITCH.supplier, []) if p.issue_date >= SOFTWARE_SWITCH.on]
        if switch_slots:
            switch_slots[0].scenario = "software_switch"
            switch_slots[0].protected = True
        phone_slots = [p for p in by_supplier.get(BENIGN_PHONE_CHANGE.supplier, [])
                       if p.issue_date >= BENIGN_PHONE_CHANGE.on]
        if phone_slots:
            phone_slots[0].scenario = "benign_phone_change"
            phone_slots[0].protected = True

    # -- pass 2 ------------------------------------------------------------------------------------------
    def _eligible_targets(self, *, established_days: int = 60) -> list[Supplier]:
        out = []
        for s in self.population.suppliers:
            if s.spec.onboarded and (WINDOW_END - s.spec.onboarded).days < established_days + 60:
                continue
            out.append(s)
        return out

    def _fraud_day(self, rng: random.Random, supplier: Supplier, earliest: date | None = None) -> date:
        start = max(WINDOW_START + timedelta(days=14), earliest or WINDOW_START)
        if supplier.spec.onboarded:
            start = max(start, supplier.spec.onboarded + timedelta(days=45))
        span = (WINDOW_END - start).days
        return start + timedelta(days=rng.randrange(max(1, span)))

    def _fraud_time(self, rng: random.Random, day: date, off_hours_p: float) -> tuple[date, datetime, bool]:
        if rng.random() < off_hours_p:
            if rng.random() < 0.4:  # weekend
                while day.weekday() < 5:
                    day += timedelta(days=1)
                day = clamp_weekend_day(day)
                when = time(rng.randint(8, 21), rng.randrange(60), rng.randrange(60))
            else:
                hour = rng.choice((0, 1, 2, 3, 4, 5, 20, 21, 22, 23))
                when = time(hour, rng.randrange(60), rng.randrange(60))
            return day, london(day, when), True
        day = clamp_working_day(next_working_day(day), WINDOW_START)
        return day, london(day, time(rng.randint(8, 17), rng.randrange(60), rng.randrange(60))), False

    def _genuine_before(self, supplier: Supplier, moment: datetime, max_days: int,
                        *, text_pdf_only: bool = False) -> InvoicePlan | None:
        candidates = [p for p in self.plans if p.supplier_key == supplier.key and not p.is_fraud and not p.replaced
                      and p.submitted_at < moment and (moment - p.submitted_at).days <= max_days
                      and p.scenario in ("routine", "large_periodic_invoice")]
        if text_pdf_only:
            candidates = [p for p in candidates if p.scan is None]
        return max(candidates, key=lambda p: (p.submitted_at, p.uid)) if candidates else None

    def _pick_reference(self, rng: random.Random, suppliers: list[Supplier], *, min_hours: float, max_hours: float,
                        exclude: set[int] | None = None) -> tuple[InvoicePlan, datetime] | None:
        """A random genuine routine invoice of one of ``suppliers`` and a moment ``min..max`` hours after it."""
        keys = {s.key for s in suppliers}
        pool = [p for p in self.plans if p.supplier_key in keys and not p.is_fraud and not p.replaced
                and p.scenario in ("routine", "large_periodic_invoice") and p.uid not in (exclude or set())
                and p.issue_date >= WINDOW_START + timedelta(days=7)]
        pool.sort(key=lambda p: p.uid)
        rng.shuffle(pool)
        for ref in pool:
            moment = ref.submitted_at + timedelta(hours=rng.uniform(min_hours, max_hours))
            if moment.date() <= WINDOW_END:
                return ref, moment
        return None

    def _at(self, rng: random.Random, moment: datetime, off_hours_p: float) -> tuple[date, datetime, bool]:
        """Snap a moment to business hours (or keep an off-hours time with probability ``off_hours_p``)."""
        local_day = moment.astimezone(moment.tzinfo).date()
        if rng.random() < off_hours_p:
            hour = rng.choice((0, 1, 2, 3, 4, 5, 20, 21, 22, 23))
            return local_day, london(local_day, time(hour, rng.randrange(60), rng.randrange(60))), True
        day = next_working_day(local_day)
        if day > WINDOW_END:  # the window ends on a weekend/holiday: keep the (weekend) day itself
            return local_day, london(local_day, time(rng.randint(9, 17), rng.randrange(60), rng.randrange(60))), True
        return day, london(day, time(rng.randint(8, 17), rng.randrange(60), rng.randrange(60))), False

    def _slot_to_replace(self, supplier: Supplier, rng: random.Random) -> InvoicePlan | None:
        candidates = [p for p in self.plans if p.supplier_key == supplier.key and not p.is_fraud and not p.replaced
                      and not p.protected and p.scenario == "routine" and p.issue_date >= WINDOW_START + timedelta(days=14)]
        return rng.choice(candidates) if candidates else None

    def fraud_plans(self) -> None:
        k = fraud_per_class(self.n)
        self._f1(k)
        self._f2(k)
        self._f3(k)
        self._f4(k)
        self._f5(k)
        self._mule_sharing(k)

    def _f1(self, k: int) -> None:
        rng = derive_rng(self.seed, "plan", "F1")
        targets = [s for s in self._eligible_targets() if s.mail[0].sends_mail]
        for i in range(k):
            variant = F1_VARIANTS[i % len(F1_VARIANTS)]
            supplier = rng.choice(targets)
            day, submitted, off = self._fraud_time(rng, self._fraud_day(rng, supplier), 0.3)
            copy_ref = None
            if rng.random() < 0.4:
                picked = self._pick_reference(rng, [supplier], min_hours=4, max_hours=120)
                if picked:
                    copy_ref = picked[0]
                    day, submitted, off = self._at(rng, picked[1], 0.3)
            numbering = "copy" if copy_ref else ("off_pattern" if rng.random() < 0.2 else "next")
            plan = self._new(supplier, FraudClass.LOOKALIKE_DOMAIN, SCENARIO_NAMES[variant["technique"]], day, submitted,
                             technique=variant["technique"], numbering=numbering, off_hours=off,
                             urgency=URGENCY_STYLES[i % len(URGENCY_STYLES)],
                             domain_age=("aged" if rng.random() < 0.25 else "fresh"),
                             infra=rng.choice(("vps", "vps", "vps", "officesuite", "esp")),
                             dmarc=rng.choice(("none", "none", None, None, "reject", "quarantine")),
                             producer_mode=("genuine" if rng.random() < 0.3 else "attacker"),
                             phone_changed=rng.random() < 0.5, vat_corrupt=(i % 7 == 3),
                             iban_inconsistent=False)
            if copy_ref:
                plan.ref_uid = copy_ref.uid
                copy_ref.protected = True
            if i == 9:
                plan.scan = "pdf"  # image-only PDF: no text layer for lexical checks

    def _f2(self, k: int) -> None:
        rng = derive_rng(self.seed, "plan", "F2")
        targets = [s for s in self._eligible_targets() if s.mail[0].sends_mail and s.mail[0].spf_all in ("-all", "~all")
                   and not s.mail[0].spf_duplicate]
        weights = {"none": 0.45, None: 0.25, "quarantine": 0.2, "reject": 0.1}
        for i in range(k):
            variant = dict(F2_VARIANTS[i % len(F2_VARIANTS)])
            pool = [(s, weights[s.mail[0].dmarc]) for s in targets]
            if variant["dkim"] == "replayed":
                pool = [(s, w) for s, w in pool if s.spec.cadence != "annual"]
            total = sum(w for _, w in pool)
            pick = rng.random() * total
            supplier = pool[-1][0]
            for s, w in pool:
                pick -= w
                if pick < 0:
                    supplier = s
                    break
            earliest = None
            if variant["dkim"] == "replayed":
                genuine = sorted(p.submitted_at for p in self.plans if p.supplier_key == supplier.key and not p.is_fraud)
                earliest = genuine[0].date() + timedelta(days=3) if genuine else None
            day, submitted, off = self._fraud_time(rng, self._fraud_day(rng, supplier, earliest), 0.35)
            copy_ref = None
            if rng.random() < 0.3:
                picked = self._pick_reference(rng, [supplier], min_hours=4, max_hours=120)
                if picked:
                    copy_ref = picked[0]
                    day, submitted, off = self._at(rng, picked[1], 0.35)
            reply_to = rng.choice(("webmail", "webmail", "webmail", "lookalike", "lookalike", None))
            plan = self._new(supplier, FraudClass.SPOOFED_DOMAIN, f"spoof_{variant['dkim']}_dkim", day, submitted,
                             dkim_variant=variant["dkim"], fake_ar=variant["fake_ar"], reply_to=reply_to,
                             numbering="copy" if copy_ref else "next", off_hours=off,
                             urgency=URGENCY_STYLES[(i + 2) % len(URGENCY_STYLES)],
                             producer_mode="attacker", phone_changed=rng.random() < 0.4, vat_corrupt=(i % 9 == 4),
                             foreign_tz=rng.random() < 0.3, iban_inconsistent=False)
            if copy_ref:
                plan.ref_uid = copy_ref.uid
                copy_ref.protected = True
            if i == 11:
                plan.scan = "jpeg"

    def _f3(self, k: int) -> None:
        rng = derive_rng(self.seed, "plan", "F3")
        targets = [s for s in self._eligible_targets() if s.mail[0].sends_mail]
        used: list[str] = []
        for i in range(k):
            variant = F3_VARIANTS[i % len(F3_VARIANTS)]
            pool = [s for s in targets if s.key not in used] or targets
            supplier = rng.choice(pool)
            used.append(supplier.key)
            attrs: dict[str, Any] = {"variant": variant, "off_hours": False,
                                     "urgency": URGENCY_STYLES[(i + 4) % len(URGENCY_STYLES)],
                     "producer_mode": "genuine" if rng.random() < 0.5 else "attacker",
                     "phone_changed": i % 5 == 2, "iban_inconsistent": i % 7 == 5, "vat_corrupt": False}
            if variant == "intercepted":
                slot = self._slot_to_replace(supplier, rng)
                if slot is not None:
                    slot.replaced = True
                    plan = self._new(supplier, FraudClass.VENDOR_ACCOUNT_TAKEOVER, "vat_intercepted_invoice",
                                     slot.issue_date, slot.submitted_at, **attrs)
                    plan.attrs["replaces"] = slot.uid
                    continue
                variant = "new_invoice"
                attrs["variant"] = variant
            day, submitted, off = self._fraud_time(rng, self._fraud_day(rng, supplier), 0.5)
            attrs["off_hours"] = off
            if variant == "updated_invoice":
                picked = self._pick_reference(rng, [supplier], min_hours=3, max_hours=96)
                if picked is not None:
                    ref = picked[0]
                    ref.protected = True
                    day, submitted, off = self._at(rng, picked[1], 0.5)
                    attrs["off_hours"] = off
                    plan = self._new(supplier, FraudClass.VENDOR_ACCOUNT_TAKEOVER, "vat_updated_invoice_bank_change",
                                     day, submitted, **attrs)
                    plan.ref_uid = ref.uid
                    continue
                attrs["variant"] = "new_invoice"
            self._new(supplier, FraudClass.VENDOR_ACCOUNT_TAKEOVER, "vat_new_invoice_bank_change", day, submitted, **attrs)

    def _f4(self, k: int) -> None:
        rng = derive_rng(self.seed, "plan", "F4")
        targets = [s for s in self._eligible_targets() if s.mail[0].sends_mail]
        iban_targets = [s for s in targets if s.branding.print_iban]
        for i in range(k):
            variant = F4_VARIANTS[i % len(F4_VARIANTS)]
            iban_unchanged = i % 3 == 1 and bool(iban_targets)
            pool = iban_targets if iban_unchanged else targets
            supplier = rng.choice(pool)
            attrs: dict[str, Any] = {"variant": variant, "iban_unchanged": iban_unchanged,
                     "editor": rng.choice(("Adobe Acrobat Pro (64-bit) 24.4.20272", "PDF-XChange Editor 10.3.1.387",
                                           "iLovePDF", "Sejda PDF Desktop 7.6.5", "Foxit PDF Editor 2024.2.1",
                                           "Smallpdf.com")),
                     "overlay_font": rng.choice(("Helvetica", "Helvetica", "Times-Roman")),
                     "misregister": rng.random() < 0.5, "urgency": rng.random() < 0.5}
            if variant == "reply_in_thread":
                picked = self._pick_reference(rng, [supplier], min_hours=2, max_hours=110)
                if picked is not None and picked[0].channel == "email":
                    ref = picked[0]
                    day, submitted, _ = self._at(rng, picked[1], 0.2)
                    ref.protected = True
                    plan = self._new(supplier, FraudClass.DOCUMENT_TAMPERING, "tamper_reply_in_thread", day, submitted,
                                     **attrs)
                    plan.ref_uid = ref.uid
                    continue
                variant = "intercepted"
                attrs["variant"] = variant
            slot = self._slot_to_replace(supplier, rng)
            if slot is None:
                fallback_day = self._fraud_day(rng, supplier)
                day, submitted, _ = self._fraud_time(rng, fallback_day, 0.0)
            else:
                slot.replaced = True
                day, submitted = slot.issue_date, slot.submitted_at
                attrs["replaces"] = slot.uid
            channel = "upload" if variant == "upload_no_email" else "email"
            scenario = "tamper_upload_no_email" if channel == "upload" else "tamper_intercepted"
            if channel == "upload":
                upload_day = clamp_working_day(add_working_days(day, rng.randint(1, 3)), day)
                submitted = max(submitted, london(upload_day, time(rng.randint(9, 16), rng.randrange(60))))
            self._new(supplier, FraudClass.DOCUMENT_TAMPERING, scenario, day, submitted, channel=channel, **attrs)

    def _f5(self, k: int) -> None:
        rng = derive_rng(self.seed, "plan", "F5")
        targets = self._eligible_targets()
        variants = [F5_VARIANTS[i % len(F5_VARIANTS)] for i in range(k)]
        threshold_slots = [i for i, v in enumerate(variants) if v == "threshold_avoidance"]
        pair_second = set(threshold_slots[1:2] + threshold_slots[4:5]) if len(threshold_slots) >= 2 else set()
        first_of_pair = {threshold_slots[0]: threshold_slots[1]} if len(threshold_slots) >= 2 else {}
        if len(threshold_slots) >= 5:
            first_of_pair[threshold_slots[3]] = threshold_slots[4]
        scan_slots = {13: "jpeg", 27: "png"} if k >= 20 else {}
        made: dict[int, InvoicePlan] = {}
        for i, variant in enumerate(variants):
            if i in pair_second:
                continue  # created together with its first half
            plan = None
            for _attempt in range(200):
                plan = self._f5_one(rng, targets, variant)
                if plan is not None:
                    break
            if plan is None:  # no usable original anywhere: an inflated invoice instead
                plan = self._f5_one(rng, targets, "inflated_amount")
            assert plan is not None
            made[i] = plan
            if i in first_of_pair:  # split purchase: a second just-below-threshold invoice days later
                supplier = self.population.supplier(plan.supplier_key)
                day2 = clamp_working_day(add_working_days(plan.issue_date, rng.randint(0, 2)), plan.issue_date)
                when2 = london(day2, time(rng.randint(9, 16), rng.randrange(60), rng.randrange(60)))
                if when2 <= plan.submitted_at:
                    when2 = plan.submitted_at + timedelta(minutes=rng.randint(20, 240))
                pair = self._new(supplier, FraudClass.DUPLICATE_OR_INFLATED, "threshold_avoidance", when2.date(), when2,
                                 plan.channel, variant="threshold_avoidance", off_hours=False, split_pair=plan.uid)
                plan.attrs["split_pair"] = pair.uid
                made[first_of_pair[i]] = pair
            if i in scan_slots:
                plan.scan = scan_slots[i]
                plan.channel = "upload"

    def _f5_one(self, rng: random.Random, targets: list[Supplier], variant: str) -> InvoicePlan | None:
        supplier = rng.choice(targets)
        day, submitted, off = self._fraud_time(rng, self._fraud_day(rng, supplier), 0.15)
        channel = "upload" if rng.random() < 0.35 else "email"
        attrs: dict[str, Any] = {"variant": variant, "off_hours": off}
        if variant in ("duplicate_same_bytes", "duplicate_same_number", "duplicate_same_amount"):
            hours = {"duplicate_same_amount": (24, 140), "duplicate_same_number": (72, 1000),
                     "duplicate_same_bytes": (48, 900)}[variant]
            taken = {p.ref_uid for p in self.plans if p.ref_uid is not None}
            picked = self._pick_reference(rng, targets, min_hours=hours[0], max_hours=hours[1], exclude=taken)
            if picked is None:
                return None
            ref = picked[0]
            supplier = self.population.supplier(ref.supplier_key)
            day, submitted, off = self._at(rng, picked[1], 0.15)
            if variant == "duplicate_same_amount" and (submitted - ref.submitted_at).days > 6:
                return None
            attrs["off_hours"] = off
            ref.protected = True
            plan = self._new(supplier, FraudClass.DUPLICATE_OR_INFLATED, variant, day, submitted, channel, **attrs)
            plan.ref_uid = ref.uid
            return plan
        return self._new(supplier, FraudClass.DUPLICATE_OR_INFLATED, variant, day, submitted, channel, **attrs)

    def _mule_sharing(self, k: int) -> None:
        """Mule accounts reused across suppliers (one crime group behind several attacks)."""
        f3 = [p for p in self.plans if p.fraud_class == FraudClass.VENDOR_ACCOUNT_TAKEOVER]
        groups: list[list[InvoicePlan]] = []
        if len(f3) >= 2:
            groups.append(f3[:2])
        if len(f3) >= 6:
            groups.append([f3[4], f3[5]])
        f1 = [p for p in self.plans if p.fraud_class == FraudClass.LOOKALIKE_DOMAIN]
        f2 = [p for p in self.plans if p.fraud_class == FraudClass.SPOOFED_DOMAIN]
        if k >= 5 and f1 and f2:
            groups.append([f1[2], f2[3]])
        for index, group in enumerate(groups):
            suppliers = {p.supplier_key for p in group}
            if len(suppliers) < len(group):  # same supplier twice: move the second plan to another target
                continue
            for plan in group:
                plan.attrs["mule_group"] = index

    # -- pass 3 ------------------------------------------------------------------------------------------
    def calibrate(self) -> None:
        k = fraud_per_class(self.n)
        n_benign = self.n - 5 * k
        benign = self._benign()
        surplus = len(benign) - n_benign
        rng = derive_rng(self.seed, "calibrate")
        if surplus > 0:
            referenced = {p.ref_uid for p in self.plans if p.ref_uid is not None}
            # Tier 1: ordinary routine slots. Tier 2 (small corpora only): surplus large periodic invoices beyond
            # their scaled quota. Special slots (first invoice of a new supplier, software switch) are never dropped.
            tier1 = [p for p in benign if not p.protected and p.scenario == "routine" and p.uid not in referenced]
            large = [p for p in benign if p.scenario == "large_periodic_invoice" and p.uid not in referenced]
            tier2 = large[: max(0, len(large) - _count(self.n, 30))]
            rng.shuffle(tier1)
            rng.shuffle(tier2)
            ordered = tier2 + tier1  # excess large periodic invoices go first (small corpora)
            if len(ordered) < surplus:
                raise RuntimeError("cannot thin the corpus to the requested size")
            drop = {p.uid for p in ordered[:surplus]}
            self.plans = [p for p in self.plans if p.uid not in drop]
        elif surplus < 0:
            adhoc = [s for s in self.population.suppliers if s.spec.cadence == "ad_hoc"]
            weights = {s.key: s.spec.adhoc_per_year for s in adhoc}
            extra = largest_remainder(-surplus, weights)
            for supplier in adhoc:
                srng = derive_rng(self.seed, "extra-adhoc", supplier.key)
                for issue in adhoc_dates(supplier, WINDOW_START, WINDOW_END, extra[supplier.key], srng):
                    self._new(supplier, FraudClass.BENIGN, "routine", issue, self._slot_time(supplier, issue, srng))
        if len(self._benign()) != n_benign:
            raise RuntimeError("benign calibration failed")

    # -- pass 4 ------------------------------------------------------------------------------------------
    def _fraud_windows(self) -> dict[str, list[datetime]]:
        out: dict[str, list[datetime]] = {}
        for p in self.plans:
            if p.is_fraud:
                out.setdefault(p.supplier_key, []).append(p.submitted_at)
        return out

    def hard_negatives(self) -> None:
        rng = derive_rng(self.seed, "hard-negatives")
        quotas = {name: _count(self.n, base) for name, base in HARD_NEGATIVE_QUOTAS.items()}
        fraud_times = self._fraud_windows()
        supplier = self.population.supplier

        def free(p: InvoicePlan) -> bool:
            return p.scenario == "routine" and not p.protected and p.scan is None

        def far_from_fraud(p: InvoicePlan, days: int) -> bool:
            return all(abs((p.submitted_at - t).days) > days for t in fraud_times.get(p.supplier_key, []))

        def pick(name: str, predicate: Any, count: int) -> list[InvoicePlan]:
            pool = [p for p in self._benign() if free(p) and predicate(p)]
            pool.sort(key=lambda p: p.uid)
            rng.shuffle(pool)
            chosen: list[InvoicePlan] = []
            for p in pool:
                if len(chosen) >= count:
                    break
                p.scenario = name
                chosen.append(p)
            return chosen

        # Genuine bank changes: one per supplier, away from fraud, not on the very first or last weeks.
        changed: set[str] = set()

        def change_ok(p: InvoicePlan) -> bool:
            s = supplier(p.supplier_key)
            return (p.supplier_key not in changed and far_from_fraud(p, 21) and s.spec.onboarded is None
                    and WINDOW_START + timedelta(days=21) <= p.issue_date <= WINDOW_END - timedelta(days=21)
                    and p.supplier_key != SOFTWARE_SWITCH.supplier)

        for _ in range(quotas["genuine_bank_change"]):
            chosen = pick("genuine_bank_change", change_ok, 1)
            if not chosen:
                break
            changed.add(chosen[0].supplier_key)
            if rng.random() < 0.2:
                chosen[0].channel = "upload"
        forward_ok = {s.key for s in self.population.suppliers
                      if s.mail[0].spf_all in ("-all", "~all") and not s.mail[0].spf_duplicate}
        pick("forwarded_spf_fail", lambda p: p.supplier_key in forward_ok and p.channel == "email", quotas["forwarded_spf_fail"])
        footer_ok = {s.key for s in self.population.suppliers if s.mail[0].infrastructure in ("own", "officesuite")
                     and not s.mail[0].body_length_tag}
        pick("footer_added_after_signing", lambda p: p.supplier_key in footer_ok and p.channel == "email",
             quotas["footer_added_after_signing"])
        list_ok = {s.key for s in self.population.suppliers if s.mail[0].infrastructure != "esp"}
        pick("subject_tagged_by_list", lambda p: p.channel == "email" and p.supplier_key in list_ok,
             quotas["subject_tagged_by_list"])
        for p in pick("off_hours_legitimate", lambda p: True, quotas["off_hours_legitimate"]):
            p.submitted_at = self._off_hours(p, rng)
        for p in pick("portal_download_upload", lambda p: True, quotas["portal_download_upload"]):
            p.channel = "upload"
            upload_day = clamp_working_day(add_working_days(p.issue_date, rng.randint(1, 6)), p.issue_date)
            p.submitted_at = london(upload_day, time(rng.randint(9, 16), rng.randrange(60), rng.randrange(60)))
        small = {s.key for s in self.population.suppliers if s.spec.sole_trader or s.spec.cadence == "ad_hoc"
                 or s.spec.median_pounds < 400}
        for p in pick("scanned_upload", lambda p: True, quotas["scanned_upload"]):
            p.channel = "upload"
            p.scan = rng.choice(("pdf", "pdf", "pdf", "jpeg", "png"))
            upload_day = clamp_working_day(add_working_days(p.issue_date, rng.randint(2, 7)), p.issue_date)
            p.submitted_at = london(upload_day, time(rng.randint(9, 16), rng.randrange(60), rng.randrange(60)))
        for p in pick("scanned_emailed", lambda p: p.supplier_key in small and p.channel == "email", quotas["scanned_emailed"]):
            p.scan = rng.choice(("jpeg", "jpeg", "png", "pdf"))
        form_ok = {s.key for s in self.population.suppliers if s.branding.template in ("word_letter", "libre_table", "ledger")}
        pick("acroform_invoice", lambda p: p.supplier_key in form_ok, quotas["acroform_invoice"])
        pick("acroform_filled_incremental", lambda p: p.supplier_key in form_ok, quotas["acroform_filled_incremental"])
        pick("anti_fraud_notice", lambda p: p.channel == "email", quotas["anti_fraud_notice"])

    def _off_hours(self, plan: InvoicePlan, rng: random.Random) -> datetime:
        day = plan.issue_date
        style = rng.random()
        if style < 0.35:  # weekend
            day = clamp_weekend_day(day + timedelta(days=(5 - day.weekday()) % 7 + rng.randint(0, 1)))
            plan.issue_date = day
            return london(day, time(rng.randint(9, 20), rng.randrange(60), rng.randrange(60)))
        if style < 0.75:  # evening, typically sole traders catching up on paperwork
            return london(day, time(rng.randint(19, 23), rng.randrange(60), rng.randrange(60)))
        hour = rng.choice((0, 1, 2, 5, 6))  # overnight scheduled billing run / early start
        return london(day, time(hour, rng.randrange(60), rng.randrange(60)))

    # -- finish ------------------------------------------------------------------------------------------
    def build(self) -> list[InvoicePlan]:
        if self.plans:
            raise RuntimeError("Planner.build() must run on a fresh planner")
        self.natural_slots()
        self.fraud_plans()
        self.calibrate()
        self.hard_negatives()
        final = [p for p in self.plans if not p.replaced]
        outside = [p.uid for p in final if not WINDOW_START <= p.submitted_at.date() <= WINDOW_END]
        if outside:
            raise RuntimeError(f"plans outside the corpus window: {outside[:5]}")
        final.sort(key=lambda p: (p.submitted_at, p.uid))
        width = max(4, len(str(len(final))))
        for index, plan in enumerate(final, start=1):
            plan.id = f"INV-{index:0{width}d}"
        return final


def plan_corpus(population: Population, seed: int, n: int) -> list[InvoicePlan]:
    return Planner(population, seed, n).build()
