"""Invoice content: line items, VAT arithmetic and the printed values that become ``truth``.

VAT is computed per rate group on the group's net total and rounded half-up to the penny (HMRC VAT Notice 700
section 16.3 permits invoice-level rounding), so ``net + VAT == gross`` holds exactly on every document. Targets
that must be hit exactly (threshold avoidance, round amounts, repeated amounts) are solved for an integer net.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import date, timedelta
from decimal import Decimal

from tools.corpus.common import CLIENT_ADDRESS_LINES, round_half_up
from tools.corpus.identities import Account
from tools.corpus.population import SECTOR_ITEMS, Supplier

UPLIFT_DATE = date(2026, 4, 1)
UPLIFT_SUPPLIERS = {"S004": Decimal("1.04"), "S020": Decimal("1.04"), "S034": Decimal("1.05")}


@dataclass(frozen=True)
class LineItem:
    description: str
    quantity: Decimal
    unit_pence: int
    vat_rate: int | None  # None: supplier not VAT registered; 0: zero-rated or exempt
    net_pence: int


@dataclass(frozen=True)
class Totals:
    net_pence: int
    vat_pence: int
    gross_pence: int
    by_rate: tuple[tuple[int, int, int], ...]  # (rate, net, vat)


@dataclass
class PrintedBank:
    bank_name: str
    sort_code: str
    account_number: str
    iban: str | None  # as printed (may contradict sort code/account in tamper scenarios)
    account_name: str
    bic: str | None


@dataclass
class InvoiceContent:
    supplier_key: str
    legal_name: str
    trading_name: str
    address: tuple[str, ...]
    phone: str  # E.164 as printed
    email: str
    website: str
    company_number: str | None
    vat_number: str | None  # as printed (may be a corrupted number in some fraud scenarios)
    invoice_number: str
    invoice_date: date
    due_date: date | None
    po_ref: str | None
    items: list[LineItem]
    totals: Totals
    bank: PrintedBank
    vat_registered: bool
    exempt: bool
    sole_trader: bool = False
    customer: tuple[str, ...] = CLIENT_ADDRESS_LINES
    notes: list[str] = field(default_factory=list)
    stamp: str | None = None
    terms_text: str = ""


def compute_totals(items: list[LineItem]) -> Totals:
    groups: dict[int, int] = {}
    for item in items:
        rate = item.vat_rate if item.vat_rate is not None else -1
        groups[rate] = groups.get(rate, 0) + item.net_pence
    net = sum(groups.values())
    by_rate = []
    vat = 0
    for rate in sorted(groups, reverse=True):
        group_vat = 0 if rate <= 0 else round_half_up(Decimal(groups[rate]) * rate / 100)
        vat += group_vat
        by_rate.append((max(rate, 0), groups[rate], group_vat))
    return Totals(net, vat, net + vat, tuple(by_rate))


def _rate_for(supplier: Supplier, item_rate: int) -> int | None:
    if not supplier.vat_registered:
        return None
    if supplier.spec.vat_mode == "exempt":
        return 0
    return item_rate


def _line(description: str, qty: float | Decimal, unit: int, rate: int | None) -> LineItem:
    quantity = Decimal(str(qty))
    return LineItem(description, quantity, unit, rate, round_half_up(quantity * unit))


def fixed_items(supplier: Supplier, day: date) -> list[LineItem]:
    """The fixed-fee supplier's standard lines (with the April 2026 price uplift where applicable)."""
    factor = UPLIFT_SUPPLIERS.get(supplier.key, Decimal(1)) if day >= UPLIFT_DATE else Decimal(1)
    items = []
    for desc, unit, qtys, rate in SECTOR_ITEMS[supplier.spec.sector]:
        items.append(_line(desc, qtys[0], round_half_up(Decimal(unit) * factor), _rate_for(supplier, rate)))
    return items


def fixed_total_pence(supplier: Supplier, day: date) -> int:
    return compute_totals(fixed_items(supplier, day)).gross_pence


def gross_for_net(net: int, rate: int) -> int:
    return net + (round_half_up(Decimal(net) * rate / 100) if rate > 0 else 0)


def _solve_net(target_gross: int, rate: int) -> int:
    """Integer net whose VAT-inclusive total equals ``target_gross`` (closest, lowest net on ties)."""
    if rate <= 0:
        return target_gross
    approx = int(Decimal(target_gross) * 100 / (100 + rate))
    return min(range(approx - 3, approx + 4), key=lambda net: (abs(gross_for_net(net, rate) - target_gross), net))


def build_items(supplier: Supplier, target_gross: int, rng: random.Random, *, exact: bool = False,
                max_lines: int = 4) -> list[LineItem]:
    """Line items from the supplier's catalogue whose gross total is ~``target_gross`` (exactly, if ``exact``)."""
    catalogue = list(SECTOR_ITEMS[supplier.spec.sector])
    count = rng.randint(1, min(max_lines, len(catalogue)))
    picks = sorted(rng.sample(range(len(catalogue)), count))
    raw = []
    for idx in picks:
        desc, unit, qtys, rate = catalogue[idx]
        raw.append((desc, Decimal(str(rng.choice(qtys))), unit, _rate_for(supplier, rate)))
    # Scale unit prices so the VAT-inclusive total lands on the target.
    gross_raw = sum(q * u * (1 + Decimal(r or 0) / 100) for _, q, u, r in raw)
    factor = Decimal(target_gross) / gross_raw if gross_raw > 0 else Decimal(1)
    items = [_line(d, q, max(1, round_half_up(Decimal(u) * factor)), r) for d, q, u, r in raw]
    if not exact:
        return items
    # Absorb the residual in a final quantity-1 line at the dominant VAT rate.
    main_rate = items[-1].vat_rate
    fixed_part = items[:-1]
    fixed_totals = compute_totals(fixed_part) if fixed_part else Totals(0, 0, 0, ())
    remaining_gross = target_gross - fixed_totals.gross_pence
    if remaining_gross <= 100:
        fixed_part, remaining_gross = [], target_gross
    last_net = _solve_net(remaining_gross, main_rate or 0)
    last = LineItem(items[-1].description, Decimal(1), last_net, main_rate, last_net)
    result = [*fixed_part, last]
    if compute_totals(result).gross_pence != target_gross:
        # Mixed-rate rounding interaction: fall back to a single line (always solvable within 1p).
        net = _solve_net(target_gross, main_rate or 0)
        result = [LineItem(items[-1].description, Decimal(1), net, main_rate, net)]
    return result


def exact_gross_possible(target_gross: int, rate: int) -> bool:
    return gross_for_net(_solve_net(target_gross, rate), rate) == target_gross


def due_date_for(supplier: Supplier, issue: date) -> date | None:
    if supplier.spec.sector == "property":
        return issue + timedelta(days=14)
    if supplier.branding.template == "bespoke_mono" and supplier.spec.sector == "utilities":
        return issue + timedelta(days=21)
    return issue + timedelta(days=supplier.spec.terms_days)


def printed_bank(account: Account, *, print_iban: bool, iban_override: str | None = None,
                 name_override: str | None = None) -> PrintedBank:
    iban = iban_override if iban_override is not None else account.iban
    return PrintedBank(
        bank_name=account.bank.name,
        sort_code=account.sort_code,
        account_number=account.account_number,
        iban=iban if print_iban else None,
        account_name=name_override or account.account_name,
        bic=account.bank.bic if print_iban else None,
    )
