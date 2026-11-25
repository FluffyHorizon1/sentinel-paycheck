"""The fictional world: Harbourside Accountancy Ltd, its users and ~40 UK suppliers.

Each supplier is described by a hand-written :class:`SupplierSpec` (business type, cadence, price level, VAT
status, accounting software) and then given seeded random identities (VAT/company numbers, bank mandates, phone
numbers), a mail infrastructure profile (sending IPs, SPF, DKIM, DMARC) and invoice branding (template, fonts,
label wording, date/amount formats). The specs are deliberately heterogeneous: weekly fixed-fee services,
lognormal ad-hoc trades, quarterly rent above the GBP 10,000 approval threshold, non-VAT-registered sole
traders, an LLP, Scottish companies, a VAT-exempt insurance broker and suppliers onboarded mid-corpus.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta

from tools.corpus.common import (
    HISTORY_START,
    WINDOW_END,
    WINDOW_START,
    derive_rng,
    is_working_day,
    iso,
    london,
    next_working_day,
    previous_working_day,
    weighted_choice,
)
from tools.corpus.identities import (
    DIGITAL_BANKS,
    HIGH_STREET_BANKS,
    TOWNS,
    Account,
    AccountFactory,
    Bank,
    PhoneAllocator,
    make_company_number,
    make_vat_number,
    person_name,
    street_address,
)

# ---------------------------------------------------------------------------------------------------
# Line-item catalogues: (description, unit price in pence, quantity choices, VAT rate %)
# ---------------------------------------------------------------------------------------------------

Item = tuple[str, int, tuple[float, ...], int]

SECTOR_ITEMS: dict[str, tuple[Item, ...]] = {
    "stationery": (
        ("A4 copier paper 80gsm, box of 5 reams", 2499, (2, 4, 6, 8), 20),
        ("Black ballpoint pens, box of 50", 840, (1, 2), 20),
        ("Lever arch files, assorted, pack of 10", 1850, (1, 2, 3), 20),
        ("Toner cartridge, mono laser, high yield", 9600, (1, 2), 20),
        ("Sticky notes 76x76mm, pack of 12", 620, (1, 2, 4), 20),
        ("Archive boxes, pack of 10", 2100, (1, 2, 3), 20),
        ("Window envelopes DL, box of 500", 1475, (1, 2), 20),
    ),
    "it_services": (
        ("Managed IT support - monthly retainer", 145000, (1,), 20),
        ("Office suite licences, per user per month", 1040, (24, 25, 26), 20),
        ("Endpoint protection, per device per month", 350, (28, 30), 20),
        ("Remote backup monitoring", 9500, (1,), 20),
        ("Onsite engineer visit, per hour", 8500, (1, 2, 3), 20),
    ),
    "property": (
        ("Rent in advance - Suite 3, Quayside Chambers (quarter)", 1050000, (1,), 20),
        ("Service charge on account (quarter)", 162500, (1,), 20),
        ("Buildings insurance recharge (quarter)", 25000, (1,), 20),
    ),
    "cleaning": (
        ("Office cleaning - weekly contract (5 visits)", 13500, (1,), 20),
        ("Washroom consumables", 2000, (1,), 20),
    ),
    "telecoms": (
        ("Hosted VoIP seats", 1150, (18, 19, 20), 20),
        ("Leased line 500Mb - monthly rental", 12900, (1,), 20),
        ("Call charges (itemised separately)", 2350, (1,), 20),
        ("Number porting / admin", 1500, (1,), 20),
    ),
    "printing": (
        ("Letterheads, 120gsm, qty 1000", 14800, (1, 2), 20),
        ("Business cards, 400gsm, qty 250", 4200, (1, 2, 4), 20),
        ("A5 tax-year-end guide brochures, qty 500", 32500, (1,), 20),
        ("Compliment slips, qty 1000", 9800, (1,), 20),
        ("Artwork amendments, per hour", 4500, (1, 2), 20),
    ),
    "legal": (
        ("Professional fees - lease renewal advice", 180000, (1,), 20),
        ("Professional fees - employment contract review", 95000, (1,), 20),
        ("Professional fees - debt recovery correspondence", 45000, (1,), 20),
        ("Disbursements - courier and copying", 3800, (1,), 20),
    ),
    "recruitment": (
        ("Temporary staff - accounts assistant, hours", 1850, (30, 35, 37.5, 40), 20),
        ("Temporary staff - tax season admin, hours", 1520, (20, 30, 37.5), 20),
        ("Holiday pay accrual", 1250, (1,), 20),
    ),
    "facilities": (
        ("Quarterly planned maintenance visit", 68000, (1,), 20),
        ("Air conditioning service (2 units)", 42000, (1,), 20),
        ("Emergency call-out - door access fault", 18500, (1,), 20),
        ("Replacement LED panels", 3200, (2, 4, 6), 20),
    ),
    "software": (
        ("Annual licence - practice tax suite, 25 users", 1240000, (1,), 20),
        ("Annual support and maintenance", 293333, (1,), 20),
    ),
    "water": (
        ("Water cooler rental (2 units)", 3800, (1,), 20),
        ("19 litre spring water bottles", 790, (4, 5, 6), 20),
    ),
    "archive": (
        ("Archive storage - standard boxes (quarter)", 85, (950, 980, 1010), 20),
        ("Box retrievals and returns", 650, (2, 4, 6), 20),
        ("Secure collection", 4500, (1,), 20),
    ),
    "insurance": (
        ("Professional indemnity insurance - annual premium", 742000, (1,), 0),
        ("Cyber liability insurance - annual premium", 281000, (1,), 0),
        ("Office contents insurance - annual premium", 99000, (1,), 0),
        ("Broker administration fee", 7500, (1,), 0),
    ),
    "catering": (
        ("Working lunch platters, per head", 1250, (10, 12, 16, 20), 20),
        ("Client seminar breakfast, per head", 950, (15, 20, 30), 20),
        ("Delivery and setup", 2500, (1,), 20),
    ),
    "courier": (
        ("Same-day courier, Bristol to Bath", 3800, (1, 2), 20),
        ("Document collection and delivery, city centre", 1450, (2, 3, 4, 5), 20),
        ("Secure tracked overnight", 2150, (1, 2), 20),
    ),
    "electrical": (
        ("PAT testing, per appliance", 150, (80, 120, 160), 20),
        ("Emergency lighting test and certificate", 24000, (1,), 20),
        ("Replace faulty sockets, labour per hour", 5800, (2, 3, 4), 20),
        ("Materials", 6400, (1,), 20),
    ),
    "plumbing": (
        ("Boiler annual service", 9500, (1,), 0),
        ("Repair to kitchen tap and isolation valve", 7800, (1,), 0),
        ("Call-out and first hour labour", 8500, (1,), 0),
        ("Parts", 3400, (1,), 0),
    ),
    "design": (
        ("Brochure design - tax guide refresh", 65000, (1,), 0),
        ("Social media graphics pack", 28000, (1,), 0),
        ("Logo variations and brand sheet", 42000, (1,), 0),
    ),
    "window_cleaning": (("Window cleaning - monthly, inside and out", 8500, (1,), 0),),
    "marketing": (("Marketing retainer - monthly", 125000, (1,), 20),),
    "payroll": (
        ("Payroll processing, per employee", 1150, (32, 33, 34, 35), 20),
        ("Pension auto-enrolment submission", 4500, (1,), 20),
        ("Starter and leaver processing", 1200, (1, 2, 3), 20),
    ),
    "security": (
        ("Alarm monitoring - quarter in advance", 28750, (1,), 20),
        ("Keyholding service - quarter", 9000, (1,), 20),
    ),
    "furniture": (
        ("Ergonomic task chair", 28900, (2, 4, 6), 20),
        ("Height-adjustable desk 1600mm", 54500, (1, 2, 4), 20),
        ("Delivery and installation", 18000, (1,), 20),
        ("Acoustic screen", 16500, (2, 4), 20),
    ),
    "hosting": (
        ("Managed web hosting - monthly", 4900, (1,), 20),
        ("Email filtering add-on", 1270, (1,), 20),
    ),
    "training": (
        ("CPD course: Making Tax Digital, per delegate", 29500, (2, 3, 4), 20),
        ("CPD course: Anti-money laundering update, per delegate", 24500, (2, 4, 6), 20),
        ("Printed course workbooks (zero-rated)", 1850, (2, 4, 6), 0),
    ),
    "utilities": (
        ("Electricity - day units (kWh)", 26, (1450, 1600, 1750, 1900), 20),
        ("Electricity - night units (kWh)", 18, (300, 350, 400), 20),
        ("Standing charge (days)", 115, (30, 31), 20),
        ("Climate Change Levy", 2100, (1,), 20),
    ),
    "shredding": (
        ("Confidential waste consoles - scheduled collection", 8900, (1,), 20),
        ("Additional sacks", 650, (2, 3, 4), 20),
    ),
    "copier": (
        ("Copier lease - quarterly rental", 69000, (1,), 20),
        ("Click charges - mono", 1, (9000, 11000, 12500), 20),
        ("Click charges - colour", 6, (2400, 3000, 3600), 20),
    ),
    "coffee": (
        ("Bean-to-cup machine rental", 6500, (1,), 20),
        ("Coffee beans 1kg", 1690, (2, 3, 4), 20),
        ("Milk powder and sundries", 1250, (1, 2), 20),
    ),
    "translation": (
        ("Translation EN>PL, per 1000 words", 9500, (2, 3, 5), 20),
        ("Certified translation surcharge", 4500, (1,), 20),
        ("Proofreading, per hour", 4200, (1, 2), 20),
    ),
    "saas": (("Practice management platform - monthly subscription", 74167, (1,), 20),),
    "cyber": (
        ("External infrastructure penetration test", 425000, (1,), 20),
        ("Cyber Essentials Plus assessment", 145000, (1,), 20),
        ("Phishing simulation campaign", 95000, (1,), 20),
    ),
    "vehicle": (("Vehicle lease rental - pool car (monthly)", 115000, (1,), 20),),
    "parking": (("Parking permits - monthly (6 spaces)", 30000, (1,), 20),),
    "venues": (
        ("Conference room hire - full day", 95000, (1,), 20),
        ("Delegate catering package, per head", 2850, (20, 30, 40), 20),
        ("AV equipment hire", 22000, (1,), 20),
    ),
    "bookkeeping": (
        ("Bookkeeping services, hours", 3200, (16, 18, 20), 20),
        ("VAT return preparation", 9500, (1,), 20),
    ),
    "health_safety": (
        ("Fire extinguisher service (8 units)", 9600, (1,), 20),
        ("First aid kit restock", 3850, (1, 2), 20),
        ("Fire risk assessment review", 18500, (1,), 20),
    ),
    "backup": (("Cloud backup - 2TB protected, monthly", 17500, (1,), 20),),
    "events": (
        ("Event management fee - client evening", 85000, (1,), 20),
        ("Venue dressing and signage", 32000, (1,), 20),
        ("Photographer, half day", 38000, (1,), 20),
    ),
    "consulting": (
        ("Compliance review - quarterly engagement", 225000, (1,), 20),
        ("AML policy workshop", 85000, (1,), 20),
    ),
    "plants": (("Office plant maintenance - monthly", 11667, (1,), 20),),
}

# Large, legitimate "annual" invoices sent by suppliers who otherwise bill monthly (hard negatives for amount
# anomaly features): (description, gross pence, month of year).
ANNUAL_EXTRAS: dict[str, tuple[str, int, int]] = {
    "it_services": ("Annual renewal - firewall and security subscriptions", 864000, 9),
    "telecoms": ("Annual handset refresh and licences", 498000, 1),
    "hosting": ("Annual domain portfolio and certificate renewals", 106800, 11),
    "saas": ("Annual onboarding and data migration project", 1188000, 6),
    "backup": ("Annual archive tier prepayment", 252000, 3),
    "payroll": ("Year-end P60 and P11D processing", 228000, 4),
    "utilities": ("Annual reconciliation - meter read adjustment", 412800, 5),
    "marketing": ("Annual awards entry and campaign production", 960000, 2),
    "coffee": ("Annual machine maintenance and descale contract", 129600, 10),
    "vehicle": ("Annual maintenance package and excess mileage", 318000, 7),
}

# ---------------------------------------------------------------------------------------------------
# Accounting software families -> PDF metadata and invoice template
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ProducerFamily:
    key: str
    producer: str
    creator: str
    template: str
    fonts: tuple[str, ...]
    platform_email: bool  # invoice emails are generated by the software (vs typed by a person)


PRODUCERS: dict[str, ProducerFamily] = {
    "xero": ProducerFamily("xero", "Xero", "Xero", "classic", ("helvetica",), True),
    "quickbooks": ProducerFamily("quickbooks", "QuickBooks Online", "Intuit QuickBooks", "modern", ("vera", "helvetica"), True),
    "sage": ProducerFamily("sage", "Sage Accounting", "Sage Accounting", "ledger", ("times", "helvetica"), True),
    "freeagent": ProducerFamily("freeagent", "FreeAgent", "FreeAgent", "minimal", ("vera", "helvetica"), True),
    "word": ProducerFamily("word", "Microsoft® Word for Microsoft 365", "Microsoft® Word for Microsoft 365",
                           "word_letter", ("times", "times", "helvetica"), False),
    "libreoffice": ProducerFamily("libreoffice", "LibreOffice 24.2", "Writer", "libre_table", ("helvetica",), False),
}
BESPOKE_PRODUCERS: dict[str, tuple[str, str]] = {
    "S003": ("PDFsharp 6.1.1 (https://docs.pdfsharp.net/)", "Quayside Lettings Ledger"),
    "S005": ("wkhtmltopdf 0.12.6", "Meridian Billing Portal"),
    "S010": ("iText® 7.2.5 ©2000-2023 iText Group NV", "Silverbirch Licensing"),
    "S024": ("ReportLab PDF Library - www.reportlab.com", "Lantern Billing"),
    "S026": ("Qt 5.15.2", "CVE Billing System"),
}
TEMPLATES = ("classic", "modern", "ledger", "minimal", "word_letter", "libre_table", "bespoke_mono")

# ---------------------------------------------------------------------------------------------------
# Supplier specifications
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class SupplierSpec:
    key: str
    legal_name: str
    trading_name: str
    sector: str
    town: str
    domain: str
    cadence: str  # weekly | fortnightly | monthly | quarterly | annual | ad_hoc
    median_pounds: float
    sigma: float
    vat_mode: str  # standard | exempt | none | mixed
    producer: str  # key into PRODUCERS or "bespoke"
    sole_trader: bool = False
    llp: bool = False
    fixed: bool = False  # fixed-fee service: identical totals each period
    onboarded: date | None = None  # mid-corpus onboarding (empty history)
    alt_domains: tuple[str, ...] = ()
    sends_from_alt: bool = False
    annual_extra: bool = False
    terms_days: int = 30
    adhoc_per_year: float = 0.0
    sender_local: str = "accounts"


SPECS: tuple[SupplierSpec, ...] = (
    SupplierSpec("S001", "Brackenridge Office Supplies Ltd", "Brackenridge Office", "stationery", "Leeds",
                 "brackenridge-office.co.uk", "fortnightly", 285, 0.45, "standard", "sage"),
    SupplierSpec("S002", "Kestrel Point IT Services Ltd", "Kestrel Point IT", "it_services", "Bristol",
                 "kestrelpoint-it.co.uk", "monthly", 2450, 0.08, "standard", "xero", annual_extra=True, sender_local="billing"),
    SupplierSpec("S003", "Harlow & Venn Property Management Ltd", "Harlow & Venn", "property", "London",
                 "harlowvenn.co.uk", "quarterly", 14850, 0.0, "standard", "bespoke", fixed=True, terms_days=14,
                 sender_local="credit.control"),
    SupplierSpec("S004", "Ashgrove Cleaning Services Ltd", "Ashgrove Cleaning", "cleaning", "Bristol",
                 "ashgrove-cleaning.co.uk", "weekly", 186, 0.0, "standard", "quickbooks", fixed=True, terms_days=14),
    SupplierSpec("S005", "Meridian Telecom Solutions Ltd", "Meridian Telecom", "telecoms", "Manchester",
                 "meridian-telecom.co.uk", "monthly", 312, 0.08, "standard", "bespoke", annual_extra=True,
                 sender_local="billing"),
    SupplierSpec("S006", "Copperfield Print & Design Ltd", "Copperfield Print", "printing", "Nottingham",
                 "copperfieldprint.co.uk", "ad_hoc", 640, 0.6, "standard", "sage", adhoc_per_year=9),
    SupplierSpec("S007", "Larkspur Legal LLP", "Larkspur Legal", "legal", "London", "larkspurlegal.co.uk",
                 "ad_hoc", 2800, 0.7, "standard", "word", llp=True, adhoc_per_year=5, sender_local="billing"),
    SupplierSpec("S008", "Northwind Recruitment Ltd", "Northwind Recruitment", "recruitment", "Leeds",
                 "northwind-recruitment.co.uk", "weekly", 1150, 0.3, "standard", "xero", terms_days=7,
                 sender_local="timesheets"),
    SupplierSpec("S009", "Fenwick Facilities Maintenance Ltd", "Fenwick Facilities", "facilities", "Birmingham",
                 "fenwick-fm.co.uk", "quarterly", 1950, 0.35, "standard", "sage"),
    SupplierSpec("S010", "Silverbirch Software Ltd", "Silverbirch Software", "software", "Edinburgh",
                 "silverbirch-software.com", "annual", 18400, 0.04, "standard", "bespoke",
                 alt_domains=("silverbirch-software.co.uk",), sender_local="licensing"),
    SupplierSpec("S011", "Tideway Water Coolers Ltd", "Tideway Water", "water", "Bristol", "tidewaywater.co.uk",
                 "fortnightly", 96, 0.15, "standard", "quickbooks"),
    SupplierSpec("S012", "Greystone Archive Storage Ltd", "Greystone Archive", "archive", "Sheffield",
                 "greystone-archive.co.uk", "quarterly", 1240, 0.08, "standard", "xero"),
    SupplierSpec("S013", "Pemberton Insurance Brokers Ltd", "Pemberton Insurance", "insurance", "Birmingham",
                 "pemberton-insurance.co.uk", "annual", 11600, 0.06, "exempt", "word", terms_days=14),
    SupplierSpec("S014", "Orchard Lane Catering Ltd", "Orchard Lane Catering", "catering", "Bristol",
                 "orchardlanecatering.co.uk", "ad_hoc", 420, 0.5, "standard", "quickbooks", adhoc_per_year=10,
                 sender_local="orders"),
    SupplierSpec("S015", "Bluebell Couriers Ltd", "Bluebell Couriers", "courier", "Bristol", "bluebellcouriers.co.uk",
                 "weekly", 145, 0.35, "standard", "xero", terms_days=14),
    SupplierSpec("S016", "Thornbury Electrical Contractors Ltd", "Thornbury Electrical", "electrical", "Reading",
                 "thornbury-electrical.co.uk", "ad_hoc", 780, 0.6, "standard", "freeagent", adhoc_per_year=6,
                 sender_local="office"),
    SupplierSpec("S017", "Jonah Pryce", "Pryce Plumbing & Heating", "plumbing", "Bristol", "pryce-plumbing.co.uk",
                 "ad_hoc", 260, 0.5, "none", "libreoffice", sole_trader=True, adhoc_per_year=6, terms_days=14,
                 sender_local="jonah"),
    SupplierSpec("S018", "Marisol Ortega", "Marisol Ortega Design", "design", "London", "marisolortega.design",
                 "ad_hoc", 900, 0.4, "none", "freeagent", sole_trader=True, adhoc_per_year=5, sender_local="hello"),
    SupplierSpec("S019", "Dylan Marsh", "Clearview Window Cleaning", "window_cleaning", "Bristol",
                 "clearview-windowcleaning.co.uk", "monthly", 85, 0.0, "none", "word", sole_trader=True, fixed=True,
                 terms_days=14, sender_local="dylan"),
    SupplierSpec("S020", "Hollins & Rowe Marketing Ltd", "Hollins & Rowe", "marketing", "Manchester",
                 "hollinsrowe.co.uk", "monthly", 1500, 0.0, "standard", "xero", fixed=True, annual_extra=True),
    SupplierSpec("S021", "Quayside Payroll Bureau Ltd", "Quayside Payroll", "payroll", "Liverpool",
                 "quayside-payroll.co.uk", "monthly", 540, 0.06, "standard", "sage", annual_extra=True),
    SupplierSpec("S022", "Eastgate Security Systems Ltd", "Eastgate Security", "security", "Leicester",
                 "eastgate-security.co.uk", "quarterly", 465, 0.0, "standard", "quickbooks", fixed=True),
    SupplierSpec("S023", "Redwood Furniture Interiors Ltd", "Redwood Interiors", "furniture", "Birmingham",
                 "redwood-interiors.co.uk", "ad_hoc", 3400, 0.6, "standard", "sage", adhoc_per_year=4,
                 alt_domains=("redwoodfurniture.co.uk",), sends_from_alt=True, sender_local="sales"),
    SupplierSpec("S024", "Lantern Hosting Ltd", "Lantern Hosting", "hosting", "Cardiff", "lanternhosting.uk",
                 "monthly", 74, 0.04, "standard", "bespoke", annual_extra=True, sender_local="billing"),
    SupplierSpec("S025", "Wexcombe Training Academy Ltd", "Wexcombe Training", "training", "Reading",
                 "wexcombetraining.co.uk", "ad_hoc", 1850, 0.4, "mixed", "xero", adhoc_per_year=4,
                 sender_local="bookings"),
    SupplierSpec("S026", "Calder Valley Energy Ltd", "Calder Valley Energy", "utilities", "Leeds",
                 "caldervalley-energy.co.uk", "monthly", 690, 0.22, "standard", "bespoke", annual_extra=True,
                 sender_local="billing"),
    SupplierSpec("S027", "Oakhaven Shredding Services Ltd", "Oakhaven Shredding", "shredding", "Bristol",
                 "oakhaven-shredding.co.uk", "fortnightly", 128, 0.15, "standard", "quickbooks"),
    SupplierSpec("S028", "Ferrier Copier Leasing Ltd", "Ferrier Copiers", "copier", "Glasgow", "ferriercopiers.co.uk",
                 "quarterly", 1125, 0.04, "standard", "sage"),
    SupplierSpec("S029", "Brightwater Coffee Systems Ltd", "Brightwater Coffee", "coffee", "Bath",
                 "brightwatercoffee.co.uk", "monthly", 168, 0.25, "standard", "xero", annual_extra=True),
    SupplierSpec("S030", "Sandpiper Translation Services Ltd", "Sandpiper Translation", "translation", "Edinburgh",
                 "sandpiper-translation.co.uk", "ad_hoc", 560, 0.5, "standard", "freeagent", adhoc_per_year=5),
    SupplierSpec("S031", "Kingsmere Practice Software Ltd", "Kingsmere Software", "saas", "London",
                 "kingsmere-software.com", "monthly", 890, 0.0, "standard", "xero", fixed=True, annual_extra=True,
                 sender_local="billing"),
    SupplierSpec("S032", "Halberd Cyber Assurance Ltd", "Halberd Cyber", "cyber", "Manchester", "halberdcyber.co.uk",
                 "ad_hoc", 6500, 0.3, "standard", "word", adhoc_per_year=2, sender_local="finance"),
    SupplierSpec("S033", "Whitlock Vehicle Leasing Ltd", "Whitlock Leasing", "vehicle", "Birmingham",
                 "whitlockleasing.co.uk", "monthly", 1380, 0.0, "standard", "sage", fixed=True, annual_extra=True),
    SupplierSpec("S034", "Corrie Parking Management Ltd", "Corrie Parking", "parking", "Bristol", "corrieparking.co.uk",
                 "monthly", 360, 0.0, "standard", "quickbooks", fixed=True),
    SupplierSpec("S035", "Pennant Conference Venues Ltd", "Pennant Venues", "venues", "Cardiff", "pennantvenues.co.uk",
                 "ad_hoc", 2200, 0.5, "standard", "libreoffice", adhoc_per_year=3, sender_local="events"),
    SupplierSpec("S036", "Tamsin Hale", "Hale Bookkeeping", "bookkeeping", "Leicester", "halebookkeeping.co.uk",
                 "monthly", 720, 0.15, "standard", "freeagent", sole_trader=True, sender_local="tamsin"),
    SupplierSpec("S037", "Glenmorrow Health & Safety Ltd", "Glenmorrow Safety", "health_safety", "Glasgow",
                 "glenmorrow-safety.co.uk", "quarterly", 295, 0.3, "standard", "xero"),
    SupplierSpec("S038", "Riverstone Data Backup Ltd", "Riverstone Backup", "backup", "Sheffield",
                 "riverstonebackup.co.uk", "monthly", 210, 0.0, "standard", "quickbooks", fixed=True, annual_extra=True),
    SupplierSpec("S039", "Vantage Fibre Networks Ltd", "Vantage Fibre", "telecoms", "Manchester", "vantagefibre.co.uk",
                 "monthly", 420, 0.05, "standard", "xero", onboarded=date(2025, 8, 4), sender_local="billing"),
    SupplierSpec("S040", "Nightjar Events Ltd", "Nightjar Events", "events", "London", "nightjarevents.co.uk",
                 "ad_hoc", 1600, 0.5, "standard", "word", onboarded=date(2025, 11, 10), adhoc_per_year=4,
                 sender_local="hello"),
    SupplierSpec("S041", "Ironbridge Compliance Consulting Ltd", "Ironbridge Compliance", "consulting", "Birmingham",
                 "ironbridge-compliance.co.uk", "quarterly", 3200, 0.2, "standard", "sage", onboarded=date(2026, 2, 2)),
    SupplierSpec("S042", "Pollen & Pine Plants Ltd", "Pollen & Pine", "plants", "Bristol", "pollenandpine.co.uk",
                 "monthly", 140, 0.0, "standard", "freeagent", fixed=True, onboarded=date(2026, 4, 13)),
)

CADENCE_DAYS = {"weekly": 7, "fortnightly": 14, "monthly": 30, "quarterly": 91, "annual": 365}
ADHOC_RATE_MULTIPLIER = 2.5  # world model: ad-hoc suppliers bill at 2.5x their spec rate (history and window alike)
@dataclass(frozen=True)
class SoftwareSwitch:
    """A supplier moving accounting software mid-corpus (new producer, template and numbering persist)."""

    supplier: str
    on: date
    to: str
    prefix: str
    width: int
    start: int


@dataclass(frozen=True)
class PhoneChange:
    """A supplier moving office: invoices print a new number that is not on file."""

    supplier: str
    on: date


SOFTWARE_SWITCH = SoftwareSwitch("S001", date(2025, 10, 20), "xero", "INV-", 4, 1)
BENIGN_PHONE_CHANGE = PhoneChange("S028", date(2026, 1, 12))
# Suppliers whose documents always carry a "we never change bank details by email" notice (lexical hard negative).
ANTI_FRAUD_FOOTER = ("S002", "S013", "S021", "S031", "S036")

# ---------------------------------------------------------------------------------------------------
# Runtime model
# ---------------------------------------------------------------------------------------------------


@dataclass
class Contact:
    label: str
    name: str
    phone: str  # E.164

    def to_json(self) -> dict[str, str]:
        return {"label": self.label, "name": self.name, "phone": self.phone}


@dataclass
class Mandate:
    version: int
    account: Account
    activated_at: datetime
    superseded_at: datetime | None = None

    def to_json(self) -> dict[str, object]:
        a = self.account
        return {"version": self.version, "sort_code": a.sort_code, "account_number": a.account_number, "iban": a.iban,
                "account_name": a.account_name, "activated_at": iso(self.activated_at),
                "superseded_at": iso(self.superseded_at) if self.superseded_at else None}


@dataclass
class MailProfile:
    """How one supplier domain sends mail (what its DNS publishes and what its MTAs stamp)."""

    domain: str
    sender: str
    display_name: str
    selector: str
    algorithm: str
    bits: int
    secondary_selector: str | None
    canonicalization: tuple[str, str]
    signed_headers: tuple[str, ...]
    oversign_from: bool
    body_length_tag: bool
    infrastructure: str  # own | officesuite | esp
    outbound_ip: str
    outbound_helo: str
    signing_host: str
    submission_ip: str
    spf_record: str
    spf_all: str
    spf_duplicate: bool
    dmarc: str | None  # reject | quarantine | none | None (no record)
    dmarc_record: str | None
    mua: str
    html: bool
    sends_mail: bool = True


@dataclass
class Branding:
    template: str
    font: str
    accent: tuple[float, float, float]
    labels: dict[str, str]
    colon: bool
    value_below: bool
    title: str
    date_style: str
    amount_style: str
    sort_code_style: str
    print_iban: bool
    iban_grouped: bool
    vat_spaced: bool
    phone_style: str
    footer_bank_line: bool
    footer_notice: bool
    terms_page: bool
    jitter: tuple[float, float]


@dataclass
class HistoryRow:
    invoice_number: str
    invoice_date: date
    amount_pence: int
    submitted_at: datetime
    document_producer: str

    def to_json(self) -> dict[str, object]:
        return {"invoice_number": self.invoice_number, "invoice_date": self.invoice_date.isoformat(),
                "amount_pence": self.amount_pence, "submitted_at": iso(self.submitted_at),
                "document_producer": self.document_producer}


@dataclass
class Supplier:
    spec: SupplierSpec
    companies_house_number: str | None
    vat_number: str | None
    address: tuple[str, ...]
    contacts: list[Contact]
    mandates: list[Mandate]
    mail: list[MailProfile]
    branding: Branding
    producer: str
    creator: str
    invoice_prefix: str
    seq_width: int
    next_seq: int
    domain_registered_on: date
    weekday: int
    month_day: int
    preferred_hour: float
    amount_scale: float
    history: list[HistoryRow] = field(default_factory=list)
    printed_phone: str = ""
    website: str = ""
    po_style: str | None = None

    @property
    def key(self) -> str:
        return self.spec.key

    @property
    def domains(self) -> list[str]:
        return [self.spec.domain, *self.spec.alt_domains]

    @property
    def active_mandate(self) -> Mandate:
        return self.mandates[-1]

    @property
    def vat_registered(self) -> bool:
        return self.vat_number is not None


@dataclass(frozen=True)
class User:
    username: str
    display_name: str
    roles: tuple[str, ...]

    def to_json(self) -> dict[str, object]:
        return {"username": self.username, "display_name": self.display_name, "roles": list(self.roles)}


USERS: tuple[User, ...] = (
    User("clerk.amira", "Amira Shah", ("FINANCE_CLERK",)),
    User("clerk.ben", "Ben Okafor", ("FINANCE_CLERK",)),
    User("clerk.chloe", "Chloe Ferris", ("FINANCE_CLERK",)),
    User("approver.david", "David Mensah", ("FINANCE_APPROVER",)),
    User("approver.eleanor", "Eleanor Price", ("FINANCE_APPROVER",)),
    User("approver.farid", "Farid Haddad", ("FINANCE_APPROVER",)),
    User("manager.isla", "Isla Grant", ("FINANCE_CLERK", "FINANCE_APPROVER")),
    User("auditor.grace", "Grace Lindqvist", ("SECURITY_AUDITOR",)),
    User("admin.harry", "Harry Doyle", ("SYSTEM_ADMIN",)),
)

# ---------------------------------------------------------------------------------------------------
# Shared mail infrastructure (all names under .example; all addresses from RFC 5737 / RFC 3849)
# ---------------------------------------------------------------------------------------------------

ESP_DOMAIN = "mailhost.example"
ESP_SPF_NAME = "_spf.mailhost.example"
ESP_SPF = "v=spf1 ip4:198.51.100.64/27 ip6:2001:db8:4d::/48 -all"
ESP_IPS = tuple(f"198.51.100.{i}" for i in range(66, 94))
OFFICESUITE_SPF_NAME = "spf.protection.officesuite.example"
OFFICESUITE_SPF = "v=spf1 ip4:198.51.100.128/26 ip6:2001:db8:65::/48 -all"
OFFICESUITE_IPS = tuple(f"198.51.100.{i}" for i in range(130, 190))
FORWARDER_HOST = "mx1.mailforward.example"
FORWARDER_IPS = tuple(f"198.51.100.{i}" for i in range(200, 211))


@dataclass
class Population:
    seed: int
    suppliers: list[Supplier]
    users: tuple[User, ...]
    accounts: AccountFactory
    phones: PhoneAllocator

    def supplier(self, key: str) -> Supplier:
        for s in self.suppliers:
            if s.key == key:
                return s
        raise KeyError(key)


# ---------------------------------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------------------------------

_LABEL_CHOICES: dict[str, tuple[str, ...]] = {
    "invoice_number": ("Invoice No", "Invoice Number", "Invoice #", "Inv No", "Our Ref"),
    "invoice_date": ("Invoice Date", "Date", "Tax Point", "Date of Issue"),
    "due_date": ("Due Date", "Payment Due", "Pay By"),
    "total_amount": ("Total Due", "Amount Due", "Total (GBP)", "Balance Due", "Invoice Total", "TOTAL"),
    "vat_number": ("VAT Reg No", "VAT Registration Number", "VAT No", "VAT Number"),
    "sort_code": ("Sort Code", "Sort-Code", "Bank Sort Code"),
    "account_number": ("Account Number", "Account No", "Acc No", "A/C No"),
    "account_name": ("Account Name", "Payee", "Beneficiary"),
    "phone": ("Tel", "Telephone", "Phone", "Call us"),
    "company_number": ("Company No", "Company Number", "Registered in England No"),
}
_TEMPLATE_DEFAULTS: dict[str, dict[str, object]] = {
    "classic": {"title": "TAX INVOICE", "date_style": "long", "amount_style": "plain", "value_below": False},
    "modern": {"title": "INVOICE", "date_style": "dmy_slash", "amount_style": "pound", "value_below": False},
    "ledger": {"title": "SALES INVOICE", "date_style": "dmy_slash", "amount_style": "plain", "value_below": False},
    "minimal": {"title": "Invoice", "date_style": "long", "amount_style": "gbp", "value_below": True},
    "word_letter": {"title": "INVOICE", "date_style": "long", "amount_style": "pound", "value_below": False},
    "libre_table": {"title": "Invoice", "date_style": "dmy_mon", "amount_style": "pound", "value_below": False},
    "bespoke_mono": {"title": "VAT INVOICE", "date_style": "iso", "amount_style": "plain", "value_below": False},
}
_ACCENTS = ((0.12, 0.29, 0.49), (0.05, 0.45, 0.42), (0.55, 0.16, 0.16), (0.2, 0.2, 0.2), (0.33, 0.24, 0.52),
            (0.0, 0.38, 0.6), (0.45, 0.33, 0.07), (0.16, 0.4, 0.2))


def _branding(spec: SupplierSpec, family_template: str, fonts: tuple[str, ...], rng: random.Random) -> Branding:
    defaults = _TEMPLATE_DEFAULTS[family_template]
    labels = {name: rng.choice(choices) for name, choices in _LABEL_CHOICES.items()}
    if spec.sole_trader:
        labels["phone"] = rng.choice(("Tel", "Phone", "Call us"))
    if family_template == "bespoke_mono":
        labels = {k: v.upper() for k, v in labels.items()}
    if spec.key == "S001":  # keep the Sage-era wording distinct from the post-switch Xero template
        labels["invoice_number"] = "Inv No"
    date_style = str(defaults["date_style"]) if rng.random() < 0.6 else rng.choice(("dmy_slash", "long", "dmy_mon", "iso"))
    amount_style = str(defaults["amount_style"]) if rng.random() < 0.7 else rng.choice(("pound", "gbp", "plain"))
    return Branding(
        template=family_template,
        font=rng.choice(fonts),
        accent=rng.choice(_ACCENTS),
        labels=labels,
        colon=rng.random() < 0.75 or family_template in ("ledger", "bespoke_mono"),
        value_below=bool(defaults["value_below"]),
        title=str(defaults["title"]),
        date_style=date_style,
        amount_style=amount_style,
        sort_code_style=rng.choice(("hyphen", "hyphen", "space", "compact")),
        print_iban=rng.random() < 0.65,
        iban_grouped=rng.random() < 0.75,
        vat_spaced=rng.random() < 0.4,
        phone_style=rng.choice(("national", "national", "national", "intl_paren")),
        footer_bank_line=rng.random() < 0.3,
        footer_notice=spec.key in ANTI_FRAUD_FOOTER,
        terms_page=spec.sector in ("legal", "recruitment", "venues") and rng.random() < 0.8,
        jitter=(rng.uniform(-6, 6), rng.uniform(-6, 6)),
    )


def _mail_profiles(spec: SupplierSpec, rng: random.Random, dmarc: str | None, spf_all: str, algorithm: str, bits: int,
                   infra: str, ip_pool: list[str], person_display: str, duplicate_spf: bool) -> list[MailProfile]:
    profiles: list[MailProfile] = []
    for idx, domain in enumerate([spec.domain, *spec.alt_domains]):
        sends = idx == 0 or spec.sends_from_alt
        own_ip = ip_pool.pop()
        v6 = rng.random() < 0.15 and infra == "own"
        if infra == "esp":
            outbound_ip, helo = rng.choice(ESP_IPS), f"o{rng.randint(10, 99)}.mta.{ESP_DOMAIN}"
            spf_parts = ["v=spf1", f"include:{ESP_SPF_NAME}"]
            if rng.random() < 0.5:
                spf_parts.append(f"ip4:{own_ip}")
            signing_host = f"smtp-relay.{ESP_DOMAIN}"
        elif infra == "officesuite":
            outbound_ip = rng.choice(OFFICESUITE_IPS)
            helo = f"GV{rng.randint(1, 9)}P{rng.randint(100, 299)}CU00{rng.randint(1, 9)}.outbound.officesuite.example"
            spf_parts = ["v=spf1", f"include:{OFFICESUITE_SPF_NAME}"]
            if rng.random() < 0.35:
                spf_parts.append(f"include:{ESP_SPF_NAME}")
            signing_host = helo
        else:
            if v6:
                outbound_ip = f"2001:db8:{rng.randint(0x100, 0x1ff):x}::{rng.randint(0x10, 0xfe):x}"
                spf_parts = ["v=spf1", f"ip6:{outbound_ip.rsplit('::', 1)[0]}::/64", "mx"]
            else:
                outbound_ip = own_ip
                spf_parts = ["v=spf1", rng.choice((f"ip4:{own_ip}", "a:mail-out." + domain, "mx"))]
                if spf_parts[1] == "mx" and rng.random() < 0.5:
                    spf_parts.append(f"ip4:{own_ip}")
            helo = f"mail-out.{domain}"
            signing_host = helo
        record = "v=spf1 -all" if not sends else " ".join([*spf_parts, spf_all])
        selector = _selector(rng, algorithm)
        secondary = _selector(rng, "rsa-sha256", avoid=selector) if algorithm == "ed25519-sha256" else None
        canon = ("relaxed", "relaxed") if infra != "own" else rng.choice((("relaxed", "relaxed"), ("relaxed", "simple"),
                                                                          ("simple", "simple")))
        signed: tuple[str, ...] = ("from", "to", "subject", "date", "message-id", "mime-version", "content-type")
        if infra == "officesuite":
            signed = ("from", "date", "subject", "message-id", "content-type", "mime-version")
        if dmarc is None:
            dmarc_record = None
        else:
            tags = [f"v=DMARC1; p={dmarc}"]
            if rng.random() < 0.7:
                tags.append(f"rua=mailto:dmarc-reports@{domain}")
            if rng.random() < 0.2:
                tags.append("adkim=s")
            if rng.random() < 0.15:
                tags.append("aspf=s")
            if dmarc == "quarantine" and rng.random() < 0.25:
                tags.append("pct=50")
            dmarc_record = "; ".join(tags)
        local = spec.sender_local
        profiles.append(MailProfile(
            domain=domain,
            sender=f"{local}@{domain}",
            display_name=person_display if local in ("jonah", "dylan", "tamsin", "hello") else f"{spec.trading_name} Accounts",
            selector=selector,
            algorithm=algorithm,
            bits=bits,
            secondary_selector=secondary,
            canonicalization=canon,
            signed_headers=signed,
            oversign_from=infra == "own" and rng.random() < 0.4,
            body_length_tag=spec.key == "S026",
            infrastructure=infra,
            outbound_ip=outbound_ip,
            outbound_helo=helo,
            signing_host=signing_host,
            submission_ip=f"192.0.2.{rng.randint(20, 120)}" if rng.random() < 0.6 else f"203.0.113.{rng.randint(10, 90)}",
            spf_record=record,
            spf_all=spf_all,
            spf_duplicate=duplicate_spf and idx == 0,
            dmarc=dmarc if dmarc_record else None,
            dmarc_record=dmarc_record if sends or dmarc_record else None,
            mua=rng.choice(("Microsoft Outlook 16.0", "Apple Mail (2.3774.300.61.1.2)", "Mozilla Thunderbird 128.4.0"))
            if infra != "esp" else "",
            html=infra != "own" or rng.random() < 0.4,
            sends_mail=sends,
        ))
    return profiles


def _selector(rng: random.Random, algorithm: str, avoid: str | None = None) -> str:
    pool = (("ed2025", "ed1", "edk2025") if algorithm == "ed25519-sha256"
            else ("s2025", "s2024", "selector1", "google2025", "dkim", "mail", "k1", "default", "smtp2025", "x2025"))
    while True:
        choice = rng.choice(pool)
        if choice != avoid:
            return choice


def build_population(seed: int) -> Population:
    """Build the supplier world for ``seed`` (identities, mail infrastructure, mandates, branding, history)."""
    rng = derive_rng(seed, "population")
    phones = PhoneAllocator(derive_rng(seed, "phones"))
    accounts = AccountFactory(derive_rng(seed, "accounts"))
    specs = list(SPECS)

    # Mail-authentication quotas over the population (DMARC mix: 40/25/25/10 per the brief).
    order = [s.key for s in specs]
    shuffled = order.copy()
    rng.shuffle(shuffled)
    n = len(specs)
    n_reject = round(0.40 * n)
    n_quar = round(0.25 * n)
    n_missing = round(0.10 * n)
    n_none = n - n_reject - n_quar - n_missing
    dmarc_of: dict[str, str | None] = {}
    for i, key in enumerate(shuffled):
        dmarc_of[key] = ("reject" if i < n_reject else "quarantine" if i < n_reject + n_quar
                         else "none" if i < n_reject + n_quar + n_none else None)
    spf_order = order.copy()
    rng.shuffle(spf_order)
    spf_all_of = {key: ("-all" if i < round(0.6 * n) else "~all") for i, key in enumerate(spf_order)}
    spf_all_of[spf_order[-1]] = "?all"
    duplicate_spf_key = next(k for k in spf_order if spf_all_of[k] == "~all" and k not in ("S001", "S004"))
    algorithm_of = {k: ("rsa-sha256", 2048) for k in order}
    algorithm_of["S010"] = ("ed25519-sha256", 256)
    algorithm_of["S032"] = ("ed25519-sha256", 256)
    algorithm_of["S013"] = ("rsa-sha256", 1024)  # legitimate but weak legacy key (RFC 8301: >= 2048 SHOULD)
    ip_pool = [f"192.0.2.{i}" for i in range(130, 200)] + [f"203.0.113.{i}" for i in range(10, 60)]
    ip_rng = derive_rng(seed, "ips")
    ip_rng.shuffle(ip_pool)

    suppliers: list[Supplier] = []
    for spec in specs:
        srng = derive_rng(seed, "supplier", spec.key)
        town = TOWNS[spec.town]
        family_key = spec.producer
        fonts: tuple[str, ...]
        if family_key == "bespoke":
            producer, creator = BESPOKE_PRODUCERS[spec.key]
            template, fonts, platform = "bespoke_mono", ("courier", "courier", "helvetica"), False
        else:
            fam = PRODUCERS[family_key]
            producer, creator, template, fonts, platform = fam.producer, fam.creator, fam.template, fam.fonts, fam.platform_email
        infra = "esp" if platform and srng.random() < 0.7 else ("officesuite" if srng.random() < 0.55 else "own")
        if spec.key in ("S010", "S032", "S026"):
            infra = "own"
        owner = person_name(srng)
        contacts = [Contact("Accounts office", person_name(srng), phones.allocate(town.phone_range))]
        if spec.sole_trader:
            contacts = [Contact("Owner (mobile)", owner, phones.allocate("mobile"))]
            if srng.random() < 0.5:
                contacts.append(Contact("Office landline", owner, phones.allocate(town.phone_range)))
        elif srng.random() < 0.55:
            contacts.append(Contact(srng.choice(("Credit control", "Finance manager", "Director")), person_name(srng),
                                    phones.allocate(town.phone_range)))
        jurisdiction = "SC" if spec.town in ("Edinburgh", "Glasgow") else "EW"
        company_no = None if spec.sole_trader else make_company_number(srng, jurisdiction, llp=spec.llp)
        vat = None if spec.vat_mode == "none" else make_vat_number(srng, srng.choice(("97", "9755")))
        legal_for_bank = owner.upper() if spec.sole_trader else spec.legal_name.upper()
        if spec.sole_trader:
            legal_for_bank = f"{spec.legal_name.upper()}"
        bank = srng.choice(HIGH_STREET_BANKS if srng.random() < 0.85 else DIGITAL_BANKS)
        mandates: list[Mandate] = []
        if spec.onboarded:
            activated = london(spec.onboarded, time(10, srng.randint(0, 59)))
            mandates.append(Mandate(1, accounts.new(bank, legal_for_bank), activated))
        else:
            first = london(date(srng.randint(2016, 2023), srng.randint(1, 12), srng.randint(1, 28)), time(10, 0))
            mandates.append(Mandate(1, accounts.new(bank, legal_for_bank), first))
            if srng.random() < 0.12 or spec.key in ("S009", "S027"):
                change_day = (date(2024, 11, 18) if spec.key == "S027" else
                              date(srng.randint(2023, 2024), srng.randint(1, 10), srng.randint(1, 28)))
                change = london(next_working_day(change_day), time(11, 30))
                mandates[0].superseded_at = change
                new_bank = srng.choice([b for b in HIGH_STREET_BANKS if b != bank])
                mandates.append(Mandate(2, accounts.new(new_bank, legal_for_bank), change))
        display_person = owner if spec.sole_trader else person_name(srng)
        mail = _mail_profiles(spec, srng, dmarc_of[spec.key], spf_all_of[spec.key], *algorithm_of[spec.key], infra=infra,
                              ip_pool=ip_pool, person_display=display_person, duplicate_spf=spec.key == duplicate_spf_key)
        branding = _branding(spec, template, fonts, srng)
        prefix, width, start = _numbering(spec, family_key, srng)
        registered = (spec.onboarded - timedelta(days=srng.randint(70, 160)) if spec.onboarded
                      else date(srng.randint(2004, 2020), srng.randint(1, 12), srng.randint(1, 28)))
        supplier = Supplier(
            spec=spec, companies_house_number=company_no, vat_number=vat,
            address=street_address(srng, town), contacts=contacts, mandates=mandates, mail=mail, branding=branding,
            producer=producer, creator=creator, invoice_prefix=prefix, seq_width=width, next_seq=start,
            domain_registered_on=registered, weekday=srng.choice((0, 1, 3, 4)) if spec.cadence != "weekly" else
            (4 if spec.sector in ("cleaning", "recruitment") else srng.randint(0, 4)),
            month_day=srng.choice((1, 1, 2, 25, 28, 0)) if spec.cadence == "monthly" else srng.randint(1, 20),
            preferred_hour=srng.uniform(9.0, 15.5), amount_scale=1.0,
            printed_phone=contacts[0].phone, website=f"www.{spec.domain}",
            po_style=srng.choice((None, None, "HAR-PO-{n:04d}", "PO{n:05d}")),
        )
        suppliers.append(supplier)

    population = Population(seed=seed, suppliers=suppliers, users=USERS, accounts=accounts, phones=phones)
    for supplier in suppliers:
        _build_history(population, supplier, derive_rng(seed, "history", supplier.key))
    return population


def _numbering(spec: SupplierSpec, family: str, rng: random.Random) -> tuple[str, int, int]:
    initials = "".join(word[0] for word in spec.trading_name.replace("&", "").split())[:3].upper()
    if family == "xero":
        return "INV-", 4, rng.randint(180, 2400)
    if family == "quickbooks":
        return "", 4, rng.randint(1100, 8800)
    if family == "sage":
        return rng.choice(("SI-", f"{initials}-", "")), rng.choice((4, 5, 6)), rng.randint(900, 40000)
    if family == "freeagent":
        return rng.choice(("", f"{initials}")), 3, rng.randint(40, 600)
    if family in ("word", "libreoffice"):
        return rng.choice((f"{initials}", f"{initials}/", "INV")), rng.choice((3, 4)), rng.randint(20, 900)
    return rng.choice((f"{initials}", "BL", "")), rng.choice((6, 7, 8)), rng.randint(100000, 900000)


def format_invoice_number(prefix: str, width: int, seq: int) -> str:
    return f"{prefix}{seq:0{width}d}"


# ---------------------------------------------------------------------------------------------------
# Cadence model (shared by history and corpus planning)
# ---------------------------------------------------------------------------------------------------


def natural_dates(supplier: Supplier, start: date, end: date, rng: random.Random) -> list[date]:
    """Issue dates a supplier's regular billing produces in ``[start, end]`` (ad-hoc handled by the caller)."""
    spec = supplier.spec
    first = max(start, spec.onboarded) if spec.onboarded else start
    out: list[date] = []
    if spec.cadence in ("weekly", "fortnightly"):
        step = 7 if spec.cadence == "weekly" else 14
        day = first + timedelta(days=(supplier.weekday - first.weekday()) % 7)
        while day <= end:
            christmas = (day.month == 12 and day.day >= 24) or (day.month == 1 and day.day <= 2)
            skip = 0.04 if spec.sector == "cleaning" else 0.1
            if not christmas and rng.random() >= skip:
                out.append(next_working_day(day))
            day += timedelta(days=step)
    elif spec.cadence == "monthly":
        month = date(first.year, first.month, 1)
        while month <= end:
            if supplier.month_day == 0:  # last working day of the month
                nxt = date(month.year + (month.month == 12), month.month % 12 + 1, 1)
                issue = previous_working_day(nxt - timedelta(days=1))
            else:
                anchor = month.replace(day=min(supplier.month_day, 28))
                issue = next_working_day(anchor + timedelta(days=rng.choice((0, 0, 0, 1, 2))))
            if first <= issue <= end:
                out.append(issue)
            month = date(month.year + (month.month == 12), month.month % 12 + 1, 1)
    elif spec.cadence == "quarterly":
        if spec.sector == "property":  # rent demanded ~14 days before the English quarter days
            anchors = [(3, 25), (6, 24), (9, 29), (12, 25)]
            for year in range(first.year, end.year + 2):
                for m, d in anchors:
                    issue = previous_working_day(date(year, m, d) - timedelta(days=14))
                    if first <= issue <= end:
                        out.append(issue)
        else:
            phase = int(spec.key[1:]) % 3
            for year in range(first.year, end.year + 1):
                for m in (1 + phase, 4 + phase, 7 + phase, 10 + phase):
                    issue = next_working_day(date(year, m, min(supplier.month_day, 20)))
                    if first <= issue <= end:
                        out.append(issue)
    elif spec.cadence == "annual":
        renewal_month = 5 if spec.sector == "software" else 9
        for year in range(first.year, end.year + 1):
            issue = next_working_day(date(year, renewal_month, min(supplier.month_day, 20)))
            if first <= issue <= end:
                out.append(issue)
    return sorted(out)


def adhoc_dates(supplier: Supplier, start: date, end: date, count: int, rng: random.Random) -> list[date]:
    """``count`` working days drawn uniformly from the supplier's active period (an ad-hoc Poisson sample)."""
    first = max(start, supplier.spec.onboarded) if supplier.spec.onboarded else start
    span = (end - first).days
    out: list[date] = []
    for _ in range(count):
        day = next_working_day(first + timedelta(days=rng.randrange(max(1, span))))
        out.append(min(day, end) if is_working_day(min(day, end)) else previous_working_day(end))
    return sorted(out)


def poisson(rng: random.Random, lam: float) -> int:
    """Knuth's Poisson sampler (small lambda)."""
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def business_time(rng: random.Random, preferred_hour: float) -> time:
    """Submission time of day: mostly 08:00-17:45, peaked near the supplier's habitual hour."""
    hour = min(17.75, max(8.0, rng.gauss(preferred_hour, 1.6)))
    minute_total = int(hour * 60)
    return time(minute_total // 60, minute_total % 60, rng.randrange(60))


SCHEDULED_BILLING = {"S026": time(5, 40)}  # bespoke billing systems that email invoices from an overnight batch job
EVENING_HABIT_P = 0.25  # share of a sole trader's invoices written up in the evening


def habitual_time(supplier: Supplier, rng: random.Random) -> time:
    """Time of day a supplier's genuine invoices arrive, including natural off-hours habits.

    Most suppliers bill in office hours; sole traders often do paperwork in the evening, and some bespoke
    systems send from a scheduled overnight run. Modelling this keeps "off-hours" informative without making it
    a near-perfect fraud marker.
    """
    if supplier.key in SCHEDULED_BILLING:
        start = SCHEDULED_BILLING[supplier.key]
        return time(start.hour, start.minute + rng.randrange(12), rng.randrange(60))
    if supplier.spec.sole_trader and rng.random() < EVENING_HABIT_P:
        return time(rng.randint(19, 21), rng.randrange(60), rng.randrange(60))
    return business_time(rng, supplier.preferred_hour)


def sample_amount(supplier: Supplier, rng: random.Random) -> int:
    """Gross target amount (pence) from the supplier's lognormal profile."""
    median = supplier.spec.median_pounds * 100 * supplier.amount_scale
    if supplier.spec.fixed or supplier.spec.sigma == 0:
        return round(median)
    return max(500, round(median * math.exp(rng.gauss(0.0, supplier.spec.sigma))))


def _build_history(population: Population, supplier: Supplier, rng: random.Random) -> None:
    """Twelve months of HISTORICAL_IMPORT rows before the corpus window (none for mid-corpus suppliers)."""
    if supplier.spec.onboarded:
        return
    end = WINDOW_START - timedelta(days=1)
    dates = natural_dates(supplier, HISTORY_START, end, rng)
    if supplier.spec.cadence == "ad_hoc":
        lam = supplier.spec.adhoc_per_year * ADHOC_RATE_MULTIPLIER * (end - HISTORY_START).days / 365.25
        dates = adhoc_dates(supplier, HISTORY_START, end, max(1, poisson(rng, lam)), rng)
    from tools.corpus.content import fixed_total_pence  # local import: content depends on population types

    producer = supplier.producer
    slots = sorted(((issue, london(issue, habitual_time(supplier, rng))) for issue in dates), key=lambda pair: pair[1])
    for issue, submitted in slots:
        amount = fixed_total_pence(supplier, issue) if supplier.spec.fixed else sample_amount(supplier, rng)
        seq = supplier.next_seq
        supplier.next_seq += 1 + (weighted_choice(rng, ((0, 0.55), (1, 0.2), (2, 0.1), (5, 0.1), (12, 0.05)))
                                  if supplier.spec.producer not in ("word", "libreoffice") else 0)
        supplier.history.append(HistoryRow(format_invoice_number(supplier.invoice_prefix, supplier.seq_width, seq),
                                           issue, amount, submitted, producer))
    del population  # history is per supplier; population kept in the signature for symmetry


def window_bounds() -> tuple[date, date]:
    return WINDOW_START, WINDOW_END


def pick_mule_bank(rng: random.Random, avoid: Bank) -> Bank:
    """Destination bank for a fraudulent mandate: usually a fast-onboarding digital institution."""
    pool = DIGITAL_BANKS if rng.random() < 0.75 else HIGH_STREET_BANKS
    choices = [b for b in pool if b.code != avoid.code]
    return rng.choice(choices)


def switched_branding(supplier: Supplier, family_key: str, seed: int) -> Branding:
    """Branding after a supplier moves to different accounting software (new template and wording)."""
    family = PRODUCERS[family_key]
    return _branding(supplier.spec, family.template, family.fonts, derive_rng(seed, "software-switch", supplier.key))
