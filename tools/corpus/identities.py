"""Fictional identities: people, places, telephone numbers, banks and UK identifiers.

Telephone numbers come exclusively from the ranges Ofcom reserves for TV and radio drama ("will not be
allocated to communications providers in the foreseeable future"). Banks are invented (names and IBAN bank
codes chosen not to match the BIC prefixes of UK clearing banks); sort codes and account numbers are random and
are not built to pass Vocalink modulus checks. VAT numbers are random but carry valid HMRC check digits (both the
original mod-97 and the newer "9755" scheme) so the parser's checksum path is exercised. Any resemblance of a
generated identifier to a real registration is coincidental.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from paycheck.banking import build_gb_iban, gb_vat_checksum_valid

# ---------------------------------------------------------------------------------------------------
# Ofcom drama ranges: every range is "<E.164 prefix> + 3 digits (000-999)".
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DramaRange:
    key: str
    e164_prefix: str  # e.g. "+441134960"
    national_prefix: str  # e.g. "01134960" (national significant number with trunk 0)
    groups: tuple[int, ...]  # national digit grouping for display, e.g. (4, 3, 4) -> 0113 496 0123
    area: str


DRAMA_RANGES: tuple[DramaRange, ...] = (
    DramaRange("leeds", "+441134960", "01134960", (4, 3, 4), "Leeds"),
    DramaRange("sheffield", "+441144960", "01144960", (4, 3, 4), "Sheffield"),
    DramaRange("nottingham", "+441154960", "01154960", (4, 3, 4), "Nottingham"),
    DramaRange("leicester", "+441164960", "01164960", (4, 3, 4), "Leicester"),
    DramaRange("bristol", "+441174960", "01174960", (4, 3, 4), "Bristol"),
    DramaRange("reading", "+441184960", "01184960", (4, 3, 4), "Reading"),
    DramaRange("birmingham", "+441214960", "01214960", (4, 3, 4), "Birmingham"),
    DramaRange("edinburgh", "+441314960", "01314960", (4, 3, 4), "Edinburgh"),
    DramaRange("glasgow", "+441414960", "01414960", (4, 3, 4), "Glasgow"),
    DramaRange("liverpool", "+441514960", "01514960", (4, 3, 4), "Liverpool"),
    DramaRange("manchester", "+441614960", "01614960", (4, 3, 4), "Manchester"),
    DramaRange("tyneside", "+441914980", "01914980", (4, 3, 4), "Newcastle upon Tyne"),
    DramaRange("london", "+442079460", "02079460", (3, 4, 4), "London"),
    DramaRange("cardiff", "+442920180", "02920180", (3, 4, 4), "Cardiff"),
    DramaRange("northern_ireland", "+442896496", "02896496", (3, 4, 4), "Belfast"),
    DramaRange("no_area", "+441632960", "01632960", (5, 6), "(no area)"),
    DramaRange("mobile", "+447700900", "07700900", (5, 6), "mobile"),
    DramaRange("freephone", "+448081570", "08081570", (5, 6), "freephone"),
    DramaRange("uk_wide", "+443069990", "03069990", (5, 6), "UK-wide"),
)
_RANGE_BY_KEY = {r.key: r for r in DRAMA_RANGES}


def drama_range_of(e164: str) -> DramaRange | None:
    """The Ofcom drama range containing ``e164`` (``None`` if the number is not a drama number)."""
    for rng in DRAMA_RANGES:
        if e164.startswith(rng.e164_prefix) and len(e164) == len(rng.e164_prefix) + 3 and e164[-3:].isdigit():
            return rng
    return None


def is_drama_number(e164: str) -> bool:
    return drama_range_of(e164) is not None


def format_phone(e164: str, style: str = "national") -> str:
    """Display form: ``0113 496 0123`` (national), ``+44 (0)113 496 0123`` (intl_paren) or ``+44 113 496 0123``."""
    rng = drama_range_of(e164)
    if rng is None:
        raise ValueError("not an Ofcom drama number")
    national = rng.national_prefix + e164[-3:]
    parts, pos = [], 0
    for size in rng.groups:
        parts.append(national[pos : pos + size])
        pos += size
    if style == "national":
        return " ".join(parts)
    head = parts[0][1:]
    if style == "intl_paren":
        return " ".join(["+44", f"(0){head}", *parts[1:]])
    if style == "intl":
        return " ".join(["+44", head, *parts[1:]])
    raise ValueError(f"unknown phone style {style!r}")


class PhoneAllocator:
    """Hands out distinct drama numbers per range, deterministically."""

    def __init__(self, rng: random.Random) -> None:
        self._rng = rng
        self._used: set[str] = set()

    def allocate(self, range_key: str) -> str:
        drama = _RANGE_BY_KEY[range_key]
        for _ in range(5000):
            number = f"{drama.e164_prefix}{self._rng.randrange(1000):03d}"
            if number not in self._used:
                self._used.add(number)
                return number
        raise RuntimeError(f"drama range {range_key} exhausted")


# ---------------------------------------------------------------------------------------------------
# People and places
# ---------------------------------------------------------------------------------------------------

FIRST_NAMES = (
    "Abigail", "Aled", "Amira", "Bethan", "Callum", "Chloe", "Connor", "Deepa", "Dylan", "Eleanor", "Ewan",
    "Farah", "Ffion", "Fiona", "Gareth", "Grace", "Hamish", "Hannah", "Imran", "Isla", "Jasmine", "Joanna",
    "Kieran", "Kofi", "Leila", "Lewis", "Lucy", "Marcus", "Morven", "Nadia", "Nathan", "Niamh", "Oliver",
    "Owen", "Poppy", "Priya", "Rhys", "Rory", "Rosie", "Sanjay", "Sian", "Sophie", "Tariq", "Tilly",
    "Tomasz", "Uma", "Victor", "Wendy", "Yusuf", "Zara",
)
SURNAMES = (
    "Ahmed", "Begum", "Bennett", "Campbell", "Clarke", "Davies", "Dawson", "Ellis", "Evans", "Foster",
    "Fraser", "Gallagher", "Grant", "Holt", "Hughes", "Ingram", "Iqbal", "Jenkins", "Kaur", "Kerr", "Lawson",
    "Lloyd", "MacLeod", "Mensah", "Nicholls", "Nowak", "Osei", "Patel", "Price", "Quinn", "Reid", "Roberts",
    "Shah", "Singh", "Thomas", "Turner", "Underwood", "Vaughan", "Walsh", "Watts", "Whitfield", "Young",
    "Zielinski",
)
STREETS = (
    "Albion Street", "Canal Wharf", "Chapel Row", "Cooperage Lane", "Foundry Court", "Granary Court",
    "Harbour Walk", "Kingfisher Way", "Market Place", "Mill Lane", "Orchard Close", "Queens Parade",
    "Ropewalk", "Station Road", "Tannery Yard", "Victoria Terrace", "Weavers Yard", "Wharfside",
)
BUILDINGS = ("Unit", "Suite", "Studio", "Office")


@dataclass(frozen=True)
class Town:
    name: str
    postcode_areas: tuple[str, ...]
    phone_range: str


TOWNS: dict[str, Town] = {
    t.name: t
    for t in (
        Town("Leeds", ("LS1", "LS2", "LS9", "LS11"), "leeds"),
        Town("Sheffield", ("S1", "S3", "S9"), "sheffield"),
        Town("Nottingham", ("NG1", "NG2", "NG7"), "nottingham"),
        Town("Leicester", ("LE1", "LE2", "LE4"), "leicester"),
        Town("Bristol", ("BS1", "BS2", "BS3", "BS5", "BS16"), "bristol"),
        Town("Reading", ("RG1", "RG2", "RG30"), "reading"),
        Town("Birmingham", ("B1", "B3", "B5", "B18"), "birmingham"),
        Town("Edinburgh", ("EH1", "EH3", "EH6"), "edinburgh"),
        Town("Glasgow", ("G1", "G2", "G41"), "glasgow"),
        Town("Liverpool", ("L1", "L3", "L8"), "liverpool"),
        Town("Manchester", ("M1", "M2", "M4", "M15"), "manchester"),
        Town("London", ("EC1V", "EC2A", "N1", "SE1", "E1"), "london"),
        Town("Cardiff", ("CF10", "CF11", "CF24"), "cardiff"),
        Town("Bath", ("BA1", "BA2"), "no_area"),
    )
}
_POSTCODE_UNIT_LETTERS = "ABDEFGHJLNPQRSTUWXYZ"  # Royal Mail: C I K M O V are never used in the inward code


def person_name(rng: random.Random) -> str:
    return f"{rng.choice(FIRST_NAMES)} {rng.choice(SURNAMES)}"


def postcode(rng: random.Random, town: Town) -> str:
    outward = rng.choice(town.postcode_areas)
    return f"{outward} {rng.randint(1, 9)}{rng.choice(_POSTCODE_UNIT_LETTERS)}{rng.choice(_POSTCODE_UNIT_LETTERS)}"


def street_address(rng: random.Random, town: Town) -> tuple[str, ...]:
    if rng.random() < 0.5:
        first = f"{rng.choice(BUILDINGS)} {rng.randint(1, 24)}, {rng.choice(STREETS)}"
    else:
        first = f"{rng.randint(2, 180)} {rng.choice(STREETS)}"
    return (first, town.name, postcode(rng, town))


# ---------------------------------------------------------------------------------------------------
# Banks (fictional) and account identifiers
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Bank:
    name: str
    code: str  # IBAN bank identifier (4 letters); deliberately not a UK clearing-bank BIC prefix
    sort_prefixes: tuple[str, ...]
    digital: bool  # app-only / fast-onboarding institution (over-represented among mule accounts)

    @property
    def bic(self) -> str:
        return f"{self.code}GB2L"


BANKS: tuple[Bank, ...] = (
    Bank("Thamesbridge Bank plc", "TMBR", ("20", "23"), False),
    Bank("Albion & County Bank", "ALCB", ("30", "77"), False),
    Bank("Northgate Building Society", "NGTB", ("07",), False),
    Bank("Severn Valley Bank", "SVNB", ("40", "42"), False),
    Bank("Caledonian Mercantile Bank", "CLMB", ("80", "83"), False),
    Bank("Pennine Commercial Bank", "PNCB", ("60", "56"), False),
    Bank("Union Wharf Bank", "UWHF", ("16", "18"), False),
    Bank("Lumen Digital Bank", "LMND", ("04",), True),
    Bank("Novapay Bank", "NVPY", ("23",), True),
    Bank("Swiftline Bank", "SWFL", ("60",), True),
    Bank("Quartz Money Ltd", "QRTZ", ("04",), True),
)
HIGH_STREET_BANKS: tuple[Bank, ...] = tuple(b for b in BANKS if not b.digital)
DIGITAL_BANKS: tuple[Bank, ...] = tuple(b for b in BANKS if b.digital)


@dataclass(frozen=True)
class Account:
    bank: Bank
    sort_code: str
    account_number: str
    iban: str
    account_name: str


class AccountFactory:
    """Generates unique (sort code, account number) pairs with MOD-97-valid GB IBANs."""

    def __init__(self, rng: random.Random) -> None:
        self._rng = rng
        self._used: set[tuple[str, str]] = set()

    def new(self, bank: Bank, account_name: str) -> Account:
        for _ in range(1000):
            sort_code = self._rng.choice(bank.sort_prefixes) + f"{self._rng.randrange(10_000):04d}"
            account_number = f"{self._rng.randrange(10_000_000, 100_000_000):08d}"
            if (sort_code, account_number) in self._used:
                continue
            self._used.add((sort_code, account_number))
            iban = build_gb_iban(bank.code, sort_code, account_number)
            return Account(bank, sort_code, account_number, iban, account_name)
        raise RuntimeError("account space exhausted")

    def reserve(self, sort_code: str, account_number: str) -> None:
        self._used.add((sort_code, account_number))


def bank_for_code(code: str) -> Bank:
    for bank in BANKS:
        if bank.code == code:
            return bank
    raise KeyError(code)


# ---------------------------------------------------------------------------------------------------
# VAT registration and Companies House numbers
# ---------------------------------------------------------------------------------------------------


def _vat_weighted(first7: list[int]) -> int:
    return sum(d * w for d, w in zip(first7, range(8, 1, -1), strict=True))


def make_vat_number(rng: random.Random, scheme: str = "9755") -> str:
    """Random ``GB#########`` with valid HMRC check digits (``"97"`` original or ``"9755"`` scheme)."""
    while True:
        first7 = [rng.randint(1, 9)] + [rng.randint(0, 9) for _ in range(6)]
        weighted = _vat_weighted(first7)
        check = (-weighted) % 97 if scheme == "97" else (-(weighted + 55)) % 97
        vat = "GB" + "".join(map(str, first7)) + f"{check:02d}"
        if gb_vat_checksum_valid(vat):
            return vat


def corrupt_vat_number(vat: str, rng: random.Random) -> str:
    """A transcription error of ``vat`` that fails both HMRC check-digit schemes."""
    digits = list(vat[2:])
    for _ in range(100):
        candidate = digits.copy()
        pos = rng.randrange(len(candidate))
        candidate[pos] = str((int(candidate[pos]) + rng.randint(1, 9)) % 10)
        result = "GB" + "".join(candidate)
        if not gb_vat_checksum_valid(result):
            return result
    raise RuntimeError("could not corrupt VAT number")


def make_company_number(rng: random.Random, jurisdiction: str = "EW", llp: bool = False) -> str:
    """Companies House style number: 8 digits (England & Wales), ``SC`` + 6 (Scotland), ``OC`` + 6 (LLP)."""
    if llp:
        return f"OC{rng.randrange(300_000, 450_000):06d}"
    if jurisdiction == "SC":
        return f"SC{rng.randrange(200_000, 800_000):06d}"
    if rng.random() < 0.75:
        return f"0{rng.randrange(3_000_000, 10_000_000):07d}"
    return f"1{rng.randrange(0, 5_000_000):07d}"
