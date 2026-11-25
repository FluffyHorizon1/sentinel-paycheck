"""Shared infrastructure of the simulated Internet: DNS zone, domain registry, attacker assets.

Everything here is fictional and confined to documentation resources: ``.example`` names for infrastructure,
RFC 5737 / RFC 3849 addresses for every host. Supplier and lookalike domains use real public suffixes (the
lookalike techniques - TLD swaps in particular - only make sense against the Public Suffix List), but none of
them is ever resolved: fixture mode answers from ``dns_zone.json`` only.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, timedelta

from paycheck.contracts import FraudClass
from tools.corpus.common import BOUNDARY_MTA, CLIENT_DOMAIN, CLIENT_LEGACY_DOMAIN, derive_rng
from tools.corpus.dkim_support import RSA_SHA256, DkimKey, KeyStore
from tools.corpus.identities import Account, AccountFactory, person_name
from tools.corpus.lookalike import closeness, make_lookalike
from tools.corpus.planner import InvoicePlan
from tools.corpus.population import (
    ESP_DOMAIN,
    ESP_SPF,
    ESP_SPF_NAME,
    FORWARDER_HOST,
    FORWARDER_IPS,
    OFFICESUITE_IPS,
    OFFICESUITE_SPF,
    OFFICESUITE_SPF_NAME,
    MailProfile,
    Population,
    Supplier,
    pick_mule_bank,
)
from tools.corpus.spf import registrable_domain

WEBMAIL_DOMAINS = ("outlook.com", "gmail.com", "hotmail.co.uk", "yahoo.co.uk", "aol.com", "gmx.co.uk", "proton.me",
                   "icloud.com")
UNALIGNED_DKIM_DOMAIN = "notify-mailrelay.com"  # attacker-registered bulk-mail domain used for unaligned DKIM passes
FORGE_KEY_DOMAIN = "forge-key.invalid"  # keystore label only: the attacker's own key used under a supplier's d=
OTHER_AUTHSERV_ID = "mx.securemail-gateway.example"
Adder = Callable[[str, str, str], None]


@dataclass
class AttackerDomain:
    domain: str  # full From domain (A-label)
    registrable: str
    reference: str  # imitated supplier domain
    technique: str
    registered_on: date
    infra: str  # vps | officesuite | esp
    ip: str
    helo: str
    rdns: str | None
    selector: str
    dmarc: str | None
    key: DkimKey | None = None


@dataclass
class AttackerVps:
    ip: str
    helo: str
    rdns: str | None


@dataclass
class World:
    population: Population
    seed: int
    keystore: KeyStore
    lookalikes: dict[int, AttackerDomain] = field(default_factory=dict)  # plan uid -> sending domain (F1)
    reply_domains: dict[int, AttackerDomain] = field(default_factory=dict)  # plan uid -> Reply-To lookalike (F2)
    vps: dict[int, AttackerVps] = field(default_factory=dict)
    webmail: dict[int, str] = field(default_factory=dict)
    mules: dict[int, Account] = field(default_factory=dict)
    attacker_phones: dict[int, str] = field(default_factory=dict)
    supplier_keys: dict[tuple[str, str], DkimKey] = field(default_factory=dict)
    unaligned_key: DkimKey | None = None
    forge_key: DkimKey | None = None

    # ---------------------------------------------------------------------------------------------------
    def prepare(self, plans: list[InvoicePlan]) -> None:
        taken = {d for s in self.population.suppliers for d in s.domains}
        for supplier in self.population.suppliers:
            for profile in supplier.mail:
                self._supplier_keys(profile)
        mule_groups: dict[int, Account] = {}
        accounts: AccountFactory = self.population.accounts
        for plan in plans:
            if not plan.is_fraud:
                continue
            supplier = self.population.supplier(plan.supplier_key)
            prng = derive_rng(self.seed, "attacker", plan.uid)
            if plan.fraud_class in (FraudClass.LOOKALIKE_DOMAIN, FraudClass.SPOOFED_DOMAIN, FraudClass.VENDOR_ACCOUNT_TAKEOVER,
                                    FraudClass.DOCUMENT_TAMPERING):
                group = plan.attrs.get("mule_group")
                if group is not None and group in mule_groups:
                    self.mules[plan.uid] = mule_groups[group]
                else:
                    bank = pick_mule_bank(prng, supplier.active_mandate.account.bank)
                    mule = accounts.new(bank, self._mule_name(supplier, prng))
                    self.mules[plan.uid] = mule
                    if group is not None:
                        mule_groups[group] = mule
                self.attacker_phones[plan.uid] = self.population.phones.allocate("mobile")
            if plan.fraud_class == FraudClass.LOOKALIKE_DOMAIN:
                self.lookalikes[plan.uid] = self._lookalike(plan, supplier, prng, taken)
            if plan.fraud_class == FraudClass.SPOOFED_DOMAIN:
                self.vps[plan.uid] = self._vps(prng)
                kind = plan.attrs.get("reply_to")
                if kind == "webmail":
                    local = supplier.spec.trading_name.lower().replace("&", "and").replace(" ", ".")
                    self.webmail[plan.uid] = f"{local}.accounts{prng.randint(10, 9999)}@{prng.choice(WEBMAIL_DOMAINS)}"
                elif kind == "lookalike":
                    technique = prng.choice(("typo", "combosquat", "tld_swap"))
                    shadow = InvoicePlan(plan.uid, plan.supplier_key, plan.fraud_class, plan.scenario, plan.issue_date,
                                         plan.submitted_at, "email", attrs={"technique": technique, "domain_age": "fresh",
                                                                            "infra": "vps", "dmarc": None})
                    self.reply_domains[plan.uid] = self._lookalike(shadow, supplier, prng, taken)
        self.unaligned_key = self.keystore.get(UNALIGNED_DKIM_DOMAIN, "k1", RSA_SHA256, 2048)
        forge = self.keystore.get(FORGE_KEY_DOMAIN, "forge", RSA_SHA256, 2048)
        self.forge_key = forge

    def _supplier_keys(self, profile: MailProfile) -> None:
        key = self.keystore.get(profile.domain, profile.selector, profile.algorithm, profile.bits)
        self.supplier_keys[(profile.domain, profile.selector)] = key
        if profile.secondary_selector:
            self.supplier_keys[(profile.domain, profile.secondary_selector)] = self.keystore.get(
                profile.domain, profile.secondary_selector, RSA_SHA256, 2048)

    def supplier_signing_keys(self, profile: MailProfile) -> list[DkimKey]:
        """Keys a supplier signs with, in header order (Ed25519 above its RSA companion, as in RFC 8463 A.3)."""
        keys = [self.supplier_keys[(profile.domain, profile.selector)]]
        if profile.secondary_selector:
            keys.append(self.supplier_keys[(profile.domain, profile.secondary_selector)])
        return keys

    @staticmethod
    def _mule_name(supplier: Supplier, rng: random.Random) -> str:
        legal = supplier.spec.legal_name.upper()
        trading = supplier.spec.trading_name.upper()
        roll = rng.random()
        if roll < 0.4:
            return legal
        if roll < 0.65:
            return trading if trading != legal else f"{trading} SERVICES"
        if roll < 0.85:
            return f"{trading} {rng.choice(('FINANCE', 'HOLDINGS', 'TRADING'))} LTD"
        return person_name(rng).upper()

    def _vps(self, rng: random.Random) -> AttackerVps:
        roll = rng.random()
        if roll < 0.15:
            ip = f"2001:db8:7a3:{rng.randint(1, 0xfff):x}::{rng.randint(2, 0xfff):x}"
        elif roll < 0.6:
            ip = f"203.0.113.{rng.randint(100, 250)}"
        else:
            ip = f"192.0.2.{rng.randint(200, 250)}"
        literal = f"[IPv6:{ip}]" if ":" in ip else f"[{ip}]"
        helo = rng.choice(("localhost", f"WIN-{rng.randrange(16**8):08X}", f"vps{rng.randint(1000, 9999)}.cloudvps.example",
                           "mail.example.local", literal))
        rdns = None if rng.random() < 0.6 else f"host-{ip.replace('.', '-').replace(':', '-')}.cloudvps.example"
        return AttackerVps(ip, helo, rdns)

    def _lookalike(self, plan: InvoicePlan, supplier: Supplier, rng: random.Random, taken: set[str]) -> AttackerDomain:
        technique = plan.attrs["technique"]
        reference = supplier.spec.domain
        candidate = ""
        for _ in range(200):
            candidate = make_lookalike(reference, technique, rng)
            reg = registrable_domain(candidate)
            if candidate not in taken and reg not in taken and closeness(candidate, reference):
                break
        else:
            raise RuntimeError(f"could not build a {technique} lookalike for {reference}")
        taken.add(candidate)
        taken.add(registrable_domain(candidate))
        if plan.attrs.get("domain_age") == "aged":
            registered = plan.issue_date - timedelta(days=rng.randint(120, 720))
        else:
            registered = plan.issue_date - timedelta(days=rng.randint(2, 40))
        infra = plan.attrs.get("infra", "vps")
        rdns: str | None
        if infra == "officesuite":
            ip = rng.choice(OFFICESUITE_IPS)
            helo = rdns = f"AM{rng.randint(1, 9)}P{rng.randint(100, 299)}CU001.outbound.officesuite.example"
        elif infra == "esp":
            ip = f"198.51.100.{rng.randint(66, 93)}"
            helo = rdns = f"o{rng.randint(10, 99)}.mta.{ESP_DOMAIN}"
        else:
            vps = self._vps(rng)
            ip, helo, rdns = vps.ip, f"mail.{candidate}", (f"mail.{candidate}" if rng.random() < 0.5 else None)
        selector = rng.choice(("default", "mail", "s1", "k1", "dkim", "selector1"))
        domain = AttackerDomain(candidate, registrable_domain(candidate), reference, technique, registered, infra, ip,
                                helo, rdns, selector, plan.attrs.get("dmarc"))
        domain.key = self.keystore.get(candidate, selector, RSA_SHA256, 2048)
        return domain

    # ---------------------------------------------------------------------------------------------------
    def zone(self) -> dict[str, object]:
        records: dict[str, dict[str, list[str]]] = {}

        def add(name: str, rdtype: str, value: str) -> None:
            records.setdefault(name.lower(), {}).setdefault(rdtype, [])
            if value not in records[name.lower()][rdtype]:
                records[name.lower()][rdtype].append(value)

        # Client and shared infrastructure
        add(CLIENT_DOMAIN, "MX", f"10 {BOUNDARY_MTA}")
        add(CLIENT_DOMAIN, "TXT", "v=spf1 mx -all")
        add(f"_dmarc.{CLIENT_DOMAIN}", "TXT", f"v=DMARC1; p=reject; rua=mailto:dmarc@{CLIENT_DOMAIN}")
        add(BOUNDARY_MTA, "A", "192.0.2.25")
        add(BOUNDARY_MTA, "AAAA", "2001:db8:25::25")
        add(CLIENT_LEGACY_DOMAIN, "MX", f"10 {FORWARDER_HOST}")
        add(FORWARDER_HOST, "A", FORWARDER_IPS[0])
        add(ESP_SPF_NAME, "TXT", ESP_SPF)
        add(OFFICESUITE_SPF_NAME, "TXT", OFFICESUITE_SPF)
        rng = derive_rng(self.seed, "zone")
        for supplier in self.population.suppliers:
            for profile in supplier.mail:
                self._supplier_records(add, profile, rng)
        for attacker in [*self.lookalikes.values(), *self.reply_domains.values()]:
            self._attacker_records(add, attacker)
        add(UNALIGNED_DKIM_DOMAIN, "TXT", "v=spf1 ip4:203.0.113.240/28 -all")
        add(UNALIGNED_DKIM_DOMAIN, "MX", f"10 mx.{UNALIGNED_DKIM_DOMAIN}")
        add(f"mx.{UNALIGNED_DKIM_DOMAIN}", "A", "203.0.113.241")
        if self.unaligned_key:
            add(self.unaligned_key.dns_name, "TXT", self.unaligned_key.dns_txt())
        ordered = {name: dict(sorted(records[name].items())) for name in sorted(records)}
        return {"version": 1, "records": ordered, "servfail": ["flaky-dns.example"]}

    def _supplier_records(self, add: Adder, profile: MailProfile, rng: random.Random) -> None:
        domain = profile.domain
        add(domain, "TXT", profile.spf_record)
        if profile.spf_duplicate:  # a common misconfiguration: two SPF records -> permerror (RFC 7208 4.5)
            add(domain, "TXT", f"v=spf1 include:{OFFICESUITE_SPF_NAME} ~all")
        if rng.random() < 0.4:
            add(domain, "TXT", f"officesuite-domain-verification={rng.randrange(16**12):012x}")
        own_v4 = profile.infrastructure == "own" and ":" not in profile.outbound_ip
        add(domain, "MX", f"10 mx1.{domain}")
        add(domain, "MX", f"20 mx2.{domain}")
        add(f"mx1.{domain}", "A", profile.outbound_ip if own_v4 else f"192.0.2.{rng.randint(2, 9)}")
        add(f"mx2.{domain}", "A", f"198.51.100.{rng.randint(2, 40)}")
        add(domain, "A", f"203.0.113.{rng.randint(2, 9)}")
        if profile.infrastructure == "own":
            if ":" in profile.outbound_ip:
                add(f"mail-out.{domain}", "AAAA", profile.outbound_ip)
                add(f"mx1.{domain}", "AAAA", profile.outbound_ip)
            else:
                add(f"mail-out.{domain}", "A", profile.outbound_ip)
        for key in self.supplier_signing_keys(profile):
            add(key.dns_name, "TXT", key.dns_txt())
        if profile.dmarc_record:
            add(f"_dmarc.{domain}", "TXT", profile.dmarc_record)

    @staticmethod
    def _attacker_records(add: Adder, attacker: AttackerDomain) -> None:
        name = attacker.domain
        if attacker.infra == "officesuite":
            spf = f"v=spf1 include:{OFFICESUITE_SPF_NAME} -all"
        elif attacker.infra == "esp":
            spf = f"v=spf1 include:{ESP_SPF_NAME} ~all"
        elif ":" in attacker.ip:
            spf = f"v=spf1 ip6:{attacker.ip} -all"
        else:
            spf = f"v=spf1 ip4:{attacker.ip} -all"
        add(name, "TXT", spf)
        add(name, "MX", f"10 mail.{name}")
        add(f"mail.{name}", "AAAA" if ":" in attacker.ip else "A", attacker.ip)
        if attacker.key:
            add(attacker.key.dns_name, "TXT", attacker.key.dns_txt())
        if attacker.dmarc:
            add(f"_dmarc.{attacker.registrable}", "TXT", f"v=DMARC1; p={attacker.dmarc}")

    def registry(self) -> dict[str, object]:
        domains: dict[str, dict[str, str]] = {}
        for supplier in self.population.suppliers:
            for i, domain in enumerate(supplier.domains):
                registered = supplier.domain_registered_on if i == 0 else supplier.domain_registered_on + timedelta(days=400)
                domains[domain] = {"registered_on": registered.isoformat()}
        for attacker in [*self.lookalikes.values(), *self.reply_domains.values()]:
            domains[attacker.registrable] = {"registered_on": attacker.registered_on.isoformat()}
        domains[UNALIGNED_DKIM_DOMAIN] = {"registered_on": "2025-03-02"}
        return {"version": 1, "domains": dict(sorted(domains.items()))}

