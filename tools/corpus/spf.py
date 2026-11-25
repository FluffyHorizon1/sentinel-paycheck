"""Minimal RFC 7208 SPF and RFC 7489 DMARC evaluation over the fixture DNS.

Used by the generator (to assert that every message's intended SPF/DMARC outcome is what a correct verifier
will compute) and by the validator ("SPF intent sanity"). It supports the mechanisms the corpus publishes -
``all``, ``include``, ``a``, ``mx``, ``ip4``, ``ip6`` and the ``redirect`` modifier - and enforces the
10-lookup and 2-void-lookup limits (RFC 7208 section 4.6.4). It is deliberately *not* the product
implementation (``paycheck.provenance`` owns that); agreement between the two is the point of the corpus.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

import tldextract

from tools.corpus.dkim_support import FixtureDns

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registrable_domain(name: str) -> str:
    """Organisational domain (PSL eTLD+1, ICANN section, bundled snapshot - never fetched)."""
    result = _EXTRACT(name.lower().rstrip("."))
    top = getattr(result, "top_domain_under_public_suffix", None)
    if top is None:  # tldextract < 5.3
        top = result.registered_domain
    return top or name.lower().rstrip(".")


class _PermError(Exception):
    pass


class _TempError(Exception):
    pass


@dataclass
class _Budget:
    lookups: int = 0
    void: int = 0

    def charge(self) -> None:
        self.lookups += 1
        if self.lookups > 10:
            raise _PermError("too many DNS lookups")

    def void_lookup(self) -> None:
        self.void += 1
        if self.void > 2:
            raise _PermError("too many void lookups")


@dataclass
class SpfResult:
    result: str  # pass | fail | softfail | neutral | none | permerror | temperror
    domain: str
    lookups: int = 0
    detail: str = ""
    matched: list[str] = field(default_factory=list)


_QUALIFIERS = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}


def _spf_records(dns: FixtureDns, domain: str) -> list[str]:
    status, values = dns.query(domain, "TXT")
    if status == "servfail":
        raise _TempError(f"SERVFAIL for {domain}")
    return [v for v in values if v.lower() == "v=spf1" or v.lower().startswith("v=spf1 ")]


def _addresses(dns: FixtureDns, host: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, budget: _Budget) -> list[str]:
    rdtype = "A" if ip.version == 4 else "AAAA"
    status, values = dns.query(host, rdtype)
    if status == "servfail":
        raise _TempError(f"SERVFAIL for {host}")
    if status != "ok":
        budget.void_lookup()
    return list(values)


def _in_network(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, addr: str, cidr4: int, cidr6: int) -> bool:
    candidate = ipaddress.ip_address(addr)
    if candidate.version != ip.version:
        return False
    prefix = cidr4 if ip.version == 4 else cidr6
    return ip in ipaddress.ip_network(f"{candidate}/{prefix}", strict=False)


def _parse_a_mx(term: str, current_domain: str) -> tuple[str, str, int, int]:
    """Split ``a``/``mx`` terms (``a``, ``a:host``, ``a/24``, ``mx:host/24//64``) into parts."""
    mech = "mx" if term.lower().startswith("mx") else "a"
    rest = term[len(mech):]
    host = current_domain
    if rest.startswith(":"):
        rest = rest[1:]
        cut = rest.find("/")
        host, rest = (rest, "") if cut < 0 else (rest[:cut], rest[cut:])
    cidr4, cidr6 = 32, 128
    if "//" in rest:
        rest, six = rest.split("//", 1)
        cidr6 = int(six)
    if rest.startswith("/"):
        cidr4 = int(rest[1:])
    return mech, host, cidr4, cidr6


def _check_host(dns: FixtureDns, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, domain: str,
                budget: _Budget, depth: int, trail: list[str]) -> str:
    if depth > 10:
        raise _PermError("include/redirect loop")
    records = _spf_records(dns, domain)
    if not records:
        return "none"
    if len(records) > 1:
        raise _PermError(f"multiple SPF records for {domain}")
    terms = records[0].split()[1:]
    redirect: str | None = None
    for term in terms:
        lowered = term.lower()
        if lowered.startswith("redirect="):
            redirect = term.split("=", 1)[1]
            continue
        if "=" in lowered.split(":", 1)[0]:
            continue  # other modifiers (exp=, unknown) are ignored
        qualifier = "+"
        if term[0] in _QUALIFIERS:
            qualifier, term = term[0], term[1:]
        name, _, arg = term.partition(":")
        name = name.lower()
        matched = False
        if name == "all":
            matched = True
        elif name in ("ip4", "ip6"):
            if not arg:
                raise _PermError(f"{name} without a network")
            try:
                network = ipaddress.ip_network(arg, strict=False)
            except ValueError as exc:
                raise _PermError(f"bad {name} network {arg!r}") from exc
            matched = network.version == ip.version and ip in network
        elif name.split("/", 1)[0] in ("a", "mx"):
            mech, host, cidr4, cidr6 = _parse_a_mx(term, domain)
            budget.charge()
            if mech == "a":
                matched = any(_in_network(ip, a, cidr4, cidr6) for a in _addresses(dns, host, ip, budget))
            else:
                status, mx_values = dns.query(host, "MX")
                if status == "servfail":
                    raise _TempError(f"SERVFAIL for {host}")
                if status != "ok":
                    budget.void_lookup()
                for mx in mx_values[:10]:
                    mx_host = mx.split()[-1].rstrip(".")
                    if any(_in_network(ip, a, cidr4, cidr6) for a in _addresses(dns, mx_host, ip, budget)):
                        matched = True
                        break
        elif name == "include":
            budget.charge()
            inner = _check_host(dns, ip, arg, budget, depth + 1, trail)
            if inner == "pass":
                matched = True
            elif inner == "temperror":
                raise _TempError(f"include:{arg}")
            elif inner in ("permerror", "none"):
                raise _PermError(f"include:{arg} returned {inner}")
        elif name in ("exists", "ptr"):
            budget.charge()
            matched = False  # not published by the corpus; treated as non-matching
        else:
            raise _PermError(f"unknown mechanism {name!r}")
        if matched:
            trail.append(f"{domain}:{qualifier}{term}")
            return _QUALIFIERS[qualifier]
    if redirect is not None:
        budget.charge()
        result = _check_host(dns, ip, redirect, budget, depth + 1, trail)
        return "permerror" if result == "none" else result
    return "neutral"


def check_spf(dns: FixtureDns, client_ip: str, mail_from_domain: str) -> SpfResult:
    """RFC 7208 ``check_host()`` for ``client_ip`` and the RFC5321.MailFrom domain."""
    ip = ipaddress.ip_address(client_ip)
    budget = _Budget()
    trail: list[str] = []
    try:
        result = _check_host(dns, ip, mail_from_domain.lower(), budget, 0, trail)
        detail = ""
    except _PermError as exc:
        result, detail = "permerror", str(exc)
    except _TempError as exc:
        result, detail = "temperror", str(exc)
    return SpfResult(result=result, domain=mail_from_domain.lower(), lookups=budget.lookups, detail=detail, matched=trail)


# ---------------------------------------------------------------------------------------------------
# DMARC (RFC 7489 sections 3.1 and 6.6.3)
# ---------------------------------------------------------------------------------------------------


@dataclass
class DmarcRecord:
    policy: str
    adkim: str = "r"
    aspf: str = "r"
    pct: int = 100
    subdomain_policy: str | None = None


def parse_dmarc(text: str) -> DmarcRecord | None:
    tags: dict[str, str] = {}
    for part in text.split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    if tags.get("v", "").upper() != "DMARC1" or tags.get("p", "").lower() not in ("none", "quarantine", "reject"):
        return None
    return DmarcRecord(policy=tags["p"].lower(), adkim=tags.get("adkim", "r").lower() or "r",
                       aspf=tags.get("aspf", "r").lower() or "r", pct=int(tags.get("pct", "100") or 100),
                       subdomain_policy=tags.get("sp"))


def find_dmarc(dns: FixtureDns, from_domain: str) -> tuple[DmarcRecord | None, str]:
    """DMARC record for the From domain, falling back to the organisational domain."""
    for candidate in dict.fromkeys([from_domain.lower(), registrable_domain(from_domain)]):
        status, values = dns.query(f"_dmarc.{candidate}", "TXT")
        if status == "servfail":
            return None, "temperror"
        records = [r for r in (parse_dmarc(v) for v in values) if r is not None]
        if len(records) == 1:
            return records[0], candidate
    return None, ""


def aligned(identifier_domain: str, from_domain: str, mode: str) -> bool:
    if mode == "s":
        return identifier_domain.lower() == from_domain.lower()
    return registrable_domain(identifier_domain) == registrable_domain(from_domain)


def evaluate_dmarc(dns: FixtureDns, from_domain: str, spf: SpfResult, dkim_passing_domains: list[str]) -> tuple[str, str | None]:
    """``(result, policy)``: result ``pass`` | ``fail`` | ``none``; policy ``None`` when no record exists."""
    record, _ = find_dmarc(dns, from_domain)
    if record is None:
        return "none", None
    spf_ok = spf.result == "pass" and aligned(spf.domain, from_domain, record.aspf)
    dkim_ok = any(aligned(d, from_domain, record.adkim) for d in dkim_passing_domains)
    return ("pass" if spf_ok or dkim_ok else "fail"), record.policy
