"""DNS resolvers for provenance analysis (implements :class:`paycheck.interfaces.DnsResolver`).

Three implementations:

* :class:`FixtureResolver` - deterministic, offline resolution from ``data/fixtures/dns_zone.json``
  (format and semantics fixed by ``docs/specs/FIXTURES.md``). Fixture mode never sends a packet.
* :class:`LiveResolver` - dnspython stub resolver with hard bounds: 2 s per attempt and one retry,
  search lists disabled, CNAME chains limited to 8 links, bounded record counts and sizes. Every failure
  mode collapses to ``servfail`` so that callers map it to ``temperror`` (fail closed).
* :class:`CountingResolver` - wraps any resolver for the duration of *one message*: memoises answers,
  enforces the per-message query budget (``settings.dns_max_queries_per_message``) and an optional
  elapsed-time budget, and converts any exception or malformed answer from the wrapped resolver into
  ``servfail``. :meth:`CountingResolver.stage` hands each analysis stage (ARC, SPF, DKIM, DMARC) a view
  with its own time budget (RFC 7208 s4.6.4 asks for an elapsed-time limit on SPF evaluation) and a
  *reservation*: a stage may only spend the budget down to what the later stages need, so a sender whose
  SPF record is expensive (attacker-controlled: up to 111 lookups within RFC 7208's limits) cannot starve
  the DMARC lookup for a spoofed From domain and turn its ``fail`` into an inconclusive ``temperror``.

Resolvers never raise to their caller: an exception escaping a resolver would let a hostile domain abort
analysis of a message, so every error is an answer.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from paycheck.errors import ConfigurationError
from paycheck.interfaces import DnsAnswer, DnsResolver, RecordType
from paycheck.provenance.domains import MAX_DOMAIN_LENGTH, normalise_dns_name

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.config import Settings

RECORD_TYPES: frozenset[str] = frozenset({"TXT", "A", "AAAA", "MX"})
_STATUSES = frozenset({"ok", "nxdomain", "nodata", "servfail"})

MAX_FIXTURE_BYTES = 32 * 1024 * 1024
MAX_RECORDS_PER_ANSWER = 64  # an RRset larger than this is treated as an attack -> servfail
MAX_TXT_LENGTH = 16 * 1024  # joined TXT string; DNS over TCP caps a whole message at 64 KiB anyway
MAX_CNAME_CHAIN = 8

SERVFAIL = DnsAnswer(status="servfail")
NXDOMAIN = DnsAnswer(status="nxdomain")
NODATA = DnsAnswer(status="nodata")


def _fixture_key(name: str) -> str:
    """FIXTURES.md: names are case-insensitive and compared without a trailing dot."""
    key = name.strip().lower()
    if key.endswith("."):
        key = key[:-1]
    return key


def _validate_record(rdtype: str, value: str, owner: str) -> str:
    if not isinstance(value, str):
        raise ConfigurationError(detail=f"DNS fixture {owner}/{rdtype}: record values must be strings")
    if rdtype in ("A", "AAAA"):
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ConfigurationError(detail=f"DNS fixture {owner}/{rdtype}: invalid address") from exc
        if (rdtype == "A") != (address.version == 4):
            raise ConfigurationError(detail=f"DNS fixture {owner}/{rdtype}: address family mismatch")
        return str(address)
    if rdtype == "MX":
        parts = value.split()
        if len(parts) != 2 or not parts[0].isdigit() or int(parts[0]) > 65535:
            raise ConfigurationError(detail=f"DNS fixture {owner}/MX: expected 'preference host'")
        return f"{int(parts[0])} {_fixture_key(parts[1])}"
    if len(value) > MAX_TXT_LENGTH:
        raise ConfigurationError(detail=f"DNS fixture {owner}/TXT: record too long")
    return value


class FixtureResolver:
    """Offline resolver over an in-memory zone (see ``docs/specs/FIXTURES.md``).

    Semantics: names are case-insensitive and compared without a trailing dot; a name absent from
    ``records`` -> ``nxdomain``; present but without the requested type (or with an empty list) ->
    ``nodata``; a name listed in ``servfail`` -> ``servfail`` (takes precedence over records).
    """

    def __init__(
        self,
        records: Mapping[str, Mapping[str, Sequence[str]]] | None = None,
        servfail: Iterable[str] = (),
    ) -> None:
        zone: dict[str, dict[str, tuple[str, ...]]] = {}
        for owner, rrsets in (records or {}).items():
            if not isinstance(owner, str) or not isinstance(rrsets, Mapping):
                raise ConfigurationError(detail="DNS fixture: records must map names to {type: [values]}")
            key = _fixture_key(owner)
            if not key or len(key) > MAX_DOMAIN_LENGTH:
                raise ConfigurationError(detail="DNS fixture: invalid owner name")
            entry = zone.setdefault(key, {})
            for rdtype, values in rrsets.items():
                rdtype_u = str(rdtype).upper()
                if rdtype_u not in RECORD_TYPES:
                    raise ConfigurationError(detail=f"DNS fixture {key}: unsupported record type")
                if isinstance(values, str) or not isinstance(values, Sequence):
                    raise ConfigurationError(detail=f"DNS fixture {key}/{rdtype_u}: values must be a list")
                if len(values) > MAX_RECORDS_PER_ANSWER:
                    raise ConfigurationError(detail=f"DNS fixture {key}/{rdtype_u}: too many records")
                entry[rdtype_u] = entry.get(rdtype_u, ()) + tuple(_validate_record(rdtype_u, value, key) for value in values)
        self._zone = zone
        self._servfail = frozenset(_fixture_key(name) for name in servfail)

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> FixtureResolver:
        """Build from the parsed ``dns_zone.json`` document (``{"version": 1, "records": ..., "servfail": [...]}``)."""
        if not isinstance(document, Mapping) or document.get("version") != 1:
            raise ConfigurationError(detail="DNS fixture: expected a version 1 document")
        records = document.get("records", {})
        servfail = document.get("servfail", [])
        if not isinstance(records, Mapping) or not isinstance(servfail, list):
            raise ConfigurationError(detail="DNS fixture: malformed document")
        if not all(isinstance(name, str) for name in servfail):
            raise ConfigurationError(detail="DNS fixture: servfail entries must be names")
        return cls(records, servfail)

    @classmethod
    def from_path(cls, path: Path | str) -> FixtureResolver:
        file = Path(path)
        try:
            with file.open("rb") as handle:
                data = handle.read(MAX_FIXTURE_BYTES + 1)
        except OSError as exc:
            raise ConfigurationError(detail="DNS fixture file could not be read") from exc
        if len(data) > MAX_FIXTURE_BYTES:
            raise ConfigurationError(detail="DNS fixture file is too large")
        try:
            document = json.loads(data)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ConfigurationError(detail="DNS fixture file is not valid JSON") from exc
        return cls.from_dict(document)

    def query(self, name: str, rdtype: RecordType) -> DnsAnswer:
        key = _fixture_key(name) if isinstance(name, str) else ""
        if key in self._servfail:
            return SERVFAIL
        rrsets = self._zone.get(key)
        if rrsets is None:
            return NXDOMAIN
        values = rrsets.get(str(rdtype).upper())
        if not values:
            return NODATA
        return DnsAnswer(status="ok", records=values)


class LiveResolver:
    """Bounded dnspython stub resolver.

    Deployment note: point ``nameservers`` at a local *validating* recursive resolver (e.g. Unbound with
    DNSSEC validation). This stub does not validate DNSSEC itself, so the recursive resolver is the
    integrity boundary for every DNS answer used in SPF, DKIM and DMARC (RFC 7208 s11.3, RFC 6376 s8.5).
    """

    def __init__(
        self,
        *,
        nameservers: Sequence[str] | None = None,
        timeout_s: float = 2.0,
        retries: int = 1,
        max_cname_chain: int = MAX_CNAME_CHAIN,
        max_records: int = MAX_RECORDS_PER_ANSWER,
        resolver: Any | None = None,
    ) -> None:
        import dns.resolver

        if not 0 < timeout_s <= 10 or not 0 <= retries <= 3:
            raise ConfigurationError(detail="LiveResolver: timeout/retry bounds exceeded")
        if resolver is None:
            try:
                resolver = dns.resolver.Resolver(configure=nameservers is None)
                if nameservers is not None:
                    resolver.nameservers = [str(ipaddress.ip_address(ns)) for ns in nameservers]
            except (dns.resolver.NoResolverConfiguration, OSError, ValueError) as exc:
                raise ConfigurationError(detail="LiveResolver: no usable resolver configuration") from exc
        resolver.timeout = timeout_s  # per-server attempt
        resolver.lifetime = timeout_s  # whole query; we implement the retry ourselves
        resolver.search = []  # never append search domains: names come from hostile input
        resolver.use_search_by_default = False
        resolver.retry_servfail = False
        resolver.use_edns(0, 0, 1232)  # DNS Flag Day 2020 payload size; TCP fallback on truncation
        self._resolver = resolver
        self.timeout_s = timeout_s
        self.retries = retries
        self.max_cname_chain = max_cname_chain
        self.max_records = max_records

    def query(self, name: str, rdtype: RecordType) -> DnsAnswer:
        import dns.exception
        import dns.resolver

        qname = normalise_dns_name(name) if isinstance(name, str) else None
        if qname is None:
            return NXDOMAIN  # a malformed name cannot exist in the DNS
        if str(rdtype) not in RECORD_TYPES:
            return SERVFAIL
        for _attempt in range(1 + self.retries):
            try:
                answer = self._resolver.resolve(
                    qname + ".", str(rdtype), raise_on_no_answer=False, lifetime=self.timeout_s, search=False
                )
            except dns.resolver.NXDOMAIN:
                return NXDOMAIN
            except dns.exception.Timeout:
                continue  # one retry, then servfail
            except dns.exception.DNSException:
                return SERVFAIL  # NoNameservers (SERVFAIL/REFUSED), YXDOMAIN, ChainTooLong, FormError...
            except (OSError, ValueError):
                return SERVFAIL
            return self.convert(answer, str(rdtype))
        return SERVFAIL

    def convert(self, answer: Any, rdtype: str) -> DnsAnswer:
        """Turn a dnspython ``Answer`` into a bounded :class:`DnsAnswer` (exposed for offline tests)."""
        chaining = getattr(answer, "chaining_result", None)
        cnames = getattr(chaining, "cnames", ()) if chaining is not None else ()
        if len(cnames) > self.max_cname_chain:
            return SERVFAIL
        rrset = getattr(answer, "rrset", None)
        if rrset is None or len(rrset) == 0:
            return NODATA
        if len(rrset) > self.max_records:
            return SERVFAIL
        records: list[str] = []
        try:
            for rdata in rrset:
                if rdtype == "TXT":
                    joined = b"".join(rdata.strings)
                    if len(joined) > MAX_TXT_LENGTH:
                        return SERVFAIL
                    records.append(joined.decode("utf-8", errors="replace"))
                elif rdtype == "MX":
                    host = rdata.exchange.to_text(omit_final_dot=True).lower()
                    records.append(f"{int(rdata.preference)} {host}")
                else:
                    records.append(str(ipaddress.ip_address(rdata.address)))
        except (AttributeError, ValueError, TypeError):
            return SERVFAIL
        return DnsAnswer(status="ok", records=tuple(records))


class CountingResolver:
    """Per-message wrapper: memoisation, a query budget and an elapsed-time budget.

    ``queries`` counts upstream lookups (cache misses). Once the budget is spent, or the time budget has
    elapsed, every further *uncached* query returns ``servfail`` and ``exhausted`` is set; callers map that
    to ``temperror``, so exhausting the budget can never make a message look *more* authentic.
    The default of 128 covers RFC 7208's worst legitimate case (10 DNS terms, each "mx" expanding to 10
    address lookups, plus the initial TXT) together with 5 DKIM key and 2 DMARC lookups; the analyser
    uses ``settings.dns_max_queries_per_message`` instead and protects later stages with :meth:`stage`.
    """

    def __init__(
        self,
        inner: DnsResolver,
        *,
        max_queries: int = 128,
        time_budget_s: float | None = 10.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._inner = inner
        self.max_queries = max_queries
        self.time_budget_s = time_budget_s
        self._clock = clock
        self._started = clock()
        self._cache: dict[tuple[str, str], DnsAnswer] = {}
        self.queries = 0
        self.cache_hits = 0
        self.exhausted = False

    def _over_budget(self) -> bool:
        if self.queries >= self.max_queries:
            return True
        return self.time_budget_s is not None and (self._clock() - self._started) > self.time_budget_s

    def lookup(self, name: str, rdtype: RecordType, *, limit: int | None = None, deadline: float | None = None) -> DnsAnswer:
        """Query with an optional absolute cap on ``queries`` and a ``clock()`` deadline (used by stages)."""
        key = (_fixture_key(name) if isinstance(name, str) else "", str(rdtype).upper())
        cached = self._cache.get(key)
        if cached is not None:
            self.cache_hits += 1
            return cached
        if (
            self._over_budget()
            or (limit is not None and self.queries >= limit)
            or (deadline is not None and self._clock() > deadline)
        ):
            self.exhausted = True
            return SERVFAIL
        self.queries += 1
        try:
            answer = self._inner.query(name, rdtype)
        except Exception:  # a resolver bug or hostile answer must not abort analysis (fail closed)
            answer = SERVFAIL
        answer = _sanitise_answer(answer)
        self._cache[key] = answer
        return answer

    def query(self, name: str, rdtype: RecordType) -> DnsAnswer:
        return self.lookup(name, rdtype)

    def stage(self, *, reserve: int = 0, max_queries: int | None = None, time_budget_s: float | None = None) -> StageResolver:
        """A view for one analysis stage, sharing this message's cache and query budget.

        The stage may spend upstream queries only while at least ``reserve`` of the message budget remain
        for later stages, and at most ``max_queries`` of its own; its ``time_budget_s`` clock starts now.
        """
        return StageResolver(self, reserve=reserve, max_queries=max_queries, time_budget_s=time_budget_s)


class StageResolver:
    """One analysis stage's share of a message's :class:`CountingResolver` (see :meth:`CountingResolver.stage`)."""

    def __init__(self, parent: CountingResolver, *, reserve: int, max_queries: int | None, time_budget_s: float | None) -> None:
        self._parent = parent
        self._start = parent.queries
        limit = parent.max_queries - max(0, reserve)
        if max_queries is not None:
            limit = min(limit, parent.queries + max(0, max_queries))
        self.limit = limit  # absolute cap on parent.queries while this stage runs
        self._deadline = parent._clock() + time_budget_s if time_budget_s is not None else None

    @property
    def queries(self) -> int:
        """Upstream queries spent so far by this message since the stage began."""
        return self._parent.queries - self._start

    @property
    def exhausted(self) -> bool:
        return self._parent.exhausted

    def query(self, name: str, rdtype: RecordType) -> DnsAnswer:
        return self._parent.lookup(name, rdtype, limit=self.limit, deadline=self._deadline)


def _sanitise_answer(answer: object) -> DnsAnswer:
    """Reject structurally invalid answers from a (possibly buggy) wrapped resolver."""
    if not isinstance(answer, DnsAnswer) or answer.status not in _STATUSES:
        return SERVFAIL
    records = answer.records
    if not isinstance(records, tuple) or len(records) > MAX_RECORDS_PER_ANSWER:
        return SERVFAIL
    if not all(isinstance(r, str) and len(r) <= MAX_TXT_LENGTH for r in records):
        return SERVFAIL
    if answer.status == "ok" and not records:
        return NODATA
    if answer.status != "ok" and records:
        return DnsAnswer(status=answer.status)
    return answer


def resolver_from_settings(settings: Settings) -> DnsResolver:
    """Build the process-wide resolver selected by ``settings.dns_mode``.

    Live mode uses ``settings.dns_nameservers`` (``()`` = the system configuration) - in production a local
    DNSSEC-validating recursive resolver, see :class:`LiveResolver` - and ``settings.dns_timeout_s`` per
    attempt. The per-message query budget is applied by the analyser, not here: this resolver is shared.
    """
    if settings.dns_mode == "fixture":
        if settings.dns_fixture_path is None:
            raise ConfigurationError(detail="dns_mode=fixture requires dns_fixture_path")
        return FixtureResolver.from_path(settings.dns_fixture_path)
    if settings.dns_mode == "live":
        return LiveResolver(nameservers=settings.dns_nameservers or None, timeout_s=settings.dns_timeout_s)
    raise ConfigurationError(detail="unknown dns_mode")


# Per-stage reservations and time budgets used by the analyser (paycheck.provenance.analyse_message).
DMARC_QUERIES = 2  # RFC 7489 s6.6.3: the From domain, then its Organizational Domain
SPF_TIME_BUDGET_S = 20.0  # RFC 7208 s4.6.4: the elapsed-time limit "SHOULD allow at least 20 seconds"


def stage_time_budget(settings: Settings, *, spf: bool = False) -> float:
    """Elapsed-time budget of one stage: room for two worst-case queries (one retry each), 10 s minimum."""
    per_query = 2 * settings.dns_timeout_s  # LiveResolver: one attempt plus one retry
    return max(SPF_TIME_BUDGET_S if spf else 10.0, 2 * per_query)
