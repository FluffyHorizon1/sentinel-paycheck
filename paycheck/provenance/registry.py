"""Domain registration intelligence (implements :class:`paycheck.interfaces.DomainRegistry`).

Mandate-fraud lookalike domains are typically registered days or weeks before use, so the age of the
From domain at the time the email *arrived* is a strong feature (``domain_age_log`` / ``NEW_DOMAIN``).

* :class:`FixtureRegistry` reads ``data/fixtures/domain_registry.json`` (``docs/specs/FIXTURES.md``).
* :class:`RdapRegistry` queries the registry's RDAP service (RFC 9082 query format, RFC 9083 JSON
  responses, RFC 9224 IANA bootstrap). It is only constructed in live mode and is exercised in tests
  exclusively through an in-process mock transport.

Age is always computed from the caller's ``now`` (the message arrival time), never the wall clock, so
that replaying the historical corpus is deterministic. A registration date *after* ``now`` (data error
or re-registration) is clamped to age 0: an inconsistent answer must never make a domain look old.
"""

from __future__ import annotations

import json
import threading
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from paycheck.contracts import DomainIntel
from paycheck.errors import ConfigurationError
from paycheck.provenance.domains import normalise_domain, org_domain, split_domain

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.config import Settings
    from paycheck.interfaces import DomainRegistry

MAX_REGISTRY_FILE_BYTES = 16 * 1024 * 1024
IANA_RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"


def _arrival_date(now: datetime) -> date:
    if now.tzinfo is None:  # naive datetimes are interpreted as UTC (documented contract of `now`)
        now = now.replace(tzinfo=UTC)
    return now.astimezone(UTC).date()


def _intel(domain: str, registered_on: date | None, now: datetime, source: str) -> DomainIntel:
    if registered_on is None:
        return DomainIntel(domain=domain, source="unknown")
    age = max(0, (_arrival_date(now) - registered_on).days)
    return DomainIntel(domain=domain, registered_on=registered_on, age_days=age, source=source)  # type: ignore[arg-type]


def _unknown(domain: str) -> DomainIntel:
    return DomainIntel(domain=domain[:253] if domain else "unknown", source="unknown")


class FixtureRegistry:
    """Registration dates from the fixture file; exact domain first, then its Organizational Domain."""

    def __init__(self, domains: Mapping[str, date] | None = None) -> None:
        table: dict[str, date] = {}
        for name, registered in (domains or {}).items():
            key = normalise_domain(name) if isinstance(name, str) else None
            if key is None or not isinstance(registered, date):
                raise ConfigurationError(detail="domain registry: invalid entry")
            table[key] = registered
        self._domains = table

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> FixtureRegistry:
        if not isinstance(document, Mapping) or document.get("version") != 1:
            raise ConfigurationError(detail="domain registry: expected a version 1 document")
        raw = document.get("domains", {})
        if not isinstance(raw, Mapping):
            raise ConfigurationError(detail="domain registry: malformed document")
        parsed: dict[str, date] = {}
        for name, entry in raw.items():
            try:
                parsed[name] = date.fromisoformat(entry["registered_on"])
            except (TypeError, KeyError, ValueError) as exc:
                raise ConfigurationError(detail="domain registry: invalid registered_on") from exc
        return cls(parsed)

    @classmethod
    def from_path(cls, path: Path | str) -> FixtureRegistry:
        try:
            with Path(path).open("rb") as handle:
                data = handle.read(MAX_REGISTRY_FILE_BYTES + 1)
        except OSError as exc:
            raise ConfigurationError(detail="domain registry file could not be read") from exc
        if len(data) > MAX_REGISTRY_FILE_BYTES:
            raise ConfigurationError(detail="domain registry file is too large")
        try:
            return cls.from_dict(json.loads(data))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ConfigurationError(detail="domain registry file is not valid JSON") from exc

    def lookup(self, domain: str, *, now: datetime) -> DomainIntel:
        name = normalise_domain(domain) if isinstance(domain, str) else None
        if name is None:
            return _unknown("")
        for candidate in (name, org_domain(name)):
            registered = self._domains.get(candidate)
            if registered is not None:
                return _intel(candidate, registered, now, "fixture")
        return _unknown(name)


class RdapRegistry:
    """RDAP client with strict bounds: HTTPS only, no redirects, small timeouts, capped response size.

    Only the registrable domain is ever sent (never addresses or message content). Results are cached
    per process (registration dates change only on re-registration). ``client`` may be any object with
    an ``httpx.Client``-compatible ``stream`` method; tests inject an ``httpx.MockTransport``.
    """

    def __init__(
        self,
        *,
        bootstrap: Mapping[str, Sequence[str]] | None = None,
        client: Any | None = None,
        timeout_s: float = 3.0,
        max_bytes: int = 256 * 1024,
        cache_size: int = 4096,
        bootstrap_url: str = IANA_RDAP_BOOTSTRAP,
    ) -> None:
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover - httpx is a dev dependency; see handoff notes
            raise ConfigurationError(detail="RDAP lookups require httpx") from exc
        if client is None:
            client = httpx.Client(
                timeout=httpx.Timeout(timeout_s, connect=min(2.0, timeout_s)),
                follow_redirects=False,
                headers={"Accept": "application/rdap+json, application/json", "User-Agent": "paycheck-rdap/1.0"},
            )
        self._client = client
        self._max_bytes = max_bytes
        self._bootstrap: dict[str, tuple[str, ...]] | None = (
            {k.lower(): tuple(v) for k, v in bootstrap.items()} if bootstrap is not None else None
        )
        self._bootstrap_url = bootstrap_url
        self._cache: OrderedDict[str, date | None] = OrderedDict()
        self._cache_size = cache_size
        self._lock = threading.Lock()

    # -- HTTP -----------------------------------------------------------------------------------------
    def _get_json(self, url: str) -> Any | None:
        if not url.startswith("https://"):
            return None
        try:
            with self._client.stream("GET", url) as response:
                if response.status_code != 200:
                    return None
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > self._max_bytes:
                        return None
            return json.loads(bytes(body))
        except Exception:  # network, TLS, decoding or JSON errors: the domain age is simply unknown
            return None

    def _bootstrap_map(self) -> dict[str, tuple[str, ...]]:
        with self._lock:
            if self._bootstrap is not None:
                return self._bootstrap
        document = self._get_json(self._bootstrap_url)
        mapping: dict[str, tuple[str, ...]] = {}
        services = document.get("services") if isinstance(document, dict) else None
        if isinstance(services, list):
            for service in services[:2000]:
                if not (isinstance(service, list) and len(service) == 2):
                    continue
                tlds, urls = service
                if not (isinstance(tlds, list) and isinstance(urls, list)):
                    continue
                https = tuple(u for u in urls if isinstance(u, str) and u.startswith("https://"))
                for tld in tlds:
                    if isinstance(tld, str) and https:
                        mapping[tld.lower()] = https
        with self._lock:
            if mapping:  # cache only a successful bootstrap; retry later otherwise
                self._bootstrap = mapping
        return mapping

    @staticmethod
    def _registration_date(document: Any) -> date | None:
        if not isinstance(document, dict):
            return None
        events = document.get("events")
        if not isinstance(events, list):
            return None
        for event in events[:100]:
            if isinstance(event, dict) and event.get("eventAction") == "registration":
                value = event.get("eventDate")
                if isinstance(value, str) and len(value) <= 64:
                    try:
                        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
                    except ValueError:
                        return None
        return None

    # -- DomainRegistry -------------------------------------------------------------------------------
    def lookup(self, domain: str, *, now: datetime) -> DomainIntel:
        name = normalise_domain(domain) if isinstance(domain, str) else None
        if name is None:
            return _unknown("")
        target = org_domain(name)
        with self._lock:
            if target in self._cache:
                self._cache.move_to_end(target)
                return _intel(target, self._cache[target], now, "rdap")
        tld = split_domain(target).suffix.rsplit(".", 1)[-1]
        registered: date | None = None
        for base in self._bootstrap_map().get(tld, ())[:2]:
            url = (base if base.endswith("/") else base + "/") + "domain/" + target
            registered = self._registration_date(self._get_json(url))
            if registered is not None:
                break
        with self._lock:
            self._cache[target] = registered
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return _intel(target, registered, now, "rdap")


class NullRegistry:
    """``registry_mode="off"``: domain age is never looked up (no network, no file); every answer is unknown.

    Unknown age never raises ``NEW_DOMAIN``, so switching the registry off loses that signal; it cannot make a
    domain look *old* either: the feature builder maps unknown to ``domain_age_log = 0`` (the value of a
    domain registered today) plus ``domain_age_unknown = 1``.
    """

    def lookup(self, domain: str, *, now: datetime) -> DomainIntel:
        name = normalise_domain(domain) if isinstance(domain, str) else None
        return _unknown(org_domain(name) if name else "")


def registry_from_settings(settings: Settings) -> DomainRegistry:
    """Registry selected by ``settings.effective_registry_mode``.

    ``fixture`` (the default when ``dns_mode="fixture"``) reads ``domain_registry_path`` - offline and
    deterministic; without a path it is an empty registry (every age unknown). ``rdap`` (the default in live
    DNS mode) queries RDAP over HTTPS; ``off`` performs no lookups at all (:class:`NullRegistry`).
    """
    mode = settings.effective_registry_mode
    if mode == "off":
        return NullRegistry()
    if mode == "rdap":
        return RdapRegistry()
    if mode != "fixture":
        raise ConfigurationError(detail="unknown registry_mode")
    if settings.domain_registry_path is None:
        return FixtureRegistry()
    return FixtureRegistry.from_path(settings.domain_registry_path)
