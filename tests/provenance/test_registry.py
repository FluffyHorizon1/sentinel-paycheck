"""Domain registry: fixture ages relative to the caller's ``now``; RDAP client bounds (mock transport only)."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime

import httpx
import pytest

from paycheck.config import settings_for_tests
from paycheck.errors import ConfigurationError
from paycheck.interfaces import DomainRegistry
from paycheck.provenance import registry as preg
from paycheck.provenance.registry import FixtureRegistry, NullRegistry, RdapRegistry, registry_from_settings

DOC = {
    "version": 1,
    "domains": {"acme-supplies.co.uk": {"registered_on": "2011-05-03"}, "acme-suppiies.co.uk": {"registered_on": "2026-03-01"}},
}


class TestFixtureRegistry:
    def test_protocol_and_age_from_now(self) -> None:
        reg = FixtureRegistry.from_dict(DOC)
        assert isinstance(reg, DomainRegistry)
        intel = reg.lookup("acme-suppiies.co.uk", now=datetime(2026, 3, 15, 23, 59, tzinfo=UTC))
        assert (intel.registered_on, intel.age_days, intel.source) == (date(2026, 3, 1), 14, "fixture")

    def test_age_never_uses_wall_clock(self) -> None:
        reg = FixtureRegistry.from_dict(DOC)
        early = reg.lookup("acme-supplies.co.uk", now=datetime(2012, 5, 3, tzinfo=UTC))
        assert early.age_days == 366

    def test_registration_after_arrival_is_age_zero(self) -> None:
        intel = FixtureRegistry.from_dict(DOC).lookup("acme-suppiies.co.uk", now=datetime(2025, 1, 1, tzinfo=UTC))
        assert intel.age_days == 0

    def test_subdomain_falls_back_to_org_domain_and_normalises(self) -> None:
        intel = FixtureRegistry.from_dict(DOC).lookup("Mail.ACME-SUPPLIES.co.uk.", now=datetime(2025, 4, 1, tzinfo=UTC))
        assert intel.domain == "acme-supplies.co.uk" and intel.source == "fixture"

    def test_unknown_and_invalid(self) -> None:
        reg = FixtureRegistry.from_dict(DOC)
        assert reg.lookup("other.example", now=datetime(2025, 1, 1, tzinfo=UTC)).source == "unknown"
        assert reg.lookup("not a domain", now=datetime(2025, 1, 1, tzinfo=UTC)).age_days is None

    def test_naive_now_is_utc(self) -> None:
        assert FixtureRegistry.from_dict(DOC).lookup("acme-suppiies.co.uk", now=datetime(2026, 3, 2)).age_days == 1

    @pytest.mark.parametrize(
        "doc",
        [{"version": 9}, {"version": 1, "domains": []}, {"version": 1, "domains": {"x.example": {}}},
         {"version": 1, "domains": {"x.example": {"registered_on": "yesterday"}}},
         {"version": 1, "domains": {"bad domain": {"registered_on": "2020-01-01"}}}],
    )  # fmt: skip
    def test_malformed(self, doc: dict) -> None:
        with pytest.raises(ConfigurationError):
            FixtureRegistry.from_dict(doc)

    def test_from_path(self, tmp_path) -> None:
        path = tmp_path / "domain_registry.json"
        path.write_text(json.dumps(DOC), encoding="utf-8")
        assert FixtureRegistry.from_path(path).lookup("acme-supplies.co.uk", now=datetime(2025, 1, 1, tzinfo=UTC)).age_days


def _rdap(handler) -> RdapRegistry:
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    return RdapRegistry(bootstrap={"uk": ["https://rdap.nominet.example/uk/"]}, client=client, max_bytes=4096)


class TestRdapRegistry:
    """In-process mock transport only: no network is ever used by these tests."""

    def test_registration_event(self) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            events = [
                {"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
                {"eventAction": "registration", "eventDate": "2025-03-20T10:00:00Z"},
            ]
            return httpx.Response(200, json={"events": events})

        reg = _rdap(handler)
        intel = reg.lookup("mail.acme-suppiies.co.uk", now=datetime(2025, 4, 1, tzinfo=UTC))
        assert (intel.registered_on, intel.age_days, intel.source) == (date(2025, 3, 20), 12, "rdap")
        assert seen == ["https://rdap.nominet.example/uk/domain/acme-suppiies.co.uk"]  # only the org domain is sent
        reg.lookup("acme-suppiies.co.uk", now=datetime(2025, 4, 2, tzinfo=UTC))
        assert len(seen) == 1  # cached

    def test_response_size_cap(self) -> None:
        big = {"events": [{"eventAction": "registration", "eventDate": "2020-01-01"}], "pad": "x" * 10000}
        intel = _rdap(lambda r: httpx.Response(200, json=big)).lookup("acme.co.uk", now=datetime(2025, 1, 1, tzinfo=UTC))
        assert intel.source == "unknown" and intel.age_days is None

    @pytest.mark.parametrize(
        "response",
        [httpx.Response(404), httpx.Response(302, headers={"Location": "http://169.254.169.254/"}),
         httpx.Response(200, content=b"<html>"), httpx.Response(200, json={"events": "nope"}),
         httpx.Response(200, json={"events": [{"eventAction": "registration", "eventDate": "garbage"}]})],
    )  # fmt: skip
    def test_failures_are_unknown(self, response: httpx.Response) -> None:
        intel = _rdap(lambda r: response).lookup("acme.co.uk", now=datetime(2025, 1, 1, tzinfo=UTC))
        assert intel.source == "unknown"

    def test_transport_error_is_unknown(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectTimeout("timeout")

        assert _rdap(handler).lookup("acme.co.uk", now=datetime(2025, 1, 1, tzinfo=UTC)).source == "unknown"

    def test_non_https_bootstrap_entries_are_ignored(self) -> None:
        calls: list[str] = []
        client = httpx.Client(transport=httpx.MockTransport(lambda r: calls.append(str(r.url)) or httpx.Response(404)))
        reg = RdapRegistry(bootstrap={"uk": ["http://insecure.example/"]}, client=client)
        assert reg.lookup("acme.co.uk", now=datetime(2025, 1, 1, tzinfo=UTC)).source == "unknown"
        assert calls == []

    def test_bootstrap_document(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "data.iana.org":
                return httpx.Response(200, json={"services": [[["uk"], ["https://rdap.nominet.example/uk/"]], "junk"]})
            return httpx.Response(200, json={"events": [{"eventAction": "registration", "eventDate": "2011-05-03"}]})

        client = httpx.Client(transport=httpx.MockTransport(handler))
        assert RdapRegistry(client=client).lookup("acme.co.uk", now=datetime(2012, 5, 3, tzinfo=UTC)).age_days == 366


class TestRegistryFromSettings:
    """``settings.effective_registry_mode``: explicit ``registry_mode`` wins; otherwise it follows ``dns_mode``."""

    def test_fixture_mode(self, tmp_path) -> None:
        path = tmp_path / "domain_registry.json"
        path.write_text(json.dumps(DOC), encoding="utf-8")
        registry = registry_from_settings(settings_for_tests(domain_registry_path=path))
        assert isinstance(registry, FixtureRegistry)
        assert registry.lookup("acme-supplies.co.uk", now=datetime(2012, 5, 3, tzinfo=UTC)).age_days == 366
        assert isinstance(registry_from_settings(settings_for_tests(domain_registry_path=None)), FixtureRegistry)

    def test_live_dns_defaults_to_rdap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(preg, "RdapRegistry", lambda: "rdap")
        assert registry_from_settings(settings_for_tests(dns_mode="live")) == "rdap"
        assert registry_from_settings(settings_for_tests(dns_mode="fixture", registry_mode="rdap")) == "rdap"

    def test_explicit_fixture_mode_with_live_dns(self, tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(preg, "RdapRegistry", lambda: pytest.fail("RDAP must not be built"))
        path = tmp_path / "domain_registry.json"
        path.write_text(json.dumps(DOC), encoding="utf-8")
        settings = settings_for_tests(dns_mode="live", registry_mode="fixture", domain_registry_path=path)
        assert isinstance(registry_from_settings(settings), FixtureRegistry)

    @pytest.mark.parametrize("dns_mode", ["fixture", "live"])
    def test_off_mode_never_looks_anything_up(self, dns_mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(preg, "RdapRegistry", lambda: pytest.fail("RDAP must not be built"))
        monkeypatch.setattr(preg.FixtureRegistry, "from_path", lambda _p: pytest.fail("no fixture file is read"))
        registry = registry_from_settings(settings_for_tests(dns_mode=dns_mode, registry_mode="off"))
        assert isinstance(registry, NullRegistry)
        intel = registry.lookup("Billing.ACME.co.uk", now=datetime(2025, 4, 1, tzinfo=UTC))
        assert (intel.domain, intel.age_days, intel.source) == ("acme.co.uk", None, "unknown")
        assert registry.lookup("not a domain", now=datetime(2025, 4, 1, tzinfo=UTC)).source == "unknown"
