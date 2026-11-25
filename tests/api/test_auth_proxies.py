"""Behind a reverse proxy: X-Forwarded-For only from trusted peers, per-client rate limits, network-only audit
records and X-Request-ID adoption rules."""

from __future__ import annotations

import pytest

pytestmark = [pytest.mark.db, pytest.mark.security]

PROXY = ("10.0.0.5", 443)
ATTACKER = ("203.0.113.9", 50000)
WRONG_PASSWORD = "Wrong-Password-123"  # gitleaks:allow - fictional test password


def _fail_login(client, username="no.such.user", **headers):
    return client.post("/api/auth/login", json={"username": username, "password": WRONG_PASSWORD}, headers=headers)


def test_rate_limits_key_on_the_forwarded_client_only_behind_trusted_proxies(make_app, client_for):
    app = make_app(trusted_proxies=("10.0.0.0/8",), login_rate_per_minute=2)
    via_proxy = client_for(app, peer=PROXY)
    first = [_fail_login(via_proxy, **{"X-Forwarded-For": "198.51.100.23"}).status_code for _ in range(3)]
    assert first == [401, 401, 429]
    # A different client behind the same proxy has its own bucket ...
    assert _fail_login(via_proxy, **{"X-Forwarded-For": "198.51.100.77"}).status_code == 401
    # ... and prepending a fake address does not buy a fresh one.
    spoofed = _fail_login(via_proxy, **{"X-Forwarded-For": "192.0.2.200, 198.51.100.23"})
    assert spoofed.status_code == 429


def test_forwarded_headers_from_untrusted_peers_are_ignored(make_app, client_for):
    app = make_app(trusted_proxies=("10.0.0.0/8",), login_rate_per_minute=2)
    attacker = client_for(app, peer=ATTACKER)
    statuses = [_fail_login(attacker, **{"X-Forwarded-For": f"198.51.100.{i}"}).status_code for i in range(3)]
    assert statuses == [401, 401, 429]  # one bucket (the peer), whatever the header claims


def test_audit_records_the_client_network_never_the_address(make_app, client_for, clerk, core):
    app = make_app(trusted_proxies=("10.0.0.0/8",))
    client = client_for(app, peer=PROXY)
    _fail_login(client, clerk.username, **{"X-Forwarded-For": "198.51.100.23"})
    with core.database.connection() as conn:
        payloads = [r["p"] for r in conn.execute(
            "SELECT convert_from(payload, 'UTF8') AS p FROM audit_event WHERE action = 'auth.login.failed'")]
    assert payloads and '"client_net":"198.51.100.0/24"' in payloads[-1]
    with core.database.connection() as conn:
        everything = " ".join(r["p"] for r in conn.execute("SELECT convert_from(payload, 'UTF8') AS p FROM audit_event"))
    assert "198.51.100.23" not in everything and "10.0.0.5" not in everything


def test_request_id_is_adopted_only_from_trusted_proxies_and_only_if_well_formed(make_app, client_for):
    app = make_app(trusted_proxies=("10.0.0.0/8",))
    proxy, attacker = client_for(app, peer=PROXY), client_for(app, peer=ATTACKER)
    assert proxy.get("/api/health", headers={"X-Request-ID": "lb-7f3a9c2e-0001"}).headers["x-request-id"] == "lb-7f3a9c2e-0001"
    for bad in ("short", "has space in it", "x" * 65, "semi;colon-1234", "line\\nbreak-1234"):
        replaced = proxy.get("/api/health", headers={"X-Request-ID": bad}).headers["x-request-id"]
        assert replaced != bad and len(replaced) == 16
    spoof = attacker.get("/api/health", headers={"X-Request-ID": "lb-7f3a9c2e-0001"}).headers["x-request-id"]
    assert spoof != "lb-7f3a9c2e-0001"
    error = proxy.get("/api/nothing-here", headers={"X-Request-ID": "lb-7f3a9c2e-0002"})
    assert error.json()["error"]["request_id"] == "lb-7f3a9c2e-0002"  # error bodies carry the adopted id


def test_invalid_trusted_proxy_configuration_refuses_to_start(make_app):
    from paycheck.errors import ConfigurationError

    with pytest.raises(ConfigurationError):
        make_app(trusted_proxies=("not-a-cidr",))
