"""Review round 3: the edge (``deploy/nginx/nginx.conf``) and the application must agree.

nginx is not installed in the project's environment, so nothing here runs the proxy: the configuration is read as
text. Where a directive carries logic of its own - the ``map`` that turns a client address into a rate-limit key -
that logic is *executed* in Python against addresses printed exactly as nginx prints them (a port of
``ngx_inet6_ntop``), so the regular expressions are tested, not just looked at.

* B3-1: every limit is keyed per IPv4 address or per IPv6 /64 - the same partition as the API's own limiter;
* every step-up route of the API (found from the request models, not from a list) is covered by the step-up limits;
* B3-7: the comment about uploads per user and :data:`paycheck.api.middleware.UPLOADS_PER_USER` say the same;
* slow readers: responses never spill to disk, the buffers hold the largest console bundle, bundles are cached,
  and any location that sets its own ``limit_conn`` repeats the per-client one (nginx inherits none otherwise).
"""

from __future__ import annotations

import inspect
import ipaddress
import random
import re
import typing
from pathlib import Path

import pytest
from fastapi.routing import APIRoute
from pydantic import BaseModel

from paycheck.api.middleware import UPLOAD_ROUTE, UPLOADS_PER_USER
from paycheck.api.routes import admin, analytics, audit, auth, exports, invoices, suppliers
from paycheck.auth.network import rate_limit_key

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[2]
CONF = (ROOT / "deploy" / "nginx" / "nginx.conf").read_text(encoding="utf-8")
COMPOSE = (ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
CODE = "\n".join(line.split("#", 1)[0] for line in CONF.splitlines())  # directives without comments


def _block(text: str, opening: str) -> str:
    start = text.index(opening)
    indent = text[:start].rsplit("\n", 1)[1]
    return text[start:text.index("\n" + indent + "}", start)]


# ------------------------------------------------------------------------------------------ the client key (B3-1)
def nginx_inet6_ntop(packed: bytes) -> str:
    """How nginx prints an IPv6 address (``$remote_addr``): a port of ``ngx_inet6_ntop`` in src/core/ngx_inet.c."""
    zero, last, longest, run = -1, -1, 1, 0
    for i in range(0, 16, 2):
        if packed[i] or packed[i + 1]:
            if longest < run:
                zero, longest = last, run
            run = 0
            continue
        if run == 0:
            last = i
        run += 1
    if longest < run:
        zero, longest = last, run
    out: list[str] = []
    end = 16
    if zero == 0:
        if ((longest == 5 and packed[10] == 0xFF and packed[11] == 0xFF) or longest == 6
                or (longest == 7 and packed[14] != 0 and packed[15] != 1)):
            end = 12
        out.append(":")
    i = 0
    while i < end:
        if i == zero:
            out.append(":")
            i += longest * 2
            continue
        out.append(f"{packed[i] * 256 + packed[i + 1]:x}")
        if i < 14:
            out.append(":")
        i += 2
    if end == 12:
        out.append(".".join(str(byte) for byte in packed[12:16]))
    return "".join(out)


def _client_key_map() -> typing.Callable[[str], str]:
    """The ``map $remote_addr $client_key`` block as a function (first matching regular expression wins)."""
    rules: list[tuple[re.Pattern[str], str]] = []
    default = None
    for line in _block(CODE, "map $remote_addr $client_key {").splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        assert line.endswith(";"), line
        source, value = line[:-1].rsplit(None, 1)
        value = value.strip('"')
        if source == "default":
            default = value
            continue
        source = source.strip().strip('"')
        assert source.startswith("~*"), source
        rules.append((re.compile(source[2:].replace("(?<", "(?P<"), re.IGNORECASE), value))
    assert default == "$remote_addr" and len(rules) == 6

    def key(address: str) -> str:
        for pattern, value in rules:
            match = pattern.search(address)
            if match:
                for name, captured in match.groupdict().items():  # longest names first: $net1d before $net1
                    value = value.replace(f"${name}:", f"{captured}:") if value != f"${name}" else captured
                assert "$" not in value, value
                return value
        return address

    return key


def test_the_port_of_nginx_address_printing_is_faithful():
    cases = {
        "2001:db8::1": "2001:db8::1", "2001:db8:0:0:1:0:0:0": "2001:db8:0:0:1::", "2001:0:0:1:0:0:0:1": "2001:0:0:1::1",
        "2001:db8:0:1:0:0:1:1": "2001:db8:0:1::1:1", "2001:0:0:5:6:7:8:9": "2001::5:6:7:8:9", "::1": "::1",
        "::ffff:192.0.2.7": "::ffff:192.0.2.7", "fe80::": "fe80::", "2001:db8:1:0:1:1:1:1": "2001:db8:1:0:1:1:1:1",
    }
    for address, printed in cases.items():
        assert nginx_inet6_ntop(ipaddress.IPv6Address(address).packed) == printed


def test_ipv6_clients_are_limited_per_64_like_the_api_limits_them():
    """The attack: one IPv6 host has 2^64 addresses, and every limit was keyed on the full address. The key must be
    the same for every address of a /64 - however nginx happens to abbreviate it - and differ between /64s."""
    key = _client_key_map()
    rng = random.Random(64)
    groups = (0, 0, 0, 1, 0xDB8, 0xFFFF, 0x2001, 0xA)  # zero-heavy on purpose: "::" lands everywhere
    seen: dict[str, str] = {}
    for _ in range(4000):
        prefix = [rng.choice(groups[3:])] + [rng.choice(groups) for _ in range(3)]  # global unicast: first group set
        network = ipaddress.IPv6Network((int.from_bytes(b"".join(g.to_bytes(2, "big") for g in prefix) + bytes(8), "big"),
                                         64))
        keys = set()
        for _ in range(12):
            interface = [rng.choice(groups) for _ in range(4)]
            address = ipaddress.IPv6Address(int(network.network_address)
                                            + int.from_bytes(b"".join(g.to_bytes(2, "big") for g in interface), "big"))
            printed = nginx_inet6_ntop(address.packed)
            assert printed == address.compressed  # outside ::/16 nginx's form is the RFC 5952 one
            keys.add(key(printed))
            assert rate_limit_key(printed) == str(network)  # the API's rule for the forwarded address
        assert len(keys) == 1, (str(network), keys)
        (only,) = keys
        assert only.endswith("::/64") and ipaddress.IPv6Network(only) == network  # and it names that /64
        assert seen.setdefault(only, str(network)) == str(network)
    assert len(seen) > 300  # many different networks were exercised


def test_ipv4_clients_keep_their_own_key_also_when_ipv4_mapped():
    key = _client_key_map()
    assert key("192.0.2.7") == "192.0.2.7" and key("203.0.113.250") == "203.0.113.250"
    assert key(nginx_inet6_ntop(ipaddress.IPv6Address("::ffff:192.0.2.7").packed)) == "192.0.2.7"
    assert key("::1") == "::1"


def test_every_limit_is_keyed_on_the_client_key():
    zones = re.findall(r"^\s*limit_(?:req|conn)_zone\s+(\S+)\s+zone=(\w+):", CODE, re.M)
    assert dict((name, variable) for variable, name in zones) == {
        "login": "$client_key", "auth": "$client_key", "uploads": "$post_client", "stepup": "$post_client",
        "api": "$client_key", "perip": "$client_key", "authconn": "$post_client", "uploadconn": "$post_client",
        "pageconn": "$client_key", "pagesall": "$server_name", "ready": "$client_key",
    }
    assert "$binary_remote_addr" not in CODE
    post_client = _block(CODE, "map $request_method $post_client {")
    assert re.search(r"POST\s+\$client_key;", post_client) and re.search(r'default\s+"";', post_client)


# ------------------------------------------------------------------------------------------------ step-up routes
def _step_up_paths() -> list[str]:
    """Every route whose request model asks for the password and a TOTP code - found, not listed."""
    paths = []
    for module in (admin, analytics, audit, auth, exports, invoices, suppliers):
        for route in module.router.routes:
            if not isinstance(route, APIRoute):
                continue
            for hint in typing.get_type_hints(route.endpoint).values():
                if inspect.isclass(hint) and issubclass(hint, BaseModel) and {"password", "totp_code"} <= set(hint.model_fields):
                    assert route.methods == {"POST"}
                    paths.append("/api" + route.path)
    return paths


def test_every_step_up_route_is_inside_the_step_up_limits():
    paths = _step_up_paths()
    assert sorted(paths) == [
        "/api/exports", "/api/invoices/{invoice_id}/approvals", "/api/invoices/{invoice_id}/callback",
        "/api/suppliers/{supplier_id}/contacts/{contact_id}/verify",
        "/api/suppliers/{supplier_id}/mandates/{mandate_id}/activate",
    ]
    opening = next(line for line in CODE.splitlines() if "approvals" in line and line.strip().startswith("location ~"))
    pattern = re.compile(opening.strip()[len("location ~"):].rstrip("{").strip())
    block = _block(CODE, opening.strip())
    for directive in ("limit_req zone=stepup burst=5 nodelay;", "limit_conn authconn 2;", "limit_conn perip 30;"):
        assert directive in block, directive
    for path in paths:
        concrete = re.sub(r"\{[^}]+\}", "0b9f6a52-7f1c-4d0e-9a53-2f4f0a6f7c11", path)
        assert pattern.search(concrete), path
    for other in ("/api/invoices", "/api/invoices/x/reject", "/api/suppliers/x/contacts", "/api/suppliers/x/mandates",
                  "/api/invoices/x/approvals/extra", "/api/exports/x/download"):
        assert not pattern.search(other), other


# --------------------------------------------------------------------------------------------- uploads (B3-7)
def test_the_edge_and_the_code_agree_on_uploads():
    assert UPLOADS_PER_USER == 1 and UPLOAD_ROUTE == ("POST", "/api/invoices")
    uploads = _block(CONF, "location = /api/invoices {")
    assert "one in-flight upload per user" in uploads and "UPLOADS_PER_USER = 1" in uploads
    assert "limit_conn uploadconn 2;" in uploads and "per\n            # client address, not per user" in uploads


# ----------------------------------------------------------------------------------------------- slow readers
def _size(text: str) -> int:
    return int(text[:-1]) * {"k": 1024, "m": 1024 * 1024}[text[-1]]


def test_slow_readers_are_absorbed_at_the_edge():
    assert re.search(r"^\s*proxy_max_temp_file_size 0;", CODE, re.M)  # API answers never spill to disk
    first = _size(re.search(r"^    proxy_buffer_size (\w+);", CODE, re.M).group(1))
    count, each = re.search(r"^    proxy_buffers (\d+) (\w+);", CODE, re.M).groups()
    in_memory = first + int(count) * _size(each)
    # Everything the console needs before sign-in is either smaller than the buffers or served from the cache.
    dist = ROOT / "frontend" / "dist"
    if dist.is_dir():
        uncached = [path for path in dist.rglob("*") if path.is_file() and path.parent.name != "assets"]
        assert uncached and max(path.stat().st_size for path in uncached) < in_memory
    assets = _block(CODE, "location /assets/ {")
    for directive in ("proxy_cache assets;", "proxy_cache_key $uri;", "proxy_cache_lock on;",
                      "proxy_hide_header X-Powered-By;"):
        assert directive in assets, directive
    assert re.search(r"^\s*proxy_cache_path /tmp/assets-cache .*keys_zone=assets:\d+m max_size=24m ", CODE, re.M)
    assert CODE.count("proxy_cache ") == 1  # nothing but the hashed bundles is ever cached
    pages = _block(CODE, "location ~ ^/api/invoices/[^/]+/pages/[^/]+$ {")
    for directive in ("limit_conn pageconn 6;", "limit_conn pagesall 32;", "limit_conn perip 30;", "proxy_buffers 16 64k;"):
        assert directive in pages, directive
    assert re.compile(r"^/api/invoices/[^/]+/pages/[^/]+$").search("/api/invoices/0b9f6a52/pages/3")
    # The container is sized for it: the tmpfs holds the cache, and the memory limit the buffers.
    proxy = COMPOSE[COMPOSE.index("\n  proxy:"):COMPOSE.index("\nnetworks:")]
    assert "size=48m" in proxy and "mem_limit: 512m" in proxy and "memswap_limit: 512m" in proxy


def test_locations_with_their_own_connection_limit_repeat_the_per_client_one():
    """nginx inherits ``limit_conn`` only into locations that declare none: forgetting this silently removes the
    per-client connection limit exactly where a stricter one was meant to be added."""
    server = CODE[CODE.index("    server {"):]
    assert re.search(r"^        limit_conn perip 30;", server, re.M)
    locations = re.findall(r"^        location [^\n]*\{\n(.*?)^        \}", server, re.M | re.S)
    with_limits = [body for body in locations if "limit_conn " in body]
    assert len(with_limits) == 5 and all("limit_conn perip 30;" in body for body in with_limits)
    for body in locations:  # the same rule holds for proxy_hide_header and add_header
        assert "add_header" not in body
        if "proxy_hide_header" in body:
            assert "proxy_hide_header X-Powered-By;" in body


def test_the_readiness_probe_has_its_own_tight_limit():
    """#117: the public probe is limited on its own, tighter than the general API zone."""
    zone = re.search(r"limit_req_zone\s+\$client_key\s+zone=ready:\w+\s+rate=(\d+)r/s;", CODE)
    api = re.search(r"limit_req_zone\s+\$client_key\s+zone=api:\w+\s+rate=(\d+)r/s;", CODE)
    assert zone and api and int(zone.group(1)) < int(api.group(1))
    block = _block(CODE, "location = /api/ready {")
    assert re.search(r"limit_req zone=ready burst=\d+ nodelay;", block)
    assert "limit_conn perip 30;" in block
    assert "proxy_pass http://paycheck_api;" in block
