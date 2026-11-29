"""Traceability for the second review's stream-B authentication and edge controls (docs/TRACEABILITY.md §2).

The component suites (``tests/security``, ``tests/api/test_auth_round2_*.py``) test the behaviour of C87-C90. Three
elements of the controls as worded in ``docs/THREAT_MODEL.md`` were not pinned there:

* C87/C88/C89 - a production start-up refuses weak values of the new settings (``Settings.validate_for_production``:
  device-cookie prefix, credential lifetime, back-off cap, Argon2 budget; since review round 3 also the two lanes of
  the Argon2 gate, B3-1, and - C80, R3-1 - fewer than two verifiers per call-back number);
* C88 - the recovery code's format: 20 Crockford base32 symbols (100 bits), canonicalised on input, and the
  redemption binding that makes it single use;
* C90 and the informational Host finding - the edge configuration (``deploy/nginx/nginx.conf``). nginx is not
  installed in the project's environment, so these directives are checked *statically* here; the proxy itself is
  never executed by the test-suite (the row stays Partial).

Reads code and configuration only; no database, no network.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from paycheck.auth.recovery import (
    CODE_SYMBOLS,
    CROCKFORD,
    canonical_code,
    credential_expired,
    new_code,
    redeemed_secret,
)
from paycheck.config import Settings
from paycheck.errors import ConfigurationError

ROOT = Path(__file__).resolve().parents[2]
NGINX = ROOT / "deploy" / "nginx" / "nginx.conf"

# Values that pass every production check, so each case below fails for exactly one reason.
PRODUCTION = {
    "env": "prod",
    "root_keys": {"k1": bytes(range(32))},
    "model_public_key": bytes(32),
    "dns_mode": "live",
    "allowed_origins": ("https://paycheck.example",),
}


def test_c87_c88_c89_production_refuses_weak_round2_authentication_settings():
    Settings(**PRODUCTION).validate_for_production()  # positive control: the defaults are production-grade
    cases = [
        ({"device_cookie_name": "paycheck_device"}, "__Host- prefix"),
        ({"temporary_credential_ttl_hours": 73}, "temporary_credential_ttl_hours above 72 h"),
        ({"login_backoff_cap_minutes": 14}, "login_backoff_cap_minutes is shorter than lockout_minutes"),
        ({"argon2_memory_budget_mib": 32}, "smaller than one Argon2id computation"),
        # Round 3 (B3-1): each lane of the gate must hold one computation (64 MiB of the default 256 MiB budget).
        ({"argon2_anonymous_share_percent": 10}, "anonymous share of the Argon2 budget is smaller than one computation"),
        ({"argon2_anonymous_share_percent": 90}, "reserved for session-bound work is smaller than one computation"),
        # Round 3 (R3-1): one approver alone must never be able to vouch for a call-back number.
        ({"callback_number_verifiers_required": 1}, "callback_number_verifiers_required below 2"),
    ]
    for override, problem in cases:
        with pytest.raises(ConfigurationError) as refused:
            Settings(**PRODUCTION, **override).validate_for_production()
        assert problem in (refused.value.detail or ""), override
    Settings(**PRODUCTION, temporary_credential_ttl_hours=72, login_backoff_cap_minutes=15).validate_for_production()


def test_c88_recovery_codes_carry_100_bits_are_canonicalised_and_bind_their_redemption():
    assert len(CROCKFORD) == len(set(CROCKFORD)) == 32 and CODE_SYMBOLS * 5 == 100  # 5 bits per symbol
    shape = re.compile(r"[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}")
    codes = {new_code() for _ in range(200)}
    assert len(codes) == 200 and all(shape.fullmatch(code) for code in codes)
    code = next(iter(codes))
    assert canonical_code(code) == code
    assert canonical_code(code.lower().replace("-", " ")) == code  # case and separators are forgiven
    assert canonical_code("iiiii-lllll-ooooo-00000") == "11111-11111-00000-00000"  # I/L -> 1, O -> 0
    for not_a_code in ("UUUUU-UUUUU-UUUUU-UUUUU", "ABCDE-FGHJK-MNPQR", code + "0", code + " " * 60, ""):
        assert canonical_code(not_a_code) is None
    created = datetime(2026, 11, 25, 9, 0, tzinfo=UTC)
    bound = redeemed_secret(code, user_public_id="u-1", session_created_at=created)
    assert bound.startswith(code + "\x00") and bound != code
    assert bound != redeemed_secret(code, user_public_id="u-1", session_created_at=created + timedelta(microseconds=1))
    assert bound != redeemed_secret(code, user_public_id="u-2", session_created_at=created)
    issued = SimpleNamespace(must_change_password=True, password_changed_at=created)
    ttl = timedelta(hours=24)
    assert not credential_expired(issued, now=created + ttl - timedelta(seconds=1), ttl=ttl)
    assert credential_expired(issued, now=created + ttl, ttl=ttl)
    own = SimpleNamespace(must_change_password=False, password_changed_at=created)
    assert not credential_expired(own, now=created + 10 * ttl, ttl=ttl)  # the user's own password never expires


def _block(text: str, opening: str) -> str:
    start = text.index(opening)
    indent = text[:start].rsplit("\n", 1)[1]
    end = text.index("\n" + indent + "}", start)
    return text[start:end]


def test_c90_the_edge_streams_uploads_keeps_bodies_off_disk_and_validates_the_host():
    conf = NGINX.read_text(encoding="utf-8")
    # JSON bodies: the cap equals the in-memory buffer, so nginx never spills a body to /tmp; responses never either.
    assert re.search(r"^\s*client_body_buffer_size 128k;", conf, re.M)
    assert re.search(r"^\s*client_max_body_size 128k;", conf, re.M)
    assert re.search(r"^\s*proxy_max_temp_file_size 0;", conf, re.M)
    assert re.search(r"^\s*client_body_timeout 10s;", conf, re.M)
    # Uploads are streamed to the API, which authenticates before reading; a declared length is required.
    uploads = _block(conf, "location = /api/invoices {")
    for directive in ("proxy_request_buffering off;", "return 411;", "limit_conn uploadconn 2;", "client_max_body_size 13m;"):
        assert directive in uploads, directive
    framing = _block(conf, 'map "$request_method:$http_content_length:$http_transfer_encoding" $upload_framing_invalid {')
    assert '"~^POST:[0-9]+:$"   0;' in framing and '"~^POST:"           1;' in framing
    # Concurrent credential checks per client are capped (each holds an Argon2 slot in the API).
    credentials = _block(conf, "location ~ ^/api/auth/(login|password|mfa/verify|mfa/enrolment/confirm)$ {")
    assert "limit_conn authconn 2;" in credentials
    # Both the routed host and the forwarded raw header are validated, and only the validated value is forwarded.
    assert "if ($host !~* ^(localhost|127\\.0\\.0\\.1|\\[::1\\])$) {\n            return 421;" in conf
    assert "if ($http_host !~* ^(localhost|127\\.0\\.0\\.1|\\[::1\\])(:[0-9]+)?$) {\n            return 421;" in conf
    assert re.search(r"^\s*proxy_set_header Host \$http_host;", conf, re.M)
