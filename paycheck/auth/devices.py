"""Device cookies: "this browser has completed a full sign-in of this account before" (review round 2, B1).

The OWASP "slow down online guessing attacks with device cookies" pattern. When a session of an account reaches
``mfa_verified``, the browser receives ``__Host-paycheck_device`` (``Settings.device_cookie_name``)::

    d1.<device id: 128 random bits, base64url>.<issued: unix seconds>.<tag>
    tag = base64url(HMAC-SHA-256(k, "paycheck-device-v1|<user public_id>|<device id>|<issued>|<password_changed_at>"))

with ``k = keyring.subkey("device-cookie")`` (its own HKDF purpose). At login, a cookie whose tag verifies for
the account being signed in to, and that is younger than ``Settings.device_cookie_days``, makes the attempt a
*trusted-device* attempt: :class:`paycheck.auth.lockout.LoginThrottle` counts it per device only, so failures from
anywhere else - an attacker on the same network, or a distributed guessing campaign that has blocked untrusted
clients - never block the account's genuine user on a browser they used before.

Properties
----------
* It is **not a credential**: it never authenticates anybody, it only selects the failure budget. A stolen device
  cookie buys its thief one device's budget (``login_max_failures`` then progressive blocks) and nothing else.
* Bound to the account and to ``password_changed_at``: it cannot be replayed for another account, and every
  password change or administrator reset (which sets a new credential) invalidates all of the account's device
  cookies. It is re-issued, sliding, at every completed sign-in.
* ``Secure; HttpOnly; SameSite=Strict; Path=/``, no ``Domain`` (``__Host-``); ``Max-Age`` = the validity. It
  survives logout (logout's ``Clear-Site-Data`` no longer names ``"cookies"``; the session cookie is expired
  explicitly). Strictly necessary for security (UK PECR reg. 6(4)); it carries no personal data.
* Forgery needs the key ring; verification is constant-time; malformed values are ignored (untrusted).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from paycheck.db.repositories.users import UserRecord

DEVICE_COOKIE_PURPOSE = "device-cookie"  # key-ring purpose of the cookie MAC (paycheck.crypto.keys)
_VERSION = "d1"
_SHAPE = re.compile(r"d1\.([A-Za-z0-9_-]{22})\.([0-9]{1,12})\.([A-Za-z0-9_-]{43})")
_CLOCK_SKEW = timedelta(minutes=5)


@dataclass(frozen=True)
class DeviceCookie:
    value: str
    max_age_seconds: int


class DeviceTrust:
    def __init__(self, *, key: bytes, lifetime: timedelta) -> None:
        if len(key) < 32 or lifetime <= timedelta(0):
            raise ValueError("invalid device-cookie configuration")
        self._key = key
        self.lifetime = lifetime

    def _tag(self, user: UserRecord, device_id: str, issued: int) -> str:
        changed = user.password_changed_at.astimezone(UTC).isoformat(timespec="microseconds")
        message = f"paycheck-device-v1|{user.public_id}|{device_id}|{issued}|{changed}".encode("ascii")
        digest = hmac.new(self._key, message, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    def issue(self, user: UserRecord, *, now: datetime) -> DeviceCookie:
        device_id = secrets.token_urlsafe(16)
        issued = int(now.timestamp())
        value = f"{_VERSION}.{device_id}.{issued}.{self._tag(user, device_id, issued)}"
        return DeviceCookie(value=value, max_age_seconds=int(self.lifetime.total_seconds()))

    def verify(self, value: str | None, user: UserRecord | None, *, now: datetime) -> str | None:
        """The device id if ``value`` is a valid, unexpired device cookie of ``user``; ``None`` otherwise."""
        if not value or user is None or len(value) > 128:
            return None
        match = _SHAPE.fullmatch(value)
        if match is None:
            return None
        device_id, issued_text, tag = match.groups()
        issued = int(issued_text)
        moment = now.timestamp()
        if issued > moment + _CLOCK_SKEW.total_seconds() or moment - issued > self.lifetime.total_seconds():
            return None
        if not hmac.compare_digest(tag.encode("ascii"), self._tag(user, device_id, issued).encode("ascii")):
            return None
        return device_id
