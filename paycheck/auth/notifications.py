"""Telling users about security events on their own account (review round 2, B2; ASVS 2.2.3, 2.5.x).

Two channels:

* **In-product, at the next sign-in** - ``GET /api/auth/notices`` (any fully authenticated user, own account only)
  lists the security-relevant audit events *about the caller's account* (:data:`NOTICE_ACTIONS`: administrator MFA
  and password resets, recovery-code redemption, password changes, authenticator enrolment, lockouts, signing-key
  revocation, role changes, unlocks) from the last :data:`NOTICE_WINDOW_DAYS` days, newest first, with the client
  *network* where the event recorded one, plus the time of the previous completed sign-in so the console can mark
  what is new. The audit chain is the store: nothing new is written, and the user sees exactly what an auditor sees.
* **Out of band** - :class:`SecurityNotifier` is the e-mail (or chat, SMS...) hook. The default
  :class:`LoggingNotifier` only writes a structured, PII-free log line (the stub); a deployment plugs a real
  sender into ``SecurityCore.notifier``. It is called *after* the change committed, never inside the transaction,
  so a notification cannot announce something that was rolled back, and a failing sender cannot undo the change.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Protocol

import psycopg

from paycheck.db.repositories import fetch_all, fetch_one

logger = logging.getLogger("paycheck.auth.notify")

NOTICE_WINDOW_DAYS = 30
NOTICE_LIMIT = 20
NOTICE_ACTIONS: tuple[str, ...] = (
    "admin.mfa.reset",
    "admin.password.reset",
    "admin.user.unlocked",
    "admin.role.granted",
    "admin.role.revoked",
    "auth.recovery_code.redeemed",
    "auth.password.changed",
    "auth.mfa.enrolled",
    "auth.lockout",
    "auth.signing_key.revoked",
)

_NOTICES = (
    "SELECT seq, action, occurred_at, convert_from(payload, 'UTF8') AS payload FROM audit_event "
    "WHERE object_type = 'user' AND object_id = %(user)s AND action = ANY(%(actions)s) AND occurred_at >= %(since)s "
    "ORDER BY seq DESC LIMIT %(limit)s"
)
_PREVIOUS_SIGN_IN = (
    "SELECT max(occurred_at) AS at FROM audit_event WHERE object_type = 'user' AND object_id = %(user)s "
    "AND action IN ('auth.mfa.verified', 'auth.mfa.enrolled') AND occurred_at < %(before)s"
)


@dataclass(frozen=True)
class SecurityNotice:
    """One event for the account holder (no free text, no personal data beyond the network label)."""

    action: str
    occurred_at: datetime
    client_net: str | None = None


@dataclass(frozen=True)
class OutOfBandNotice:
    """What a :class:`SecurityNotifier` receives. ``user_public_id`` identifies the recipient; resolving it to an
    address is the sender's business (the audit chain never holds one)."""

    kind: str  # e.g. "mfa_reset", "password_reset"
    user_public_id: str
    occurred_at: datetime
    details: dict[str, str]


class SecurityNotifier(Protocol):
    def notify(self, notice: OutOfBandNotice) -> None: ...


class LoggingNotifier:
    """Stub e-mail hook: one structured log line per notice (identifiers only)."""

    def notify(self, notice: OutOfBandNotice) -> None:
        logger.info("security notice queued kind=%s user=%s occurred_at=%s", notice.kind, notice.user_public_id,
                    notice.occurred_at.isoformat())


class NotificationDispatcher:
    """``SecurityCore.notifier``: hands notices to the configured sender (default: :class:`LoggingNotifier`)."""

    def __init__(self, sender: SecurityNotifier | None = None) -> None:
        self._sender: SecurityNotifier = sender or LoggingNotifier()

    def set_sender(self, sender: SecurityNotifier) -> None:
        """Plug in the deployment's sender (e-mail, chat, SMS gateway ...)."""
        self._sender = sender

    def deliver(self, notice: OutOfBandNotice) -> None:
        """Call after commit; a failing sender is logged, never raised (the change itself stands)."""
        try:
            self._sender.notify(notice)
        except Exception:
            logger.exception("security notifier failed kind=%s user=%s", notice.kind, notice.user_public_id)


def notices_for(conn: psycopg.Connection[Any], user_public_id: str, *, now: datetime) -> list[SecurityNotice]:
    rows = fetch_all(conn, _NOTICES, {"user": user_public_id, "actions": list(NOTICE_ACTIONS),
                                      "since": now - timedelta(days=NOTICE_WINDOW_DAYS), "limit": NOTICE_LIMIT})
    notices = []
    for row in rows:
        try:
            details = json.loads(row["payload"]).get("details", {})
        except (ValueError, AttributeError):
            details = {}
        net = details.get("client_net") if isinstance(details, dict) else None
        notices.append(SecurityNotice(action=row["action"], occurred_at=row["occurred_at"],
                                      client_net=net if isinstance(net, str) else None))
    return notices


def previous_sign_in(conn: psycopg.Connection[Any], user_public_id: str, *, before: datetime) -> datetime | None:
    """When the account last completed a sign-in before ``before`` (the current session's creation)."""
    row = fetch_one(conn, _PREVIOUS_SIGN_IN, {"user": user_public_id, "before": before})
    return None if row is None else row["at"]
