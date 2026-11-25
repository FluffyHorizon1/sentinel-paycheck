"""Wire models added by authentication round 2 (docs/handoff/auth-round2.md).

Kept apart from :mod:`paycheck.api.schemas` (another component's file this round); they follow its conventions -
UUID ``public_id`` strings, ISO 8601 timestamps with timezone, frozen response models.
"""

from __future__ import annotations

from datetime import datetime

from paycheck.api.schemas import AdminUserView, Response


class AdminRecoveryView(AdminUserView):
    """``POST /api/admin/users/{id}/reset-mfa`` (200): every :class:`AdminUserView` field, plus the one-time
    recovery code that replaced the user's password. Show it once and deliver it out of band (phone, in person);
    it is never shown again, never logged and never audited. The user signs in with it as their password, chooses
    a new password (``current_password`` = the code) and enrols a new authenticator. It works for one sign-in
    only and expires at ``recovery_code_expires_at``; after that an administrator must reset again."""

    recovery_code: str  # "XXXXX-XXXXX-XXXXX-XXXXX" (Crockford base32; case and separators are ignored on input)
    recovery_code_expires_at: datetime


class SecurityNoticeView(Response):
    """One security-relevant event about the caller's own account (an audit action, e.g. ``admin.mfa.reset``)."""

    action: str
    occurred_at: datetime
    client_net: str | None = None  # /24 or /48 network the event came from, when it recorded one


class SecurityNoticesView(Response):
    """``GET /api/auth/notices``: the caller's account, last 30 days, newest first (at most 20)."""

    notices: list[SecurityNoticeView]
    previous_sign_in_at: datetime | None = None  # the completed sign-in before this session; newer notices are new
