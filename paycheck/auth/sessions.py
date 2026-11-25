"""Server-side sessions with staged authentication, rotation and CSRF binding.

Token handling (ASVS 3.2.x)
---------------------------
* The session token is ``secrets.token_urlsafe(32)`` - 256 bits from the OS CSPRNG (ASVS 3.2.2, 3.2.4). It
  travels only in the ``__Host-`` cookie (``Secure; HttpOnly; SameSite=Strict; Path=/``, no ``Domain``;
  ASVS 3.4.1-3.4.5) and is never logged or put in a URL (ASVS 3.1.1).
* Only ``HMAC-SHA-256(k, token)`` is stored, with ``k = keyring.subkey("session-token-mac")`` (ASVS 3.2.3 storage
  aspect): a database *reader* cannot hijack a session, and a database *writer* - for instance someone holding just
  the ``paycheck_app`` credentials - cannot insert a usable one, because choosing a token and computing its stored
  value needs the key ring, which never reaches the database. (With a plain SHA-256 they could.) Rotating the
  active root key therefore ends every session; users sign in again.
* **Rotation** (ASVS 3.2.1, session fixation): every stage change - password verified -> MFA verified - and every
  password change replaces the token *in the same row*; the old token stops working at once. Login always
  creates a brand-new session and revokes any session presented with the login request.

CSRF token
----------
The client must echo a CSRF token in ``X-CSRF-Token`` on unsafe requests. It is *derived* from the session
token: ``csrf = base64url(HMAC-SHA-256(key=session_token, msg="paycheck-csrf-v1"))``. Properties:

* unpredictable without the HttpOnly session token (HMAC is a PRF keyed with 256 bits);
* the server stores only ``HMAC-SHA-256(k, "csrf|" + csrf)`` (the schema's ``csrf_token_hash``; the same key,
  domain-separated from the token MAC) and compares in constant time;
* because it is a function of the cookie, ``GET /api/auth/session`` can hand it to the SPA again after a page
  reload without the server ever storing it, and the middleware can check it statelessly before routing - as a
  cheap first filter only: since round 2 the middleware also resolves the session and compares the header with
  the *stored* MAC before an unsafe request's body is read (a self-made cookie and its derived token pass the
  stateless check, never the stored one);
* it rotates automatically whenever the session token rotates.

Lifetimes (ASVS 3.3.2, L2)
--------------------------
Idle timeout ``Settings.session_idle_minutes`` (15) with sliding refresh, absolute timeout
``Settings.session_absolute_hours`` (8) from login, both capped so ``idle_expires_at <= absolute_expires_at``.
Sessions that are not yet fully authenticated (every stage except ``mfa_verified``, including
``password_change_required`` *after* the second factor) additionally die ``Settings.session_pre_mfa_minutes`` (15)
after login; their stored ``idle_expires_at`` is capped at that deadline so ``SessionInfo`` reports it
truthfully. The application role cannot UPDATE ``created_at`` or ``absolute_expires_at`` (column GRANTs), so the
absolute limit holds even against a compromised application process.

Stages
------
``password_verified`` (authenticator enrolled) or ``mfa_enrolment`` (none yet) -> ``mfa_verified``. An account
with an administrator-set password (``must_change_password``) must also pass ``password_change_required`` (only
session, logout and password change are reachable there); *where* depends on whether it already has a confirmed
authenticator:

* confirmed TOTP (e.g. password reset): ``password_verified`` -> TOTP -> ``password_change_required`` -> change
  -> ``mfa_verified``, so a holder of only the temporary password can never reach the password change;
* no confirmed TOTP (new account, after an MFA reset): ``password_change_required`` -> change ->
  ``mfa_enrolment`` -> TOTP -> ``mfa_verified``.

Every transition rotates the token. Completion of the second factor is recorded in the session row
(``mfa_verified_at``, set once by :meth:`SessionManager.rotate` with ``mfa_completed=True``); a session can become
``mfa_verified`` only when it is set - refused here (``MfaRequired``) and, as a backstop, by the database CHECK
``user_session_mfa_before_verified``.

Client binding
--------------
A session records ``SHA-256("paycheck-client-v1|" + User-Agent)``; a request presenting the token with a
different User-Agent revokes the session (``client_mismatch``). This is a weak, spoofable signal - it raises the
cost of replaying a stolen cookie from a different tool, nothing more. IP binding is deliberately not used
(mobile and corporate NAT clients change address mid-session).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Literal

import psycopg

from paycheck.db.repositories import sessions as sessions_repo
from paycheck.db.repositories import users as users_repo
from paycheck.db.repositories.sessions import SessionRow
from paycheck.db.repositories.users import UserRecord
from paycheck.errors import MfaRequired
from paycheck.interfaces import Principal

AuthenticatedStage = Literal["password_change_required", "password_verified", "mfa_enrolment", "mfa_verified"]
STAGES: tuple[AuthenticatedStage, ...] = ("password_change_required", "password_verified", "mfa_enrolment", "mfa_verified")
FULLY_AUTHENTICATED: AuthenticatedStage = "mfa_verified"
_TOKEN_SHAPE = re.compile(r"[A-Za-z0-9_-]{43}")
_CSRF_SHAPE = re.compile(r"[A-Za-z0-9_-]{43}")
_CSRF_LABEL = b"paycheck-csrf-v1"
_CSRF_MAC_PREFIX = b"csrf|"  # '|' is outside the base64url alphabet: no token value can collide with it
SESSION_MAC_PURPOSE = "session-token-mac"


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(key: bytes, token: str) -> bytes:
    """The stored form of a session token: ``HMAC-SHA-256(key, token)``."""
    return hmac.new(key, token.encode("ascii"), hashlib.sha256).digest()


def plausible_token(token: str) -> bool:
    """Cheap shape check before hashing/lookup (rejects oversized or garbage cookies early)."""
    return _TOKEN_SHAPE.fullmatch(token) is not None


def csrf_token_for(session_token: str) -> str:
    mac = hmac.new(session_token.encode("ascii"), _CSRF_LABEL, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def csrf_digest(key: bytes, csrf_token: str) -> bytes:
    """The stored form of a CSRF token: ``HMAC-SHA-256(key, "csrf|" + csrf_token)``."""
    return hmac.new(key, _CSRF_MAC_PREFIX + csrf_token.encode("ascii"), hashlib.sha256).digest()


def csrf_matches_session_token(presented: str | None, session_token: str | None) -> bool:
    """Stateless CSRF check used by the middleware (constant-time)."""
    if not presented or session_token is None or not plausible_token(session_token):
        return False
    if _CSRF_SHAPE.fullmatch(presented) is None:
        return False
    return hmac.compare_digest(presented.encode("ascii"), csrf_token_for(session_token).encode("ascii"))


def client_fingerprint(user_agent: str | None) -> bytes:
    return hashlib.sha256(b"paycheck-client-v1|" + (user_agent or "").encode("utf-8", "replace")).digest()


@dataclass(frozen=True)
class IssuedSession:
    """A freshly issued or rotated session. ``token``/``csrf_token`` exist only in memory and in the response."""

    token: str = field(repr=False)
    csrf_token: str = field(repr=False)
    session_id: int
    stage: AuthenticatedStage
    idle_expires_at: datetime
    absolute_expires_at: datetime


@dataclass(frozen=True)
class SessionContext:
    """An authenticated (possibly partially authenticated) request context."""

    session: SessionRow
    user: UserRecord
    token_hash: bytes = field(repr=False)

    @property
    def session_id(self) -> int:
        return self.session.session_id

    @property
    def stage(self) -> str:
        return self.session.stage

    @property
    def mfa_completed(self) -> bool:
        """Whether the second factor was completed in *this* session (``user_session.mfa_verified_at``)."""
        return self.session.mfa_verified_at is not None

    def principal(self) -> Principal:
        return Principal(
            user_id=self.user.user_id,
            public_id=self.user.public_id,
            username=self.user.username,
            display_name=self.user.display_name,
            roles=self.user.roles,
            session_id=self.session.session_id,
        )


class PasswordChangeRequired(MfaRequired):
    """403 for every route except session / logout / password change while the stage is
    ``password_change_required``."""

    code = "PASSWORD_CHANGE_REQUIRED"
    public_message = "You must change your password before continuing."


class SessionManager:
    def __init__(self, *, idle: timedelta, absolute: timedelta, pre_mfa: timedelta, token_key: bytes) -> None:
        """``token_key``: ``keyring.subkey("session-token-mac")`` (at least 32 bytes)."""
        if idle <= timedelta(0) or absolute <= timedelta(0) or pre_mfa <= timedelta(0) or idle > absolute:
            raise ValueError("session lifetimes must be positive and idle <= absolute")
        if len(token_key) < 32:
            raise ValueError("the session token MAC key must be at least 32 bytes")
        self.idle = idle
        self.absolute = absolute
        self.pre_mfa = pre_mfa
        self._key = token_key

    def token_digest(self, token: str) -> bytes:
        return token_digest(self._key, token)

    def csrf_digest(self, csrf_token: str) -> bytes:
        return csrf_digest(self._key, csrf_token)

    def csrf_matches(self, context: SessionContext, presented: str | None) -> bool:
        """Constant-time comparison of the presented header against the stored per-session MAC (ASVS 4.2.2)."""
        if not presented or _CSRF_SHAPE.fullmatch(presented) is None:
            return False
        return hmac.compare_digest(self.csrf_digest(presented), context.session.csrf_token_hash)

    def _idle_deadline(self, now: datetime, absolute: datetime, *, created_at: datetime, stage: str) -> datetime:
        deadline = min(now + self.idle, absolute)
        if stage != FULLY_AUTHENTICATED:
            deadline = min(deadline, created_at + self.pre_mfa)
        return deadline

    def issue(
        self,
        conn: psycopg.Connection[Any],
        *,
        user_id: int,
        stage: AuthenticatedStage,
        client_hash: bytes,
        now: datetime,
        mfa_verified_at: datetime | None = None,
    ) -> IssuedSession:
        """Create a session. Login only ever issues stages before ``mfa_verified``; a caller that creates a fully
        authenticated session directly (administrative tooling, tests) must say when the second factor was
        checked, otherwise ``MfaRequired`` is raised."""
        if stage == FULLY_AUTHENTICATED and mfa_verified_at is None:
            raise MfaRequired(detail="refusing to issue a fully authenticated session without a second factor")
        token = new_session_token()
        csrf = csrf_token_for(token)
        absolute = now + self.absolute
        idle = self._idle_deadline(now, absolute, created_at=now, stage=stage)
        session_id = sessions_repo.insert(
            conn,
            token_hash=self.token_digest(token),
            user_id=user_id,
            stage=stage,
            csrf_token_hash=self.csrf_digest(csrf),
            now=now,
            idle_expires_at=idle,
            absolute_expires_at=absolute,
            client_hash=client_hash,
            mfa_verified_at=mfa_verified_at,
        )
        return IssuedSession(token, csrf, session_id, stage, idle, absolute)

    def authenticate(
        self, conn: psycopg.Connection[Any], token: str | None, *, client_hash: bytes, now: datetime
    ) -> SessionContext | None:
        """Resolve a cookie to a live session (sliding the idle timeout), or ``None``.

        Expired, revoked, client-mismatched sessions and sessions of deactivated users yield ``None``; a session
        that fails a check is revoked with the reason so later lookups are cheap and the event is reviewable.
        """
        if token is None or not plausible_token(token):
            return None
        digest = self.token_digest(token)
        row = sessions_repo.get_by_token_hash(conn, digest)
        if row is None or row.revoked_at is not None:
            return None
        reason = self._expiry_reason(row, now)
        if reason is None and (row.client_hash is None or not hmac.compare_digest(row.client_hash, client_hash)):
            reason = "client_mismatch"
        if reason is not None:
            sessions_repo.revoke(conn, row.session_id, reason=reason, now=now)
            return None
        user = users_repo.get_by_id(conn, row.user_id)
        if user is None or not user.is_active:
            sessions_repo.revoke(conn, row.session_id, reason="user_inactive", now=now)
            return None
        idle = self._idle_deadline(now, row.absolute_expires_at, created_at=row.created_at, stage=row.stage)
        sessions_repo.touch(conn, row.session_id, now=now, idle_expires_at=idle)
        return SessionContext(session=replace(row, last_seen_at=now, idle_expires_at=idle), user=user, token_hash=digest)

    def _expiry_reason(self, row: SessionRow, now: datetime) -> str | None:
        if now >= row.absolute_expires_at:
            return "absolute_timeout"
        if now >= row.idle_expires_at:
            return "idle_timeout"
        if row.stage != FULLY_AUTHENTICATED and now >= row.created_at + self.pre_mfa:
            return "pre_mfa_timeout"
        return None

    def rotate(
        self,
        conn: psycopg.Connection[Any],
        context: SessionContext,
        *,
        stage: AuthenticatedStage,
        now: datetime,
        mfa_completed: bool = False,
    ) -> IssuedSession | None:
        """Issue a new token (and CSRF token) for the same session row; returns ``None`` if the session was
        rotated or revoked concurrently (the caller must then treat the request as unauthenticated).

        ``mfa_completed=True`` records that the second factor has just been verified. A session is promoted to
        ``mfa_verified`` only if it completed the second factor - now, or earlier in its life (the forced password
        change after MFA); any other promotion raises ``MfaRequired`` (fail closed, ahead of the database CHECK).
        """
        if stage == FULLY_AUTHENTICATED and not (mfa_completed or context.mfa_completed):
            raise MfaRequired(detail="refusing to promote a session that has not completed the second factor")
        token = new_session_token()
        csrf = csrf_token_for(token)
        absolute = context.session.absolute_expires_at
        idle = self._idle_deadline(now, absolute, created_at=context.session.created_at, stage=stage)
        rotated = sessions_repo.rotate(
            conn,
            context.session_id,
            old_token_hash=context.token_hash,
            token_hash=self.token_digest(token),
            csrf_token_hash=self.csrf_digest(csrf),
            stage=stage,
            now=now,
            idle_expires_at=idle,
            mfa_verified_at=now if mfa_completed else None,
        )
        if not rotated:
            return None
        return IssuedSession(token, csrf, context.session_id, stage, idle, absolute)

    @staticmethod
    def revoke(conn: psycopg.Connection[Any], session_id: int, *, reason: str, now: datetime) -> bool:
        return sessions_repo.revoke(conn, session_id, reason=reason, now=now)

    def revoke_token(self, conn: psycopg.Connection[Any], token: str | None, *, reason: str, now: datetime) -> bool:
        if token is None or not plausible_token(token):
            return False
        row = sessions_repo.get_by_token_hash(conn, self.token_digest(token))
        return row is not None and sessions_repo.revoke(conn, row.session_id, reason=reason, now=now)

    @staticmethod
    def revoke_all(
        conn: psycopg.Connection[Any], user_id: int, *, reason: str, now: datetime, except_session_id: int | None = None
    ) -> int:
        return sessions_repo.revoke_all_for_user(conn, user_id, reason=reason, now=now, except_session_id=except_session_id)
