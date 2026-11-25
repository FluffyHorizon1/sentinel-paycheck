"""Authentication flows behind ``/api/auth/*`` (HTTP-agnostic so they can be tested and reused directly).

Login (ASVS 2.2.1, 2.4.1, 3.2.1, 7.2.1)
---------------------------------------
1. *Reserve* the attempt: the real account's DB counter, or the in-memory phantom counter for an unknown
   username (uniform lockout behaviour, no enumeration). Any session presented with the login request is
   revoked - a login never upgrades an existing session (session fixation).
2. Run **exactly one** Argon2id verification on every path: against the real hash when the account is known,
   active and unlocked, otherwise against the dummy hash - so response time does not depend on the account's
   existence or state. No database connection is held during the Argon2 work.
3. Failure: one uniform ``401 INVALID_CREDENTIALS`` (``423 ACCOUNT_LOCKED`` once the budget is spent - for real
   and phantom accounts alike) and an ``auth.login.failed`` audit event (no username is ever written to the
   immutable log; unknown accounts are recorded without an object reference).
4. Success: counter reset, transparent rehash if Argon2 parameters changed, approval signing key created (first
   login) or re-wrapped (parameter/key rotation), new session at stage ``password_verified`` (authenticator
   enrolled) or ``mfa_enrolment`` (not yet enrolled), and ``auth.login.succeeded``.
5. An account with ``must_change_password`` (administrator-set password) gets **no** signing-key work: the key is
   created (or re-wrapped) only when the user sets their own password, so it is never protected by a password an
   administrator knew.

Forced password change (``must_change_password``; only ``POST /api/auth/password`` makes progress in stage
``password_change_required``) - the order depends on whether the account has a *confirmed* authenticator:

* **Enrolled** (e.g. administrator password reset): login -> ``password_verified`` -> TOTP ->
  ``password_change_required`` -> change -> ``mfa_verified``. The second factor comes first, so whoever holds only
  the temporary password (an administrator, or anyone who intercepted it) can never set the account's password.
  :meth:`Authenticator.change_password` enforces this itself: a forced change in a session that has not completed
  the second factor is refused with ``MfaRequired`` whenever the account has a confirmed authenticator.
* **Not enrolled** (new account, after an MFA reset): login -> ``password_change_required`` -> change ->
  ``mfa_enrolment`` -> TOTP -> ``mfa_verified``. There is no second factor to ask for yet; the user's own password
  is set before they enrol.

Each step rotates the session token; completion of the second factor is recorded in the session row
(:attr:`SessionContext.mfa_completed`) and is the only way to ``mfa_verified``. A successful change clears the flag
and revokes the user's other sessions; the second-factor step re-reads the flag inside its transaction, so a reset
that races with a login still ends in the forced change (fail closed).

Audit events carry ``client_net`` - the client's /24 (IPv4) or /48 (IPv6) network, never the address
(:func:`paycheck.auth.network.network_label`). Every state change and its audit event are committed in the same
transaction.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, NoReturn

import psycopg

from paycheck.auth.clock import Clock
from paycheck.auth.lockout import AccountLockout, AttemptReservation, PhantomLockout
from paycheck.auth.network import network_label
from paycheck.auth.passwords import PasswordPolicyViolation, PasswordService, normalise_password
from paycheck.auth.sessions import (
    FULLY_AUTHENTICATED,
    AuthenticatedStage,
    IssuedSession,
    SessionContext,
    SessionManager,
    client_fingerprint,
)
from paycheck.auth.signing import ApprovalSigningService
from paycheck.auth.totp import EnrolmentMaterial, TotpResult, TotpService
from paycheck.crypto.signing import WrappedSigningKey
from paycheck.db import Database
from paycheck.db.repositories import users as users_repo
from paycheck.db.repositories.signing_keys import SigningKeyRow
from paycheck.db.repositories.users import UserRecord
from paycheck.errors import (
    AccountLocked,
    IntegrityFailure,
    InvalidCredentials,
    MfaRequired,
    StateConflict,
    Unauthenticated,
)
from paycheck.interfaces import AuditLog, AuditValue

USERNAME_SHAPE = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}")
FORCED_CHANGE: AuthenticatedStage = "password_change_required"
_PASSWORD_CHANGE_STAGES = frozenset({FULLY_AUTHENTICATED, FORCED_CHANGE})


def _with_client(details: dict[str, AuditValue], client_address: str | None) -> dict[str, AuditValue]:
    """Add the client's network label (never the address itself) to audit details when it is known."""
    label = network_label(client_address)
    if label is not None:
        details["client_net"] = label
    return details


@dataclass(frozen=True)
class LoginResult:
    issued: IssuedSession
    user: UserRecord


@dataclass(frozen=True)
class _KeyPlan:
    action: str  # "none" | "create" | "rewrap" | "replace"
    wrapped: WrappedSigningKey | None = None
    reason: str | None = None


class Authenticator:
    def __init__(
        self,
        *,
        database: Database,
        clock: Clock,
        passwords: PasswordService,
        totp: TotpService,
        sessions: SessionManager,
        lockout: AccountLockout,
        phantom: PhantomLockout,
        signing: ApprovalSigningService,
        audit: AuditLog,
    ) -> None:
        self._db = database
        self._clock = clock
        self._passwords = passwords
        self._totp = totp
        self._sessions = sessions
        self._lockout = lockout
        self._phantom = phantom
        self._signing = signing
        self._audit = audit

    # ================================================================================== login
    def login(
        self,
        *,
        username: str,
        password: str,
        user_agent: str | None,
        presented_token: str | None,
        client_address: str | None = None,
    ) -> LoginResult:
        now = self._clock.now()
        user: UserRecord | None = None
        key_row: SigningKeyRow | None = None
        with self._db.transaction() as conn:
            if presented_token:
                self._sessions.revoke_token(conn, presented_token, reason="superseded_by_login", now=now)
            if USERNAME_SHAPE.fullmatch(username):
                user = users_repo.get_by_username(conn, username)
            if user is not None:
                reservation = self._lockout.reserve(conn, user.user_id, now=now)
                key_row = self._signing.active_key(conn, user.user_id)
            else:
                reservation = self._phantom.reserve(username, now=now)

        # Exactly one Argon2 verification on every path (timing uniformity).
        if user is not None and user.is_active and reservation.allowed:
            password_ok = self._passwords.verify(user.password_hash, password)
        else:
            self._passwords.burn(password)
            password_ok = False

        if user is None or not user.is_active or not reservation.allowed or not password_ok:
            self._login_failed(username, user, reservation, now, client_address)

        key_plan = (
            _KeyPlan("none")  # deferred to the forced password change: never wrap with an admin-known password
            if user.must_change_password
            else self._plan_key(user, key_row, current_password=password, new_password=password)
        )
        rehash = self._passwords.hash(password) if self._passwords.needs_rehash(user.password_hash) else None
        with self._db.transaction() as conn:
            self._lockout.succeeded(conn, user.user_id)
            if rehash is not None:
                users_repo.set_password_hash(conn, user.user_id, rehash, changed_at=None)
            self._apply_key_plan(conn, user, key_row, key_plan, now)
            stage = self._login_stage(conn, user)
            issued = self._sessions.issue(
                conn, user_id=user.user_id, stage=stage, client_hash=client_fingerprint(user_agent), now=now
            )
            self._audit.append(
                conn,
                action="auth.login.succeeded",
                actor_user_id=user.user_id,
                object_type="user",
                object_id=user.public_id,
                details=_with_client(
                    {"stage": stage, "session_id": issued.session_id, "rehashed": rehash is not None,
                     "forced_change": user.must_change_password},
                    client_address,
                ),
            )
        return LoginResult(issued=issued, user=user)

    def _login_stage(self, conn: psycopg.Connection[Any], user: UserRecord) -> AuthenticatedStage:
        """The stage after a correct password: a confirmed authenticator is always asked for first - also when the
        password must be changed - and only an account without one changes its password before enrolling."""
        if self._totp.is_enrolled(conn, user.user_id):
            return "password_verified"
        return FORCED_CHANGE if user.must_change_password else "mfa_enrolment"

    def _stage_after_change(self, conn: psycopg.Connection[Any], context: SessionContext) -> AuthenticatedStage:
        """Where a successful password change leads: ``mfa_verified`` once the session has completed the second
        factor (an ordinary change, or a forced change after MFA), otherwise on to enrolment.

        A session that has *not* completed the second factor may change the password only if the account has no
        confirmed authenticator: otherwise the temporary password alone would be enough to take the account over,
        so the change is refused (``MfaRequired``). Login never produces such a session; this keeps the rule true
        even for sessions from a race with an enrolment or from an older release."""
        if context.mfa_completed:
            return FULLY_AUTHENTICATED
        if self._totp.is_enrolled(conn, context.user.user_id):
            raise MfaRequired(detail="forced password change before the second factor of an enrolled account")
        return "mfa_enrolment"

    def _login_failed(
        self,
        username: str,
        user: UserRecord | None,
        reservation: AttemptReservation,
        now: datetime,
        client_address: str | None,
    ) -> NoReturn:
        locked_until = None
        with self._db.transaction() as conn:
            if user is None:
                if reservation.allowed:
                    locked_until = self._phantom.failed(username, reservation, now=now)
                self._audit.append(conn, action="auth.login.failed", actor_user_id=None,
                                   details=_with_client({"reason": "unknown_account"}, client_address))
            else:
                if not reservation.allowed:
                    reason = "locked"
                else:
                    reason = "inactive" if not user.is_active else "bad_password"
                    locked_until = self._lockout.failed(conn, user.user_id, reservation, now=now)
                self._audit.append(conn, action="auth.login.failed", actor_user_id=None, object_type="user",
                                   object_id=user.public_id,
                                   details=_with_client({"reason": reason, "failures": reservation.failures},
                                                        client_address))
                if locked_until is not None:
                    self._audit.append(
                        conn, action="auth.lockout", actor_user_id=None, object_type="user", object_id=user.public_id,
                        details=_with_client({"source": "login", "failures": reservation.failures,
                                              "lockout_minutes": self._lockout_minutes()}, client_address),
                    )
        if not reservation.allowed or locked_until is not None:
            raise AccountLocked(detail="login refused: account locked")
        raise InvalidCredentials(detail="login failed")

    def _lockout_minutes(self) -> int:
        return int(self._lockout.lockout.total_seconds() // 60)

    # ======================================================================== signing keys
    def _plan_key(
        self, user: UserRecord, row: SigningKeyRow | None, *, current_password: str, new_password: str
    ) -> _KeyPlan:
        """Decide (and do the CPU-heavy part of) signing-key work outside any database transaction.

        A live key without a valid server certificate (planted through the database, or created before migration
        0011) is replaced, never re-wrapped: nothing it signs could verify."""
        if row is None:
            return _KeyPlan("create", self._signing.prepare_new_key(user_public_id=user.public_id, password=new_password))
        if row.owner_public_id != user.public_id or not self._signing.certificate_valid(row):
            wrapped = self._signing.prepare_new_key(user_public_id=user.public_id, password=new_password)
            return _KeyPlan("replace", wrapped, "certificate_invalid")
        if current_password == new_password and not self._signing.needs_rewrap(row):
            return _KeyPlan("none")
        try:
            wrapped = self._signing.rewrap(
                row, user_public_id=user.public_id, old_password=current_password, new_password=new_password
            )
            return _KeyPlan("rewrap", wrapped)
        except (InvalidCredentials, IntegrityFailure) as exc:
            reason = "unwrap_failed" if isinstance(exc, InvalidCredentials) else "integrity_failure"
            wrapped = self._signing.prepare_new_key(user_public_id=user.public_id, password=new_password)
            return _KeyPlan("replace", wrapped, reason)

    def _apply_key_plan(
        self, conn: psycopg.Connection[Any], user: UserRecord, row: SigningKeyRow | None, plan: _KeyPlan, now: datetime
    ) -> None:
        if plan.action == "none" or plan.wrapped is None:
            return
        if plan.action == "rewrap" and row is not None:
            if self._signing.store_rewrap(conn, row, plan.wrapped):
                self._audit.append(conn, action="auth.signing_key.rewrapped", actor_user_id=user.user_id,
                                   object_type="user", object_id=user.public_id,
                                   details={"signing_key_id": row.signing_key_id, "wrap_key_id": plan.wrapped.wrap_key_id})
            return
        if plan.action == "replace":
            revoked = self._signing.revoke(conn, user.user_id, now=now)
            self._audit.append(conn, action="auth.signing_key.revoked", actor_user_id=user.user_id,
                               object_type="user", object_id=user.public_id,
                               details={"signing_key_id": revoked, "reason": plan.reason})
        key_id = self._signing.store_new_key(conn, user.user_id, plan.wrapped, now=now)
        if key_id is not None:
            self._audit.append(conn, action="auth.signing_key.created", actor_user_id=user.user_id,
                               object_type="user", object_id=user.public_id,
                               details={"signing_key_id": key_id,
                                        "key_fingerprint": self._signing.fingerprint(plan.wrapped.public_key)})

    # ================================================================================== MFA
    def enrolment(self, context: SessionContext) -> EnrolmentMaterial:
        now = self._clock.now()
        with self._db.transaction() as conn:
            material = self._totp.begin_enrolment(
                conn, user_id=context.user.user_id, public_id=context.user.public_id,
                username=context.user.username, now=now,
            )
            if material.created:
                self._audit.append(conn, action="auth.mfa.enrolment_started", actor_user_id=context.user.user_id,
                                   object_type="user", object_id=context.user.public_id,
                                   details={"session_id": context.session_id})
        return material

    def confirm_enrolment(self, context: SessionContext, code: str, *, client_address: str | None = None) -> IssuedSession:
        return self._second_factor(context, code, enrolment=True, client_address=client_address)

    def verify_mfa(self, context: SessionContext, code: str, *, client_address: str | None = None) -> IssuedSession:
        return self._second_factor(context, code, enrolment=False, client_address=client_address)

    def _second_factor(
        self, context: SessionContext, code: str, *, enrolment: bool, client_address: str | None
    ) -> IssuedSession:
        user = context.user
        now = self._clock.now()
        locked_until = None
        outcome: str
        with self._db.transaction() as conn:
            reservation = self._lockout.reserve(conn, user.user_id, now=now)
            if not reservation.allowed:
                self._sessions.revoke(conn, context.session_id, reason="account_locked", now=now)
                self._audit.append(conn, action="auth.mfa.failed", actor_user_id=user.user_id, object_type="user",
                                   object_id=user.public_id,
                                   details=_with_client({"reason": "locked", "failures": reservation.failures},
                                                        client_address))
                outcome = "locked"
            else:
                check = self._totp.confirm_enrolment if enrolment else self._totp.verify
                result = check(conn, user_id=user.user_id, public_id=user.public_id, code=code, now=now)
                if result is TotpResult.OK:
                    self._lockout.succeeded(conn, user.user_id)
                    # Re-read the flag in this transaction: an administrator-set password still pending
                    # replacement sends the session on to the forced change (fail closed), never past it.
                    current = users_repo.get_by_id(conn, user.user_id)
                    next_stage: AuthenticatedStage = (
                        FORCED_CHANGE if current is None or current.must_change_password else FULLY_AUTHENTICATED
                    )
                    issued = self._sessions.rotate(conn, context, stage=next_stage, now=now, mfa_completed=True)
                    if issued is None:
                        raise Unauthenticated(detail="session rotated or revoked concurrently")
                    self._audit.append(
                        conn,
                        action="auth.mfa.enrolled" if enrolment else "auth.mfa.verified",
                        actor_user_id=user.user_id, object_type="user", object_id=user.public_id,
                        details=_with_client({"session_id": context.session_id, "next_stage": next_stage},
                                             client_address),
                    )
                    return issued
                locked_until = self._lockout.failed(conn, user.user_id, reservation, now=now)
                self._audit.append(conn, action="auth.mfa.failed", actor_user_id=user.user_id, object_type="user",
                                   object_id=user.public_id,
                                   details=_with_client({"reason": result.value, "failures": reservation.failures,
                                                         "enrolment": enrolment}, client_address))
                outcome = "failed"
                if locked_until is not None:
                    revoked = self._sessions.revoke_all(conn, user.user_id, reason="lockout", now=now)
                    self._audit.append(
                        conn, action="auth.lockout", actor_user_id=user.user_id, object_type="user",
                        object_id=user.public_id,
                        details=_with_client({"source": "mfa", "failures": reservation.failures,
                                              "lockout_minutes": self._lockout_minutes(), "sessions_revoked": revoked},
                                             client_address),
                    )
        if outcome == "locked" or locked_until is not None:
            raise AccountLocked(detail="second factor refused: account locked")
        raise InvalidCredentials(detail="second factor rejected")

    # =============================================================================== logout
    def logout(self, context: SessionContext | None, presented_token: str | None, *, client_address: str | None = None) -> None:
        now = self._clock.now()
        with self._db.transaction() as conn:
            if context is not None:
                self._sessions.revoke(conn, context.session_id, reason="logout", now=now)
                self._audit.append(conn, action="auth.logout", actor_user_id=context.user.user_id, object_type="user",
                                   object_id=context.user.public_id,
                                   details=_with_client({"session_id": context.session_id}, client_address))
            elif presented_token:
                self._sessions.revoke_token(conn, presented_token, reason="logout", now=now)

    # ====================================================================== password change
    def change_password(
        self,
        context: SessionContext,
        *,
        current_password: str,
        new_password: str,
        client_address: str | None = None,
    ) -> IssuedSession:
        """ASVS 2.1.5/2.1.6/3.3.3: requires the current password, re-wraps (or creates) the signing key, revokes the
        user's other sessions and rotates the current one. Allowed only in stage ``mfa_verified`` (ordinary change)
        or ``password_change_required`` (forced change, which also clears ``must_change_password``); the session
        continues to ``mfa_verified`` if it has completed the second factor, else to ``mfa_enrolment`` - see
        :meth:`_stage_after_change` for why an enrolled account cannot change a forced password before MFA.
        Raises ``MfaRequired`` (wrong stage / second factor outstanding), ``ValidationFailed`` (policy),
        ``InvalidCredentials``, ``AccountLocked`` or ``StateConflict`` (concurrent change)."""
        user = context.user
        if context.stage not in _PASSWORD_CHANGE_STAGES:
            raise MfaRequired(detail=f"password change refused in stage {context.stage}")
        forced = context.stage == FORCED_CHANGE
        self._passwords.check_policy(new_password, username=user.username, display_name=user.display_name)
        if normalise_password(new_password) == normalise_password(current_password):
            raise PasswordPolicyViolation("unchanged", "The new password must differ from the current password.")
        now = self._clock.now()
        with self._db.transaction() as conn:
            self._stage_after_change(conn, context)  # refuse before reserving an attempt or doing Argon2 work
            reservation = self._lockout.reserve(conn, user.user_id, now=now)
            key_row = self._signing.active_key(conn, user.user_id)
        if not reservation.allowed:
            self._passwords.burn(current_password)
            with self._db.transaction() as conn:
                self._audit.append(conn, action="auth.password.change_failed", actor_user_id=user.user_id,
                                   object_type="user", object_id=user.public_id,
                                   details=_with_client({"reason": "locked", "failures": reservation.failures,
                                                         "forced": forced}, client_address))
            raise AccountLocked(detail="password change refused: account locked")
        if not self._passwords.verify(user.password_hash, current_password):
            locked_until = None
            with self._db.transaction() as conn:
                locked_until = self._lockout.failed(conn, user.user_id, reservation, now=now)
                self._audit.append(conn, action="auth.password.change_failed", actor_user_id=user.user_id,
                                   object_type="user", object_id=user.public_id,
                                   details=_with_client({"reason": "bad_password", "failures": reservation.failures,
                                                         "forced": forced}, client_address))
                if locked_until is not None:
                    revoked = self._sessions.revoke_all(conn, user.user_id, reason="lockout", now=now)
                    self._audit.append(
                        conn, action="auth.lockout", actor_user_id=user.user_id, object_type="user",
                        object_id=user.public_id,
                        details=_with_client({"source": "password_change", "failures": reservation.failures,
                                              "lockout_minutes": self._lockout_minutes(), "sessions_revoked": revoked},
                                             client_address),
                    )
            if locked_until is not None:
                raise AccountLocked(detail="password change failure limit reached")
            raise InvalidCredentials(detail="current password incorrect")

        new_hash = self._passwords.hash(new_password)
        key_plan = self._plan_key(user, key_row, current_password=current_password, new_password=new_password)
        with self._db.transaction() as conn:
            users_repo.lock_row(conn, user.user_id)
            fresh = users_repo.get_by_id(conn, user.user_id)
            if fresh is None or fresh.password_changed_at != user.password_changed_at:
                raise StateConflict("The password was changed by another session. Please sign in again.")
            next_stage = self._stage_after_change(conn, context)  # re-checked under the user row lock
            self._lockout.succeeded(conn, user.user_id)
            users_repo.set_password_hash(conn, user.user_id, new_hash, changed_at=now)
            if fresh.must_change_password:
                users_repo.set_must_change_password(conn, user.user_id, False)
            self._apply_key_plan(conn, user, key_row, key_plan, now)
            revoked = self._sessions.revoke_all(
                conn, user.user_id, reason="password_changed", now=now, except_session_id=context.session_id
            )
            issued = self._sessions.rotate(conn, context, stage=next_stage, now=now)
            if issued is None:
                raise Unauthenticated(detail="session rotated or revoked concurrently")
            self._audit.append(conn, action="auth.password.changed", actor_user_id=user.user_id, object_type="user",
                               object_id=user.public_id,
                               details=_with_client({"sessions_revoked": revoked, "signing_key": key_plan.action,
                                                     "forced": forced, "next_stage": next_stage}, client_address))
        return issued
