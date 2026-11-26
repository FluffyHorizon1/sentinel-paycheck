"""Step-up re-authentication for high-risk operations (ASVS 3.7.1, 2.8.4; PSD2-style dynamic linking).

Approvals, mandate activation and payment-batch creation require the user's password **and** a fresh TOTP code
in the request body even though the session is already MFA-verified. :class:`StepUpService` implements the
:class:`paycheck.interfaces.StepUpVerifier` protocol::

    step_up(conn, principal, password=..., totp_code=...)   # returns None or raises

Semantics
---------
* The attempt is reserved against the account's **in-session** failure budget *before* checking anything (see
  :mod:`paycheck.auth.lockout`); a success resets the counter, a failure keeps it, and reaching the maximum blocks
  step-up (and the second factor and password change) progressively - 15 min, doubling up to
  ``Settings.login_backoff_cap_minutes`` - **and revokes all of the account's sessions** (whoever holds this
  session does not hold the credentials). Anonymous login failures never spend this budget (review round 2, B1):
  an attacker who only knows a username cannot stop an approver from approving.
* The Argon2 verification runs inside the process-wide gate (:mod:`paycheck.auth.argon2gate`), admitted *before*
  the attempt is reserved: a busy server answers ``503 SERVICE_BUSY`` and costs the user nothing from the budget.
  Step-up is session-bound work: it is admitted in the gate's session lane, which anonymous logins cannot occupy
  (round 3, B3-1), and it asks **once for everything the sign-off needs** - the password verification *and* the
  unwrap of the user's signing key. When it succeeds inside a request the reservation stays with the request
  (``admit(..., carry=True)``) and the signature(s) that follow run in it: the only ``503`` a sign-off can get
  from the gate comes before the TOTP step is consumed, never after.
* The TOTP time-step is consumed atomically, so a code observed by a shoulder-surfer cannot be replayed for a
  second approval within its validity window. The TOTP is only checked when the password is correct, so the
  attacker learns nothing about which factor failed; the response is a uniform ``InvalidCredentials``
  (``AccountLocked`` once locked).
* **Transaction boundary (important):** the bookkeeping (failure counter, consumed TOTP step, audit events)
  must persist *even if the business operation that follows fails or the step-up itself fails*. The service
  therefore requires an **idle** connection (autocommit, no open transaction) and commits its own short
  transactions on it; it raises ``RuntimeError`` if called inside a transaction, because a later rollback would
  silently erase the failure count and un-consume the TOTP step. Usage in a route::

      with database.connection() as conn:
          step_up(conn, principal, password=body.password, totp_code=body.totp_code)
          with conn.transaction():
              ...  # business change, sign_approval(...), audit.append(...)

  The password is then reused for :meth:`ApprovalSigningService.sign_approval` within the same request.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import psycopg
from psycopg.pq import TransactionStatus

from paycheck.auth.argon2gate import LANE_SESSION
from paycheck.auth.clock import Clock
from paycheck.auth.lockout import AccountLockout
from paycheck.auth.passwords import PasswordService
from paycheck.auth.sessions import SessionManager
from paycheck.auth.signing import ApprovalSigningService
from paycheck.auth.totp import TotpResult, TotpService
from paycheck.db.repositories import users as users_repo
from paycheck.errors import AccountLocked, InvalidCredentials
from paycheck.interfaces import AuditLog, Principal


class StepUpService:
    def __init__(
        self,
        *,
        passwords: PasswordService,
        totp: TotpService,
        lockout: AccountLockout,
        sessions: SessionManager,
        audit: AuditLog,
        clock: Clock,
        signing: ApprovalSigningService | None = None,
    ) -> None:
        self._signing = signing
        self._passwords = passwords
        self._totp = totp
        self._lockout = lockout
        self._sessions = sessions
        self._audit = audit
        self._clock = clock

    def __call__(self, conn: psycopg.Connection[Any], principal: Principal, *, password: str, totp_code: str) -> None:
        if conn.info.transaction_status != TransactionStatus.IDLE:
            raise RuntimeError(
                "verify_step_up must be called on an idle connection, before the business transaction is opened "
                "(see paycheck.auth.stepup)"
            )
        now = self._clock.now()
        with conn.transaction():
            user = users_repo.get_by_id(conn, principal.user_id)
            signing_cost = (self._signing.unwrap_cost_kib(conn, principal.user_id)
                            if self._signing is not None and user is not None else 0)
        if user is None or not user.is_active:
            raise InvalidCredentials(detail="step-up for a missing or inactive user")
        cost = max(self._passwords.verification_cost_kib(user.password_hash), self._passwords.cost_kib, signing_cost)
        # One admission for the whole sign-off: fail fast (503) before anything is reserved or consumed; kept by the
        # request when step-up succeeds, returned at once when it does not (the block is left by an exception).
        with self._passwords.gate.admit(cost, lane=LANE_SESSION, carry=True):
            self._verify(conn, principal, user, password=password, totp_code=totp_code, now=now)

    def _verify(self, conn: psycopg.Connection[Any], principal: Principal, user: users_repo.UserRecord, *,
                password: str, totp_code: str, now: datetime) -> None:
        with conn.transaction():
            reservation = self._lockout.reserve(conn, user.user_id, now=now)
        if not reservation.allowed:
            self._passwords.burn(password)
            with conn.transaction():
                self._fail_event(conn, user.user_id, user.public_id, "locked", reservation.failures)
            raise AccountLocked(detail="step-up refused: account locked")
        password_ok = self._passwords.verify(user.password_hash, password)
        locked_until = None
        with conn.transaction():
            now = self._clock.now()
            result = (
                self._totp.verify(conn, user_id=user.user_id, public_id=user.public_id, code=totp_code, now=now)
                if password_ok
                else None
            )
            if result is TotpResult.OK:
                self._lockout.succeeded(conn, user.user_id)
                self._audit.append(
                    conn,
                    action="auth.stepup.succeeded",
                    actor_user_id=user.user_id,
                    object_type="user",
                    object_id=user.public_id,
                    details={"session_id": principal.session_id},
                )
                return
            reason = "password" if result is None else f"totp_{result.value}"
            locked_until = self._lockout.failed(conn, user.user_id, reservation, now=now)
            self._fail_event(conn, user.user_id, user.public_id, reason, reservation.failures)
            if locked_until is not None:
                revoked = self._sessions.revoke_all(conn, user.user_id, reason="lockout", now=now)
                self._audit.append(
                    conn,
                    action="auth.lockout",
                    actor_user_id=user.user_id,
                    object_type="user",
                    object_id=user.public_id,
                    details={"source": "step_up", "failures": reservation.failures,
                             "lockout_minutes": reservation.block_minutes(now), "sessions_revoked": revoked},
                )
        if locked_until is not None:
            raise AccountLocked(detail="step-up failure limit reached")
        raise InvalidCredentials(detail=f"step-up failed ({reason})")

    def _fail_event(self, conn: psycopg.Connection[Any], user_id: int, public_id: str, reason: str, failures: int) -> None:
        self._audit.append(
            conn,
            action="auth.stepup.failed",
            actor_user_id=user_id,
            object_type="user",
            object_id=public_id,
            details={"reason": reason, "failures": failures},
        )


def verify_step_up(
    conn: psycopg.Connection[Any], principal: Principal, *, password: str, totp_code: str, service: StepUpService
) -> None:
    """Functional form of :class:`StepUpService` (``service`` is ``app.state.step_up``)."""
    service(conn, principal, password=password, totp_code=totp_code)
