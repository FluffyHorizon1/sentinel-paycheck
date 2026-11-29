"""Authentication flows behind ``/api/auth/*`` (HTTP-agnostic so they can be tested and reused directly).

Login (ASVS 2.2.1, 2.4.1, 3.2.1, 7.2.1; review round 2, B1-B3)
--------------------------------------------------------------
1. Any session presented with the login request is revoked - a login never upgrades an existing session (session
   fixation). The account is looked up; a device cookie that verifies for it marks the browser as a *trusted
   device* (:mod:`paycheck.auth.devices`).
2. The attempt is *reserved* with the anonymous :class:`~paycheck.auth.lockout.LoginThrottle` - keyed by an HMAC of
   the submitted username, so real and unknown usernames take the identical path. A blocked attempt is refused at
   once with ``423 ACCOUNT_LOCKED`` + ``Retry-After`` and **no Argon2 work** (it reveals nothing: the decision does
   not depend on whether the account exists) - and, since it cost nothing, without an audit event of its own:
   refusals are counted and reported at most once per account per minute (``refused``; round 3). Anonymous
   failures never touch the account's in-session budget, so they can never lock a signed-in user out of the
   second factor, step-up or a password change. A credential of the *form of a recovery code* is counted per
   client only, never in the account-wide counter (round 3, B3-3: nobody can keep a reset user from redeeming
   the code; the form is decided on the submitted text alone, identically for every account).
3. **Exactly one** Argon2id verification on every other path - against the real hash when the account is known
   and active, otherwise against the dummy hash - inside one admission of the process-wide Argon2 gate
   (``503 SERVICE_BUSY`` + ``Retry-After`` when it stays full; the throttle reservation is then released, the
   attempt did not happen). No database connection is held during the Argon2 work. Logins without a valid
   device cookie run in the gate's **anonymous lane** (round 3, B3-1): a share of the memory budget and a short
   queue of their own, so a flood of them can neither take the budget reserved for signed-in users' step-up and
   signing nor pile up in worker threads - once that queue is full the answer is ``503`` before the database is
   even asked. A browser holding a valid device cookie for the account is admitted with the session-bound work.
4. Failure: one uniform ``401 INVALID_CREDENTIALS`` (``423`` once the failure starts a block, for real and unknown
   accounts alike) and ``auth.login.failed`` (no username in the immutable log; unknown accounts without an
   object reference); ``auth.lockout`` when a real account's client, device or untrusted budget becomes blocked.
5. An account with ``must_change_password`` signs in with an **administrator-issued credential** - a recovery code
   (:mod:`paycheck.auth.recovery`) or an administrator-set password. It is refused once older than
   ``Settings.temporary_credential_ttl_hours``. A recovery code is **redeemed** by the first successful sign-in:
   under the user-row lock, and only if the stored hash is still the one just verified, the hash is replaced by
   one bound to the new session (single use). Such sign-ins get no signing-key work and no rehash: the key is
   created when the user sets their own password, so it is never protected by a credential an administrator knew.
6. Success: rehash if the Argon2 parameters changed, approval signing key created (first login) or re-wrapped
   (parameter/key rotation), new session at stage ``password_verified`` (authenticator enrolled),
   ``mfa_enrolment`` or ``password_change_required``, ``auth.login.succeeded`` (+ ``auth.recovery_code.redeemed``).
   The throttle forgets the client's / device's failures; the in-session budget is *not* reset by a password
   alone (round 1 reset it here, which let a holder of the password alternate logins and TOTP guesses forever).

Second factor, step-up and password change spend the **in-session** budget (:class:`~paycheck.auth.lockout.
AccountLockout`, progressive blocks); reaching it blocks those operations and revokes every session of the account
(whoever is guessing holds a session, not the credentials). A success resets it.

Forced password change (``must_change_password``; only ``POST /api/auth/password`` makes progress in stage
``password_change_required``) - the order depends on whether the account has a *confirmed* authenticator:

* **Enrolled** (e.g. administrator password reset): login -> ``password_verified`` -> TOTP ->
  ``password_change_required`` -> change -> ``mfa_verified``. The second factor comes first, so whoever holds only
  the temporary credential can never set the account's password. :meth:`Authenticator.change_password` enforces
  this itself (``MfaRequired`` for a forced change in a session that has not completed the second factor).
* **Not enrolled** (new account, after an MFA reset): login (recovery code / initial password) ->
  ``password_change_required`` -> change -> ``mfa_enrolment`` -> TOTP -> ``mfa_verified``. After an MFA reset the
  old password no longer opens anything: the recovery code replaced it.

Each step rotates the session token; completion of the second factor is recorded in the session row
(:attr:`SessionContext.mfa_completed`) and is the only way to ``mfa_verified``. A successful change clears the flag
and revokes the user's other sessions; the second-factor step re-reads the flag inside its transaction, so a reset
that races with a login still ends in the forced change (fail closed).

Audit events carry ``client_net`` - the client's /24 (IPv4) or /48 (IPv6) network, never the address
(:func:`paycheck.auth.network.network_label`). Every state change and its audit event are committed in the same
transaction.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, NoReturn

import psycopg

from paycheck.auth.argon2gate import LANE_ANONYMOUS, LANE_SESSION, Argon2Busy
from paycheck.auth.clock import Clock
from paycheck.auth.devices import DeviceCookie, DeviceTrust
from paycheck.auth.lockout import (
    SCOPE_ACCOUNT,
    SCOPE_DEVICE,
    SCOPE_SOURCE,
    AccountLockout,
    LoginReservation,
    LoginThrottle,
    LoginThrottled,
)
from paycheck.auth.network import network_label, rate_limit_key
from paycheck.auth.passwords import (
    PasswordPolicyViolation,
    PasswordService,
    has_recovery_code_form,
    normalise_password,
)
from paycheck.auth.recovery import canonical_code, credential_expired, redeemed_secret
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


def _with_refusals(details: dict[str, AuditValue], reservation: LoginReservation) -> dict[str, AuditValue]:
    """Add the refusals for this account that no audit event has covered yet (see ``_login_throttled``)."""
    if reservation.refused_before:
        details["refused_before"] = reservation.refused_before
    return details


def _minutes_until(until: datetime, now: datetime) -> int:
    return max(1, math.ceil((until - now).total_seconds() / 60))


def _seconds_until(until: datetime, now: datetime) -> int:
    return max(1, math.ceil((until - now).total_seconds()))


@dataclass(frozen=True)
class LoginResult:
    issued: IssuedSession
    user: UserRecord


@dataclass(frozen=True)
class _KeyPlan:
    action: str  # "none" | "create" | "rewrap" | "replace"
    wrapped: WrappedSigningKey | None = None
    reason: str | None = None


@dataclass(frozen=True)
class _Prepared:
    """The CPU-heavy part of a successful login, done outside any transaction."""

    key_plan: _KeyPlan
    rehash: str | None
    redeemed_hash: str | None  # a recovery code was presented: its single-use replacement hash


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
        throttle: LoginThrottle,
        devices: DeviceTrust,
        signing: ApprovalSigningService,
        audit: AuditLog,
        credential_ttl: timedelta,
    ) -> None:
        self._db = database
        self._clock = clock
        self._passwords = passwords
        self._totp = totp
        self._sessions = sessions
        self._lockout = lockout
        self._throttle = throttle
        self._devices = devices
        self._signing = signing
        self._audit = audit
        self._credential_ttl = credential_ttl

    # ================================================================================== login
    def login(
        self,
        *,
        username: str,
        password: str,
        user_agent: str | None,
        presented_token: str | None,
        client_address: str | None = None,
        device_cookie: str | None = None,
    ) -> LoginResult:
        now = self._clock.now()
        gate = self._passwords.gate
        if device_cookie is None:
            # No device cookie, so this can only be anonymous-lane work: when that lane's waiting room is full the
            # answer is known before anything is looked up, counted or audited (round 3, B3-1).
            gate.refuse_if_saturated(LANE_ANONYMOUS)
        user: UserRecord | None = None
        key_row: SigningKeyRow | None = None
        with self._db.transaction() as conn:
            if presented_token:
                self._sessions.revoke_token(conn, presented_token, reason="superseded_by_login", now=now)
            if USERNAME_SHAPE.fullmatch(username):
                user = users_repo.get_by_username(conn, username)
            if user is not None:
                key_row = self._signing.active_key(conn, user.user_id)
        live = user if user is not None and user.is_active else None
        device = self._devices.verify(device_cookie, live, now=now)
        # The submitted text alone decides - never the account - so real, unknown and reset accounts behave alike.
        code_shaped = has_recovery_code_form(password)
        reservation = self._throttle.reserve(
            self._throttle.account_key(username), source=rate_limit_key(client_address or "unknown"), device=device,
            now=now, code_shaped=code_shaped,
        )
        if not reservation.allowed:
            self._login_throttled(user, reservation, client_address)

        # Exactly one Argon2 verification on every path (timing uniformity), inside one gate admission - in the
        # session lane only for a browser that holds a valid device cookie for this account.
        code = canonical_code(password) if live is not None and live.must_change_password else None
        reason: str | None = None
        prepared: _Prepared | None = None
        lane = LANE_SESSION if device is not None else LANE_ANONYMOUS
        try:
            with gate.admit(self._login_cost(live), lane=lane):
                if live is not None:
                    password_ok = self._passwords.verify(live.password_hash, code if code is not None else password)
                else:
                    self._passwords.burn(password)
                    password_ok = False
                if user is None:
                    reason = "unknown_account"
                elif live is None:
                    reason = "inactive"
                elif not password_ok:
                    reason = "bad_password"
                elif credential_expired(live, now=now, ttl=self._credential_ttl):
                    reason = "credential_expired"
                else:
                    prepared = self._prepare_success(live, key_row, password, code, now)
        except Argon2Busy:
            self._throttle.release(reservation)  # the attempt never happened
            raise
        if reason is not None or prepared is None or live is None:
            self._login_failed(user, reservation, now, client_address, reason or "bad_password", code_shaped)

        issued: IssuedSession | None = None
        with self._db.transaction() as conn:
            if not live.must_change_password or self._credential_unchanged(conn, live):
                if prepared.rehash is not None:
                    users_repo.set_password_hash(conn, live.user_id, prepared.rehash, changed_at=None)
                if prepared.redeemed_hash is not None:
                    # changed_at=None: password_changed_at stays the issue time that bounds the credential's life.
                    users_repo.set_password_hash(conn, live.user_id, prepared.redeemed_hash, changed_at=None)
                self._apply_key_plan(conn, live, key_row, prepared.key_plan, now)
                stage = self._login_stage(conn, live)
                issued = self._sessions.issue(
                    conn, user_id=live.user_id, stage=stage, client_hash=client_fingerprint(user_agent), now=now
                )
                method = "recovery_code" if code is not None else (
                    "issued_password" if live.must_change_password else "own_password")
                self._audit.append(
                    conn,
                    action="auth.login.succeeded",
                    actor_user_id=live.user_id,
                    object_type="user",
                    object_id=live.public_id,
                    details=_with_client(
                        _with_refusals(
                            {"stage": stage, "session_id": issued.session_id, "rehashed": prepared.rehash is not None,
                             "forced_change": live.must_change_password, "method": method,
                             "trusted_device": reservation.trusted}, reservation),
                        client_address,
                    ),
                )
                if code is not None:
                    self._audit.append(conn, action="auth.recovery_code.redeemed", actor_user_id=live.user_id,
                                       object_type="user", object_id=live.public_id,
                                       details=_with_client({"session_id": issued.session_id}, client_address))
        if issued is None:  # redeemed or replaced concurrently: the credential just verified is no longer current
            self._login_failed(user, reservation, now, client_address, "credential_superseded", code_shaped)
        self._throttle.succeeded(reservation)
        return LoginResult(issued=issued, user=live)

    def _login_cost(self, user: UserRecord | None) -> int:
        """One admission covers the verification and any key / rehash work of a successful login."""
        verify = self._passwords.verification_cost_kib(user.password_hash if user is not None else None)
        return max(verify, self._passwords.cost_kib, self._signing.kdf_cost_kib)

    def _prepare_success(
        self, user: UserRecord, key_row: SigningKeyRow | None, password: str, code: str | None, now: datetime
    ) -> _Prepared:
        if user.must_change_password:
            # Deferred to the forced password change: never wrap with a credential an administrator knew.
            redeemed = None
            if code is not None:
                redeemed = self._passwords.hash(
                    redeemed_secret(code, user_public_id=user.public_id, session_created_at=now))
            return _Prepared(_KeyPlan("none"), None, redeemed)
        key_plan = self._plan_key(user, key_row, current_password=password, new_password=password)
        rehash = self._passwords.hash(password) if self._passwords.needs_rehash(user.password_hash) else None
        return _Prepared(key_plan, rehash, None)

    @staticmethod
    def _credential_unchanged(conn: psycopg.Connection[Any], user: UserRecord) -> bool:
        """Compare-and-swap guard for administrator-issued credentials (single use under concurrency)."""
        users_repo.lock_row(conn, user.user_id)
        fresh = users_repo.get_by_id(conn, user.user_id)
        return (fresh is not None and fresh.is_active and fresh.must_change_password
                and fresh.password_hash == user.password_hash)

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

    def _login_throttled(self, user: UserRecord | None, reservation: LoginReservation,
                         client_address: str | None) -> NoReturn:
        """Refuse a blocked attempt. No Argon2 work was done for it, so it must not buy an audit write either: the
        throttle asks for an event at most once per account per minute (``report_refused`` = how many refusals
        it stands for) and for a bounded number per minute overall (round 3; :mod:`paycheck.auth.lockout`)."""
        if reservation.report_refused:
            details: dict[str, AuditValue] = {"reason": "throttled", "scope": reservation.blocked_scope or SCOPE_SOURCE,
                                              "refused": reservation.report_refused}
            with self._db.transaction() as conn:
                if user is None:
                    self._audit.append(conn, action="auth.login.failed", actor_user_id=None,
                                       details=_with_client(details, client_address))
                else:
                    self._audit.append(conn, action="auth.login.failed", actor_user_id=None, object_type="user",
                                       object_id=user.public_id, details=_with_client(details, client_address))
        raise LoginThrottled(reservation.retry_after_seconds)

    def _login_failed(
        self,
        user: UserRecord | None,
        reservation: LoginReservation,
        now: datetime,
        client_address: str | None,
        reason: str,
        code_shaped: bool = False,
    ) -> NoReturn:
        block = reservation.block_after_failure()
        scope = SCOPE_DEVICE if reservation.trusted else SCOPE_SOURCE
        with self._db.transaction() as conn:
            if user is None:
                self._audit.append(conn, action="auth.login.failed", actor_user_id=None,
                                   details=_with_client(_with_refusals({"reason": "unknown_account"}, reservation),
                                                        client_address))
            else:
                details: dict[str, AuditValue] = {"reason": reason, "failures": reservation.failures(scope),
                                                  "trusted_device": reservation.trusted}
                if not reservation.trusted and not code_shaped:
                    details["untrusted_failures"] = reservation.failures(SCOPE_ACCOUNT)
                if code_shaped:
                    details["code_shaped"] = True  # counted per client only (never in the account-wide counter)
                self._audit.append(conn, action="auth.login.failed", actor_user_id=None, object_type="user",
                                   object_id=user.public_id,
                                   details=_with_client(_with_refusals(details, reservation), client_address))
                if block is not None:
                    blocked_scope, until = block
                    self._audit.append(
                        conn, action="auth.lockout", actor_user_id=None, object_type="user", object_id=user.public_id,
                        details=_with_client({"source": "login", "scope": blocked_scope,
                                              "failures": reservation.failures(blocked_scope),
                                              "lockout_minutes": _minutes_until(until, now)}, client_address),
                    )
        if block is not None:
            raise LoginThrottled(_seconds_until(block[1], now))
        raise InvalidCredentials(detail=f"login failed ({reason})")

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
            revoked = self._signing.revoke(conn, user.user_id, now=now, reason=plan.reason or "unspecified")
            self._audit.append(conn, action="auth.signing_key.revoked", actor_user_id=user.user_id,
                               object_type="user", object_id=user.public_id,
                               details={"signing_key_id": revoked, "reason": plan.reason})
        key_id = self._signing.store_new_key(conn, user.user_id, plan.wrapped, now=now)
        if key_id is not None:
            self._audit.append(conn, action="auth.signing_key.created", actor_user_id=user.user_id,
                               object_type="user", object_id=user.public_id,
                               details={"signing_key_id": key_id,
                                        "key_fingerprint": self._signing.fingerprint(plan.wrapped.public_key)})

    # ================================================================================== devices
    def device_cookie(self, user_id: int) -> DeviceCookie | None:
        """A fresh device cookie for a session that has just become fully authenticated (``None`` while the
        account still owes a forced password change, or is gone)."""
        with self._db.connection() as conn:
            user = users_repo.get_by_id(conn, user_id)
        if user is None or not user.is_active or user.must_change_password:
            return None
        return self._devices.issue(user, now=self._clock.now())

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
                    # Re-read the flag in this transaction: an administrator-issued credential still pending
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
                                              "lockout_minutes": _minutes_until(locked_until, now),
                                              "sessions_revoked": revoked}, client_address),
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
        """ASVS 2.1.5/2.1.6/3.3.3: requires the current password (in a forced change after a recovery code: the
        code, which only the redeeming session can still use), re-wraps (or creates) the signing key, revokes the
        user's other sessions and rotates the current one. Allowed only in stage ``mfa_verified`` (ordinary change)
        or ``password_change_required`` (forced change, which also clears ``must_change_password``); the session
        continues to ``mfa_verified`` if it has completed the second factor, else to ``mfa_enrolment`` - see
        :meth:`_stage_after_change` for why an enrolled account cannot change a forced password before MFA.
        Raises ``MfaRequired`` (wrong stage / second factor outstanding), ``ValidationFailed`` (policy),
        ``InvalidCredentials``, ``AccountLocked``, ``StateConflict`` (concurrent change) or ``Argon2Busy``."""
        user = context.user
        if context.stage not in _PASSWORD_CHANGE_STAGES:
            raise MfaRequired(detail=f"password change refused in stage {context.stage}")
        forced = context.stage == FORCED_CHANGE
        self._passwords.check_policy(new_password, username=user.username, display_name=user.display_name)
        if normalise_password(new_password) == normalise_password(current_password):
            raise PasswordPolicyViolation("unchanged", "The new password must differ from the current password.")
        code = canonical_code(current_password) if forced else None
        candidate = (redeemed_secret(code, user_public_id=user.public_id, session_created_at=context.session.created_at)
                     if code is not None else current_password)
        now = self._clock.now()
        cost = max(self._passwords.verification_cost_kib(user.password_hash), self._passwords.cost_kib,
                   self._signing.kdf_cost_kib)
        # Admitted before anything is reserved: a busy gate costs the user nothing from their budget.
        with self._passwords.gate.admit(cost):
            with self._db.transaction() as conn:
                self._stage_after_change(conn, context)  # refuse before reserving an attempt or doing Argon2 work
                reservation = self._lockout.reserve(conn, user.user_id, now=now)
                key_row = self._signing.active_key(conn, user.user_id)
            try:
                if not reservation.allowed:
                    self._passwords.burn(current_password)
                    with self._db.transaction() as conn:
                        self._audit.append(conn, action="auth.password.change_failed", actor_user_id=user.user_id,
                                           object_type="user", object_id=user.public_id,
                                           details=_with_client({"reason": "locked", "failures": reservation.failures,
                                                                 "forced": forced}, client_address))
                    raise AccountLocked(detail="password change refused: account locked")
                if not self._passwords.verify(user.password_hash, candidate):
                    self._password_change_failed(user, reservation, now, forced, client_address)
                new_hash = self._passwords.hash(new_password)
                key_plan = self._plan_key(user, key_row, current_password=current_password, new_password=new_password)
            except Argon2Busy:
                with self._db.transaction() as conn:
                    self._lockout.release(conn, user.user_id, reservation)
                raise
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

    def _password_change_failed(self, user: UserRecord, reservation: Any, now: datetime, forced: bool,
                                client_address: str | None) -> NoReturn:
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
                                          "lockout_minutes": _minutes_until(locked_until, now),
                                          "sessions_revoked": revoked}, client_address),
                )
        if locked_until is not None:
            raise AccountLocked(detail="password change failure limit reached")
        raise InvalidCredentials(detail="current password incorrect")
