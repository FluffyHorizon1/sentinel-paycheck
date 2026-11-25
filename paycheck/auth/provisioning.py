"""User administration: creation, role changes, deactivation, MFA reset, unlock (shared by API and CLI).

Controls
--------
* **Separation of duties** (contracts.TOXIC_ROLE_PAIRS, DB-7): a role set containing a toxic pair is rejected
  with ``SEPARATION_OF_DUTIES`` *before* the database trigger would reject it; the trigger remains the backstop
  (its ``check_violation`` is mapped to the same error, inside a savepoint so the denial can still be audited).
  Role changes lock the target's ``app_user`` row, which closes the race in which two administrators grant the
  two halves of a toxic pair concurrently (the trigger alone checks only rows visible to its snapshot).
* **No self-administration**: an administrator cannot change their own roles (no self-escalation), nor
  deactivate, MFA-reset or unlock their own account; another administrator must do it.
* **Session and key hygiene**: role change, deactivation, MFA reset and password reset revoke all of the target's
  sessions (privileges are re-evaluated at the next login); deactivation, MFA reset and password reset also revoke
  the approval signing key (see :mod:`paycheck.auth.signing` for the key policy).
* **Forced password change** (ASVS 2.3.1): accounts created by an administrator (API or CLI) and accounts reset
  by one (MFA reset, password reset) get ``must_change_password``; their next login must pass the session stage
  ``password_change_required`` - *after* the second factor when the account keeps a confirmed authenticator
  (password reset), before enrolment when it has none (new account, MFA reset). Only the test fixtures and
  seeding tools create users without it, explicitly.
* **Resets invalidate the password** (review round 2, B2): an MFA reset (and :meth:`reset_password_with_code`)
  replaces the password hash with the hash of a fresh single-use **recovery code** (:mod:`paycheck.auth.recovery`)
  that is returned once - to be shown to the administrator for out-of-band delivery - and never stored, logged or
  audited in clear. Every administrator-issued credential (recovery codes, administrator-set passwords) expires
  ``Settings.temporary_credential_ttl_hours`` after it was issued. A reset also clears the account's failure
  budgets (in-session and anonymous), so its holder can sign in at once, and the change of
  ``password_changed_at`` invalidates every device cookie of the account. The account holder is told: the audit
  event appears under ``GET /api/auth/notices`` at their next sign-in, and the route hands an
  :class:`~paycheck.auth.notifications.OutOfBandNotice` to the e-mail hook after commit.
* Every signing-key revocation goes through ``ApprovalSigningService.revoke`` with its reason, so the listeners of
  :mod:`paycheck.auth.hooks` run inside the same transaction.
* Every change - and every refused attempt (``admin.sod.denied``) - is audited in the same transaction.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import psycopg
from psycopg import errors as pg_errors

from paycheck.api.schemas import AdminUserView
from paycheck.audit.checkpoints import isoformat_utc
from paycheck.auth.clock import Clock
from paycheck.auth.lockout import LoginThrottle
from paycheck.auth.notifications import OutOfBandNotice
from paycheck.auth.passwords import PasswordService
from paycheck.auth.recovery import credential_expires_at, new_code
from paycheck.auth.sessions import SessionManager
from paycheck.auth.signing import ApprovalSigningService
from paycheck.auth.totp import TotpService
from paycheck.contracts import TOXIC_ROLE_PAIRS, Role
from paycheck.db.repositories import users as users_repo
from paycheck.db.repositories.users import UserRecord
from paycheck.errors import NotFound, SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.interfaces import AuditLog, AuditScalar

DISPLAY_NAME_MAX = 128


class SelfAdministrationDenied(SeparationOfDutiesViolation):
    public_message = "Administrators cannot perform this action on their own account."
    reason = "self_administration"


class ToxicRoleCombination(SeparationOfDutiesViolation):
    public_message = "This role combination would break separation of duties."
    reason = "toxic_role_pair"


def check_role_set(roles: Iterable[Role]) -> frozenset[Role]:
    chosen = frozenset(roles)
    if not chosen:
        raise ValidationFailed("At least one role is required.")
    for pair in TOXIC_ROLE_PAIRS:
        if pair <= chosen:
            raise ToxicRoleCombination(detail="toxic pair " + "+".join(sorted(r.value for r in pair)))
    return chosen


def admin_view(user: UserRecord, *, now: datetime, login_blocked_until: datetime | None = None) -> AdminUserView:
    """``locked_until`` is the later of the in-session block (database) and any anonymous sign-in block of the
    account in this process (``login_blocked_until``, from :meth:`UserAdministration.login_blocked_until`)."""
    blocks = [moment for moment in (user.locked_until if user.is_locked(now) else None, login_blocked_until)
              if moment is not None and moment > now]
    return AdminUserView(
        id=user.public_id,
        username=user.username,
        display_name=user.display_name,
        roles=sorted(user.roles, key=lambda r: r.value),
        is_active=user.is_active,
        mfa_enrolled=user.mfa_enrolled,
        locked_until=max(blocks) if blocks else None,
        created_at=user.created_at,
    )


@dataclass(frozen=True)
class PreparedCredential:
    """A recovery code and its Argon2id hash, computed outside any transaction (:meth:`prepare_recovery_code`)."""

    code: str = field(repr=False)
    password_hash: str = field(repr=False)


@dataclass(frozen=True)
class RecoveryIssued:
    """Result of a reset that issued a recovery code. ``code`` is shown once and then forgotten."""

    user: UserRecord
    code: str = field(repr=False)
    expires_at: datetime
    notice: OutOfBandNotice


class UserAdministration:
    def __init__(
        self,
        *,
        passwords: PasswordService,
        sessions: SessionManager,
        signing: ApprovalSigningService,
        totp: TotpService,
        audit: AuditLog,
        clock: Clock,
        throttle: LoginThrottle | None = None,
        credential_ttl: timedelta = timedelta(hours=24),
    ) -> None:
        self._passwords = passwords
        self._sessions = sessions
        self._signing = signing
        self._totp = totp
        self._audit = audit
        self._clock = clock
        self._throttle = throttle
        self._credential_ttl = credential_ttl

    # ------------------------------------------------------------------------------ credentials
    def prepare_recovery_code(self) -> PreparedCredential:
        """A fresh recovery code and its hash (Argon2id, through the memory gate) - call before the transaction."""
        code = new_code()
        return PreparedCredential(code=code, password_hash=self._passwords.hash(code))

    def login_blocked_until(self, user: UserRecord, *, now: datetime) -> datetime | None:
        """The latest anonymous sign-in block of the account in this process (administrator view)."""
        if self._throttle is None:
            return None
        return self._throttle.blocked_until(self._throttle.account_key(user.username), now)

    # ------------------------------------------------------------------------------ queries
    @staticmethod
    def get_target(conn: psycopg.Connection[Any], public_id: str, *, for_update: bool = False) -> UserRecord:
        user = users_repo.get_by_public_id(conn, public_id)
        if user is None:
            raise NotFound()
        if for_update:
            users_repo.lock_row(conn, user.user_id)
            user = users_repo.get_by_id(conn, user.user_id) or user
        return user

    # ------------------------------------------------------------------------------ commands
    def create_user(
        self,
        conn: psycopg.Connection[Any],
        *,
        actor_user_id: int | None,
        username: str,
        display_name: str,
        password: str,
        roles: Iterable[Role],
        via: str = "api",
        must_change_password: bool = True,
    ) -> UserRecord:
        """Create a user. ``must_change_password`` defaults to ``True`` because the creator chose the password;
        pass ``False`` only for fixtures/seed data whose users must be usable immediately."""
        chosen = check_role_set(roles)
        display_name = display_name.strip()
        if not 1 <= len(display_name) <= DISPLAY_NAME_MAX:
            raise ValidationFailed(f"The display name must be 1 to {DISPLAY_NAME_MAX} characters.")
        self._passwords.check_policy(password, username=username, display_name=display_name)
        password_hash = self._passwords.hash(password)
        now = self._clock.now()
        try:
            with conn.transaction():  # savepoint: duplicate usernames / trigger refusals stay recoverable
                user_id = users_repo.insert(conn, username=username, display_name=display_name,
                                            password_hash=password_hash, created_by=actor_user_id, now=now,
                                            must_change_password=must_change_password)
                for role in sorted(chosen, key=lambda r: r.value):
                    users_repo.grant_role(conn, user_id, role, granted_by=actor_user_id, now=now)
        except pg_errors.UniqueViolation as exc:
            raise StateConflict("A user with this username already exists.") from exc
        except pg_errors.CheckViolation as exc:
            raise ToxicRoleCombination(detail="database rejected the role combination") from exc
        user = users_repo.get_by_id(conn, user_id)
        if user is None:  # pragma: no cover
            raise StateConflict("The user could not be created.")
        role_values: list[AuditScalar] = [r.value for r in sorted(chosen, key=lambda r: r.value)]
        self._audit.append(conn, action="admin.user.created", actor_user_id=actor_user_id, object_type="user",
                           object_id=user.public_id,
                           details={"roles": role_values, "via": via, "forced_change": must_change_password})
        for role_value in role_values:
            self._audit.append(conn, action="admin.role.granted", actor_user_id=actor_user_id, object_type="user",
                               object_id=user.public_id, details={"role": role_value, "via": via})
        return user

    def change_roles(self, conn: psycopg.Connection[Any], *, actor_user_id: int, target: UserRecord,
                     roles: Iterable[Role]) -> UserRecord:
        if target.user_id == actor_user_id:
            raise SelfAdministrationDenied(detail="administrator attempted to change own roles")
        chosen = check_role_set(roles)
        now = self._clock.now()
        removed = sorted(target.roles - chosen, key=lambda r: r.value)
        added = sorted(chosen - target.roles, key=lambda r: r.value)
        try:
            with conn.transaction():  # removals first, so the trigger sees the final role set
                for role in removed:
                    users_repo.revoke_role(conn, target.user_id, role)
                for role in added:
                    users_repo.grant_role(conn, target.user_id, role, granted_by=actor_user_id, now=now)
        except pg_errors.CheckViolation as exc:
            raise ToxicRoleCombination(detail="database rejected the role combination") from exc
        revoked = 0
        if removed or added:
            revoked = self._sessions.revoke_all(conn, target.user_id, reason="roles_changed", now=now)
        for role in removed:
            self._audit.append(conn, action="admin.role.revoked", actor_user_id=actor_user_id, object_type="user",
                               object_id=target.public_id, details={"role": role.value, "sessions_revoked": revoked})
        for role in added:
            self._audit.append(conn, action="admin.role.granted", actor_user_id=actor_user_id, object_type="user",
                               object_id=target.public_id, details={"role": role.value, "sessions_revoked": revoked})
        return self._reload(conn, target)

    def deactivate(self, conn: psycopg.Connection[Any], *, actor_user_id: int, target: UserRecord) -> UserRecord:
        if target.user_id == actor_user_id:
            raise SelfAdministrationDenied(detail="administrator attempted to deactivate own account")
        now = self._clock.now()
        if target.is_active:
            users_repo.set_active(conn, target.user_id, False)
        revoked = self._sessions.revoke_all(conn, target.user_id, reason="deactivated", now=now)
        key_id = self._signing.revoke(conn, target.user_id, now=now, reason="deactivated")
        self._audit.append(conn, action="admin.user.deactivated", actor_user_id=actor_user_id, object_type="user",
                           object_id=target.public_id,
                           details={"sessions_revoked": revoked, "was_active": target.is_active})
        if key_id is not None:
            self._audit.append(conn, action="auth.signing_key.revoked", actor_user_id=actor_user_id,
                               object_type="user", object_id=target.public_id,
                               details={"signing_key_id": key_id, "reason": "deactivated"})
        return self._reload(conn, target)

    def reset_mfa(
        self, conn: psycopg.Connection[Any], *, actor_user_id: int, target: UserRecord,
        prepared: PreparedCredential | None = None,
    ) -> RecoveryIssued:
        """Re-provision the account: authenticator deleted, **password replaced by a single-use recovery code**
        (returned once, for out-of-band delivery), forced change, failure budgets cleared, sessions and signing key
        revoked. The old password no longer opens anything (review round 2, B2)."""
        if target.user_id == actor_user_id:
            raise SelfAdministrationDenied(detail="administrator attempted to reset own MFA")
        credential = prepared or self.prepare_recovery_code()
        now = self._clock.now()
        had_authenticator = self._totp.reset(conn, target.user_id)
        user, revoked, key_id = self._install_credential(conn, target, credential, now, reason="mfa_reset")
        expires_at = credential_expires_at(user, self._credential_ttl)
        self._audit.append(conn, action="admin.mfa.reset", actor_user_id=actor_user_id, object_type="user",
                           object_id=target.public_id,
                           details={"had_authenticator": had_authenticator, "sessions_revoked": revoked,
                                    "forced_change": True, "method": "recovery_code",
                                    "expires_at": isoformat_utc(expires_at)})
        self._key_revoked_event(conn, actor_user_id, target, key_id, "mfa_reset")
        notice = OutOfBandNotice(kind="mfa_reset", user_public_id=target.public_id, occurred_at=now,
                                 details={"expires_at": isoformat_utc(expires_at)})
        return RecoveryIssued(user=user, code=credential.code, expires_at=expires_at, notice=notice)

    def reset_password_with_code(
        self, conn: psycopg.Connection[Any], *, actor_user_id: int | None, target: UserRecord, via: str = "api",
        prepared: PreparedCredential | None = None,
    ) -> RecoveryIssued:
        """Break-glass password reset that issues a recovery code instead of an administrator-chosen password; the
        authenticator is kept, so its holder must pass TOTP before the forced change."""
        if actor_user_id is not None and target.user_id == actor_user_id:
            raise SelfAdministrationDenied(detail="administrator attempted to reset own password")
        credential = prepared or self.prepare_recovery_code()
        now = self._clock.now()
        user, revoked, key_id = self._install_credential(conn, target, credential, now, reason="password_reset")
        expires_at = credential_expires_at(user, self._credential_ttl)
        self._audit.append(conn, action="admin.password.reset", actor_user_id=actor_user_id, object_type="user",
                           object_id=target.public_id,
                           details={"sessions_revoked": revoked, "forced_change": True, "via": via,
                                    "method": "recovery_code", "expires_at": isoformat_utc(expires_at)})
        self._key_revoked_event(conn, actor_user_id, target, key_id, "password_reset")
        notice = OutOfBandNotice(kind="password_reset", user_public_id=target.public_id, occurred_at=now,
                                 details={"expires_at": isoformat_utc(expires_at)})
        return RecoveryIssued(user=user, code=credential.code, expires_at=expires_at, notice=notice)

    def _install_credential(
        self, conn: psycopg.Connection[Any], target: UserRecord, credential: PreparedCredential, now: datetime, *,
        reason: str,
    ) -> tuple[UserRecord, int, int | None]:
        users_repo.set_password_hash(conn, target.user_id, credential.password_hash, changed_at=now)
        users_repo.set_must_change_password(conn, target.user_id, True)
        users_repo.reset_failures(conn, target.user_id)
        self._forget_login_failures(target)
        revoked = self._sessions.revoke_all(conn, target.user_id, reason=reason, now=now)
        key_id = self._signing.revoke(conn, target.user_id, now=now, reason=reason)
        return self._reload(conn, target), revoked, key_id

    def _key_revoked_event(self, conn: psycopg.Connection[Any], actor_user_id: int | None, target: UserRecord,
                           key_id: int | None, reason: str) -> None:
        if key_id is not None:
            self._audit.append(conn, action="auth.signing_key.revoked", actor_user_id=actor_user_id,
                               object_type="user", object_id=target.public_id,
                               details={"signing_key_id": key_id, "reason": reason})

    def _forget_login_failures(self, target: UserRecord) -> int:
        if self._throttle is None:
            return 0
        return self._throttle.forget(self._throttle.account_key(target.username))

    def reset_password(
        self, conn: psycopg.Connection[Any], *, actor_user_id: int | None, target: UserRecord, password: str,
        via: str = "cli",
    ) -> UserRecord:
        """Administrator password reset (break-glass, CLI): a temporary password the user must replace at the next
        login. The administrator knows the temporary password, so the approval signing key (wrapped with the old
        password, which nobody else knows) is revoked; a new key pair is created when the user sets their own
        password. All sessions are revoked and any lockout is cleared; the authenticator is kept, and the user must
        present it *before* the forced change, so the temporary password alone never lets anyone set the account's
        password."""
        if actor_user_id is not None and target.user_id == actor_user_id:
            raise SelfAdministrationDenied(detail="administrator attempted to reset own password")
        self._passwords.check_policy(password, username=target.username, display_name=target.display_name)
        password_hash = self._passwords.hash(password)
        now = self._clock.now()
        users_repo.set_password_hash(conn, target.user_id, password_hash, changed_at=now)
        users_repo.set_must_change_password(conn, target.user_id, True)
        users_repo.reset_failures(conn, target.user_id)
        self._forget_login_failures(target)
        revoked = self._sessions.revoke_all(conn, target.user_id, reason="password_reset", now=now)
        key_id = self._signing.revoke(conn, target.user_id, now=now, reason="password_reset")
        self._audit.append(conn, action="admin.password.reset", actor_user_id=actor_user_id, object_type="user",
                           object_id=target.public_id,
                           details={"sessions_revoked": revoked, "forced_change": True, "via": via,
                                    "method": "issued_password",
                                    "expires_at": isoformat_utc(now + self._credential_ttl)})
        self._key_revoked_event(conn, actor_user_id, target, key_id, "password_reset")
        return self._reload(conn, target)

    def unlock(self, conn: psycopg.Connection[Any], *, actor_user_id: int, target: UserRecord) -> UserRecord:
        if target.user_id == actor_user_id:
            raise SelfAdministrationDenied(detail="administrator attempted to unlock own account")
        users_repo.reset_failures(conn, target.user_id)
        login_counters = self._forget_login_failures(target)  # anonymous sign-in blocks of this account (this process)
        self._audit.append(conn, action="admin.user.unlocked", actor_user_id=actor_user_id, object_type="user",
                           object_id=target.public_id,
                           details={"failures_cleared": target.failed_login_count,
                                    "login_counters_cleared": login_counters})
        return self._reload(conn, target)

    def record_denial(self, conn: psycopg.Connection[Any], *, actor_user_id: int, target_public_id: str | None,
                      operation: str, error: SeparationOfDutiesViolation) -> None:
        """Audit a refused administrative action (committed by the caller even though the action failed)."""
        reason = getattr(error, "reason", "separation_of_duties")
        self._audit.append(conn, action="admin.sod.denied", actor_user_id=actor_user_id,
                           object_type="user" if target_public_id else None, object_id=target_public_id,
                           details={"operation": operation, "reason": reason})

    @staticmethod
    def _reload(conn: psycopg.Connection[Any], target: UserRecord) -> UserRecord:
        user = users_repo.get_by_id(conn, target.user_id)
        if user is None:  # pragma: no cover
            raise NotFound()
        return user
