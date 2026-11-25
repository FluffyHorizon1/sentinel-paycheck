"""Composition root of the security core: builds and wires every service from ``Settings``.

``create_app`` stores one :class:`SecurityCore` on ``app.state.security`` (and its main parts directly on
``app.state``: ``settings``, ``database``, ``keyring``, ``audit``, ``signing``, ``step_up``, ``clock``). The CLI
builds the same object, so both entry points enforce identical policies.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from paycheck.audit.chain import ChainedAuditLog
from paycheck.auth.authentication import Authenticator
from paycheck.auth.clock import Clock, SystemClock
from paycheck.auth.lockout import AccountLockout, PhantomLockout
from paycheck.auth.network import TrustedProxies
from paycheck.auth.passwords import PasswordService
from paycheck.auth.provisioning import UserAdministration
from paycheck.auth.ratelimit import RateLimiter
from paycheck.auth.sessions import SESSION_MAC_PURPOSE, SessionManager
from paycheck.auth.signing import ApprovalSigningService
from paycheck.auth.stepup import StepUpService
from paycheck.auth.totp import TotpService
from paycheck.config import Settings
from paycheck.crypto.keys import Keyring
from paycheck.db import Database


@dataclass(frozen=True)
class SecurityCore:
    settings: Settings
    database: Database
    keyring: Keyring
    clock: Clock
    audit: ChainedAuditLog
    passwords: PasswordService
    totp: TotpService
    sessions: SessionManager
    lockout: AccountLockout
    phantom: PhantomLockout
    signing: ApprovalSigningService
    step_up: StepUpService
    auth_limiter: RateLimiter
    authenticator: Authenticator
    users: UserAdministration
    trusted_proxies: TrustedProxies

    @classmethod
    def build(cls, settings: Settings, database: Database, *, clock: Clock | None = None) -> SecurityCore:
        clock = clock or SystemClock()
        trusted_proxies = TrustedProxies(settings.trusted_proxies)  # fail closed on invalid entries, at start-up
        keyring = Keyring.from_settings(settings)
        audit = ChainedAuditLog(settings, keyring, clock=clock)
        passwords = PasswordService(settings.password_hash, min_length=settings.password_min_length)
        totp = TotpService(keyring)
        sessions = SessionManager(
            idle=timedelta(minutes=settings.session_idle_minutes),
            absolute=timedelta(hours=settings.session_absolute_hours),
            pre_mfa=timedelta(minutes=settings.session_pre_mfa_minutes),
            token_key=keyring.subkey(SESSION_MAC_PURPOSE),
        )
        lockout_window = timedelta(minutes=settings.lockout_minutes)
        lockout = AccountLockout(max_failures=settings.login_max_failures, lockout=lockout_window)
        phantom = PhantomLockout(max_failures=settings.login_max_failures, lockout=lockout_window)
        signing = ApprovalSigningService(keyring, settings.signing_key_kdf, clock=clock)
        step_up = StepUpService(passwords=passwords, totp=totp, lockout=lockout, sessions=sessions, audit=audit, clock=clock)
        authenticator = Authenticator(
            database=database, clock=clock, passwords=passwords, totp=totp, sessions=sessions, lockout=lockout,
            phantom=phantom, signing=signing, audit=audit,
        )
        users = UserAdministration(passwords=passwords, sessions=sessions, signing=signing, totp=totp, audit=audit,
                                   clock=clock)
        return cls(
            settings=settings, database=database, keyring=keyring, clock=clock, audit=audit, passwords=passwords,
            totp=totp, sessions=sessions, lockout=lockout, phantom=phantom, signing=signing, step_up=step_up,
            auth_limiter=RateLimiter(rate_per_minute=settings.login_rate_per_minute),
            authenticator=authenticator, users=users, trusted_proxies=trusted_proxies,
        )
