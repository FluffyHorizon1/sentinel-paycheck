"""Composition root of the security core: builds and wires every service from ``Settings``.

``create_app`` stores one :class:`SecurityCore` on ``app.state.security`` (and its main parts directly on
``app.state``: ``settings``, ``database``, ``keyring``, ``audit``, ``signing``, ``step_up``, ``clock``). The CLI
builds the same object, so both entry points enforce identical policies.

Round 2 (docs/handoff/auth-round2.md): ``login_throttle`` (anonymous sign-in budgets, in memory), ``lockout`` (the
in-session budget, database), ``devices`` (device cookies), ``argon2_gate`` (the process-wide Argon2 memory gate,
configured here from ``Settings``) and ``notifier`` (the out-of-band security-notice hook; replace the logging stub
with a real sender in a deployment).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from paycheck.audit.chain import ChainedAuditLog
from paycheck.auth.argon2gate import Argon2Gate, configure_process_gate
from paycheck.auth.authentication import Authenticator
from paycheck.auth.clock import Clock, SystemClock
from paycheck.auth.devices import DEVICE_COOKIE_PURPOSE, DeviceTrust
from paycheck.auth.lockout import LOGIN_THROTTLE_PURPOSE, AccountLockout, BackoffPolicy, LoginThrottle
from paycheck.auth.network import TrustedProxies
from paycheck.auth.notifications import NotificationDispatcher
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
    login_throttle: LoginThrottle
    devices: DeviceTrust
    argon2_gate: Argon2Gate
    notifier: NotificationDispatcher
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
        gate = configure_process_gate(settings)  # before the first Argon2 computation (the dummy hash)
        audit = ChainedAuditLog(settings, keyring, clock=clock)
        passwords = PasswordService(settings.password_hash, min_length=settings.password_min_length, gate=gate)
        totp = TotpService(keyring)
        sessions = SessionManager(
            idle=timedelta(minutes=settings.session_idle_minutes),
            absolute=timedelta(hours=settings.session_absolute_hours),
            pre_mfa=timedelta(minutes=settings.session_pre_mfa_minutes),
            token_key=keyring.subkey(SESSION_MAC_PURPOSE),
        )
        block = timedelta(minutes=settings.lockout_minutes)
        cap = timedelta(minutes=max(settings.login_backoff_cap_minutes, settings.lockout_minutes))
        lockout = AccountLockout(max_failures=settings.login_max_failures, lockout=block, cap=cap)
        throttle = LoginThrottle(
            key=keyring.subkey(LOGIN_THROTTLE_PURPOSE),
            source=BackoffPolicy(max_failures=settings.login_max_failures, base=block, cap=cap),
            account=BackoffPolicy(max_failures=max(settings.login_account_max_failures, settings.login_max_failures),
                                  base=block, cap=cap),
        )
        devices = DeviceTrust(key=keyring.subkey(DEVICE_COOKIE_PURPOSE),
                              lifetime=timedelta(days=settings.device_cookie_days))
        credential_ttl = timedelta(hours=settings.temporary_credential_ttl_hours)
        signing = ApprovalSigningService(keyring, settings.signing_key_kdf, clock=clock, gate=gate)
        step_up = StepUpService(passwords=passwords, totp=totp, lockout=lockout, sessions=sessions, audit=audit,
                                clock=clock, signing=signing)
        authenticator = Authenticator(
            database=database, clock=clock, passwords=passwords, totp=totp, sessions=sessions, lockout=lockout,
            throttle=throttle, devices=devices, signing=signing, audit=audit, credential_ttl=credential_ttl,
        )
        users = UserAdministration(passwords=passwords, sessions=sessions, signing=signing, totp=totp, audit=audit,
                                   clock=clock, throttle=throttle, credential_ttl=credential_ttl)
        return cls(
            settings=settings, database=database, keyring=keyring, clock=clock, audit=audit, passwords=passwords,
            totp=totp, sessions=sessions, lockout=lockout, login_throttle=throttle, devices=devices,
            argon2_gate=gate, notifier=NotificationDispatcher(), signing=signing, step_up=step_up,
            auth_limiter=RateLimiter(rate_per_minute=settings.login_rate_per_minute),
            authenticator=authenticator, users=users, trusted_proxies=trusted_proxies,
        )
