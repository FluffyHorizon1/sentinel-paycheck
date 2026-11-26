"""Runtime configuration.

Settings come from environment variables (``PAYCHECK_*``) or, for secrets, from files referenced by
``*_FILE`` variables (Docker/Kubernetes secrets). Production refuses to start with development
defaults: see :meth:`Settings.validate_for_production`.

Key material
------------
``PAYCHECK_ROOT_KEYS``  comma-separated ``<key_id>:<base64 32 bytes>`` entries (key ring for rotation).
``PAYCHECK_ACTIVE_KEY_ID``  key id used for new encryptions/wraps.
``PAYCHECK_BLIND_INDEX_KEY_ID``  key id for blind indexes (rotating it requires re-indexing).
``PAYCHECK_MODEL_PUBLIC_KEY``  base64 Ed25519 public key that model bundles must be signed with.
"""

from __future__ import annotations

import base64
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from paycheck.errors import ConfigurationError

DEV_ROOT_KEY = base64.b64encode(b"\x00" * 31 + b"\x01").decode()  # obviously-insecure dev/test key


class Argon2Params(BaseModel):
    model_config = ConfigDict(frozen=True)
    time_cost: int = Field(default=3, ge=1)
    memory_cost_kib: int = Field(default=65536, ge=8)  # 64 MiB (RFC 9106 second recommended option)
    parallelism: int = Field(default=4, ge=1)


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    env: Literal["dev", "test", "prod"] = "dev"
    database_url: str = "postgresql://paycheck_app@127.0.0.1:5432/paycheck"

    # --- key management ---------------------------------------------------------------------
    root_keys: dict[str, bytes] = Field(default_factory=lambda: {"k1": base64.b64decode(DEV_ROOT_KEY)})
    active_key_id: str = "k1"
    blind_index_key_id: str = "k1"
    model_public_key: bytes | None = None  # Ed25519 raw public key (32 bytes)
    model_dir: Path = Path("models")
    # Rollback protection: if non-empty, only signed manifests with these SHA-256 digests may load (an attacker
    # who can rewrite models/CURRENT could otherwise point it at an older, weaker - but validly signed - bundle).
    model_allowed_sha256: tuple[str, ...] = ()
    prefer_native_scorer: bool = True  # C++17 scorer via PAYCHECK_NATIVE_LIB / native/build, else pure Python
    # Workflow round 2 (finding B7): with an allow-list configured or env "prod", a missing or rejected model bundle
    # stops the service from starting; only this explicit break-glass setting lets it run rules-only (CRITICAL log
    # and security.model_break_glass audit event at every start).
    model_break_glass: bool = False

    # --- files and sandbox ---------------------------------------------------------------------
    data_dir: Path = Path("var")  # quarantine/, pages/, exports/, checkpoints/ live underneath
    max_upload_bytes: int = 10 * 1024 * 1024
    max_eml_bytes: int = 2 * 1024 * 1024
    max_pages: int = 20
    sandbox_mode: Literal["subprocess", "unix-socket"] = "subprocess"
    parser_socket: Path | None = None
    parser_concurrency: int = Field(default=2, ge=1, le=16)  # simultaneous sandbox workers per process/service
    parser_service_allowed_uids: tuple[int, ...] = ()  # peer uids allowed on the parser socket (SO_PEERCRED); () = own uid
    parser_timeout_s: float = 25.0
    parser_cpu_s: int = 25
    parser_memory_mb: int = 1024
    ocr_dpi: int = 200

    # --- email provenance ------------------------------------------------------------------------
    dns_mode: Literal["live", "fixture"] = "fixture"
    dns_fixture_path: Path | None = Path("data/fixtures/dns_zone.json")
    dns_nameservers: tuple[str, ...] = ()  # live mode; () = system resolver configuration
    dns_timeout_s: float = Field(default=2.0, gt=0, le=10)
    dns_max_queries_per_message: int = Field(default=40, ge=10, le=200)  # SPF+DKIM+DMARC budget (RFC 7208 s4.6.4)
    registry_mode: Literal["fixture", "rdap", "off"] | None = None  # None: fixture when dns_mode=fixture, else rdap
    domain_registry_path: Path | None = Path("data/fixtures/domain_registry.json")
    trusted_authserv_ids: tuple[str, ...] = ("mx.harbourside-accounts.example",)
    boundary_mta_hosts: tuple[str, ...] = ("mx.harbourside-accounts.example",)  # EVERY MX and internet-facing front-end
    # Our hosts that write Received fields *above* the boundary (final delivery, filters, internal relays). The topmost
    # Received field not written by one of these must be by a boundary host, else no boundary is trusted (finding B4).
    internal_mta_hosts: tuple[str, ...] = ()
    # Client networks from which a boundary MTA takes mail back from its own content filter (finding B3-2). Only then
    # is the Received field below it trusted; any other internal-looking boundary client (a NAT/load-balancer
    # address) means no boundary - front-ends must pass the real client (PROXY protocol or XCLIENT).
    reinjection_clients: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    # Threat T43: uploaded .eml files could carry a forged boundary Received header. "arc-required" trusts the
    # boundary headers (and therefore SPF) only when an ARC set (RFC 8617) from a trusted sealer verifies;
    # otherwise SPF is reported as unverifiable and DMARC can pass through aligned DKIM alone.
    provenance_trust_mode: Literal["uploaded-headers", "arc-required"] = "uploaded-headers"
    arc_trusted_sealers: tuple[str, ...] = ()  # ARC-Seal d= domains of our own boundary MTA

    # --- authentication ----------------------------------------------------------------------------
    password_hash: Argon2Params = Argon2Params()
    signing_key_kdf: Argon2Params = Argon2Params()
    password_min_length: int = 12
    session_idle_minutes: int = 15
    session_absolute_hours: int = 8
    login_max_failures: int = 5
    lockout_minutes: int = 15
    login_rate_per_minute: int = 10  # per client address
    session_pre_mfa_minutes: int = Field(default=15, ge=1, le=60)
    cookie_name: str = "__Host-paycheck_session"
    allowed_origins: tuple[str, ...] = ("https://localhost:8443", "http://localhost:5173", "http://localhost:4173")
    trusted_proxies: tuple[str, ...] = ()  # IPs/CIDRs whose X-Forwarded-For is honoured; () = trust none

    # --- authentication, round 2 (docs/handoff/auth-round2.md) ------------------------------------------------
    # Anonymous login throttling (paycheck.auth.lockout.LoginThrottle): login_max_failures free failures per
    # (account, client) or per trusted device, then blocks of lockout_minutes doubling up to the cap; clients
    # without a device cookie also share one account-wide budget of login_account_max_failures (NIST SP 800-63B
    # s3.2.2: at most 100). Anonymous failures never touch the in-session budget (MFA, step-up, password change).
    login_account_max_failures: int = Field(default=20, ge=1, le=100)
    login_backoff_cap_minutes: int = Field(default=1440, ge=1, le=10080)  # longest block; idle entries forgotten after it
    device_cookie_name: str = "__Host-paycheck_device"  # remembers a completed sign-in on this browser (not a session)
    device_cookie_days: int = Field(default=90, ge=1, le=400)
    # Administrator-issued credentials (recovery codes, administrator-set passwords) die after this many hours.
    temporary_credential_ttl_hours: int = Field(default=24, ge=1, le=168)
    # Process-wide bound on concurrent Argon2id work (paycheck.auth.argon2gate): the sum of the memory costs of the
    # computations running at once never exceeds the budget; waiters beyond argon2_max_waiting, or waiting longer
    # than argon2_wait_seconds, get 503 + Retry-After.
    argon2_memory_budget_mib: int = Field(default=256, ge=1, le=65536)
    argon2_max_waiting: int = Field(default=16, ge=0, le=1024)
    argon2_wait_seconds: float = Field(default=2.0, gt=0, le=30)
    # Round 3 (B3-1): logins without a valid device cookie may hold at most this share of the Argon2 budget and
    # this many waiting places; the rest is reserved for session-bound work (step-up, signing, password change).
    argon2_anonymous_share_percent: int = Field(default=50, ge=10, le=90)
    argon2_anonymous_max_waiting: int = Field(default=4, ge=0, le=256)
    # Request bodies (paycheck.api.middleware): multipart bodies in flight per process (each spools up to
    # max_upload_bytes + max_eml_bytes + 1 MiB to the temp directory) and the total time to receive any body.
    upload_max_concurrent: int = Field(default=4, ge=1, le=64)
    request_body_timeout_seconds: int = Field(default=120, ge=1, le=900)

    # --- confidential-data reveal (C32) ---------------------------------------------------------------
    reveal_limit: int = Field(default=10, ge=1, le=100)  # audited reveals per user per window
    reveal_window_minutes: int = Field(default=10, ge=1, le=120)
    reveal_ttl_seconds: int = Field(default=120, ge=15, le=600)  # how long an unredacted view stays available

    # --- policy ----------------------------------------------------------------------------------------
    high_value_threshold_pence: int = 1_000_000
    hold_score_threshold: int = Field(default=60, ge=0, le=100)  # overridden by the model manifest
    # Workflow round 2 (G): export refuses to pay a never-paid mandate activated less than this many hours ago
    # (first-payment cooling-off; 0 disables - the test suite and the corpus replay).
    new_payee_cooling_off_hours: int = Field(default=24, ge=0, le=720)
    # Workflow round 3 (R3-1): a call-back number becomes dialable only after this many distinct FINANCE_APPROVERs,
    # none of them its proposer, have each signed its verification (production refuses fewer than 2).
    callback_number_verifiers_required: int = Field(default=2, ge=1, le=5)
    # Workflow round 3 (R3-1): a payee change for a supplier whose call-back numbers changed this many days before the
    # upload is held with CALLBACK_NUMBER_RECENTLY_CHANGED (the e-mail compromise sequence); 0 disables.
    callback_number_change_window_days: int = Field(default=30, ge=0, le=365)
    timezone: str = "Europe/London"
    audit_checkpoint_every: int = 100

    @field_validator("root_keys")
    @classmethod
    def _check_keys(cls, keys: dict[str, bytes]) -> dict[str, bytes]:
        if not keys:
            raise ValueError("at least one root key is required")
        for key_id, material in keys.items():
            if not key_id.isalnum() or len(key_id) > 16:
                raise ValueError("key ids must be short alphanumeric strings")
            if len(material) != 32:
                raise ValueError(f"root key {key_id} must be exactly 32 bytes")
        return keys

    def model_post_init(self, __context: object) -> None:
        if self.active_key_id not in self.root_keys:
            raise ValueError("active_key_id is not present in root_keys")
        if self.blind_index_key_id not in self.root_keys:
            raise ValueError("blind_index_key_id is not present in root_keys")

    # Directory helpers ---------------------------------------------------------------------------
    @property
    def effective_registry_mode(self) -> Literal["fixture", "rdap", "off"]:
        if self.registry_mode is not None:
            return self.registry_mode
        return "fixture" if self.dns_mode == "fixture" else "rdap"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def pages_dir(self) -> Path:
        return self.data_dir / "pages"

    @property
    def exports_dir(self) -> Path:
        return self.data_dir / "exports"

    @property
    def checkpoints_dir(self) -> Path:
        return self.data_dir / "checkpoints"

    def validate_for_production(self) -> None:
        """Fail closed if production is configured with development material or weak parameters."""
        problems = []
        if base64.b64encode(self.root_keys.get(self.active_key_id, b"")).decode() == DEV_ROOT_KEY:
            problems.append("development root key in use")
        if self.model_public_key is None:
            problems.append("no model signing public key configured")
        if self.password_hash.memory_cost_kib < 19456:
            problems.append("Argon2id memory cost below OWASP minimum (19 MiB)")
        if self.dns_mode != "live":
            problems.append("fixture DNS must not be used in production")
        if any(origin.startswith("http://") for origin in self.allowed_origins):
            problems.append("plain-HTTP origin allowed")
        if any(proxy in ("0.0.0.0/0", "::/0") for proxy in self.trusted_proxies):
            problems.append("every address is trusted as a proxy (X-Forwarded-For spoofing)")
        # Round 2 (docs/handoff/auth-round2.md).
        if not self.device_cookie_name.startswith("__Host-"):
            problems.append("the device cookie name must carry the __Host- prefix")
        largest_kib = max(self.password_hash.memory_cost_kib, self.signing_key_kdf.memory_cost_kib)
        if self.argon2_memory_budget_mib * 1024 < largest_kib:
            problems.append("argon2_memory_budget_mib is smaller than one Argon2id computation (nothing could run)")
        anonymous_kib = self.argon2_memory_budget_mib * 1024 * self.argon2_anonymous_share_percent // 100
        if anonymous_kib < largest_kib:
            problems.append("the anonymous share of the Argon2 budget is smaller than one computation (no login could run)")
        if self.argon2_memory_budget_mib * 1024 - anonymous_kib < largest_kib:
            problems.append("the Argon2 budget reserved for session-bound work is smaller than one computation")
        if self.temporary_credential_ttl_hours > 72:
            problems.append("temporary_credential_ttl_hours above 72 h (administrator-issued credentials must be short-lived)")
        if self.login_backoff_cap_minutes < self.lockout_minutes:
            problems.append("login_backoff_cap_minutes is shorter than lockout_minutes")
        # Workflow round 3 (R3-1): one approver alone must never be able to make a call-back number dialable.
        if self.callback_number_verifiers_required < 2:
            problems.append("callback_number_verifiers_required below 2 (one person could vouch for a call-back number)")
        if problems:
            raise ConfigurationError(detail="; ".join(problems))


def _read_secret(name: str) -> str | None:
    file_var = os.environ.get(f"{name}_FILE")
    if file_var:
        return Path(file_var).read_text(encoding="utf-8").strip()
    return os.environ.get(name)


def _parse_root_keys(raw: str) -> dict[str, bytes]:
    keys: dict[str, bytes] = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        key_id, _, b64 = entry.partition(":")
        keys[key_id.strip()] = base64.b64decode(b64.strip(), validate=True)
    return keys


def settings_from_env() -> Settings:
    values: dict[str, object] = {}
    env = os.environ
    simple = {
        "PAYCHECK_ENV": "env",
        "PAYCHECK_DATABASE_URL": "database_url",
        "PAYCHECK_ACTIVE_KEY_ID": "active_key_id",
        "PAYCHECK_BLIND_INDEX_KEY_ID": "blind_index_key_id",
        "PAYCHECK_MODEL_DIR": "model_dir",
        "PAYCHECK_DATA_DIR": "data_dir",
        "PAYCHECK_SANDBOX_MODE": "sandbox_mode",
        "PAYCHECK_PARSER_SOCKET": "parser_socket",
        "PAYCHECK_DNS_MODE": "dns_mode",
        "PAYCHECK_DNS_FIXTURE_PATH": "dns_fixture_path",
        "PAYCHECK_DOMAIN_REGISTRY_PATH": "domain_registry_path",
        "PAYCHECK_REGISTRY_MODE": "registry_mode",
        "PAYCHECK_PROVENANCE_TRUST_MODE": "provenance_trust_mode",
        "PAYCHECK_TIMEZONE": "timezone",
        "PAYCHECK_PARSER_CONCURRENCY": "parser_concurrency",
        "PAYCHECK_HOLD_SCORE_THRESHOLD": "hold_score_threshold",
        "PAYCHECK_PREFER_NATIVE_SCORER": "prefer_native_scorer",
        # workflow round 2
        "PAYCHECK_MODEL_BREAK_GLASS": "model_break_glass",
        "PAYCHECK_NEW_PAYEE_COOLING_OFF_HOURS": "new_payee_cooling_off_hours",
        # workflow round 3
        "PAYCHECK_CALLBACK_NUMBER_VERIFIERS_REQUIRED": "callback_number_verifiers_required",
        "PAYCHECK_CALLBACK_NUMBER_CHANGE_WINDOW_DAYS": "callback_number_change_window_days",
        # round 2 (docs/handoff/auth-round2.md)
        "PAYCHECK_LOGIN_ACCOUNT_MAX_FAILURES": "login_account_max_failures",
        "PAYCHECK_LOGIN_BACKOFF_CAP_MINUTES": "login_backoff_cap_minutes",
        "PAYCHECK_DEVICE_COOKIE_DAYS": "device_cookie_days",
        "PAYCHECK_TEMPORARY_CREDENTIAL_TTL_HOURS": "temporary_credential_ttl_hours",
        "PAYCHECK_ARGON2_MEMORY_BUDGET_MIB": "argon2_memory_budget_mib",
        "PAYCHECK_ARGON2_MAX_WAITING": "argon2_max_waiting",
        "PAYCHECK_ARGON2_WAIT_SECONDS": "argon2_wait_seconds",
        "PAYCHECK_ARGON2_ANONYMOUS_SHARE_PERCENT": "argon2_anonymous_share_percent",
        "PAYCHECK_ARGON2_ANONYMOUS_MAX_WAITING": "argon2_anonymous_max_waiting",
        "PAYCHECK_UPLOAD_MAX_CONCURRENT": "upload_max_concurrent",
        "PAYCHECK_REQUEST_BODY_TIMEOUT_SECONDS": "request_body_timeout_seconds",
    }
    for var, field in simple.items():
        if var in env:
            values[field] = env[var]
    database_url = _read_secret("PAYCHECK_DATABASE_URL")
    if database_url:
        values["database_url"] = database_url
    root_keys = _read_secret("PAYCHECK_ROOT_KEYS")
    if root_keys:
        values["root_keys"] = _parse_root_keys(root_keys)
    model_pub = _read_secret("PAYCHECK_MODEL_PUBLIC_KEY")
    if model_pub:
        values["model_public_key"] = base64.b64decode(model_pub, validate=True)
    for var, field in (("PAYCHECK_TRUSTED_AUTHSERV_IDS", "trusted_authserv_ids"),
                       ("PAYCHECK_BOUNDARY_MTA_HOSTS", "boundary_mta_hosts"),
                       ("PAYCHECK_INTERNAL_MTA_HOSTS", "internal_mta_hosts"),
                       ("PAYCHECK_REINJECTION_CLIENTS", "reinjection_clients"),
                       ("PAYCHECK_ALLOWED_ORIGINS", "allowed_origins"),
                       ("PAYCHECK_TRUSTED_PROXIES", "trusted_proxies"),
                       ("PAYCHECK_DNS_NAMESERVERS", "dns_nameservers"),
                       ("PAYCHECK_ARC_TRUSTED_SEALERS", "arc_trusted_sealers"),
                       ("PAYCHECK_MODEL_ALLOWED_SHA256", "model_allowed_sha256"),
                       ("PAYCHECK_PARSER_SERVICE_ALLOWED_UIDS", "parser_service_allowed_uids")):
        if var in env:
            values[field] = tuple(v.strip() for v in env[var].split(",") if v.strip())
    settings = Settings(**values)  # type: ignore[arg-type]
    if settings.env == "prod":
        settings.validate_for_production()
    return settings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return settings_from_env()


def settings_for_tests(**overrides: object) -> Settings:
    """Settings for the automated test-suite: fast Argon2 parameters, fixture DNS, temp dirs."""
    fast = Argon2Params(time_cost=1, memory_cost_kib=8, parallelism=1)
    base: dict[str, object] = {
        "env": "test",
        "password_hash": fast,
        "signing_key_kdf": fast,
        "allowed_origins": ("https://testserver",),
        "internal_mta_hosts": (),  # the corpus is delivered by the boundary MTA directly (topmost Received)
        # Round 2: the fast parameters cost 8 KiB each, so a small budget still admits many computations; the long
        # wait keeps a loaded 2-vCPU test host from turning slow scheduling into spurious 503s.
        "argon2_memory_budget_mib": 64,
        "argon2_wait_seconds": 10.0,
        "request_body_timeout_seconds": 60,
        "new_payee_cooling_off_hours": 0,  # workflow round 2 (G): tests exercise the cooling-off explicitly
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]
