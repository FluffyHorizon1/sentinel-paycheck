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

    # --- files and sandbox ---------------------------------------------------------------------
    data_dir: Path = Path("var")  # quarantine/, pages/, exports/, checkpoints/ live underneath
    max_upload_bytes: int = 10 * 1024 * 1024
    max_eml_bytes: int = 2 * 1024 * 1024
    max_pages: int = 20
    sandbox_mode: Literal["subprocess", "unix-socket"] = "subprocess"
    parser_socket: Path | None = None
    parser_timeout_s: float = 25.0
    parser_cpu_s: int = 25
    parser_memory_mb: int = 1024
    ocr_dpi: int = 200

    # --- email provenance ------------------------------------------------------------------------
    dns_mode: Literal["live", "fixture"] = "fixture"
    dns_fixture_path: Path | None = Path("data/fixtures/dns_zone.json")
    domain_registry_path: Path | None = Path("data/fixtures/domain_registry.json")
    trusted_authserv_ids: tuple[str, ...] = ("mx.harbourside-accounts.example",)
    boundary_mta_hosts: tuple[str, ...] = ("mx.harbourside-accounts.example",)

    # --- authentication ----------------------------------------------------------------------------
    password_hash: Argon2Params = Argon2Params()
    signing_key_kdf: Argon2Params = Argon2Params()
    password_min_length: int = 12
    session_idle_minutes: int = 15
    session_absolute_hours: int = 8
    login_max_failures: int = 5
    lockout_minutes: int = 15
    login_rate_per_minute: int = 10  # per client address
    cookie_name: str = "__Host-paycheck_session"
    allowed_origins: tuple[str, ...] = ("https://localhost:8443", "http://localhost:5173")

    # --- policy ----------------------------------------------------------------------------------------
    high_value_threshold_pence: int = 1_000_000
    hold_score_threshold: int = Field(default=60, ge=0, le=100)  # overridden by the model manifest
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
        "PAYCHECK_TIMEZONE": "timezone",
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
                       ("PAYCHECK_ALLOWED_ORIGINS", "allowed_origins")):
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
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]
