"""Component interfaces (the seams between independently built modules).

Each protocol below is implemented in exactly one package. Callers depend on these signatures only, which
keeps trust boundaries explicit: e.g. the workflow layer never sees how the document sandbox is isolated, and
the risk engine never sees raw emails or PDFs - only a :class:`~paycheck.contracts.FeatureVector`.

| Interface                 | Implemented in                   |
|---------------------------|----------------------------------|
| ``DnsResolver``           | ``paycheck.provenance.dns``      |
| ``DomainRegistry``        | ``paycheck.provenance.registry`` |
| ``analyse_message``       | ``paycheck.provenance``          |
| ``analyse_document``      | ``paycheck.document``            |
| ``build_features``        | ``paycheck.features``            |
| ``LoadedModel``           | ``paycheck.ml.serving``          |
| ``assess``                | ``paycheck.risk``                |
| ``AuditLog``              | ``paycheck.audit``               |
| ``SigningService``        | ``paycheck.auth.signing``        |
| ``Principal`` / deps      | ``paycheck.auth`` / ``paycheck.api.deps`` |
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from paycheck.contracts import (
    DomainIntel,
    ExtractionResult,
    FeatureVector,
    InvoiceContext,
    ProvenanceReport,
    RiskAssessment,
    Role,
    SupplierHistory,
)

if TYPE_CHECKING:  # pragma: no cover
    import psycopg

    from paycheck.config import Settings

# ---------------------------------------------------------------------------------------------------
# Email provenance
# ---------------------------------------------------------------------------------------------------

DnsStatus = Literal["ok", "nxdomain", "nodata", "servfail"]
RecordType = Literal["TXT", "A", "AAAA", "MX"]


@dataclass(frozen=True)
class DnsAnswer:
    status: DnsStatus
    # TXT: each record's character-strings already joined; A/AAAA: address strings; MX: "pref host" strings
    records: tuple[str, ...] = ()


@runtime_checkable
class DnsResolver(Protocol):
    def query(self, name: str, rdtype: RecordType) -> DnsAnswer: ...


@runtime_checkable
class DomainRegistry(Protocol):
    def lookup(self, domain: str, *, now: datetime) -> DomainIntel: ...


@dataclass(frozen=True)
class SupplierDirectory:
    """What provenance analysis may know about the ledger (no bank details)."""

    domains: Mapping[str, int] = field(default_factory=dict)  # verified domain -> supplier_id
    names: Mapping[str, int] = field(default_factory=dict)  # casefolded legal/trading names -> supplier_id
    # Verified full sender addresses (lower-case) -> supplier_id. Lets sole traders on webmail be matched by
    # address; matching by a webmail *domain* is deliberately impossible.
    addresses: Mapping[str, int] = field(default_factory=dict)


class AnalyseMessage(Protocol):
    def __call__(
        self,
        raw: bytes,
        *,
        directory: SupplierDirectory,
        resolver: DnsResolver,
        registry: DomainRegistry,
        settings: Settings,
        now: datetime,
    ) -> ProvenanceReport: ...


# ---------------------------------------------------------------------------------------------------
# Document analysis
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DocumentAnalysis:
    extraction: ExtractionResult
    page_images: tuple[bytes, ...] = ()  # PNG previews rendered inside the sandbox (never the raw PDF)
    # The same previews with every sensitive region and confidential field box blacked out, rendered INSIDE the
    # sandbox. The API process stores and serves these bytes but never decodes an image (control C44: no
    # hostile-content decoder runs in the process that holds the key ring).
    redacted_page_images: tuple[bytes, ...] = ()


class AnalyseDocument(Protocol):
    def __call__(self, data: bytes, *, settings: Settings) -> DocumentAnalysis: ...


# ---------------------------------------------------------------------------------------------------
# Features, models and risk
# ---------------------------------------------------------------------------------------------------


class BuildFeatures(Protocol):
    def __call__(
        self,
        *,
        provenance: ProvenanceReport | None,
        extraction: ExtractionResult,
        history: SupplierHistory,
        context: InvoiceContext,
    ) -> FeatureVector: ...


@dataclass(frozen=True)
class ModelOutput:
    probability: float  # calibrated P(fraud) in [0, 1]
    anomaly_score: float | None  # Isolation Forest, normalised to [0, 1], higher = more anomalous
    contributions: Mapping[str, float]  # per-feature signed contributions (Saabas decomposition)


@runtime_checkable
class LoadedModel(Protocol):
    model_id: str
    sha256: str  # SHA-256 of the signed manifest
    hold_threshold: int  # 0..100, chosen on validation data, recorded in the manifest
    anomaly_threshold: float | None
    scorer_kind: Literal["native", "python"]
    manifest: Any  # the verified, parsed manifest (model card, metrics, training provenance)

    def predict(self, features: FeatureVector) -> ModelOutput: ...


class LoadModelBundle(Protocol):
    def __call__(self, bundle_dir: Path, *, public_key: bytes, prefer_native: bool = True) -> LoadedModel: ...


class Assess(Protocol):
    def __call__(self, features: FeatureVector, model: LoadedModel | None, *, default_hold_threshold: int) -> RiskAssessment: ...


# ---------------------------------------------------------------------------------------------------
# Security core
# ---------------------------------------------------------------------------------------------------

AuditScalar = str | int | bool | None
AuditValue = AuditScalar | list[AuditScalar] | dict[str, AuditScalar]


@dataclass(frozen=True)
class AuditRecord:
    seq: int
    hash_hex: str


class AuditLog(Protocol):
    def append(
        self,
        conn: psycopg.Connection,
        *,
        action: str,
        actor_user_id: int | None,
        object_type: str | None = None,
        object_id: str | None = None,
        details: Mapping[str, AuditValue] | None = None,
        occurred_at: datetime | None = None,
    ) -> AuditRecord: ...


@dataclass(frozen=True)
class Principal:
    user_id: int
    public_id: str
    username: str
    display_name: str
    roles: frozenset[Role]
    session_id: int

    def has(self, *roles: Role) -> bool:
        return any(role in self.roles for role in roles)


@dataclass(frozen=True)
class SignedStatement:
    statement: bytes
    signature: bytes
    signing_key_id: int
    public_key: bytes


class SigningService(Protocol):
    def sign_approval(
        self, conn: psycopg.Connection, *, user_id: int, user_public_id: str, password: str, statement: bytes
    ) -> SignedStatement: ...

    def verify_approval(self, *, public_key: bytes, statement: bytes, signature: bytes) -> bool: ...


class StepUpVerifier(Protocol):
    def __call__(self, conn: psycopg.Connection, principal: Principal, *, password: str, totp_code: str) -> None:
        """Re-verify password + a *fresh* TOTP code (replay-protected). Raises InvalidCredentials."""
