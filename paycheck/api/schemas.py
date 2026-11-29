"""HTTP API schemas - the contract between the FastAPI back end and the React console.

Conventions
-----------
* Resource identifiers on the wire are UUID ``public_id`` strings, never sequential database ids (no IDOR
  enumeration; authorisation is still checked on every request).
* Money is ``amount_pence`` (integer minor units). Timestamps are ISO 8601 with timezone.
* Bank details are masked unless the caller used the audited ``/reveal`` endpoint (``masked: false``).
* Request models forbid unknown fields; string lengths are bounded everywhere.
* Errors always use :class:`ErrorResponse` with a stable ``code`` (see paycheck.errors).
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Annotated, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from paycheck.contracts import (
    ApprovalDecision,
    AuthResult,
    CallbackOutcome,
    DmarcPolicy,
    FieldName,
    InvoiceState,
    ReasonCode,
    RiskBand,
    Role,
    Severity,
)

UUIDStr = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")]
TotpCode = Annotated[str, StringConstraints(pattern=r"^\d{6}$")]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]
LongText = Annotated[str, StringConstraints(max_length=2000, strip_whitespace=True)]
Password = Annotated[str, StringConstraints(min_length=1, max_length=1024)]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Response(BaseModel):
    model_config = ConfigDict(frozen=True)


T = TypeVar("T")


class Page(Response, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


class ErrorBody(Response):
    code: str
    message: str
    request_id: str


class ErrorResponse(Response):
    error: ErrorBody


# ---------------------------------------------------------------------------------------------------
# Authentication / session
# ---------------------------------------------------------------------------------------------------


class UserRef(Response):
    id: UUIDStr
    display_name: str


class UserInfo(Response):
    id: UUIDStr
    username: str
    display_name: str
    roles: list[Role]


SessionStage = Literal["anonymous", "password_change_required", "password_verified", "mfa_enrolment", "mfa_verified"]


class SessionInfo(Response):
    stage: SessionStage
    user: UserInfo | None = None
    csrf_token: str | None = None  # send back as X-CSRF-Token on every unsafe request
    idle_expires_at: datetime | None = None
    absolute_expires_at: datetime | None = None


class LoginRequest(Request):
    username: Annotated[str, StringConstraints(min_length=3, max_length=64, strip_whitespace=True, to_lower=True)]
    password: Password


class MfaEnrolment(Response):
    otpauth_uri: str
    secret_base32: str  # for manual entry; shown once
    qr_svg: str  # self-contained SVG markup generated server-side (no external QR service)


class MfaCodeRequest(Request):
    code: TotpCode


class PasswordChangeRequest(Request):
    current_password: Password
    new_password: Password


# ---------------------------------------------------------------------------------------------------
# Invoices
# ---------------------------------------------------------------------------------------------------


class BankDetailsView(Response):
    sort_code: str | None = None  # "**-**-56" masked, "12-34-56" revealed
    account_number: str | None = None  # "****5678" masked
    iban: str | None = None  # "GB** **** **** **** **56 78" masked, grouped when revealed
    account_name: str | None = None
    masked: bool = True


class DiffSegment(Response):
    op: Literal["equal", "replace", "insert", "delete"]
    ledger: str
    incoming: str


class MandateFieldDiff(Response):
    field: Literal["sort_code", "account_number", "iban", "account_name"]
    ledger: str | None
    incoming: str | None
    equal: bool
    segments: list[DiffSegment]  # character-level diff of the displayed (masked or revealed) values


class MandateDiffView(Response):
    changed: bool
    ledger: BankDetailsView | None
    incoming: BankDetailsView | None
    fields: list[MandateFieldDiff]
    ledger_mandate_since: datetime | None = None


class LookalikeView(Response):
    domain: str
    resembles: str
    score: float
    techniques: list[str]


class EmailAuthView(Response):
    present: bool
    from_address: str | None = None
    from_display_name: str | None = None
    from_domain: str | None = None
    reply_to_domain: str | None = None
    return_path_domain: str | None = None
    spf: AuthResult | None = None
    dkim: AuthResult | None = None
    dkim_domain: str | None = None
    dmarc: AuthResult | None = None
    dmarc_policy: DmarcPolicy | None = None
    lookalike: LookalikeView | None = None
    domain_age_days: int | None = None
    findings: list[ReasonCode] = []
    # T43: "sealed" (ARC-verified boundary headers), "uploaded" (forgeable by whoever uploaded the .eml) or "absent"
    boundary_trust: Literal["sealed", "uploaded", "absent"] | None = None


class DocumentView(Response):
    sha256: str
    media_type: str
    size_bytes: int
    page_count: int
    ocr_used: bool
    producer: str | None = None
    incremental_updates: int = 0
    active_content: bool = False
    risk_flags: list[str] = []


class ExtractedFieldView(Response):
    name: FieldName
    value: str | None  # masked for bank/personal fields unless revealed
    confidence: float
    source: Literal["text-layer", "ocr", "operator"]
    validation: Literal["valid", "invalid", "unchecked"]
    low_confidence: bool
    page: int | None = None
    bbox: list[float] | None = None  # normalised [x0, y0, x1, y1], TOP-LEFT origin, for highlighting on the page image
    visual_check: Literal["verified", "override", "hidden-candidate", "unconfirmed", "skipped", "not-applicable"] = (
        "not-applicable"
    )


class ReasonView(Response):
    code: ReasonCode
    title: str
    severity: Severity
    source: Literal["rule", "model", "anomaly"]
    contribution: float
    detail: str = ""


class FeatureContributionView(Response):
    feature: str
    value: float
    contribution: float


class RiskView(Response):
    score: int
    band: RiskBand
    ml_probability: float | None
    anomaly_score: float | None
    anomaly_flag: bool
    rule_floor: int
    ml_score: int | None = None
    hold_threshold_applied: int | None = None
    hold_required: bool
    reasons: list[ReasonView]
    contributions: list[FeatureContributionView]  # top contributors, sorted by |contribution|
    model_id: str | None
    scorer: Literal["native", "python", "rules-only"]
    assessed_at: datetime


# Where a call-back number was found (security review round 2, N3). Never the invoice or the e-mail being verified;
# HISTORICAL_IMPORT is shown only for numbers of the owner-run ledger import and is never accepted in a request.
ContactSource = Literal["SIGNED_CONTRACT", "OFFICIAL_WEBSITE", "PUBLIC_DIRECTORY", "PRIOR_VERIFIED_CORRESPONDENCE", "OTHER"]
SourceNote = Annotated[str, StringConstraints(min_length=1, max_length=500, strip_whitespace=True)]


class CallbackContactView(Response):
    id: UUIDStr
    label: str
    phone_masked: str
    # RETIRED once retired; VERIFIED once verifications_required distinct approvers other than the proposer (or the
    # ledger import) signed its verification statement; PENDING_VERIFICATION until then.
    status: Literal["PENDING_VERIFICATION", "VERIFIED", "RETIRED"]
    source: ContactSource | Literal["HISTORICAL_IMPORT"]  # the proposer's stated source
    proposed_by: UserRef | None  # null for a historical import
    proposed_at: datetime
    verified_by: UserRef | None  # the verifier whose signature completed it; null until verified and for an import
    verified_at: datetime | None  # when it became VERIFIED; null until then
    # The verification attestations re-verified server-side on every read (false while pending). Only a VERIFIED
    # number whose signature_valid is true can be dialled for a call-back.
    signature_valid: bool
    # Round 3 (R3-1): every approver who signed a verification of this number, oldest first (empty for an import) -
    # none of them may verify it again or confirm a call-back through it - and how many distinct ones it needs
    # (0 for an import).
    verifiers: list[UserRef]
    verifications_required: int


class CallbackView(Response):
    id: UUIDStr
    outcome: CallbackOutcome
    performed_by: UserRef
    performed_at: datetime
    contact: CallbackContactView
    checks: dict[str, bool]
    invalidated: bool
    # Re-verified server-side on every read: the performer's certified key, valid when signed, and the call-back
    # statement rebuilt from the current rows byte-identical. A call-back with signature_valid false never counts.
    signature_valid: bool = False
    key_fingerprint: str = "unsigned"  # of the performer's certified key; "uncertified" / "unsigned" otherwise


class ApprovalView(Response):
    id: UUIDStr
    stage: Literal[1, 2]
    decision: ApprovalDecision
    approver: UserRef
    signed_at: datetime
    signature_valid: bool  # re-verified server-side on every read
    key_fingerprint: str
    acknowledged: list[ReasonCode]
    invalidated: bool


class SupplierRef(Response):
    id: UUIDStr
    legal_name: str


AllowedAction = Literal[
    "reveal", "correct_fields", "record_callback", "approve_stage1", "approve_stage2", "reject", "reanalyse"
]


class InvoiceSummary(Response):
    id: UUIDStr
    supplier: SupplierRef | None
    invoice_number: str | None
    invoice_date: date | None
    amount_pence: int | None
    currency: str
    state: InvoiceState
    risk_score: int | None
    risk_band: RiskBand | None
    hold_required: bool
    bank_details_changed: bool
    uploaded_by: UserRef | None
    submitted_at: datetime
    top_reasons: list[ReasonCode]


class InvoiceDetail(InvoiceSummary):
    document: DocumentView | None
    fields: list[ExtractedFieldView]
    email: EmailAuthView
    risk: RiskView | None
    mandate_diff: MandateDiffView
    # Every call-back number ON FILE for the supplier, with its status; only VERIFIED ones whose signature_valid is
    # true may be dialled (numbers printed on the invoice or in the e-mail are never offered).
    callback_contacts: list[CallbackContactView]
    callbacks: list[CallbackView]
    approvals: list[ApprovalView]
    allowed_actions: list[AllowedAction]  # computed server-side for the caller; the server still enforces
    # Independent CONFIRMED call-backs needed before sign-off (2 for any payee change or first payment to a mandate,
    # by two different people, neither of them the uploader; the stage-2 checker must not be either confirmer, so a
    # payee change involves at least four distinct people), and how many are recorded.
    callbacks_required: int = 0
    callbacks_confirmed: int = 0
    required_acknowledgements: list[ReasonCode]  # stage-2 approver must tick each of these
    state_version: int  # optimistic concurrency token: send back on state-changing requests


class RevealRequest(Request):
    purpose: Literal["payment_verification", "callback", "audit_investigation", "data_subject_request"]


class RevealedContactView(Response):
    id: UUIDStr
    label: str
    phone: str  # E.164 number ON FILE, unmasked - only in a RevealResponse for purpose "callback" (audited)


class RevealResponse(Response):
    incoming: BankDetailsView | None
    ledger: BankDetailsView | None
    mandate_diff: MandateDiffView
    fields: list[ExtractedFieldView]
    expires_in_seconds: int = 120  # UI re-masks after this
    callback_contacts: list[RevealedContactView] = []  # verified numbers to dial; purpose "callback" only


class FieldCorrectionRequest(Request):
    value: Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]
    reason: Annotated[str, StringConstraints(min_length=3, max_length=500, strip_whitespace=True)]
    state_version: int


class CallbackChecklist(Request):
    used_number_on_file: bool
    ignored_invoice_contact_details: bool
    confirmed_sort_code: bool
    confirmed_account_number: bool
    confirmed_account_name: bool
    confirmed_amount: bool


class CallbackRequest(Request):
    contact_id: UUIDStr
    outcome: CallbackOutcome
    spoke_to: ShortText
    checklist: CallbackChecklist
    notes: LongText | None = None
    state_version: int
    password: Password  # step-up: unwraps the performer's signing key - every outcome is a signed attestation
    totp_code: TotpCode  # step-up: fresh, replay-protected TOTP


class ApprovalRequest(Request):
    stage: Literal[1, 2]
    decision: ApprovalDecision
    password: Password  # step-up: unwraps the approver's signing key
    totp_code: TotpCode  # step-up: fresh, replay-protected TOTP
    acknowledged_reasons: list[ReasonCode] = []
    comment: LongText | None = None
    state_version: int


class RejectRequest(Request):
    reason: Annotated[str, StringConstraints(min_length=3, max_length=500, strip_whitespace=True)]
    state_version: int


class UploadResponse(Response):
    invoice: InvoiceDetail
    duplicate_of: list[UUIDStr] = []


# ---------------------------------------------------------------------------------------------------
# Suppliers
# ---------------------------------------------------------------------------------------------------


class SupplierSummary(Response):
    id: UUIDStr
    legal_name: str
    trading_name: str | None
    domains: list[str]
    vat_number: str | None
    status: Literal["ACTIVE", "SUSPENDED", "ARCHIVED"]
    active_mandate: BankDetailsView | None  # always masked here
    active_mandate_since: datetime | None
    invoice_count: int


class SupplierDetail(SupplierSummary):
    contacts: list[CallbackContactView]
    mandate_history: list[dict[str, str | int | None]]  # version, status, source, activated_at (no details)


class SupplierCreateRequest(Request):
    legal_name: ShortText
    trading_name: ShortText | None = None
    companies_house_number: Annotated[str, StringConstraints(pattern=r"^[A-Z0-9]{8}$")] | None = None
    vat_number: Annotated[str, StringConstraints(max_length=20)] | None = None
    is_sole_trader: bool = False
    domains: list[Annotated[str, StringConstraints(min_length=3, max_length=253, to_lower=True)]] = Field(
        default_factory=list, max_length=10
    )
    callback_label: ShortText
    callback_phone: Annotated[str, StringConstraints(min_length=7, max_length=32)]
    # The first call-back number is created PENDING_VERIFICATION with the creator as its proposer: where the creator
    # found it (the note is encrypted at rest, never audited). Another user must verify it before any call-back.
    callback_source: ContactSource
    callback_source_note: SourceNote


class ContactProposalRequest(Request):
    label: ShortText
    phone: Annotated[str, StringConstraints(min_length=7, max_length=32)]
    source: ContactSource
    source_note: SourceNote  # encrypted at rest, never audited


class ContactVerificationRequest(Request):
    source: ContactSource  # the verifier's own independent source
    source_note: SourceNote  # encrypted at rest, never audited
    password: Password  # step-up: unwraps the verifier's signing key (PAYCHECK-CONTACT-VERIFICATION-V1)
    totp_code: TotpCode


class ContactRetireRequest(Request):
    reason: Annotated[str, StringConstraints(min_length=3, max_length=500, strip_whitespace=True)]  # encrypted


class MandateProposalRequest(Request):
    sort_code: Annotated[str, StringConstraints(max_length=16)] | None = None
    account_number: Annotated[str, StringConstraints(max_length=16)] | None = None
    iban: Annotated[str, StringConstraints(max_length=42)] | None = None
    account_name: ShortText
    evidence: Annotated[str, StringConstraints(min_length=10, max_length=1000)]  # how it was verified


class MandateActivationRequest(Request):
    password: Password
    totp_code: TotpCode


# ---------------------------------------------------------------------------------------------------
# Payment batches
# ---------------------------------------------------------------------------------------------------


class ExportCreateRequest(Request):
    invoice_ids: list[UUIDStr] = Field(default_factory=list, max_length=500)  # empty = all AUTHORISED
    payment_date: date
    password: Password
    totp_code: TotpCode


class ExportView(Response):
    id: UUIDStr
    created_by: UserRef
    created_at: datetime
    payment_date: date
    item_count: int
    total_pence: int
    file_sha256: str
    signature_b64: str
    key_fingerprint: str
    signature_valid: bool


# ---------------------------------------------------------------------------------------------------
# Audit and analytics
# ---------------------------------------------------------------------------------------------------


class AuditEventView(Response):
    seq: int
    occurred_at: datetime
    actor: UserRef | None
    action: str
    object_type: str | None
    object_id: str | None
    details: dict[str, object]
    hash: str
    prev_hash: str


class ChainProblem(Response):
    seq: int | None
    kind: Literal[
        "hash_mismatch", "link_broken", "gap", "checkpoint_invalid", "checkpoint_mismatch", "truncated", "mac_invalid"
    ]
    message: str
    # structural: the hash chain itself was altered (triggers disabled), checkpointing refuses, restore needed;
    # authenticity: a row written without the key ring (app-role credentials suffice), checkpointing continues.
    category: Literal["structural", "authenticity"]
    # Seq of the authentic checkpoint that recorded this event anomaly when it was signed; null if not recorded.
    recorded_by: int | None


class ChainVerificationView(Response):
    ok: bool
    events_checked: int
    head_seq: int
    head_hash: str
    checkpoints_checked: int
    last_checkpoint_seq: int | None
    problems: list[ChainProblem]
    verified_at: datetime
    # intact: no problem (CLI exit 0); known_anomalies: only event anomalies already recorded by authentic
    # checkpoints (exit 4); integrity_problem: any structural problem or any unrecorded problem (exit 3).
    status: Literal["intact", "known_anomalies", "integrity_problem"]
    # Totals over every problem found; the problems list is capped per category, structural first.
    problems_total: int
    structural_total: int
    unrecorded_total: int


class CheckpointAnomaly(Response):
    first_seq: int
    last_seq: int
    kind: Literal["mac_invalid", "hash_mismatch", "mixed"]


class CheckpointView(Response):
    seq: int
    head_hash: str
    created_at: datetime
    key_fingerprint: str
    signature_valid: bool
    # Checkpoint format: 1 (legacy) or 2 (records the anomalies of its segment).
    version: int
    # v2: events since+1..seq were re-verified before signing; null for v1 and for rows whose signature fails.
    since: int | None
    # v2: the signed record of forged or altered events in that segment; empty unless signature_valid.
    anomalies: list[CheckpointAnomaly]


class AnalyticsSummary(Response):
    counts_by_state: dict[str, int]
    counts_by_band: dict[str, int]
    held_value_pence: int
    invoices_last_30d: int
    model_id: str | None
    hold_threshold: int


class ClusterPoint(Response):
    invoice_id: UUIDStr
    x: float
    y: float
    cluster: int
    anomaly: bool
    band: RiskBand | None


class ClusterExplorerView(Response):
    method: str  # e.g. "PCA(2) of standardised features; k-means k=5; Isolation Forest"
    points: list[ClusterPoint]
    explained_variance: list[float]


class FeatureImportanceView(Response):
    feature: str
    group: str
    importance: float


class ModelCardView(Response):
    model_id: str | None
    created_at: datetime | None
    kind: str | None
    scorer: Literal["native", "python", "rules-only"]
    hold_threshold: int
    metrics: dict[str, str]
    feature_importances: list[FeatureImportanceView]
    training: dict[str, str]


# ---------------------------------------------------------------------------------------------------
# Administration
# ---------------------------------------------------------------------------------------------------


class UserCreateRequest(Request):
    username: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{2,63}$")]
    display_name: ShortText
    initial_password: Password
    roles: list[Role] = Field(min_length=1, max_length=2)


class RoleChangeRequest(Request):
    roles: list[Role] = Field(min_length=1, max_length=2)


class AdminUserView(Response):
    id: UUIDStr
    username: str
    display_name: str
    roles: list[Role]
    is_active: bool
    mfa_enrolled: bool
    locked_until: datetime | None
    created_at: datetime
