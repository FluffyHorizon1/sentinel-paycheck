"""Typed data contracts that cross module and trust boundaries.

Design rules
------------
* Every model is ``frozen`` and ``extra="forbid"``: output from the document sandbox (an untrusted
  process) is parsed into these models, so unknown keys are a hard error, not silently ignored.
* Nothing in a contract carries secrets. Bank details travel only inside
  :class:`paycheck.banking.BankDetails`, whose ``repr`` is redacted.
* Feature order is defined once (:data:`FEATURE_SPECS`). Training, the Python scorer, the C++17 scorer
  and the model manifest all verify :data:`FEATURE_SCHEMA_HASH`, so a model can never be evaluated
  against a differently-ordered feature vector.
"""

from __future__ import annotations

import hashlib
from datetime import date, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from paycheck.banking import BankDetails

# ---------------------------------------------------------------------------------------------------
# Base model
# ---------------------------------------------------------------------------------------------------


class Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", str_max_length=4096)


# ---------------------------------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------------------------------


class AuthResult(StrEnum):
    """RFC 8601 / RFC 7208 / RFC 6376 / RFC 7489 result vocabulary."""

    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    POLICY = "policy"


class DmarcPolicy(StrEnum):
    NONE = "none"
    QUARANTINE = "quarantine"
    REJECT = "reject"


class Role(StrEnum):
    FINANCE_CLERK = "FINANCE_CLERK"  # uploads invoices, triages, logs callbacks, stage-1 (maker) sign-off
    FINANCE_APPROVER = "FINANCE_APPROVER"  # stage-2 (checker) sign-off, creates payment batches
    SECURITY_AUDITOR = "SECURITY_AUDITOR"  # read-only: audit chain, model metrics, access logs
    SYSTEM_ADMIN = "SYSTEM_ADMIN"  # user and role administration; can never move money


# Role combinations a single user may never hold (separation of duties). Enforced in the database too.
TOXIC_ROLE_PAIRS: frozenset[frozenset[Role]] = frozenset(
    {
        frozenset({Role.SYSTEM_ADMIN, Role.FINANCE_CLERK}),
        frozenset({Role.SYSTEM_ADMIN, Role.FINANCE_APPROVER}),
        frozenset({Role.SECURITY_AUDITOR, Role.FINANCE_CLERK}),
        frozenset({Role.SECURITY_AUDITOR, Role.FINANCE_APPROVER}),
    }
)


class InvoiceState(StrEnum):
    RECEIVED = "RECEIVED"  # stored in quarantine, analysis pending
    ANALYSIS_FAILED = "ANALYSIS_FAILED"  # sandbox failure / timeout / invalid output
    READY = "READY"  # analysed, no hold: awaiting stage-1 sign-off
    HELD = "HELD"  # analysed, hold required: awaiting out-of-band callback
    VERIFIED = "VERIFIED"  # callback CONFIRMED against the number on file: awaiting stage-1 sign-off
    STAGE1_APPROVED = "STAGE1_APPROVED"  # maker signed: awaiting checker
    AUTHORISED = "AUTHORISED"  # checker signed: eligible for a payment batch
    BATCHED = "BATCHED"  # included in a signed payment batch (terminal)
    REJECTED = "REJECTED"  # terminal


# The single source of truth for legal transitions. Mirrored by a database trigger (defence in depth).
INVOICE_TRANSITIONS: frozenset[tuple[InvoiceState, InvoiceState]] = frozenset(
    {
        (InvoiceState.RECEIVED, InvoiceState.READY),
        (InvoiceState.RECEIVED, InvoiceState.HELD),
        (InvoiceState.RECEIVED, InvoiceState.ANALYSIS_FAILED),
        (InvoiceState.ANALYSIS_FAILED, InvoiceState.RECEIVED),
        (InvoiceState.ANALYSIS_FAILED, InvoiceState.REJECTED),
        (InvoiceState.READY, InvoiceState.STAGE1_APPROVED),
        (InvoiceState.READY, InvoiceState.REJECTED),
        (InvoiceState.READY, InvoiceState.HELD),
        (InvoiceState.READY, InvoiceState.READY),
        (InvoiceState.HELD, InvoiceState.VERIFIED),
        (InvoiceState.HELD, InvoiceState.REJECTED),
        (InvoiceState.HELD, InvoiceState.HELD),
        (InvoiceState.HELD, InvoiceState.READY),
        (InvoiceState.VERIFIED, InvoiceState.STAGE1_APPROVED),
        (InvoiceState.VERIFIED, InvoiceState.REJECTED),
        (InvoiceState.VERIFIED, InvoiceState.HELD),
        (InvoiceState.VERIFIED, InvoiceState.READY),
        (InvoiceState.STAGE1_APPROVED, InvoiceState.AUTHORISED),
        (InvoiceState.STAGE1_APPROVED, InvoiceState.REJECTED),
        (InvoiceState.STAGE1_APPROVED, InvoiceState.HELD),
        (InvoiceState.STAGE1_APPROVED, InvoiceState.READY),
        (InvoiceState.AUTHORISED, InvoiceState.BATCHED),
        (InvoiceState.AUTHORISED, InvoiceState.REJECTED),
    }
)
# Re-scoring self-loops (READY->READY, HELD->HELD) exist so a field correction can re-run analysis while
# invalidating prior approvals; the trigger still records them.
CORRECTABLE_STATES: frozenset[InvoiceState] = frozenset(
    {InvoiceState.READY, InvoiceState.HELD, InvoiceState.VERIFIED, InvoiceState.STAGE1_APPROVED}
)
TERMINAL_STATES: frozenset[InvoiceState] = frozenset({InvoiceState.BATCHED, InvoiceState.REJECTED})


class RiskBand(StrEnum):
    LOW = "LOW"  # 0-29
    MEDIUM = "MEDIUM"  # 30-59
    HIGH = "HIGH"  # 60-84
    CRITICAL = "CRITICAL"  # 85-100


def band_for_score(score: int) -> RiskBand:
    if not 0 <= score <= 100:
        raise ValueError("risk score must be within 0..100")
    if score >= 85:
        return RiskBand.CRITICAL
    if score >= 60:
        return RiskBand.HIGH
    if score >= 30:
        return RiskBand.MEDIUM
    return RiskBand.LOW


class CallbackOutcome(StrEnum):
    CONFIRMED = "CONFIRMED"  # supplier confirmed the new/extracted details on the number on file
    DENIED = "DENIED"  # supplier denied sending the change -> invoice rejected, incident raised
    NO_ANSWER = "NO_ANSWER"  # no verification achieved; invoice stays HELD


class ApprovalDecision(StrEnum):
    APPROVE = "APPROVE"
    REJECT = "REJECT"


class FieldName(StrEnum):
    SUPPLIER_NAME = "supplier_name"
    INVOICE_NUMBER = "invoice_number"
    INVOICE_DATE = "invoice_date"
    DUE_DATE = "due_date"
    TOTAL_AMOUNT = "total_amount"  # normalised to integer pence as a decimal string, e.g. "125050"
    CURRENCY = "currency"
    VAT_NUMBER = "vat_number"
    SORT_CODE = "sort_code"
    ACCOUNT_NUMBER = "account_number"
    IBAN = "iban"
    ACCOUNT_NAME = "account_name"
    PHONE = "phone"  # first phone number printed on the invoice (E.164) - NEVER used for callbacks
    EMAIL = "email"
    COMPANY_NUMBER = "company_number"


BANK_FIELDS: frozenset[FieldName] = frozenset(
    {FieldName.SORT_CODE, FieldName.ACCOUNT_NUMBER, FieldName.IBAN, FieldName.ACCOUNT_NAME}
)
# Fields encrypted at rest (UK GDPR Art. 32): bank details and personal contact data.
ENCRYPTED_FIELDS: frozenset[FieldName] = BANK_FIELDS | {FieldName.PHONE, FieldName.EMAIL}


class MediaType(StrEnum):
    PDF = "application/pdf"
    PNG = "image/png"
    JPEG = "image/jpeg"


class FraudClass(StrEnum):
    """Ground-truth labels used by the synthetic corpus and the evaluation harness."""

    BENIGN = "BENIGN"
    LOOKALIKE_DOMAIN = "LOOKALIKE_DOMAIN"  # F1 cousin/homoglyph domain BEC with mandate change
    SPOOFED_DOMAIN = "SPOOFED_DOMAIN"  # F2 exact-domain spoof failing SPF/DKIM/DMARC
    VENDOR_ACCOUNT_TAKEOVER = "VENDOR_ACCOUNT_TAKEOVER"  # F3 genuine supplier mailbox compromised
    DOCUMENT_TAMPERING = "DOCUMENT_TAMPERING"  # F4 genuine invoice PDF edited (bank details altered)
    DUPLICATE_OR_INFLATED = "DUPLICATE_OR_INFLATED"  # F5 duplicate/inflated/threshold-avoiding invoice


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------------------------------
# Reason codes (human-readable explanations surfaced to operators; never contain personal data)
# ---------------------------------------------------------------------------------------------------


class ReasonCode(StrEnum):
    SPF_FAIL = "SPF_FAIL"
    DKIM_MISSING = "DKIM_MISSING"
    DKIM_FAIL = "DKIM_FAIL"
    DMARC_FAIL = "DMARC_FAIL"
    DMARC_WEAK_POLICY = "DMARC_WEAK_POLICY"
    DMARC_TEMPERROR = "DMARC_TEMPERROR"
    SENDER_DOMAIN_UNKNOWN = "SENDER_DOMAIN_UNKNOWN"
    LOOKALIKE_DOMAIN = "LOOKALIKE_DOMAIN"
    NEW_DOMAIN = "NEW_DOMAIN"
    REPLY_TO_MISMATCH = "REPLY_TO_MISMATCH"
    RETURN_PATH_MISMATCH = "RETURN_PATH_MISMATCH"
    DISPLAY_NAME_SPOOF = "DISPLAY_NAME_SPOOF"
    FREE_WEBMAIL = "FREE_WEBMAIL"
    HEADER_ANOMALY = "HEADER_ANOMALY"
    URGENCY_LANGUAGE = "URGENCY_LANGUAGE"
    BANK_CHANGE_LANGUAGE = "BANK_CHANGE_LANGUAGE"
    EMAIL_MISSING = "EMAIL_MISSING"
    PDF_ACTIVE_CONTENT = "PDF_ACTIVE_CONTENT"
    PDF_INCREMENTAL_UPDATE = "PDF_INCREMENTAL_UPDATE"
    PDF_PRODUCER_CHANGED = "PDF_PRODUCER_CHANGED"
    PDF_METADATA_ANOMALY = "PDF_METADATA_ANOMALY"
    PDF_VISUAL_MISMATCH = "PDF_VISUAL_MISMATCH"
    OCR_LOW_CONFIDENCE = "OCR_LOW_CONFIDENCE"
    IBAN_INCONSISTENT = "IBAN_INCONSISTENT"
    VAT_INVALID = "VAT_INVALID"
    VAT_MISMATCH = "VAT_MISMATCH"
    PHONE_MISMATCH = "PHONE_MISMATCH"
    BANK_DETAILS_INVALID = "BANK_DETAILS_INVALID"
    BANK_DETAILS_CHANGED = "BANK_DETAILS_CHANGED"
    UNPROVEN_MANDATE = "UNPROVEN_MANDATE"
    CALLBACK_NUMBER_RECENTLY_CHANGED = "CALLBACK_NUMBER_RECENTLY_CHANGED"  # round 3, R3-1
    DOCUMENT_NOT_IN_EMAIL = "DOCUMENT_NOT_IN_EMAIL"
    NO_ACTIVE_MANDATE = "NO_ACTIVE_MANDATE"
    RECENT_MANDATE_CHANGE = "RECENT_MANDATE_CHANGE"
    FREQUENT_MANDATE_CHANGES = "FREQUENT_MANDATE_CHANGES"
    MULE_ACCOUNT_REUSE = "MULE_ACCOUNT_REUSE"
    AMOUNT_ANOMALY = "AMOUNT_ANOMALY"
    THRESHOLD_AVOIDANCE = "THRESHOLD_AVOIDANCE"
    ROUND_AMOUNT = "ROUND_AMOUNT"
    UNUSUAL_INTERVAL = "UNUSUAL_INTERVAL"
    INVOICE_NUMBER_ANOMALY = "INVOICE_NUMBER_ANOMALY"
    DUPLICATE_INVOICE = "DUPLICATE_INVOICE"
    NEW_SUPPLIER = "NEW_SUPPLIER"
    SUPPLIER_UNMATCHED = "SUPPLIER_UNMATCHED"
    OFF_HOURS = "OFF_HOURS"
    WEEKEND_SUBMISSION = "WEEKEND_SUBMISSION"
    ML_HIGH_RISK = "ML_HIGH_RISK"
    ANOMALY_OUTLIER = "ANOMALY_OUTLIER"


class ReasonInfo(Contract):
    code: ReasonCode
    title: str
    severity: Severity
    description: str


def _r(code: ReasonCode, title: str, severity: Severity, description: str) -> tuple[ReasonCode, ReasonInfo]:
    return code, ReasonInfo(code=code, title=title, severity=severity, description=description)


RC = ReasonCode
S = Severity
REASON_CATALOG: dict[ReasonCode, ReasonInfo] = dict(
    [
        _r(RC.SPF_FAIL, "SPF failed", S.HIGH, "The sending server is not authorised by the sender domain's SPF record."),
        _r(RC.DKIM_MISSING, "No DKIM signature", S.MEDIUM, "The email carries no DKIM signature, so its content and origin are unauthenticated."),
        _r(RC.DKIM_FAIL, "DKIM signature invalid", S.HIGH, "A DKIM signature is present but does not verify; the message may have been altered or forged."),
        _r(RC.DMARC_FAIL, "DMARC failed", S.CRITICAL, "Neither SPF nor DKIM authenticated the visible From domain (RFC 7489 alignment failed)."),
        _r(RC.DMARC_WEAK_POLICY, "Weak DMARC policy", S.LOW, "The sender domain publishes no DMARC policy or p=none, so spoofed mail is not rejected upstream."),
        _r(RC.DMARC_TEMPERROR, "DMARC could not be checked", S.MEDIUM, "DMARC could not be evaluated because of a temporary DNS failure, so the message is not authenticated; re-analyse it later or rely on the call-back."),
        _r(RC.SENDER_DOMAIN_UNKNOWN, "Sender domain not on file", S.MEDIUM, "The email was not sent from a domain recorded for this supplier."),
        _r(RC.LOOKALIKE_DOMAIN, "Lookalike domain", S.CRITICAL, "The sender domain closely imitates a known supplier domain (typo, homoglyph, TLD swap or embedding)."),
        _r(RC.NEW_DOMAIN, "Recently registered domain", S.HIGH, "The sender domain was registered recently; fraud domains are typically days or weeks old."),
        _r(RC.REPLY_TO_MISMATCH, "Reply-To differs from sender", S.HIGH, "Replies would go to a different organisation than the visible sender."),
        _r(RC.RETURN_PATH_MISMATCH, "Envelope sender mismatch", S.MEDIUM, "The SMTP envelope sender (Return-Path) belongs to a different organisation than the From address."),
        _r(RC.DISPLAY_NAME_SPOOF, "Display-name impersonation", S.HIGH, "The display name claims a known supplier or contains an address that differs from the real sender."),
        _r(RC.FREE_WEBMAIL, "Free webmail sender", S.MEDIUM, "The sender uses a free webmail provider rather than the supplier's corporate domain."),
        _r(RC.HEADER_ANOMALY, "Header anomalies", S.MEDIUM, "Structural header anomalies (duplicate From, Message-ID mismatch, implausible Date) were found."),
        _r(RC.URGENCY_LANGUAGE, "Pressure language", S.LOW, "The message uses urgency or secrecy language typical of social-engineering attempts."),
        _r(RC.BANK_CHANGE_LANGUAGE, "Bank-change request in email", S.MEDIUM, "The email text announces new or changed bank details."),
        _r(RC.EMAIL_MISSING, "No email provenance", S.LOW, "No original email was supplied, so sender authenticity could not be checked."),
        _r(RC.PDF_ACTIVE_CONTENT, "Active content in PDF", S.HIGH, "The PDF contains JavaScript, launch actions, embedded files or similar active content."),
        _r(RC.PDF_INCREMENTAL_UPDATE, "PDF edited after creation", S.HIGH, "The PDF contains incremental updates, consistent with post-issue editing."),
        _r(RC.PDF_PRODUCER_CHANGED, "Unusual PDF producer", S.MEDIUM, "The software that produced this PDF differs from the supplier's previous invoices."),
        _r(RC.PDF_METADATA_ANOMALY, "PDF metadata anomaly", S.LOW, "PDF creation and modification metadata are inconsistent."),
        _r(RC.PDF_VISUAL_MISMATCH, "Invoice text differs from what is displayed", S.CRITICAL, "The PDF's text layer contradicts the rendered page (hidden, overprinted or substituted text) - a sign of document manipulation."),
        _r(RC.OCR_LOW_CONFIDENCE, "Low extraction confidence", S.MEDIUM, "Bank details were extracted with low confidence and must be checked by eye."),
        _r(RC.IBAN_INCONSISTENT, "IBAN contradicts sort code/account", S.CRITICAL, "The IBAN embeds a different sort code or account number from those printed on the invoice."),
        _r(RC.VAT_INVALID, "Invalid VAT number", S.HIGH, "The VAT registration number fails HMRC check-digit validation."),
        _r(RC.VAT_MISMATCH, "VAT number differs from ledger", S.HIGH, "The VAT number on the invoice differs from the supplier's recorded VAT number."),
        _r(RC.PHONE_MISMATCH, "Unrecognised phone number", S.MEDIUM, "The invoice shows a phone number that is not on file. Never call it to verify bank details."),
        _r(RC.BANK_DETAILS_INVALID, "Unusable bank details", S.HIGH, "Bank details are printed on the invoice but fail validation, so the payee cannot be checked against the ledger."),
        _r(RC.BANK_DETAILS_CHANGED, "Bank details changed", S.CRITICAL, "The payee bank details differ from the verified mandate on the supplier ledger."),
        _r(RC.NO_ACTIVE_MANDATE, "No verified mandate", S.HIGH, "The supplier has no verified bank mandate on file."),
        _r(RC.UNPROVEN_MANDATE, "First payment to these bank details", S.HIGH, "No payment has ever been made to this mandate; the first payment is held for independent call-backs, however the mandate was activated."),
        _r(RC.CALLBACK_NUMBER_RECENTLY_CHANGED, "Call-back number recently changed", S.CRITICAL, "The supplier's call-back numbers changed shortly before this change of bank details - the classic e-mail compromise sequence (\"call our new number\", then new bank details). Confirm only through a number that was on file before the change, and treat any request to use a new number as suspect."),
        _r(RC.DOCUMENT_NOT_IN_EMAIL, "Document not attached to the email", S.MEDIUM, "The uploaded document is not one of the email's attachments, so the email's authentication does not vouch for it and was ignored."),
        _r(RC.RECENT_MANDATE_CHANGE, "Recent mandate change", S.MEDIUM, "The supplier's bank details changed recently."),
        _r(RC.FREQUENT_MANDATE_CHANGES, "Frequent mandate changes", S.HIGH, "The supplier's bank details have changed several times recently."),
        _r(RC.MULE_ACCOUNT_REUSE, "Account used by another supplier", S.CRITICAL, "The destination account is already associated with a different supplier (possible mule account)."),
        _r(RC.AMOUNT_ANOMALY, "Unusual amount", S.MEDIUM, "The amount is far outside this supplier's normal range."),
        _r(RC.THRESHOLD_AVOIDANCE, "Just below approval threshold", S.MEDIUM, "The amount sits just below the high-value approval threshold."),
        _r(RC.ROUND_AMOUNT, "Round-number amount", S.INFO, "The amount is an exact round number."),
        _r(RC.UNUSUAL_INTERVAL, "Unusual billing interval", S.LOW, "The time since the supplier's previous invoice is unusual."),
        _r(RC.INVOICE_NUMBER_ANOMALY, "Invoice number out of sequence", S.MEDIUM, "The invoice number does not follow the supplier's numbering pattern or sequence."),
        _r(RC.DUPLICATE_INVOICE, "Possible duplicate invoice", S.HIGH, "An invoice with the same number, or the same amount within a short window, already exists."),
        _r(RC.NEW_SUPPLIER, "New supplier", S.LOW, "There is little payment history for this supplier."),
        _r(RC.SUPPLIER_UNMATCHED, "Supplier not recognised", S.HIGH, "The invoice could not be matched to a supplier on the ledger."),
        _r(RC.OFF_HOURS, "Outside business hours", S.LOW, "The invoice arrived outside normal business hours."),
        _r(RC.WEEKEND_SUBMISSION, "Weekend submission", S.INFO, "The invoice arrived at the weekend."),
        _r(RC.ML_HIGH_RISK, "Model risk score high", S.HIGH, "The fraud model scored this invoice above the hold threshold."),
        _r(RC.ANOMALY_OUTLIER, "Statistical outlier", S.MEDIUM, "The invoice is an outlier relative to normal invoices (Isolation Forest)."),
    ]
)
del RC, S

# ---------------------------------------------------------------------------------------------------
# Email provenance
# ---------------------------------------------------------------------------------------------------


class SpfOutcome(Contract):
    result: AuthResult
    domain: str | None = None  # RFC5321.MailFrom domain (or HELO identity when MailFrom is null)
    client_ip: str | None = None  # from the trusted boundary Received header only
    dns_lookups: int = 0  # RFC 7208 s4.6.4 limit is 10
    void_lookups: int = 0  # RFC 7208 s4.6.4 limit is 2
    explanation: str = ""


class DkimSignatureOutcome(Contract):
    result: AuthResult
    domain: str | None = None  # d=
    selector: str | None = None  # s=
    algorithm: str | None = None  # a=
    key_bits: int | None = None
    signed_headers: tuple[str, ...] = ()
    body_length_limited: bool = False  # l= tag present (content can be appended after the signed part)
    from_signed: bool = False
    from_oversigned: bool = False  # From listed more times than it occurs (blocks header injection)
    reason: str = ""


class DmarcOutcome(Contract):
    result: AuthResult  # pass | fail | none | temperror | permerror
    from_domain: str | None = None
    org_domain: str | None = None
    record_found: bool = False
    record_domain: str | None = None  # where the record was found: the From domain or its organisational domain
    policy: DmarcPolicy | None = None  # p= as published
    subdomain_policy: DmarcPolicy | None = None  # sp= as published
    effective_policy: DmarcPolicy | None = None  # policy that applies to the From domain (sp= for subdomains, RFC 7489 s6.6.3)
    pct: int = 100
    spf_alignment: Literal["r", "s"] = "r"
    dkim_alignment: Literal["r", "s"] = "r"
    spf_aligned: bool = False
    dkim_aligned: bool = False


class HeaderFindings(Contract):
    from_address: str | None = None
    from_display_name: str | None = None
    from_domain: str | None = None
    from_org_domain: str | None = None
    reply_to_domain: str | None = None
    return_path_domain: str | None = None
    multiple_from: bool = False
    from_reply_to_mismatch: bool = False
    return_path_mismatch: bool = False
    display_name_spoof: bool = False
    display_name_contains_address: bool = False
    free_webmail_sender: bool = False
    idn_from_domain: bool = False
    mixed_script_from_domain: bool = False
    message_id_domain_mismatch: bool = False
    date_skew_hours: float | None = None
    untrusted_auth_results_ignored: int = 0  # Authentication-Results not from our authserv-id (RFC 8601 s5)
    received_hops: int = 0
    # How far the boundary MTA's Received/Authentication-Results headers can be trusted (threat T43):
    #   "sealed"   - covered by a valid ARC set (RFC 8617) from a configured trusted sealer;
    #   "uploaded" - present, but the .eml was uploaded by a user, so an insider could have forged them;
    #   "absent"   - no boundary header found (SPF cannot be evaluated).
    boundary_trust: Literal["sealed", "uploaded", "absent"] = "uploaded"
    urgency_score: float = Field(default=0.0, ge=0.0, le=1.0)
    urgency_terms: tuple[str, ...] = ()
    bank_change_language: bool = False
    anomaly_count: int = 0


class LookalikeMatch(Contract):
    candidate_domain: str
    reference_domain: str
    supplier_id: int | None = None
    edit_distance: int
    similarity: float = Field(ge=0.0, le=1.0)
    skeleton_match: bool = False  # UTS #39 confusable skeletons are identical
    techniques: tuple[str, ...] = ()
    score: float = Field(ge=0.0, le=1.0)


class DomainIntel(Contract):
    domain: str
    registered_on: date | None = None
    age_days: int | None = None
    source: Literal["fixture", "rdap", "unknown"] = "unknown"


class ProvenanceReport(Contract):
    message_sha256: str
    spf: SpfOutcome
    dkim: tuple[DkimSignatureOutcome, ...] = ()
    dmarc: DmarcOutcome
    headers: HeaderFindings
    lookalike: LookalikeMatch | None = None
    domain_intel: DomainIntel | None = None
    matched_supplier_id: int | None = None  # supplier whose verified domain equals the From org domain
    # SHA-256 (hex) of every attachment (bounded). The workflow only lets an email vouch for a document that is one
    # of its attachments; otherwise the email's authentication is ignored for that document (DOCUMENT_NOT_IN_EMAIL).
    attachment_sha256: tuple[str, ...] = Field(default=(), max_length=100)
    reason_codes: tuple[ReasonCode, ...] = ()
    analysed_at: datetime
    analyser_version: str


# ---------------------------------------------------------------------------------------------------
# Document analysis
# ---------------------------------------------------------------------------------------------------


class PdfTriage(Contract):
    pdf_version: str | None = None
    page_count: int | None = None
    encrypted: bool = False
    has_javascript: bool = False
    has_open_action: bool = False
    has_additional_actions: bool = False
    has_launch: bool = False
    has_embedded_files: bool = False
    has_xfa: bool = False
    has_acroform: bool = False
    has_rich_media: bool = False
    uri_action_count: int = 0
    incremental_updates: int = 0  # number of revisions after the first (%%EOF markers - 1)
    xref_sections: int = 0
    object_streams: int = 0
    uses_jbig2: bool = False
    producer: str | None = None
    creator: str | None = None
    creation_date: datetime | None = None
    mod_date: datetime | None = None
    keyword_counts: dict[str, int] = Field(default_factory=dict)
    risk_flags: tuple[str, ...] = ()

    @property
    def active_content(self) -> bool:
        # OpenAction alone (e.g. "open at page 1, fit width") is benign; with JavaScript it is covered by
        # has_javascript. SubmitForm is an exfiltration channel and counts as active content.
        return (
            self.has_javascript
            or self.has_launch
            or self.has_embedded_files
            or self.has_rich_media
            or self.has_xfa
            or "submit-form" in self.risk_flags
        )


# Stable vocabularies emitted by the document sandbox (paycheck.document) and consumed by features/UI.
DOCUMENT_RISK_FLAGS: frozenset[str] = frozenset(
    ["javascript", "open-action", "additional-actions", "launch-action", "embedded-file", "xfa-form", "acroform", "rich-media", "submit-form", "remote-goto", "import-data", "jbig2", "uri-actions", "incremental-update", "encrypted", "name-obfuscation", "trailing-data-after-eof", "zip-signature", "html-markup", "markup-annotations", "object-walk-incomplete", "deep-nesting", "object-limit-reached", "unparseable-date", "moddate-before-creationdate", "xmp-producer-mismatch", "page-count-differential", "hidden-text", "overprinted-text", "text-layer-visual-mismatch"]
)
# Risk flags meaning "what the text layer says is not what a human sees" -> feature pdf_visual_mismatch.
VISUAL_MISMATCH_FLAGS: frozenset[str] = frozenset({"hidden-text", "overprinted-text", "text-layer-visual-mismatch"})
# Warning tokens; entries ending in ":" are prefixes followed by a field name (e.g. "multiple-values:iban").
DOCUMENT_WARNINGS: frozenset[str] = frozenset(
    ["network-isolation-unavailable", "text-layer-unreadable", "hidden-text-layer-ignored", "format-characters-removed", "mixed-script-text", "page-text-truncated", "drawn-content-not-read", "rotated-pages-ocr", "deskewed", "overprinted-text", "visual-check-unavailable", "due-date-before-invoice-date", "no-bank-details-found", "text-layer-hidden-candidate:", "text-layer-visual-mismatch:", "text-layer-not-visible:", "visual-check-skipped:", "multiple-values:"]
)
assert VISUAL_MISMATCH_FLAGS <= DOCUMENT_RISK_FLAGS


class ExtractedField(Contract):
    name: FieldName
    value: str  # normalised value (e.g. 6-digit sort code, integer pence, ISO date)
    raw: str  # text as it appeared in the document (bounded)
    confidence: float = Field(ge=0.0, le=1.0)
    source: Literal["text-layer", "ocr"]
    validation: Literal["valid", "invalid", "unchecked"] = "unchecked"
    validation_detail: str | None = None
    page: int | None = Field(default=None, ge=0)
    # Normalised 0..1 (x0, y0, x1, y1) with a TOP-LEFT origin - the pixel frame of the PNG page previews.
    bbox: tuple[float, float, float, float] | None = None
    # Outcome of the text-layer vs rendered-page cross-check (paycheck.document.visual):
    visual_check: Literal["verified", "override", "hidden-candidate", "unconfirmed", "skipped", "not-applicable"] = (
        "not-applicable"
    )

    @field_validator("raw")
    @classmethod
    def _bound_raw(cls, value: str) -> str:
        return value[:512]


class SensitiveRegion(Contract):
    """Where confidential data is printed on a page preview, so the server can black it out (control C32).

    Covers *every* candidate the sandbox saw for a confidential field - not only the value it selected - plus every
    phone number and e-mail address, so redaction does not depend on which candidate won extraction.
    """

    page: int = Field(ge=0)
    bbox: tuple[float, float, float, float]  # normalised 0..1, TOP-LEFT origin (preview pixel frame)
    kind: Literal["sort_code", "account_number", "iban", "account_name", "phone", "email", "bank_block"]


class ExtractionResult(Contract):
    file_sha256: str
    media_type: MediaType
    size_bytes: int = Field(gt=0)
    page_count: int = Field(ge=0)
    triage: PdfTriage | None = None  # None for raster images
    fields: dict[FieldName, ExtractedField] = Field(default_factory=dict)
    phone_numbers: tuple[str, ...] = ()  # every phone number printed on the document (E.164)
    sensitive_regions: tuple[SensitiveRegion, ...] = Field(default=(), max_length=500)
    text_chars: int = 0
    ocr_used: bool = False
    ocr_mean_confidence: float | None = None
    iban_consistent: bool | None = None  # see BankDetails.iban_consistent_with_domestic
    vat_checksum_valid: bool | None = None
    warnings: tuple[str, ...] = ()
    parser_version: str
    duration_ms: int = 0

    def bank_details(self) -> BankDetails:
        def value(name: FieldName) -> str | None:
            f = self.fields.get(name)
            return f.value if f else None

        return BankDetails.from_raw(
            sort_code=value(FieldName.SORT_CODE),
            account_number=value(FieldName.ACCOUNT_NUMBER),
            iban=value(FieldName.IBAN),
            account_name=value(FieldName.ACCOUNT_NAME),
        )

    def amount_pence(self) -> int | None:
        f = self.fields.get(FieldName.TOTAL_AMOUNT)
        # ASCII digits only: str.isdigit() accepts characters such as "²" that int() rejects.
        if f is None or not (f.value.isascii() and f.value.isdigit()) or len(f.value) > 15:
            return None
        return int(f.value)


# ---------------------------------------------------------------------------------------------------
# Ledger history supplied to the feature builder
# ---------------------------------------------------------------------------------------------------


class PriorInvoice(Contract):
    invoice_number: str | None
    invoice_date: date | None
    amount_pence: int
    submitted_at: datetime
    document_producer: str | None = None
    payee_account_key_mac: str | None = None  # blind index (hex) of the payee account, never plaintext


class SupplierHistory(Contract):
    """Everything the feature builder may know about a supplier at the moment an invoice arrives.

    Built by the ledger repository from rows strictly *before* ``InvoiceContext.submitted_at`` so that
    training replay and live scoring see identical, leakage-free history.
    """

    supplier_id: int | None = None  # None => invoice could not be matched to a supplier
    known_domains: tuple[str, ...] = ()
    ledger_vat_number: str | None = None
    ledger_phone_numbers: tuple[str, ...] = ()  # E.164, decrypted in memory only
    active_mandate: BankDetails | None = None
    active_mandate_since: datetime | None = None
    mandate_changes_180d: int = 0
    payee_seen_with_other_supplier: bool = False
    prior_invoices: tuple[PriorInvoice, ...] = ()  # most recent first, at most 100
    known_pdf_producers: tuple[str, ...] = ()


class InvoiceContext(Contract):
    submitted_at: datetime  # timezone-aware (naive datetimes are rejected: ambiguous across DST)
    local_timezone: str = "Europe/London"
    high_value_threshold_pence: int = Field(default=1_000_000, ge=0)  # GBP 10,000; 0 disables the threshold feature

    @field_validator("submitted_at")
    @classmethod
    def _require_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("submitted_at must be timezone-aware")
        return value


# ---------------------------------------------------------------------------------------------------
# Features
# ---------------------------------------------------------------------------------------------------


class FeatureSpec(Contract):
    name: str
    group: Literal["email", "document", "behaviour", "temporal"]
    description: str
    attacker_controllable: bool  # used by the adversarial-evasion evaluation
    reason: ReasonCode | None = None
    # Which direction raises fraud risk: "high" (larger = riskier), "low" (smaller = riskier) or "both"
    # (deviation either way, or no fixed direction). Used by explanations and monotonicity tests.
    risk_polarity: Literal["high", "low", "both"] = "both"
    binary: bool = False  # value is always 0 or 1


_LOW_RISK_POLARITY = frozenset(
    {"dkim_present", "dkim_aligned_pass", "dmarc_policy_strength", "sender_domain_known", "domain_age_log",
     "days_since_mandate_change_log", "extraction_min_conf", "history_count_log"}
)
_BOTH_POLARITY = frozenset(
    {"amount_robust_z", "interval_ratio_log", "spf_pass", "dmarc_pass", "domain_age_unknown", "ocr_used",
     "amount_log10", "hour_sin", "hour_cos"}
)
_NON_BINARY = frozenset(
    {"dmarc_policy_strength", "lookalike_score", "domain_age_log", "header_anomaly_count", "urgency_score",
     "pdf_incremental_updates", "extraction_min_conf", "days_since_mandate_change_log", "mandate_changes_180d",
     "amount_robust_z", "amount_log10", "interval_ratio_log", "history_count_log", "hour_sin", "hour_cos"}
)


def _f(name: str, group: str, description: str, controllable: bool, reason: ReasonCode | None) -> FeatureSpec:
    polarity = "low" if name in _LOW_RISK_POLARITY else "both" if name in _BOTH_POLARITY else "high"
    return FeatureSpec(
        name=name, group=group, description=description, attacker_controllable=controllable, reason=reason,  # type: ignore[arg-type]
        risk_polarity=polarity, binary=name not in _NON_BINARY,  # type: ignore[arg-type]
    )


R = ReasonCode
FEATURE_SPECS: tuple[FeatureSpec, ...] = (
    # --- email provenance -----------------------------------------------------------------------
    _f("spf_pass", "email", "1 if SPF result is pass", True, None),
    _f("spf_fail", "email", "1 if SPF result is fail or softfail", True, R.SPF_FAIL),
    _f("dkim_present", "email", "1 if at least one DKIM-Signature header is present", True, R.DKIM_MISSING),
    _f("dkim_aligned_pass", "email", "1 if a DKIM signature verifies with d= aligned to the From domain", True, R.DKIM_FAIL),
    _f("dmarc_pass", "email", "1 if DMARC evaluates to pass", True, None),
    _f("dmarc_fail", "email", "1 if DMARC evaluates to fail", True, R.DMARC_FAIL),
    _f("dmarc_policy_strength", "email", "none/missing=0, quarantine=0.5, reject=1 for the From org domain", False, R.DMARC_WEAK_POLICY),
    _f("sender_domain_known", "email", "1 if the From org domain is a verified domain of the matched supplier", False, R.SENDER_DOMAIN_UNKNOWN),
    _f("lookalike_score", "email", "0..1 similarity to a known supplier domain when not an exact match", True, R.LOOKALIKE_DOMAIN),
    _f("domain_age_log", "email", "log1p(age in days) of the From domain; 0 when unknown", True, R.NEW_DOMAIN),
    _f("domain_age_unknown", "email", "1 if the From domain age could not be determined", True, None),
    _f("reply_to_mismatch", "email", "1 if Reply-To org domain differs from From org domain", True, R.REPLY_TO_MISMATCH),
    _f("return_path_mismatch", "email", "1 if Return-Path org domain differs from From org domain", True, R.RETURN_PATH_MISMATCH),
    _f("display_name_spoof", "email", "1 if the display name impersonates a supplier or embeds another address", True, R.DISPLAY_NAME_SPOOF),
    _f("free_webmail_sender", "email", "1 if the From domain is a free webmail provider", True, R.FREE_WEBMAIL),
    _f("header_anomaly_count", "email", "count (capped at 5) of structural header anomalies", True, R.HEADER_ANOMALY),
    _f("urgency_score", "email", "0..1 lexicon score for urgency/secrecy/pressure language", True, R.URGENCY_LANGUAGE),
    _f("bank_change_language", "email", "1 if the email body announces changed bank details", True, R.BANK_CHANGE_LANGUAGE),
    _f("email_missing", "email", "1 if no original email accompanied the invoice", True, R.EMAIL_MISSING),
    # --- document forensics ---------------------------------------------------------------------
    _f("pdf_active_content", "document", "1 if JavaScript/Launch/EmbeddedFile/RichMedia/XFA present", True, R.PDF_ACTIVE_CONTENT),
    _f("pdf_incremental_updates", "document", "number of incremental revisions (capped at 5)", True, R.PDF_INCREMENTAL_UPDATE),
    _f("pdf_producer_changed", "document", "1 if Producer is not among the supplier's historical producers", True, R.PDF_PRODUCER_CHANGED),
    _f("pdf_metadata_anomaly", "document", "1 if ModDate-CreationDate > 1 day, ModDate < CreationDate, or either date is > 1 day after submission", True, R.PDF_METADATA_ANOMALY),
    _f("ocr_used", "document", "1 if text came from OCR rather than a text layer", True, None),
    _f("extraction_min_conf", "document", "minimum confidence over extracted bank fields (0 if none)", True, R.OCR_LOW_CONFIDENCE),
    _f("iban_inconsistent", "document", "1 if a GB IBAN contradicts the printed sort code/account", True, R.IBAN_INCONSISTENT),
    _f("vat_invalid", "document", "1 if a VAT number is present and fails HMRC check digits", True, R.VAT_INVALID),
    _f("vat_mismatch_ledger", "document", "1 if invoice and ledger VAT numbers are both present and different", True, R.VAT_MISMATCH),
    _f("phone_mismatch", "document", "1 if the invoice prints phone numbers and none are on file", True, R.PHONE_MISMATCH),
    _f("pdf_visual_mismatch", "document", "1 if the text layer contradicts the rendered page (hidden/overprinted/substituted text)", True, R.PDF_VISUAL_MISMATCH),
    _f("bank_details_invalid", "document", "1 if bank details are printed but fail validation (no usable account identity)", True, R.BANK_DETAILS_INVALID),
    # --- behavioural / ledger -------------------------------------------------------------------
    _f("bank_details_changed", "behaviour", "1 if extracted payee differs from the active verified mandate", True, R.BANK_DETAILS_CHANGED),
    _f("no_active_mandate", "behaviour", "1 if the supplier has no active verified mandate", False, R.NO_ACTIVE_MANDATE),
    _f("days_since_mandate_change_log", "behaviour", "log1p(days since the active mandate took effect); 3650 days if unknown", False, R.RECENT_MANDATE_CHANGE),
    _f("mandate_changes_180d", "behaviour", "mandate changes in the previous 180 days (capped at 5)", False, R.FREQUENT_MANDATE_CHANGES),
    _f("payee_seen_other_supplier", "behaviour", "1 if the payee account is linked to a different supplier", True, R.MULE_ACCOUNT_REUSE),
    _f("amount_robust_z", "behaviour", "(amount - median) / (1.4826 * MAD) over prior invoices, clipped to [-10, 10]", True, R.AMOUNT_ANOMALY),
    _f("amount_log10", "behaviour", "log10(amount in pounds + 1)", True, None),
    _f("amount_near_threshold", "behaviour", "1 if amount is within 10% below the high-value threshold", True, R.THRESHOLD_AVOIDANCE),
    _f("round_amount", "behaviour", "1 if amount is a whole multiple of GBP 100", True, R.ROUND_AMOUNT),
    _f("interval_ratio_log", "behaviour", "log((days since last invoice + 1) / (median interval + 1)); 0 if < 3 priors", True, R.UNUSUAL_INTERVAL),
    _f("invoice_number_anomaly", "behaviour", "1 if invoice number breaks the supplier's pattern or sequence", True, R.INVOICE_NUMBER_ANOMALY),
    _f("duplicate_suspect", "behaviour", "1 if the invoice number repeats, or the same amount recurs within min(7 days, half the usual billing interval)", True, R.DUPLICATE_INVOICE),
    _f("history_count_log", "behaviour", "log1p(number of prior invoices for the supplier)", False, R.NEW_SUPPLIER),
    _f("supplier_unmatched", "behaviour", "1 if no ledger supplier could be matched", True, R.SUPPLIER_UNMATCHED),
    # --- temporal -------------------------------------------------------------------------------
    _f("hour_sin", "temporal", "sin(2*pi*local_hour/24) of submission time", True, None),
    _f("hour_cos", "temporal", "cos(2*pi*local_hour/24) of submission time", True, None),
    _f("weekend", "temporal", "1 if submitted on Saturday or Sunday (local time)", True, R.WEEKEND_SUBMISSION),
    _f("off_hours", "temporal", "1 if submitted outside 07:00-19:00 local time", True, R.OFF_HOURS),
)
del R

FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in FEATURE_SPECS)
FEATURE_INDEX: dict[str, int] = {name: i for i, name in enumerate(FEATURE_NAMES)}
FEATURE_SCHEMA_VERSION = "fs-2"
FEATURE_SCHEMA_HASH: str = hashlib.sha256(
    (FEATURE_SCHEMA_VERSION + "\n" + "\n".join(FEATURE_NAMES)).encode("ascii")
).hexdigest()
assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES)), "duplicate feature names"


class FeatureVector(Contract):
    schema_hash: str = FEATURE_SCHEMA_HASH
    values: tuple[float, ...]

    @field_validator("values")
    @classmethod
    def _check_values(cls, values: tuple[float, ...]) -> tuple[float, ...]:
        if len(values) != len(FEATURE_NAMES):
            raise ValueError(f"expected {len(FEATURE_NAMES)} feature values, got {len(values)}")
        for v in values:
            if v != v or v in (float("inf"), float("-inf")):  # NaN / inf are never valid
                raise ValueError("feature values must be finite")
        return values

    def as_dict(self) -> dict[str, float]:
        return dict(zip(FEATURE_NAMES, self.values, strict=True))

    def get(self, name: str) -> float:
        return self.values[FEATURE_INDEX[name]]


# ---------------------------------------------------------------------------------------------------
# Risk assessment
# ---------------------------------------------------------------------------------------------------


class RuleHit(Contract):
    rule_id: str  # e.g. "R1_BANK_CHANGE"
    reason: ReasonCode
    floor: int = Field(ge=0, le=100)  # minimum final score this rule imposes
    hold: bool  # whether the rule forces an out-of-band verification hold
    acknowledgement_required: bool = False  # stage-2 approver must explicitly acknowledge


class ReasonDetail(Contract):
    code: ReasonCode
    # rule: floor/100 · model: signed Saabas contribution (probability space for RF, log-odds for GB)
    # · ML_HIGH_RISK: the calibrated probability · ANOMALY_OUTLIER: the anomaly score
    contribution: float
    source: Literal["rule", "model", "anomaly"]
    detail: str = ""  # PII-free supplementary text


class RiskAssessment(Contract):
    score: int = Field(ge=0, le=100)
    band: RiskBand
    ml_probability: float | None = Field(default=None, ge=0.0, le=1.0)  # None in rules-only mode
    anomaly_score: float | None = None  # higher = more anomalous, 0..1
    anomaly_flag: bool = False
    rule_floor: int = Field(ge=0, le=100)
    ml_score: int | None = Field(default=None, ge=0, le=100)  # round-half-even(100 * ml_probability)
    hold_threshold_applied: int | None = Field(default=None, ge=0, le=100)  # threshold that decided the ML hold
    hold_required: bool
    rule_hits: tuple[RuleHit, ...] = ()
    reasons: tuple[ReasonDetail, ...] = ()  # sorted by importance, most important first
    contributions: dict[str, float] = Field(default_factory=dict)  # per-feature model contributions
    model_id: str | None = None
    model_sha256: str | None = None
    scorer: Literal["native", "python", "rules-only"]
    acknowledgements_required: tuple[ReasonCode, ...] = ()
