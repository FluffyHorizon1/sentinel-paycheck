"""Builders for the contract objects consumed by the feature builder (test helpers only).

Defaults describe a *genuine* invoice from a well-established supplier (Acme, supplier 7) so that each
test overrides only the attribute it is about. All identifiers are fictional (see docs/specs/FIXTURES.md).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from paycheck.banking import BankDetails
from paycheck.contracts import (
    AuthResult,
    DkimSignatureOutcome,
    DmarcOutcome,
    DmarcPolicy,
    DomainIntel,
    ExtractedField,
    ExtractionResult,
    FieldName,
    HeaderFindings,
    InvoiceContext,
    LookalikeMatch,
    MediaType,
    PdfTriage,
    PriorInvoice,
    ProvenanceReport,
    SpfOutcome,
    SupplierHistory,
)
from paycheck.features import feature_dict

SUPPLIER_ID = 7
# Tuesday 10 June 2025, 10:30 UTC = 11:30 BST.
T0 = datetime(2025, 6, 10, 10, 30, tzinfo=UTC)
SORT_CODE = "601613"
ACCOUNT = "31926819"
IBAN = "GB29NWBK60161331926819"  # embeds SORT_CODE / ACCOUNT
OTHER_ACCOUNT = "55779911"
LEDGER_VAT = "GB980780684"
LEDGER_PHONE = "+441752000101"


def headers(**overrides: Any) -> HeaderFindings:
    values: dict[str, Any] = {
        "from_address": "accounts@acme-supplies.example",
        "from_domain": "acme-supplies.example",
        "from_org_domain": "acme-supplies.example",
    }
    values.update(overrides)
    return HeaderFindings(**values)


def provenance(
    *,
    spf: AuthResult = AuthResult.PASS,
    dkim: tuple[DkimSignatureOutcome, ...] | None = None,
    dmarc: DmarcOutcome | None = None,
    header_findings: HeaderFindings | None = None,
    lookalike: LookalikeMatch | None = None,
    age_days: int | None = 5000,
    domain_intel: DomainIntel | str | None = "default",
    matched_supplier_id: int | None = SUPPLIER_ID,
) -> ProvenanceReport:
    if dkim is None:
        dkim = (DkimSignatureOutcome(result=AuthResult.PASS, domain="acme-supplies.example", from_signed=True),)
    if dmarc is None:
        dmarc = DmarcOutcome(
            result=AuthResult.PASS,
            from_domain="acme-supplies.example",
            org_domain="acme-supplies.example",
            record_found=True,
            policy=DmarcPolicy.REJECT,
            pct=100,
            spf_aligned=True,
            dkim_aligned=True,
        )
    if domain_intel == "default":
        intel = DomainIntel(domain="acme-supplies.example", age_days=age_days, source="fixture")
    else:
        intel = domain_intel
    return ProvenanceReport(
        message_sha256="ab" * 32,
        spf=SpfOutcome(result=spf, domain="acme-supplies.example"),
        dkim=dkim,
        dmarc=dmarc,
        headers=header_findings or headers(),
        lookalike=lookalike,
        domain_intel=intel,  # type: ignore[arg-type]
        matched_supplier_id=matched_supplier_id,
        analysed_at=T0,
        analyser_version="test",
    )


def dmarc(**overrides: Any) -> DmarcOutcome:
    values: dict[str, Any] = {
        "result": AuthResult.PASS,
        "from_domain": "acme-supplies.example",
        "org_domain": "acme-supplies.example",
        "record_found": True,
        "policy": DmarcPolicy.REJECT,
        "pct": 100,
        "spf_aligned": True,
        "dkim_aligned": True,
    }
    values.update(overrides)
    return DmarcOutcome(**values)


def field(
    name: FieldName, value: str, confidence: float = 0.99, source: str = "text-layer", validation: str = "unchecked"
) -> ExtractedField:
    return ExtractedField(
        name=name, value=value, raw=value, confidence=confidence, source=source, validation=validation  # type: ignore[arg-type]
    )


def default_fields() -> dict[FieldName, ExtractedField]:
    return {
        FieldName.INVOICE_NUMBER: field(FieldName.INVOICE_NUMBER, "ACM-1013"),
        FieldName.TOTAL_AMOUNT: field(FieldName.TOTAL_AMOUNT, "125000"),
        FieldName.SORT_CODE: field(FieldName.SORT_CODE, SORT_CODE),
        FieldName.ACCOUNT_NUMBER: field(FieldName.ACCOUNT_NUMBER, ACCOUNT),
        FieldName.VAT_NUMBER: field(FieldName.VAT_NUMBER, LEDGER_VAT),
    }


def triage(**overrides: Any) -> PdfTriage:
    values: dict[str, Any] = {
        "pdf_version": "1.7",
        "page_count": 1,
        "producer": "Xero",
        "creation_date": T0 - timedelta(hours=2),
        "mod_date": T0 - timedelta(hours=2),
    }
    values.update(overrides)
    return PdfTriage(**values)


def extraction(
    *,
    fields: dict[FieldName, ExtractedField] | None = None,
    pdf: PdfTriage | str | None = "default",
    **overrides: Any,
) -> ExtractionResult:
    values: dict[str, Any] = {
        "file_sha256": "cd" * 32,
        "media_type": MediaType.PDF,
        "size_bytes": 2048,
        "page_count": 1,
        "triage": triage() if pdf == "default" else pdf,
        "fields": default_fields() if fields is None else fields,
        "phone_numbers": (LEDGER_PHONE,),
        "text_chars": 900,
        "iban_consistent": None,
        "vat_checksum_valid": True,
        "parser_version": "test",
    }
    values.update(overrides)
    return ExtractionResult(**values)


def with_fields(**changes: str | None) -> dict[FieldName, ExtractedField]:
    """Default fields with some values replaced (``None`` removes the field)."""
    fields = default_fields()
    for key, value in changes.items():
        name = FieldName(key)
        if value is None:
            fields.pop(name, None)
        else:
            fields[name] = field(name, value)
    return fields


def priors(
    n: int,
    *,
    last: datetime = T0 - timedelta(days=30),
    interval_days: float = 30.0,
    amount: int | list[int] = 125000,
    prefix: str = "ACM-",
    first_seq: int = 1012,
    step: int = 1,
    producer: str | None = "Xero",
) -> tuple[PriorInvoice, ...]:
    """``n`` prior invoices, most recent first; the most recent is ``prefix + first_seq``."""
    amounts = amount if isinstance(amount, list) else [amount] * n
    rows = []
    for i in range(n):
        submitted = last - timedelta(days=interval_days * i)
        rows.append(
            PriorInvoice(
                invoice_number=f"{prefix}{first_seq - step * i}",
                invoice_date=submitted.date(),
                amount_pence=amounts[i],
                submitted_at=submitted,
                document_producer=producer,
            )
        )
    return tuple(rows)


def history(**overrides: Any) -> SupplierHistory:
    values: dict[str, Any] = {
        "supplier_id": SUPPLIER_ID,
        "known_domains": ("acme-supplies.example",),
        "ledger_vat_number": LEDGER_VAT,
        "ledger_phone_numbers": (LEDGER_PHONE,),
        "active_mandate": BankDetails.from_raw(sort_code=SORT_CODE, account_number=ACCOUNT),
        "active_mandate_since": T0 - timedelta(days=400),
        "prior_invoices": priors(12),
        "known_pdf_producers": ("Xero",),
    }
    values.update(overrides)
    return SupplierHistory(**values)


def context(submitted_at: datetime = T0, **overrides: Any) -> InvoiceContext:
    return InvoiceContext(submitted_at=submitted_at, **overrides)


def features(
    *,
    provenance_report: ProvenanceReport | str | None = "default",
    extraction_result: ExtractionResult | None = None,
    supplier_history: SupplierHistory | None = None,
    invoice_context: InvoiceContext | None = None,
) -> dict[str, float]:
    return feature_dict(
        provenance=provenance() if provenance_report == "default" else provenance_report,  # type: ignore[arg-type]
        extraction=extraction_result or extraction(),
        history=supplier_history or history(),
        context=invoice_context or context(),
    )


__all__ = [
    "ACCOUNT",
    "IBAN",
    "LEDGER_PHONE",
    "LEDGER_VAT",
    "OTHER_ACCOUNT",
    "SORT_CODE",
    "SUPPLIER_ID",
    "T0",
    "context",
    "default_fields",
    "dmarc",
    "extraction",
    "features",
    "field",
    "headers",
    "history",
    "priors",
    "provenance",
    "triage",
    "with_fields",
]
