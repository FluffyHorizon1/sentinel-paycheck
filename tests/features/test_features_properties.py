"""Property-based tests (Hypothesis): finiteness, documented ranges, determinism, prior-order invariance."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

from feature_factories import ACCOUNT, IBAN, OTHER_ACCOUNT, SORT_CODE, T0
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from paycheck.banking import BankDetails
from paycheck.contracts import (
    DOCUMENT_RISK_FLAGS,
    FEATURE_NAMES,
    FEATURE_SPECS,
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
from paycheck.features import build_features, feature_dict

LOG_MAX_DAYS = math.log1p(36500)
CONTINUOUS_BOUNDS: dict[str, tuple[float, float]] = {
    "dmarc_policy_strength": (0.0, 1.0),
    "lookalike_score": (0.0, 1.0),
    "domain_age_log": (0.0, LOG_MAX_DAYS),
    "header_anomaly_count": (0.0, 5.0),
    "urgency_score": (0.0, 1.0),
    "pdf_incremental_updates": (0.0, 5.0),
    "extraction_min_conf": (0.0, 1.0),
    "days_since_mandate_change_log": (0.0, LOG_MAX_DAYS),
    "mandate_changes_180d": (0.0, 5.0),
    "amount_robust_z": (-10.0, 10.0),
    "amount_log10": (0.0, math.log10(1e15 / 100 + 1)),
    "interval_ratio_log": (-math.log(36501.0), math.log(36501.0)),
    "history_count_log": (0.0, math.log1p(50)),
    "hour_sin": (-1.0, 1.0),
    "hour_cos": (-1.0, 1.0),
}
# Which features are binary comes from the contract (FeatureSpec.binary); only the ranges of the
# continuous ones are documented here, and the two must partition the schema exactly.
BINARY = [spec.name for spec in FEATURE_SPECS if spec.binary]
RISK_FLAGS = sorted(DOCUMENT_RISK_FLAGS)
PROPERTY_SETTINGS = settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow], database=None)

days = st.floats(min_value=-5000.0, max_value=5000.0, allow_nan=False, allow_infinity=False)
small_text = st.text(alphabet=st.characters(codec="utf-8", exclude_categories=("Cs",)), max_size=24)
invoice_numbers = st.one_of(
    st.none(),
    small_text,
    st.builds(
        lambda prefix, n, width: f"{prefix}{n:0{width}d}",
        st.sampled_from(["", "ACM-", "INV/2025/", "SI-", "x "]),
        st.integers(min_value=0, max_value=10**7),
        st.integers(min_value=1, max_value=9),
    ),
)
producers = st.one_of(
    st.none(), st.sampled_from(["Xero", "Xero 2.1", "LibreOffice 7.5", "Nitro Pro 13", "1.0", "  "]), small_text
)
moments = st.builds(lambda d: T0 + timedelta(days=d), days)
naive_or_aware = st.one_of(moments, st.builds(lambda d: (T0 + timedelta(days=d)).replace(tzinfo=None), days))


@st.composite
def prior_invoices(draw: st.DrawFn) -> tuple[PriorInvoice, ...]:
    count = draw(st.integers(min_value=0, max_value=12))
    return tuple(
        PriorInvoice(
            invoice_number=draw(invoice_numbers),
            invoice_date=None,
            amount_pence=draw(st.integers(min_value=0, max_value=10**10)),
            submitted_at=draw(moments) - timedelta(days=5001),
            document_producer=draw(producers),
        )
        for _ in range(count)
    )


VALIDATION = st.sampled_from(["valid", "invalid", "unchecked"])


def _field(name: FieldName, value: str, confidence: float, validation: str = "unchecked") -> ExtractedField:
    return ExtractedField(name=name, value=value, raw=value, confidence=confidence, source="ocr", validation=validation)  # type: ignore[arg-type]


@st.composite
def extractions(draw: st.DrawFn) -> ExtractionResult:
    fields: dict[FieldName, ExtractedField] = {}
    conf = st.floats(min_value=0.0, max_value=1.0)
    if draw(st.booleans()):
        fields[FieldName.TOTAL_AMOUNT] = _field(
            FieldName.TOTAL_AMOUNT, draw(st.one_of(st.integers(0, 10**15).map(str), small_text)), draw(conf)
        )
    if draw(st.booleans()):
        fields[FieldName.INVOICE_NUMBER] = _field(FieldName.INVOICE_NUMBER, draw(invoice_numbers) or "", draw(conf))
    if draw(st.booleans()):
        sort_code = draw(st.sampled_from([SORT_CODE, "12345", "", "40-11-62"]))
        account = draw(st.sampled_from([ACCOUNT, OTHER_ACCOUNT, "12"]))
        fields[FieldName.SORT_CODE] = _field(FieldName.SORT_CODE, sort_code, draw(conf), draw(VALIDATION))
        fields[FieldName.ACCOUNT_NUMBER] = _field(FieldName.ACCOUNT_NUMBER, account, draw(conf), draw(VALIDATION))
    if draw(st.booleans()):
        iban = draw(st.sampled_from([IBAN, "DE89370400440532013000", "GB00XXXX"]))
        fields[FieldName.IBAN] = _field(FieldName.IBAN, iban, draw(conf), draw(VALIDATION))
    if draw(st.booleans()):
        vat = draw(st.sampled_from(["GB980780684", "GB123456789", "junk"]))
        fields[FieldName.VAT_NUMBER] = _field(FieldName.VAT_NUMBER, vat, draw(conf))
    triage = None
    if draw(st.booleans()):
        triage = PdfTriage(
            has_javascript=draw(st.booleans()),
            has_launch=draw(st.booleans()),
            incremental_updates=draw(st.integers(min_value=-3, max_value=50)),
            producer=draw(producers),
            creation_date=draw(st.one_of(st.none(), naive_or_aware)),
            mod_date=draw(st.one_of(st.none(), naive_or_aware)),
            risk_flags=tuple(draw(st.lists(st.sampled_from(RISK_FLAGS), max_size=4, unique=True))),
        )
    return ExtractionResult(
        file_sha256="ef" * 32,
        media_type=MediaType.PDF if triage is not None else MediaType.PNG,
        size_bytes=1,
        page_count=1,
        triage=triage,
        fields=fields,
        phone_numbers=tuple(
            draw(st.lists(st.sampled_from(["+441752000101", "+447700900123", "07700 900123", "garbage"]), max_size=3))
        ),
        ocr_used=draw(st.booleans()),
        iban_consistent=draw(st.sampled_from([None, True, False])),
        vat_checksum_valid=draw(st.sampled_from([None, True, False])),
        parser_version="prop",
    )


@st.composite
def provenances(draw: st.DrawFn) -> ProvenanceReport | None:
    if draw(st.booleans()):
        return None
    lookalike = None
    if draw(st.booleans()):
        lookalike = LookalikeMatch(
            candidate_domain="a.example",
            reference_domain="b.example",
            edit_distance=1,
            similarity=draw(st.floats(0.0, 1.0)),
            score=draw(st.floats(0.0, 1.0)),
        )
    intel = None
    if draw(st.booleans()):
        intel = DomainIntel(domain="a.example", age_days=draw(st.one_of(st.none(), st.integers(-(10**4), 10**7))))
    return ProvenanceReport(
        message_sha256="00" * 32,
        spf=SpfOutcome(result=draw(st.sampled_from(list(AuthResult)))),
        dkim=tuple(DkimSignatureOutcome(result=draw(st.sampled_from(list(AuthResult)))) for _ in range(draw(st.integers(0, 2)))),
        dmarc=DmarcOutcome(
            result=draw(st.sampled_from(list(AuthResult))),
            record_found=draw(st.booleans()),
            policy=draw(st.one_of(st.none(), st.sampled_from(list(DmarcPolicy)))),
            effective_policy=draw(st.one_of(st.none(), st.sampled_from(list(DmarcPolicy)))),
            pct=draw(st.integers(-50, 300)),
            dkim_aligned=draw(st.booleans()),
        ),
        headers=HeaderFindings(
            from_reply_to_mismatch=draw(st.booleans()),
            display_name_contains_address=draw(st.booleans()),
            anomaly_count=draw(st.integers(-5, 40)),
            urgency_score=draw(st.floats(0.0, 1.0)),
            bank_change_language=draw(st.booleans()),
        ),
        lookalike=lookalike,
        domain_intel=intel,
        matched_supplier_id=draw(st.sampled_from([None, 7, 8])),
        analysed_at=T0,
        analyser_version="prop",
    )


@st.composite
def histories(draw: st.DrawFn) -> SupplierHistory:
    domestic = BankDetails.from_raw(sort_code=SORT_CODE, account_number=ACCOUNT)
    mandate = draw(st.sampled_from([None, BankDetails(), domestic, BankDetails.from_raw(iban=IBAN)]))
    return SupplierHistory(
        supplier_id=draw(st.sampled_from([None, 7])),
        ledger_vat_number=draw(st.sampled_from([None, "GB980780684"])),
        ledger_phone_numbers=tuple(draw(st.lists(st.sampled_from(["+441752000101", "+447700900123"]), max_size=2))),
        active_mandate=mandate,
        active_mandate_since=draw(st.one_of(st.none(), naive_or_aware)),
        mandate_changes_180d=draw(st.integers(-5, 50)),
        payee_seen_with_other_supplier=draw(st.booleans()),
        prior_invoices=draw(prior_invoices()),
        known_pdf_producers=tuple(draw(st.lists(producers.filter(lambda p: p is not None), max_size=3))),
    )


contexts = st.builds(
    lambda d, tz, threshold: InvoiceContext(
        submitted_at=(T0 + timedelta(days=d)).astimezone(UTC), local_timezone=tz, high_value_threshold_pence=threshold
    ),
    days,
    st.sampled_from(["Europe/London", "UTC", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe"]),
    st.integers(min_value=0, max_value=10**9),
)


def test_binary_flags_and_ranges_partition_the_schema():
    assert set(BINARY) | set(CONTINUOUS_BOUNDS) == set(FEATURE_NAMES)
    assert not set(BINARY) & set(CONTINUOUS_BOUNDS)


@PROPERTY_SETTINGS
@given(provenance=provenances(), extraction=extractions(), history=histories(), context=contexts)
def test_features_are_finite_and_within_documented_ranges(provenance, extraction, history, context):
    values = feature_dict(provenance=provenance, extraction=extraction, history=history, context=context)
    assert list(values) == list(FEATURE_NAMES)
    for name, value in values.items():
        assert math.isfinite(value), name
    for name in BINARY:
        assert values[name] in (0.0, 1.0), name
    for name, (low, high) in CONTINUOUS_BOUNDS.items():
        assert low - 1e-12 <= values[name] <= high + 1e-12, (name, values[name])
    assert math.isclose(values["hour_sin"] ** 2 + values["hour_cos"] ** 2, 1.0, rel_tol=1e-9)
    if provenance is None:
        assert values["email_missing"] == 1.0 and values["domain_age_unknown"] == 1.0
    assert not (values["spf_pass"] and values["spf_fail"])
    assert not (values["dmarc_pass"] and values["dmarc_fail"])
    assert not (values["bank_details_changed"] and values["no_active_mandate"])
    if extraction.bank_details().is_empty():  # an unusable payee is never "changed" - it is invalid instead
        assert values["bank_details_changed"] == 0.0
        assert values["bank_details_invalid"] == float(
            any(name in extraction.fields for name in (FieldName.SORT_CODE, FieldName.ACCOUNT_NUMBER, FieldName.IBAN))
        )


@PROPERTY_SETTINGS
@given(provenance=provenances(), extraction=extractions(), history=histories(), context=contexts, data=st.data())
def test_prior_order_does_not_matter(provenance, extraction, history, context, data):
    shuffled = data.draw(st.permutations(history.prior_invoices))
    reordered = history.model_copy(update={"prior_invoices": tuple(shuffled)})
    first = build_features(provenance=provenance, extraction=extraction, history=history, context=context)
    second = build_features(provenance=provenance, extraction=extraction, history=reordered, context=context)
    assert first == second


@PROPERTY_SETTINGS
@given(provenance=provenances(), extraction=extractions(), history=histories(), context=contexts)
def test_builder_is_deterministic(provenance, extraction, history, context):
    first = build_features(provenance=provenance, extraction=extraction, history=history, context=context)
    second = build_features(provenance=provenance, extraction=extraction, history=history, context=context)
    assert first.values == second.values
    assert first.schema_hash == second.schema_hash


def test_naive_pdf_and_mandate_dates_never_raise():
    naive = datetime(2025, 1, 1, 12, 0)
    history = SupplierHistory(supplier_id=7, active_mandate_since=naive)
    extraction = ExtractionResult(
        file_sha256="ef" * 32,
        media_type=MediaType.PDF,
        size_bytes=1,
        page_count=1,
        triage=PdfTriage(creation_date=naive, mod_date=T0),
        parser_version="prop",
    )
    values = feature_dict(provenance=None, extraction=extraction, history=history, context=InvoiceContext(submitted_at=T0))
    assert values["pdf_metadata_anomaly"] == 1.0  # modified ~160 days after creation
