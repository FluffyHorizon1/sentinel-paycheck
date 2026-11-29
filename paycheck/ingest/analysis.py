"""The analysis core shared by upload, re-analysis and field correction.

Given the sandbox's :class:`~paycheck.contracts.ExtractionResult` and the provenance analyser's
:class:`~paycheck.contracts.ProvenanceReport` for one invoice, :func:`assess_invoice` (inside the caller's
transaction, with the invoice row locked):

1. matches the supplier (:func:`paycheck.ledger.match_supplier`);
2. resolves the **payee mandate** - the account the money would actually go to:

   ====================================================  ===========================================================
   incoming (printed) details                             payee
   ====================================================  ===========================================================
   equal to the supplier's ACTIVE mandate                 that ACTIVE mandate
   different from it, or the supplier has none            a PROPOSED mandate (source INVOICE, encrypted, next version;
                                                          an existing PROPOSED mandate for the same account is reused)
   none printed (or none usable), ACTIVE mandate exists   the ACTIVE mandate (money can only go to verified details)
   none printed and no mandate / supplier unmatched       none (``payee_mandate_id`` NULL: cannot be paid)
   ====================================================  ===========================================================

   Policy floor P-1: an invoice whose payee is a PROPOSED mandate is always held for an out-of-band call-back,
   whatever the risk engine says (R1/R2 normally hold it anyway). This is what makes the call-back control
   (T03/C06) independent of the model and of future rule changes; DB-8 and the batch-item trigger (DB-5) enforce
   the same property in SQL (an unverified mandate can neither be activated without a confirmed call-back nor be
   paid).

   Only a *verified* ACTIVE mandate counts (finding F1): one whose signed activation does not verify
   (:func:`paycheck.policy.activation.activation_problems`) is treated as no mandate - the invoice is held, the
   incoming details become a new proposal, the behavioural history sees no mandate (R2) - and
   ``security.signature_invalid`` is appended.

   Policy floor P-2 (finding F3): an invoice whose payee is an ACTIVE mandate that has **never been paid** is held
   too, with reason ``UNPROVEN_MANDATE`` that the checker must acknowledge. "Paid" means a BATCHED historical import
   or an item of a payment batch whose manifest signature verifies (round 2, variant A:
   :func:`paycheck.ledger.repository.mandate_paid_before`) - never an invoice state or batch row the application
   role could write. That catches supplier-page (manual/onboarding) activations and ghost suppliers at their first
   payment. P-1 and P-2 holds need two independent, signed call-backs (findings F4/N1, :mod:`paycheck.policy.records`).

   Policy floor R3-1 (round 3, the e-mail compromise sequence "call our new number", then new bank details): an
   invoice held by P-1 or P-2 whose supplier's call-back numbers changed - any number proposed, verified or retired -
   within ``callback_number_change_window_days`` (default 30, 0 disables) before the upload also carries
   ``CALLBACK_NUMBER_RECENTLY_CHANGED`` (critical), which the checker must acknowledge. A policy floor, not a model
   feature (the feature schema is unchanged); stage 2 and export re-derive it, so a number changed after the analysis
   is caught too (:mod:`paycheck.policy.acknowledgements`).

   Policy floor "DMARC temperror" (round 3, stream B): an invoice whose e-mail names a known supplier as its sender
   (the provenance match, R3's ``sender_domain_known``) while DMARC could not be evaluated - the ``_dmarc`` lookup
   failed temporarily, ``DMARC_TEMPERROR`` - is held for a call-back; no acknowledgement. The feature vector cannot
   tell a temporary error from "no record" (``dmarc_fail = 0`` for both), so R3 never fired for a spoof sent from a
   supplier (sub)domain whose policy lookup fails. Again a floor, not a feature. The price is availability: while
   the resolver is failing, every e-mailed invoice from a known sender waits for a call-back (uploads without an
   e-mail and senders that match no supplier are unaffected).

   Policy floor "DMARC permerror" (round 3, integration review): DMARC ends in a permanent error when the From
   header cannot be evaluated - several mailboxes in one From (RFC 7489 section 6.6.1), no usable From domain, or
   the analyser's fail-closed fallback. Provenance reports that as ``DMARC_FAIL``, but the frozen feature
   ``dmarc_fail`` means "result == fail", so adding a second mailbox to a spoofed From stepped around R3. Such an
   invoice is now held and the checker must acknowledge ``DMARC_FAIL`` (as under R3), whichever mailbox the
   analyser took as the sender. A From with several mailboxes is legal but practically unused for invoices, and
   neither synthetic corpus contains one, so the floor costs no genuine traffic there.

   Mandates proposed while an operator corrects fields are attributed to that operator (``proposer_id``, F5).
4. An e-mail vouches only for its own attachments (finding F9): when the provenance report lists attachment
   digests and the document is not among them, the e-mail is ignored for matching and features (``provenance``
   ``None``) and reason ``DOCUMENT_NOT_IN_EMAIL`` is added. An empty list (older analyser) means "unknown" and
   changes nothing.
3. builds leakage-free history *as of the invoice's ``submitted_at``* and the feature vector, scores it with the
   signed model (or rules only) and persists the assessment (with the policy reasons of P-2 and F9).

Evidence rows are written once per artefact (``document_analysis`` per stored file, ``email_authentication`` per
message; byte-identical re-uploads reuse them). Both are PII-free: field values are never copied into
``document_analysis.evidence`` (only confidences, validation outcomes and positions), and the provenance snapshot
omits the sender's address and display name (kept, purgeably, in ``email_message``).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any, Literal

import psycopg
from psycopg.types.json import Jsonb

from paycheck.banking import BankDetails, gb_vat_checksum_valid, normalise_vat_number
from paycheck.contracts import (
    AuthResult,
    ExtractedField,
    ExtractionResult,
    FeatureVector,
    FieldName,
    InvoiceContext,
    InvoiceState,
    ProvenanceReport,
    ReasonCode,
    ReasonDetail,
    RiskAssessment,
)
from paycheck.crypto.blind_index import bank_account_index
from paycheck.db.repositories import execute, fetch_one
from paycheck.errors import StateConflict
from paycheck.features import build_features
from paycheck.ledger import repository as repo
from paycheck.ledger.history import history_for
from paycheck.ledger.matching import MatchMethod, match_supplier
from paycheck.policy.activation import activation_problems, activation_verified
from paycheck.policy.assessment import persist_assessment, supersede_assessment
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.contact_statement import contact_attested
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow, check_transition
from paycheck.risk import assess

PayeeKind = Literal["active", "proposed", "none"]


# ----------------------------------------------------------------------------------------------- evidence
def document_evidence(extraction: ExtractionResult) -> dict[str, Any]:
    """The extraction without any field value or printed phone number (no PII in the evidence column)."""
    data = extraction.model_dump(mode="json")
    data["fields"] = {
        name: {key: value for key, value in body.items() if key not in ("value", "raw")}
        for name, body in data.get("fields", {}).items()
    }
    data["phone_numbers"] = []
    data["phone_number_count"] = len(extraction.phone_numbers)
    return data


def provenance_evidence(report: ProvenanceReport) -> dict[str, Any]:
    """The full provenance verdict minus the sender identity (address, display name)."""
    redacted = report.model_copy(update={"headers": report.headers.model_copy(update={"from_address": None,
                                                                                         "from_display_name": None})})
    return redacted.model_dump(mode="json")


def insert_document_analysis(conn: psycopg.Connection[Any], *, file_id: int, extraction: ExtractionResult,
                             analysed_at: datetime) -> None:
    triage = extraction.triage
    execute(
        conn,
        "INSERT INTO document_analysis (file_id, page_count, ocr_used, ocr_mean_confidence, text_chars, pdf_producer, "
        "pdf_incremental_updates, pdf_active_content, evidence, parser_version, duration_ms, analysed_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (file_id) DO NOTHING",
        (file_id, extraction.page_count, extraction.ocr_used, extraction.ocr_mean_confidence, extraction.text_chars,
         triage.producer[:256] if triage and triage.producer else None,
         triage.incremental_updates if triage else None, triage.active_content if triage else None,
         Jsonb(document_evidence(extraction)), extraction.parser_version, max(0, extraction.duration_ms), analysed_at),
    )


def _dkim_summary(report: ProvenanceReport) -> tuple[str, str | None]:
    if not report.dkim:
        return AuthResult.NONE.value, None
    for signature in report.dkim:
        if signature.result is AuthResult.PASS:
            return AuthResult.PASS.value, signature.domain
    first = report.dkim[0]
    return first.result.value, first.domain


def dmarc_policy_of(report: ProvenanceReport) -> str | None:
    policy = report.dmarc.effective_policy or report.dmarc.policy
    return policy.value if policy is not None else None


def insert_email_authentication(conn: psycopg.Connection[Any], *, message_id: int, report: ProvenanceReport) -> None:
    dkim_result, dkim_domain = _dkim_summary(report)
    lookalike = report.lookalike
    execute(
        conn,
        "INSERT INTO email_authentication (message_id, spf_result, spf_domain, dkim_result, dkim_domain, dmarc_result, "
        "dmarc_policy, dmarc_spf_aligned, dmarc_dkim_aligned, lookalike_reference_domain, lookalike_score, "
        "domain_age_days, evidence, analyser_version, analysed_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (message_id) DO NOTHING",
        (message_id, report.spf.result.value, report.spf.domain, dkim_result, dkim_domain, report.dmarc.result.value,
         dmarc_policy_of(report), report.dmarc.spf_aligned, report.dmarc.dkim_aligned,
         lookalike.reference_domain if lookalike else None, lookalike.score if lookalike else None,
         report.domain_intel.age_days if report.domain_intel else None, Jsonb(provenance_evidence(report)),
         report.analyser_version, report.analysed_at),
    )


def stored_provenance(conn: psycopg.Connection[Any], message_id: int | None) -> ProvenanceReport | None:
    """The provenance verdict recorded at arrival (re-assessment re-uses it: the raw e-mail may be purged, and
    the DNS/registry state at arrival is the relevant one)."""
    if message_id is None:
        return None
    row = fetch_one(conn, "SELECT evidence FROM email_authentication WHERE message_id = %s", (message_id,))
    if row is None:
        return None
    return ProvenanceReport.model_validate(row["evidence"])


# ----------------------------------------------------------------------------------------------- terms
@dataclass(frozen=True)
class InvoiceTerms:
    invoice_number: str | None
    invoice_date: date | None
    due_date: date | None
    currency: str
    amount_pence: int | None
    document_producer: str | None


def _date(extraction: ExtractionResult, name: FieldName) -> date | None:
    found = extraction.fields.get(name)
    if found is None:
        return None
    try:
        return date.fromisoformat(found.value)
    except ValueError:
        return None


def terms_from_extraction(extraction: ExtractionResult) -> InvoiceTerms:
    number = extraction.fields.get(FieldName.INVOICE_NUMBER)
    currency = extraction.fields.get(FieldName.CURRENCY)
    amount = extraction.amount_pence()
    producer = extraction.triage.producer if extraction.triage else None
    return InvoiceTerms(
        invoice_number=number.value[:64] if number else None,
        invoice_date=_date(extraction, FieldName.INVOICE_DATE),
        due_date=_date(extraction, FieldName.DUE_DATE),
        currency=currency.value if currency and len(currency.value) == 3 and currency.value.isalpha()
        and currency.value.isupper() else "GBP",
        amount_pence=amount if amount is not None and 0 < amount < 100_000_000_000 else None,
        document_producer=producer[:256] if producer else None,
    )


# ----------------------------------------------------------------------------------------------- payee
@dataclass(frozen=True)
class PayeeResolution:
    mandate_id: int | None
    kind: PayeeKind
    changed: bool  # incoming details are not the supplier's verified (ACTIVE) mandate
    unproven: bool = False  # ACTIVE payee never paid before (policy P-2)

    @property
    def requires_callback(self) -> bool:
        return self.kind == "proposed" or self.unproven


def resolve_payee(
    conn: psycopg.Connection[Any],
    context: WorkflowContext,
    *,
    invoice: InvoiceRow,
    supplier_id: int | None,
    incoming: BankDetails,
    events: AuditEvents,
    at: datetime,
    proposer_id: int | None = None,
) -> PayeeResolution:
    """Decide which mandate the invoice would pay (table in the module docstring). ``proposer_id`` (default: the
    uploader) is recorded as the proposer of a new mandate - the operator who typed the details when correcting."""
    if supplier_id is None:
        return PayeeResolution(None, "none", changed=not incoming.is_empty())
    # Lock order invoice -> supplier (as in stage-2 activation): concurrent analyses of the same new details then
    # find each other's proposal instead of creating two, and mandate activation cannot interleave.
    repo.get_supplier(conn, supplier_id, for_update=True)
    active = repo.active_mandate(conn, supplier_id)
    if active is not None:
        problems = activation_problems(conn, context, active)
        if problems:  # F1: an activation that does not verify is no mandate at all
            codes: list[str | int | bool | None] = list(problems)
            events.add("security.signature_invalid", actor_user_id=None, object_type="mandate",
                       object_id=active.public_id,
                       details={"problems": codes, "stage": "ingestion", "invoice_id": invoice.public_id})
            active = None

    def verified_active(mandate: repo.MandateRow) -> PayeeResolution:
        # P-2: "paid" only by a historical import or a batch whose manifest signature verifies (round 2, variant A).
        unproven = not repo.mandate_paid_before(conn, context.keyring, mandate.mandate_id,
                                                excluding_invoice_id=invoice.invoice_id)
        return PayeeResolution(mandate.mandate_id, "active", False, unproven=unproven)

    if incoming.is_empty():
        return verified_active(active) if active else PayeeResolution(None, "none", False)
    if active is not None and incoming.same_account_as(repo.decrypt_mandate(context.keyring, active)):
        return verified_active(active)
    bidx = bank_account_index(context.keyring, incoming)
    if bidx is not None:
        pending = repo.proposed_mandate_with_account(conn, supplier_id, bidx)
        if pending is not None:
            return PayeeResolution(pending.mandate_id, "proposed", True)
    proposer = proposer_id if proposer_id is not None else invoice.uploaded_by
    mandate = repo.insert_mandate(conn, context.keyring, supplier_id=supplier_id, details=incoming, status="PROPOSED",
                                  source="INVOICE", proposed_by=proposer, proposed_at=at)
    supplier = repo.get_supplier(conn, supplier_id)
    events.add("mandate.proposed", actor_user_id=proposer, object_type="mandate", object_id=mandate.public_id,
               details={"supplier_id": supplier.public_id if supplier else None, "invoice_id": invoice.public_id,
                        "version": mandate.version, "source": "INVOICE"})
    return PayeeResolution(mandate.mandate_id, "proposed", True)


# ----------------------------------------------------------------------------------------------- assessment
@dataclass(frozen=True)
class AssessmentOutcome:
    supplier_id: int | None
    match_method: MatchMethod | None
    payee: PayeeResolution
    terms: InvoiceTerms
    features: FeatureVector
    assessment: RiskAssessment
    assessment_id: int

    @property
    def hold_required(self) -> bool:
        return self.assessment.hold_required or self.payee.requires_callback

    @property
    def target_state(self) -> InvoiceState:
        return InvoiceState.HELD if self.hold_required else InvoiceState.READY


def recompute_consistency(extraction: ExtractionResult) -> ExtractionResult:
    """Re-derive the document-level checks that depend on field values (after operator corrections)."""
    details = extraction.bank_details()
    vat = extraction.fields.get(FieldName.VAT_NUMBER)
    normalised = normalise_vat_number(vat.value) if vat else None
    return extraction.model_copy(update={
        "iban_consistent": details.iban_consistent_with_domestic(),
        "vat_checksum_valid": gb_vat_checksum_valid(normalised) if normalised else None,
    })


def assess_invoice(
    conn: psycopg.Connection[Any],
    context: WorkflowContext,
    invoice: InvoiceRow,
    *,
    extraction: ExtractionResult,
    provenance: ProvenanceReport | None,
    events: AuditEvents,
    at: datetime,
    proposer_id: int | None = None,
) -> AssessmentOutcome:
    """Steps 1-4 of the module docstring for a *locked* invoice; persists the new assessment."""
    policy_reasons: list[ReasonDetail] = []
    if provenance is not None and provenance.attachment_sha256 and (
            extraction.file_sha256.lower() not in {d.lower() for d in provenance.attachment_sha256}):
        provenance = None  # F9: the e-mail does not vouch for a document it did not carry
        policy_reasons.append(ReasonDetail(code=ReasonCode.DOCUMENT_NOT_IN_EMAIL, contribution=0.0, source="rule",
                                           detail="policy: e-mail ignored"))
    match = match_supplier(conn, provenance=provenance, extraction=extraction, as_of=invoice.submitted_at)
    supplier_id = match.supplier_id if match else None
    incoming = extraction.bank_details()
    payee = resolve_payee(conn, context, invoice=invoice, supplier_id=supplier_id, incoming=incoming, events=events, at=at,
                          proposer_id=proposer_id)
    history = history_for(conn, context.keyring, supplier_id, as_of=invoice.submitted_at,
                          incoming_payee=None if incoming.is_empty() else incoming, exclude_invoice_id=invoice.invoice_id,
                          mandate_verified=lambda mandate: activation_verified(conn, context, mandate),
                          contact_verified=lambda contact: contact_attested(conn, context, contact))
    invoice_context = InvoiceContext(submitted_at=invoice.submitted_at, local_timezone=context.settings.timezone,
                                     high_value_threshold_pence=context.settings.high_value_threshold_pence)
    features = build_features(provenance=provenance, extraction=extraction, history=history, context=invoice_context)
    assessment = assess(features, context.model, default_hold_threshold=context.default_hold_threshold)
    acknowledgements = set(assessment.acknowledgements_required)
    if payee.unproven:  # P-2: first payment to these bank details
        policy_reasons.insert(0, ReasonDetail(code=ReasonCode.UNPROVEN_MANDATE, contribution=1.0, source="rule",
                                              detail="policy P-2: no payment has been made to this mandate"))
        acknowledgements.add(ReasonCode.UNPROVEN_MANDATE)
    window = context.settings.callback_number_change_window_days
    if (payee.requires_callback and supplier_id is not None and window > 0
            and repo.callback_numbers_changed(conn, supplier_id, since=invoice.submitted_at - timedelta(days=window),
                                              until=invoice.submitted_at)):
        # R3-1: a payee change shortly after the supplier's call-back numbers changed - "call our new number" first.
        policy_reasons.insert(0, ReasonDetail(code=ReasonCode.CALLBACK_NUMBER_RECENTLY_CHANGED, contribution=1.0,
                                              source="rule", detail="policy: call-back numbers changed recently"))
        acknowledgements.add(ReasonCode.CALLBACK_NUMBER_RECENTLY_CHANGED)
    hold_floor = False
    if (provenance is not None and supplier_id is not None and provenance.matched_supplier_id == supplier_id
            and (provenance.dmarc.result is AuthResult.TEMPERROR
                 or ReasonCode.DMARC_TEMPERROR in provenance.reason_codes)):
        # Stream B, round 3: the From domain is a known supplier's, but its DMARC policy could not be fetched - the
        # message is unauthenticated and R3 (DMARC fail + known sender) cannot fire. Held for a call-back.
        policy_reasons.append(ReasonDetail(code=ReasonCode.DMARC_TEMPERROR, contribution=0.0, source="rule",
                                           detail="policy: known sender not authenticated (DMARC lookup failed)"))
        hold_floor = True
    if provenance is not None and provenance.dmarc.result is AuthResult.PERMERROR:
        # The From header could not be evaluated (several mailboxes, no usable domain, or the fail-closed fallback):
        # provenance calls it DMARC_FAIL, the frozen feature dmarc_fail does not, so R3 cannot fire. Same outcome as
        # R3: held, and the checker acknowledges the failure.
        if all(reason.code is not ReasonCode.DMARC_FAIL for reason in assessment.reasons):
            policy_reasons.append(ReasonDetail(code=ReasonCode.DMARC_FAIL, contribution=0.0, source="rule",
                                               detail="policy: the From header could not be authenticated "
                                                      "(DMARC permanent error)"))
        acknowledgements.add(ReasonCode.DMARC_FAIL)
        hold_floor = True
    if policy_reasons:
        assessment = assessment.model_copy(update={
            "reasons": (*policy_reasons, *assessment.reasons),
            "acknowledgements_required": tuple(sorted(acknowledgements, key=lambda code: code.value)),
            "hold_required": assessment.hold_required or hold_floor,
        })
    supersede_assessment(conn, invoice.current_assessment_id, at=at)
    assessment_id = persist_assessment(conn, invoice_id=invoice.invoice_id, features=features, assessment=assessment,
                                       assessed_at=at)
    return AssessmentOutcome(supplier_id=supplier_id, match_method=match.method if match else None, payee=payee,
                             terms=terms_from_extraction(extraction), features=features, assessment=assessment,
                             assessment_id=assessment_id)


def apply_outcome(
    conn: psycopg.Connection[Any],
    events: AuditEvents,
    invoice: InvoiceRow,
    outcome: AssessmentOutcome,
    *,
    actor_user_id: int | None,
    cause: str,
) -> None:
    """Write the new payment terms, the current assessment and the resulting state in one guarded UPDATE.

    Callers must have invalidated live approvals first: DB-4 refuses term changes while approvals are live.
    """
    target = outcome.target_state
    check_transition(invoice.state, target)
    terms = outcome.terms
    changed = execute(
        conn,
        "UPDATE invoice SET supplier_id = %s, invoice_number = %s, invoice_date = %s, due_date = %s, currency = %s, "
        "amount_pence = %s, payee_mandate_id = %s, bank_details_changed = %s, document_producer = %s, risk_score = %s, "
        "risk_band = %s, current_assessment_id = %s, state = %s, state_version = state_version + 1, hold_required = %s "
        "WHERE invoice_id = %s AND state_version = %s",
        (outcome.supplier_id, terms.invoice_number, terms.invoice_date, terms.due_date, terms.currency,
         terms.amount_pence, outcome.payee.mandate_id, outcome.payee.changed, terms.document_producer,
         outcome.assessment.score, outcome.assessment.band.value, outcome.assessment_id, target.value,
         outcome.hold_required, invoice.invoice_id, invoice.state_version),
    )
    if changed != 1:
        raise StateConflict(detail="invoice changed concurrently during analysis")
    events.add(
        "invoice.state.changed",
        actor_user_id=actor_user_id,
        object_type="invoice",
        object_id=invoice.public_id,
        details={"from_state": invoice.state.value, "to_state": target.value, "state_version": invoice.state_version + 1,
                 "cause": cause, "hold_required": outcome.hold_required},
    )


def operator_field(name: FieldName, value: str, *, validation: str, previous: ExtractedField | None) -> ExtractedField:
    """An operator-entered value in contract form (for re-scoring); confidence 1.0 - a human checked it by eye."""
    return ExtractedField(
        name=name,
        value=value,
        raw=value,
        confidence=1.0,
        source=previous.source if previous is not None else "text-layer",
        validation=validation,  # type: ignore[arg-type]
        validation_detail="operator",
        page=previous.page if previous is not None else None,
        bbox=previous.bbox if previous is not None else None,
    )
