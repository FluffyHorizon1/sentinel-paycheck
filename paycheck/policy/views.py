"""Read models for the console: ``InvoiceSummary``/``InvoiceDetail``/``RevealResponse`` and supplier views.

Rules applied to every view (docs/specs/API.md, schemas.py):

* identifiers are public UUIDs; database ids never leave the server (T23/C34);
* bank details, phone numbers and e-mail addresses are masked (T21/C32) unless built by :func:`reveal_view`
  for the audited reveal endpoint;
* approval signatures are re-verified on every read (``ApprovalView.signature_valid``: the Ed25519 signature *and*,
  for live approvals, the rebuilt statement - :mod:`paycheck.policy.verification`), and so are call-backs
  (``CallbackView.signature_valid`` / ``key_fingerprint``: the performer's signature and the rebuilt call-back
  statement, :func:`paycheck.policy.records.callbacks_for`); ``callbacks_confirmed`` counts authentic ones only;
* the call-back panel lists only numbers **on file** for the supplier - each with its status and whether its
  verification attestation re-verifies (``CallbackContactView.signature_valid``, security review round 2, N3); only
  VERIFIED ones whose attestation verifies may be dialled, and only those are revealed for purpose ``callback``.
  Numbers printed on the invoice or in the e-mail are never offered for a call-back (T07/C13).
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

import psycopg

from paycheck.api.schemas import (
    ApprovalView,
    CallbackContactView,
    CallbackView,
    DocumentView,
    EmailAuthView,
    ExtractedFieldView,
    FeatureContributionView,
    InvoiceDetail,
    InvoiceSummary,
    LookalikeView,
    Page,
    ReasonView,
    RevealedContactView,
    RevealResponse,
    RiskView,
    SupplierDetail,
    SupplierRef,
    SupplierSummary,
    UserRef,
)
from paycheck.banking import BankDetails
from paycheck.contracts import REASON_CATALOG, FieldName, ProvenanceReport, ReasonCode
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import ConfigurationError, IntegrityFailure
from paycheck.ingest.analysis import dmarc_policy_of
from paycheck.ingest.fields import StoredField, load_fields
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.phone import mask_phone
from paycheck.policy.acknowledgements import stage2_acknowledgements
from paycheck.policy.actions import allowed_actions
from paycheck.policy.activation import activation_verified
from paycheck.policy.contact_statement import contact_attested, contact_dialable, required_verifiers
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow
from paycheck.policy.masking import bank_view, display_field, mandate_diff
from paycheck.policy.records import (
    CHECKLIST_KEYS,
    ApprovalRow,
    CallbackRow,
    approvals_for,
    callbacks_for,
    callbacks_required,
    confirmer_exclusions,
    confirming_users,
    term_correctors,
    user_refs,
)
from paycheck.policy.verification import approval_valid
from paycheck.risk.rules import LOW_CONFIDENCE_THRESHOLD

TOP_REASONS = 3
TOP_CONTRIBUTIONS = 10
_REASONS = {code.value: code for code in ReasonCode}


# ----------------------------------------------------------------------------------------------- helpers
def supplier_refs(conn: psycopg.Connection[Any], supplier_ids: Iterable[int | None]) -> dict[int, SupplierRef]:
    ids = sorted({s for s in supplier_ids if s is not None})
    if not ids:
        return {}
    rows = fetch_all(conn, "SELECT supplier_id, public_id::text AS public_id, legal_name FROM supplier "
                           "WHERE supplier_id = ANY(%s)", (ids,))
    return {int(r["supplier_id"]): SupplierRef(id=str(r["public_id"]), legal_name=str(r["legal_name"])) for r in rows}


def top_reasons(conn: psycopg.Connection[Any], assessment_ids: Iterable[int | None]) -> dict[int, list[ReasonCode]]:
    ids = sorted({a for a in assessment_ids if a is not None})
    if not ids:
        return {}
    rows = fetch_all(conn, "SELECT assessment_id, reason_code FROM assessment_reason WHERE assessment_id = ANY(%s) "
                           "ORDER BY assessment_id, rank", (ids,))
    out: dict[int, list[ReasonCode]] = {}
    for row in rows:
        codes = out.setdefault(int(row["assessment_id"]), [])
        code = _REASONS.get(str(row["reason_code"]))
        if code is not None and code not in codes and len(codes) < TOP_REASONS:
            codes.append(code)
    return out


def summary_view(invoice: InvoiceRow, *, supplier: SupplierRef | None, uploader: UserRef | None,
                 reasons: list[ReasonCode]) -> InvoiceSummary:
    return InvoiceSummary(
        id=invoice.public_id,
        supplier=supplier,
        invoice_number=invoice.invoice_number,
        invoice_date=invoice.invoice_date,
        amount_pence=invoice.amount_pence,
        currency=invoice.currency,
        state=invoice.state,
        risk_score=invoice.risk_score,
        risk_band=invoice.risk_band,  # type: ignore[arg-type]
        hold_required=invoice.hold_required,
        bank_details_changed=invoice.bank_details_changed,
        uploaded_by=uploader,
        submitted_at=invoice.submitted_at,
        top_reasons=reasons,
    )


def field_views(stored: dict[FieldName, StoredField], *, revealed: bool) -> list[ExtractedFieldView]:
    views: list[ExtractedFieldView] = []
    for name in FieldName:
        field = stored.get(name)
        if field is None:
            continue
        views.append(ExtractedFieldView(
            name=name,
            value=display_field(name, field.value, revealed=revealed),
            confidence=round(field.confidence, 4),
            source=field.source,  # type: ignore[arg-type]
            validation=field.validation,  # type: ignore[arg-type]
            low_confidence=field.confidence < LOW_CONFIDENCE_THRESHOLD,
            page=field.page,
            bbox=list(field.bbox) if field.bbox is not None else None,
            visual_check=field.visual_check,  # type: ignore[arg-type]
        ))
    return views


def incoming_details(stored: dict[FieldName, StoredField]) -> BankDetails:
    def value(name: FieldName) -> str | None:
        field = stored.get(name)
        return field.value if field is not None else None

    return BankDetails.from_raw(sort_code=value(FieldName.SORT_CODE), account_number=value(FieldName.ACCOUNT_NUMBER),
                                iban=value(FieldName.IBAN), account_name=value(FieldName.ACCOUNT_NAME))


def document_view(conn: psycopg.Connection[Any], invoice: InvoiceRow) -> DocumentView | None:
    if invoice.file_id is None:
        return None
    row = fetch_one(
        conn,
        "SELECT encode(f.sha256, 'hex') AS sha, f.media_type, f.size_bytes, d.page_count, d.ocr_used, d.pdf_producer, "
        "d.pdf_incremental_updates, d.pdf_active_content, d.evidence -> 'triage' -> 'risk_flags' AS risk_flags "
        "FROM stored_file f LEFT JOIN document_analysis d ON d.file_id = f.file_id WHERE f.file_id = %s",
        (invoice.file_id,),
    )
    if row is None:
        return None
    flags = row["risk_flags"] if isinstance(row["risk_flags"], list) else []
    return DocumentView(
        sha256=str(row["sha"]),
        media_type=str(row["media_type"]),
        size_bytes=int(row["size_bytes"]),
        page_count=int(row["page_count"] or 0),
        ocr_used=bool(row["ocr_used"]),
        producer=row["pdf_producer"],
        incremental_updates=int(row["pdf_incremental_updates"] or 0),
        active_content=bool(row["pdf_active_content"]),
        risk_flags=[str(flag)[:64] for flag in flags[:64] if isinstance(flag, str)],
    )


def email_view(conn: psycopg.Connection[Any], invoice: InvoiceRow) -> EmailAuthView:
    if invoice.message_id is None:
        return EmailAuthView(present=False, findings=[ReasonCode.EMAIL_MISSING])
    row = fetch_one(
        conn,
        "SELECT m.from_address, m.from_display_name, m.from_domain, m.reply_to_domain, m.return_path_domain, "
        "a.evidence FROM email_message m LEFT JOIN email_authentication a ON a.message_id = m.message_id "
        "WHERE m.message_id = %s",
        (invoice.message_id,),
    )
    if row is None:
        return EmailAuthView(present=False, findings=[ReasonCode.EMAIL_MISSING])
    base: dict[str, Any] = {
        "present": True,
        "from_address": row["from_address"],
        "from_display_name": row["from_display_name"],
        "from_domain": row["from_domain"],
        "reply_to_domain": row["reply_to_domain"],
        "return_path_domain": row["return_path_domain"],
    }
    if row["evidence"] is None:
        return EmailAuthView(**base)
    report = ProvenanceReport.model_validate(row["evidence"])
    passing = next((s for s in report.dkim if s.result.value == "pass"), None)
    signature = passing or (report.dkim[0] if report.dkim else None)
    lookalike = report.lookalike
    return EmailAuthView(
        **base,
        spf=report.spf.result,
        dkim=signature.result if signature else None,
        dkim_domain=signature.domain if signature else None,
        dmarc=report.dmarc.result,
        dmarc_policy=dmarc_policy_of(report),  # type: ignore[arg-type]
        lookalike=LookalikeView(domain=lookalike.candidate_domain, resembles=lookalike.reference_domain,
                                score=round(lookalike.score, 4), techniques=list(lookalike.techniques))
        if lookalike is not None else None,
        domain_age_days=report.domain_intel.age_days if report.domain_intel else None,
        findings=list(report.reason_codes),
        boundary_trust=report.headers.boundary_trust,
    )


def risk_view(conn: psycopg.Connection[Any], assessment_id: int | None) -> RiskView | None:
    if assessment_id is None:
        return None
    row = fetch_one(conn, "SELECT * FROM risk_assessment WHERE assessment_id = %s", (assessment_id,))
    if row is None:
        return None
    reasons: list[ReasonView] = []
    for reason in fetch_all(conn, "SELECT reason_code, source, contribution, detail FROM assessment_reason "
                                  "WHERE assessment_id = %s ORDER BY rank", (assessment_id,)):
        code = _REASONS.get(str(reason["reason_code"]))
        if code is None:
            continue
        info = REASON_CATALOG[code]
        reasons.append(ReasonView(code=code, title=info.title, severity=info.severity, source=reason["source"],
                                  contribution=float(reason["contribution"]), detail=reason["detail"] or ""))
    contributions = [
        FeatureContributionView(feature=str(f["feature_name"]), value=float(f["value"]), contribution=float(f["contribution"]))
        for f in fetch_all(conn, "SELECT feature_name, value, contribution FROM assessment_feature WHERE assessment_id = %s "
                                 "AND contribution IS NOT NULL AND contribution <> 0 ORDER BY abs(contribution) DESC, "
                                 "feature_name LIMIT %s", (assessment_id, TOP_CONTRIBUTIONS))
    ]
    return RiskView(
        score=int(row["score"]),
        band=row["band"],
        ml_probability=row["ml_probability"],
        anomaly_score=row["anomaly_score"],
        anomaly_flag=bool(row["anomaly_flag"]),
        rule_floor=int(row["rule_floor"]),
        ml_score=row["ml_score"],
        hold_threshold_applied=row["hold_threshold_applied"],
        hold_required=bool(row["hold_required"]),
        reasons=reasons,
        contributions=contributions,
        model_id=row["model_id"],
        scorer=row["scorer"],
        assessed_at=row["assessed_at"],
    )


def contact_view(conn: psycopg.Connection[Any], context: WorkflowContext, contact: repo.ContactRow,
                 users: dict[int, UserRef] | None = None,
                 verifier_ids: list[int] | None = None) -> CallbackContactView:
    """A number on file with its status, its verifiers and re-verified attestations (N3, R3-1). ``users`` and
    ``verifier_ids`` may carry what the caller already loaded."""
    verifiers = (verifier_ids if verifier_ids is not None
                 else repo.contact_verifiers(conn, [contact.contact_id])[contact.contact_id])
    refs = dict(users or {})
    missing = [u for u in (contact.proposed_by, contact.verified_by, *verifiers) if u is not None and u not in refs]
    if missing:
        refs.update(user_refs(conn, missing))
    status = contact.status
    try:
        masked = mask_phone(repo.decrypt_phone(context.keyring, contact))
    except (IntegrityFailure, ConfigurationError):  # a row planted without the key ring: shown, never dialable
        masked = "unreadable"
    return CallbackContactView(
        id=contact.public_id,
        label=contact.label,
        phone_masked=masked,
        status=status,  # type: ignore[arg-type]
        source=contact.source,  # type: ignore[arg-type]
        proposed_by=refs.get(contact.proposed_by) if contact.proposed_by is not None else None,
        proposed_at=contact.proposed_at or contact.verified_at or datetime.min.replace(tzinfo=UTC),
        verified_by=refs.get(contact.verified_by) if contact.verified_by is not None else None,
        verified_at=contact.verified_at,
        signature_valid=contact.verified_at is not None and contact_attested(conn, context, contact),
        verifiers=[refs[v] for v in verifiers if v in refs],
        verifications_required=required_verifiers(context, contact),
    )


def contact_views(conn: psycopg.Connection[Any], context: WorkflowContext, supplier_id: int | None) -> list[CallbackContactView]:
    """Every call-back number of the supplier, whatever its status, oldest first."""
    if supplier_id is None:
        return []
    contacts = repo.all_contacts(conn, supplier_id)
    verifiers = repo.contact_verifiers(conn, [c.contact_id for c in contacts])
    users = user_refs(conn, [u for c in contacts for u in (c.proposed_by, c.verified_by, *verifiers[c.contact_id])])
    return [contact_view(conn, context, c, users, verifiers[c.contact_id]) for c in contacts]


def callback_views(conn: psycopg.Connection[Any], context: WorkflowContext, callbacks: list[CallbackRow],
                   users: dict[int, UserRef]) -> list[CallbackView]:
    """Every call-back, forged ones included - marked ``signature_valid: false`` (re-verified on every read by
    :func:`paycheck.policy.records.callbacks_for`) and never counted in ``callbacks_confirmed``."""
    views: list[CallbackView] = []
    contacts: dict[int, CallbackContactView] = {}
    for callback in callbacks:
        if callback.contact_id not in contacts:
            contact = repo.contact_by_id(conn, callback.contact_id)
            if contact is None:
                continue
            contacts[callback.contact_id] = contact_view(conn, context, contact)
        performer = users.get(callback.performed_by)
        if performer is None:
            continue
        public_key = context.signing.public_key(conn, callback.signing_key_id) if callback.signing_key_id else None
        views.append(CallbackView(
            id=callback.public_id,
            outcome=callback.outcome,  # type: ignore[arg-type]
            performed_by=performer,
            performed_at=callback.performed_at,
            contact=contacts[callback.contact_id],
            checks={CHECKLIST_KEYS[code]: passed for code, passed in sorted(callback.checks.items()) if code in CHECKLIST_KEYS},
            invalidated=not callback.live,
            signature_valid=callback.trusted,  # authentic, and its signer's key not revoked since (unless paid)
            key_fingerprint=(context.signing.fingerprint(public_key) if public_key is not None
                             else "uncertified" if callback.signing_key_id else "unsigned"),
        ))
    return views


def approval_views(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow,
                   approvals: list[ApprovalRow], callbacks: list[CallbackRow],
                   users: dict[int, UserRef]) -> list[ApprovalView]:
    signing = context.signing
    views: list[ApprovalView] = []
    for approval in approvals:
        approver = users.get(approval.approver_id)
        if approver is None:
            continue
        # Certified keys only (security core); an approval made with a planted key stays visible, marked invalid.
        public_key = signing.public_key(conn, approval.signing_key_id)
        views.append(ApprovalView(
            id=approval.public_id,
            stage=approval.stage,  # type: ignore[arg-type]
            decision=approval.decision,  # type: ignore[arg-type]
            approver=approver,
            signed_at=approval.signed_at,
            signature_valid=approval_valid(conn, context, invoice, approval, callbacks),
            key_fingerprint=signing.fingerprint(public_key) if public_key is not None else "uncertified",
            acknowledged=[_REASONS[c] for c in approval.acknowledged if c in _REASONS],
            invalidated=not approval.live,
        ))
    return views


def _ledger_mandate(conn: psycopg.Connection[Any], context: WorkflowContext,
                    supplier_id: int | None) -> tuple[BankDetails | None, datetime | None]:
    """The supplier's *verified* mandate: an ACTIVE mandate whose signed activation does not verify is shown as no
    mandate (finding F1) - it must never appear as the trusted side of the bank-details comparison."""
    if supplier_id is None:
        return None, None
    active = repo.active_mandate(conn, supplier_id)
    if active is None or not activation_verified(conn, context, active):
        return None, None
    return repo.decrypt_mandate(context.keyring, active), active.activated_at


# ----------------------------------------------------------------------------------------------- invoices
def invoice_detail(conn: psycopg.Connection[Any], context: WorkflowContext, principal: Principal,
                   invoice: InvoiceRow) -> InvoiceDetail:
    keyring = context.keyring
    approvals = approvals_for(conn, invoice.invoice_id)
    callbacks = callbacks_for(conn, context, invoice.invoice_id)  # each re-verified (signature + rebuilt statement)
    users = user_refs(conn, [invoice.uploaded_by, *(a.approver_id for a in approvals), *(c.performed_by for c in callbacks)])
    supplier = supplier_refs(conn, [invoice.supplier_id]).get(invoice.supplier_id) if invoice.supplier_id else None
    stored = load_fields(conn, keyring, invoice_id=invoice.invoice_id, invoice_public_id=invoice.public_id)
    ledger, since = _ledger_mandate(conn, context, invoice.supplier_id)
    incoming = incoming_details(stored)
    required = callbacks_required(conn, keyring, invoice_id=invoice.invoice_id, mandate_id=invoice.payee_mandate_id,
                                  assessment_id=invoice.current_assessment_id, hold_required=invoice.hold_required)
    confirmed = confirming_users(callbacks, invoice)  # authentic ones only (round 2, N1)
    contacts = contact_views(conn, context, invoice.supplier_id)
    reasons = top_reasons(conn, [invoice.current_assessment_id]).get(invoice.current_assessment_id or -1, [])
    summary = summary_view(invoice, supplier=supplier, uploader=users.get(invoice.uploaded_by or -1), reasons=reasons)
    return InvoiceDetail(
        **summary.model_dump(),
        document=document_view(conn, invoice),
        fields=field_views(stored, revealed=False),
        email=email_view(conn, invoice),
        risk=risk_view(conn, invoice.current_assessment_id),
        mandate_diff=mandate_diff(ledger, incoming if not incoming.is_empty() or incoming.account_name else None,
                                  revealed=False, ledger_since=since),
        callback_contacts=contacts,
        callbacks=callback_views(conn, context, callbacks, users),
        approvals=approval_views(conn, context, invoice, approvals, callbacks, users),
        allowed_actions=allowed_actions(principal, invoice, approvals, callbacks,
                                        term_correctors(conn, invoice.invoice_id),
                                        confirmer_exclusions(conn, invoice_id=invoice.invoice_id,
                                                             uploaded_by=invoice.uploaded_by)),
        callbacks_required=required,
        callbacks_confirmed=len(confirmed),
        required_acknowledgements=stage2_acknowledgements(conn, context, invoice),  # re-derived now (R3-1)
        state_version=invoice.state_version,
    )


def reveal_view(conn: psycopg.Connection[Any], context: WorkflowContext, invoice: InvoiceRow, *,
                purpose: str) -> tuple[RevealResponse, dict[str, int]]:
    """Unmasked incoming/ledger details and fields; call-back numbers on file only for purpose ``callback``.

    Returns the response and PII-free counts for the ``bank_details.revealed`` audit event.
    """
    keyring = context.keyring
    stored = load_fields(conn, keyring, invoice_id=invoice.invoice_id, invoice_public_id=invoice.public_id)
    ledger, since = _ledger_mandate(conn, context, invoice.supplier_id)
    incoming = incoming_details(stored)
    contacts: list[RevealedContactView] = []
    if purpose == "callback" and invoice.supplier_id is not None:
        # Verified numbers only: VERIFIED, not retired, and the verification attestation re-verifies (N3).
        contacts = [RevealedContactView(id=c.public_id, label=c.label, phone=repo.decrypt_phone(keyring, c))
                    for c in repo.contacts_for(conn, invoice.supplier_id, callback_only=True)
                    if contact_dialable(conn, context, c, invoice.supplier_id)]
    incoming_shown = incoming if not incoming.is_empty() or incoming.account_name else None
    response = RevealResponse(
        incoming=bank_view(incoming_shown, revealed=True),
        ledger=bank_view(ledger, revealed=True),
        mandate_diff=mandate_diff(ledger, incoming_shown, revealed=True, ledger_since=since),
        fields=field_views(stored, revealed=True),
        expires_in_seconds=int(context.reveal_ttl.total_seconds()),
        callback_contacts=contacts,
    )
    sensitive = sum(1 for name in stored if name in (FieldName.SORT_CODE, FieldName.ACCOUNT_NUMBER, FieldName.IBAN,
                                                      FieldName.ACCOUNT_NAME, FieldName.PHONE, FieldName.EMAIL))
    counts = {"fields": sensitive, "ledger": int(ledger is not None), "contacts": len(contacts)}
    return response, counts


_LIST_QUERY = (
    "SELECT i.invoice_id, i.public_id::text AS public_id, i.source, i.supplier_id, i.file_id, i.message_id, "
    "i.invoice_number, i.invoice_date, i.due_date, i.currency, i.amount_pence, i.payee_mandate_id, "
    "i.bank_details_changed, i.document_producer, i.state, i.state_version, i.hold_required, i.risk_score, "
    "i.risk_band, i.current_assessment_id, i.uploaded_by, i.submitted_at, i.created_at, count(*) OVER () AS total "
    "FROM invoice i LEFT JOIN supplier s ON s.supplier_id = i.supplier_id "
    "WHERE i.source = 'UPLOAD' "
    "AND (%(state)s::text IS NULL OR i.state = %(state)s) "
    "AND (%(band)s::text IS NULL OR i.risk_band = %(band)s) "
    "AND (%(held)s::boolean IS NULL OR i.hold_required = %(held)s) "
    "AND (%(q)s::text IS NULL OR i.invoice_number ILIKE %(q)s ESCAPE '\\' OR s.legal_name ILIKE %(q)s ESCAPE '\\' "
    "     OR s.trading_name ILIKE %(q)s ESCAPE '\\') "
    "ORDER BY CASE WHEN %(sort)s = 'risk' THEN coalesce(i.risk_score, 101) END DESC NULLS LAST, "
    "i.submitted_at DESC, i.invoice_id DESC LIMIT %(limit)s OFFSET %(offset)s"
)


def like_pattern(text: str | None) -> str | None:
    """``%text%`` with LIKE wildcards in the user's text escaped (``\\``, ``%``, ``_``)."""
    if text is None:
        return None
    stripped = text.strip()
    if not stripped:
        return None
    escaped = stripped.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def list_invoices(conn: psycopg.Connection[Any], *, state: str | None, band: str | None, q: str | None,
                  held: bool | None, page: int, page_size: int, sort: str) -> Page[InvoiceSummary]:
    from paycheck.policy.invoice_state import invoice_from_row

    rows = fetch_all(conn, _LIST_QUERY, {"state": state, "band": band, "held": held, "q": like_pattern(q), "sort": sort,
                                         "limit": page_size, "offset": (page - 1) * page_size})
    total = int(rows[0]["total"]) if rows else _count(conn, state=state, band=band, held=held, q=q)
    invoices = [invoice_from_row(r) for r in rows]
    suppliers = supplier_refs(conn, [i.supplier_id for i in invoices])
    users = user_refs(conn, [i.uploaded_by for i in invoices])
    reasons = top_reasons(conn, [i.current_assessment_id for i in invoices])
    items = [summary_view(i, supplier=suppliers.get(i.supplier_id or -1), uploader=users.get(i.uploaded_by or -1),
                          reasons=reasons.get(i.current_assessment_id or -1, [])) for i in invoices]
    return Page[InvoiceSummary](items=items, total=total, page=page, page_size=page_size)


def _count(conn: psycopg.Connection[Any], *, state: str | None, band: str | None, held: bool | None, q: str | None) -> int:
    row = fetch_one(
        conn,
        "SELECT count(*) AS n FROM invoice i LEFT JOIN supplier s ON s.supplier_id = i.supplier_id "
        "WHERE i.source = 'UPLOAD' AND (%(state)s::text IS NULL OR i.state = %(state)s) "
        "AND (%(band)s::text IS NULL OR i.risk_band = %(band)s) "
        "AND (%(held)s::boolean IS NULL OR i.hold_required = %(held)s) "
        "AND (%(q)s::text IS NULL OR i.invoice_number ILIKE %(q)s ESCAPE '\\' OR s.legal_name ILIKE %(q)s ESCAPE '\\' "
        "     OR s.trading_name ILIKE %(q)s ESCAPE '\\')",
        {"state": state, "band": band, "held": held, "q": like_pattern(q)},
    )
    return int(row["n"]) if row else 0


# ----------------------------------------------------------------------------------------------- suppliers
def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def supplier_summary(conn: psycopg.Connection[Any], keyring: Keyring, supplier: repo.SupplierRow) -> SupplierSummary:
    active = repo.active_mandate(conn, supplier.supplier_id)
    count = fetch_one(conn, "SELECT count(*) AS n FROM invoice WHERE supplier_id = %s", (supplier.supplier_id,))
    return SupplierSummary(
        id=supplier.public_id,
        legal_name=supplier.legal_name,
        trading_name=supplier.trading_name,
        domains=repo.domains_for(conn, supplier.supplier_id),
        vat_number=supplier.vat_number,
        status=supplier.status,  # type: ignore[arg-type]
        active_mandate=bank_view(repo.decrypt_mandate(keyring, active), revealed=False) if active else None,
        active_mandate_since=active.activated_at if active else None,
        invoice_count=int(count["n"]) if count else 0,
    )


def supplier_detail(conn: psycopg.Connection[Any], context: WorkflowContext, supplier: repo.SupplierRow) -> SupplierDetail:
    keyring = context.keyring
    summary = supplier_summary(conn, keyring, supplier)
    mandates = repo.mandates_for(conn, supplier.supplier_id)
    users = user_refs(conn, [u for m in mandates for u in (m.proposed_by, m.activated_by)])
    history: list[dict[str, str | int | None]] = []
    for mandate in mandates:
        proposer = users.get(mandate.proposed_by or -1)
        activator = users.get(mandate.activated_by or -1)
        history.append({
            "id": mandate.public_id,
            "version": mandate.version,
            "status": mandate.status,
            "source": mandate.source,
            "proposed_at": _iso(mandate.proposed_at),
            "proposed_by": proposer.display_name if proposer else None,
            "proposed_by_id": proposer.id if proposer else None,
            "activated_at": _iso(mandate.activated_at),
            "activated_by": activator.display_name if activator else None,
            "superseded_at": _iso(mandate.superseded_at),
        })
    return SupplierDetail(**summary.model_dump(), contacts=contact_views(conn, context, supplier.supplier_id),
                          mandate_history=history)


def list_suppliers(conn: psycopg.Connection[Any], keyring: Keyring, *, q: str | None, page: int,
                   page_size: int) -> Page[SupplierSummary]:
    params = {"q": like_pattern(q), "limit": page_size, "offset": (page - 1) * page_size}
    rows = fetch_all(
        conn,
        "SELECT s.supplier_id, count(*) OVER () AS total FROM supplier s WHERE (%(q)s::text IS NULL "
        "OR s.legal_name ILIKE %(q)s ESCAPE '\\' OR s.trading_name ILIKE %(q)s ESCAPE '\\' "
        "OR s.vat_number ILIKE %(q)s ESCAPE '\\' "
        "OR EXISTS (SELECT 1 FROM supplier_domain d WHERE d.supplier_id = s.supplier_id AND d.domain ILIKE %(q)s ESCAPE '\\')) "
        "ORDER BY s.legal_name, s.supplier_id LIMIT %(limit)s OFFSET %(offset)s",
        params,
    )
    if rows:
        total = int(rows[0]["total"])
    else:
        counted = fetch_one(
            conn,
            "SELECT count(*) AS n FROM supplier s WHERE (%(q)s::text IS NULL OR s.legal_name ILIKE %(q)s ESCAPE '\\' "
            "OR s.trading_name ILIKE %(q)s ESCAPE '\\' OR s.vat_number ILIKE %(q)s ESCAPE '\\' "
            "OR EXISTS (SELECT 1 FROM supplier_domain d WHERE d.supplier_id = s.supplier_id "
            "AND d.domain ILIKE %(q)s ESCAPE '\\'))",
            params,
        )
        total = int(counted["n"]) if counted else 0
    items = []
    for row in rows:
        supplier = repo.get_supplier(conn, int(row["supplier_id"]))
        if supplier is not None:
            items.append(supplier_summary(conn, keyring, supplier))
    return Page[SupplierSummary](items=items, total=total, page=page, page_size=page_size)
