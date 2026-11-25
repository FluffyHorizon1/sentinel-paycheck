"""``/api/invoices/*`` - upload, triage, call-back, dual sign-off and reveal (docs/specs/API.md).

Every route is guarded with exactly the permission of :data:`paycheck.auth.rbac.ROUTE_PERMISSIONS` (start-up audit,
fail closed); approvals are additionally checked per stage with ``check_permission``. Malformed and unknown invoice
ids are both ``404`` (no existence oracle, T23/C34); historical imports are never exposed. Handlers are thin: the
business rules live in :mod:`paycheck.ingest` and :mod:`paycheck.policy`.

This router's lifespan builds the :class:`~paycheck.policy.context.WorkflowContext` - and so loads and verifies the
signed ML model - once, at application start-up.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile
from fastapi.responses import Response

from paycheck.api.deps import check_permission, require_permission
from paycheck.api.schemas import (
    ApprovalRequest,
    AuditEventView,
    CallbackRequest,
    FieldCorrectionRequest,
    InvoiceDetail,
    InvoiceSummary,
    Page,
    RejectRequest,
    RevealRequest,
    RevealResponse,
    UploadResponse,
)
from paycheck.api.schemas import Request as RequestModel
from paycheck.audit.queries import events_for_object
from paycheck.auth.rbac import Permission
from paycheck.contracts import FieldName, InvoiceState, RiskBand
from paycheck.errors import NotFound, PayloadTooLarge
from paycheck.ingest.service import ingest_invoice, reanalyse
from paycheck.interfaces import Principal
from paycheck.policy import approvals, callbacks, corrections
from paycheck.policy.context import WorkflowContext, workflow_for_app, workflow_lifespan
from paycheck.policy.invoice_state import get_invoice
from paycheck.policy.pages import PageView, page_preview
from paycheck.policy.reveal import reveal
from paycheck.policy.views import invoice_detail, list_invoices

router = APIRouter(prefix="/invoices", tags=["invoices"], lifespan=workflow_lifespan)

Reader = Annotated[Principal, Depends(require_permission(Permission.INVOICE_READ))]
Uploader = Annotated[Principal, Depends(require_permission(Permission.INVOICE_UPLOAD))]
Revealer = Annotated[Principal, Depends(require_permission(Permission.INVOICE_REVEAL))]
Corrector = Annotated[Principal, Depends(require_permission(Permission.INVOICE_CORRECT))]
CallbackRecorder = Annotated[Principal, Depends(require_permission(Permission.CALLBACK_RECORD))]
Signer = Annotated[Principal, Depends(require_permission(Permission.APPROVAL_STAGE1, Permission.APPROVAL_STAGE2))]
Rejecter = Annotated[Principal, Depends(require_permission(Permission.INVOICE_REJECT))]
Reanalyser = Annotated[Principal, Depends(require_permission(Permission.INVOICE_REANALYSE))]
AuditReader = Annotated[Principal, Depends(require_permission(Permission.INVOICE_AUDIT_READ))]

_FIELDS = {name.value: name for name in FieldName}
PAGE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'",
    "Content-Disposition": "inline",
}


class ReanalyseRequest(RequestModel):
    state_version: int


def _workflow(request: Request) -> WorkflowContext:
    return workflow_for_app(request.app)


def _detail(context: WorkflowContext, principal: Principal, invoice_id: str) -> InvoiceDetail:
    with context.database.connection() as conn:
        return invoice_detail(conn, context, principal, get_invoice(conn, invoice_id))


def _read_upload(upload: UploadFile, limit: int) -> bytes:
    data = upload.file.read(limit + 1)
    if len(data) > limit:
        raise PayloadTooLarge(detail="upload part exceeds its limit")
    return data


@router.get("", response_model=Page[InvoiceSummary])
def invoices(
    request: Request,
    principal: Reader,
    state: InvoiceState | None = None,
    band: RiskBand | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    held: bool | None = None,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    sort: Literal["risk", "submitted"] = "risk",
) -> Page[InvoiceSummary]:
    context = _workflow(request)
    with context.database.connection() as conn:
        return list_invoices(conn, state=state.value if state else None, band=band.value if band else None, q=q, held=held,
                             page=page, page_size=page_size, sort=sort)


@router.post("", response_model=UploadResponse, status_code=201)
def upload(
    request: Request,
    principal: Uploader,
    document: Annotated[UploadFile, File()],
    email: Annotated[UploadFile | None, File()] = None,
) -> UploadResponse:
    context = _workflow(request)
    settings = context.settings
    document_bytes = _read_upload(document, settings.max_upload_bytes)
    email_bytes = _read_upload(email, settings.max_eml_bytes) if email is not None else None
    result = ingest_invoice(context, principal, document=document_bytes, email=email_bytes or None)
    return UploadResponse(invoice=_detail(context, principal, result.invoice_public_id),
                          duplicate_of=list(result.duplicate_of))


@router.get("/{invoice_id}", response_model=InvoiceDetail)
def invoice(invoice_id: str, request: Request, principal: Reader) -> InvoiceDetail:
    return _detail(_workflow(request), principal, invoice_id)


@router.get("/{invoice_id}/pages/{page}", response_class=Response)
def page_image(invoice_id: str, page: int, request: Request, principal: Reader, view: PageView = "redacted") -> Response:
    """A sandbox-rendered PNG preview of a page of *this* invoice's document (the raw PDF is never served, T26/C37).

    ``view=redacted`` (default): the redacted preview rendered in the sandbox (``404`` if the document has none -
    never the original). ``view=revealed``: the unredacted image, for a holder of ``invoice.reveal`` inside their
    audited reveal window, audited per view (:mod:`paycheck.policy.pages`; T21/C32). Only stored bytes are served;
    this process never decodes an image (C44). ``X-PayCheck-View`` states which one was served.
    """
    if view == "revealed":
        check_permission(request, principal, Permission.INVOICE_REVEAL)  # audited refusal; before any lookup
    preview = page_preview(_workflow(request), principal, invoice_id, page, view=view)
    return Response(content=preview.content, media_type="image/png",
                    headers={**PAGE_HEADERS, "X-PayCheck-View": preview.view})


@router.post("/{invoice_id}/reveal", response_model=RevealResponse)
def reveal_bank_details(invoice_id: str, body: RevealRequest, request: Request, principal: Revealer) -> RevealResponse:
    return reveal(_workflow(request), principal, invoice_id, purpose=body.purpose)


@router.post("/{invoice_id}/fields/{field}", response_model=InvoiceDetail)
def correct_field(invoice_id: str, field: str, body: FieldCorrectionRequest, request: Request,
                  principal: Corrector) -> InvoiceDetail:
    name = _FIELDS.get(field)
    if name is None:
        raise NotFound()
    context = _workflow(request)
    corrections.correct_field(context, principal, invoice_id, name, value=body.value, reason=body.reason,
                              state_version=body.state_version)
    return _detail(context, principal, invoice_id)


@router.post("/{invoice_id}/callback", response_model=InvoiceDetail)
def record_callback(invoice_id: str, body: CallbackRequest, request: Request, principal: CallbackRecorder) -> InvoiceDetail:
    """Step-up, then the performer signs the call-back statement (every outcome; security review round 2, N1)."""
    context = _workflow(request)
    callbacks.record_callback(context, principal, invoice_id, contact_public_id=body.contact_id, outcome=body.outcome,
                              spoke_to=body.spoke_to, checklist=body.checklist, notes=body.notes,
                              state_version=body.state_version, password=body.password, totp_code=body.totp_code)
    return _detail(context, principal, invoice_id)


@router.post("/{invoice_id}/approvals", response_model=InvoiceDetail)
def approve(invoice_id: str, body: ApprovalRequest, request: Request, principal: Signer) -> InvoiceDetail:
    check_permission(request, principal, Permission.APPROVAL_STAGE2 if body.stage == 2 else Permission.APPROVAL_STAGE1)
    context = _workflow(request)
    approvals.approve(context, principal, invoice_id, stage=body.stage, decision=body.decision, password=body.password,
                      totp_code=body.totp_code, acknowledged=body.acknowledged_reasons, comment=body.comment,
                      state_version=body.state_version)
    return _detail(context, principal, invoice_id)


@router.post("/{invoice_id}/reject", response_model=InvoiceDetail)
def reject(invoice_id: str, body: RejectRequest, request: Request, principal: Rejecter) -> InvoiceDetail:
    context = _workflow(request)
    approvals.reject(context, principal, invoice_id, reason=body.reason, state_version=body.state_version)
    return _detail(context, principal, invoice_id)


@router.post("/{invoice_id}/reanalyse", response_model=InvoiceDetail)
def reanalyse_invoice(invoice_id: str, body: ReanalyseRequest, request: Request, principal: Reanalyser) -> InvoiceDetail:
    context = _workflow(request)
    reanalyse(context, principal, invoice_id, state_version=body.state_version)
    return _detail(context, principal, invoice_id)


@router.get("/{invoice_id}/audit", response_model=list[AuditEventView])
def invoice_audit(invoice_id: str, request: Request, principal: AuditReader) -> list[AuditEventView]:
    context = _workflow(request)
    with context.database.connection() as conn:
        found = get_invoice(conn, invoice_id)
        return events_for_object(conn, "invoice", found.public_id)
