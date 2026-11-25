"""``/api/exports/*`` - signed payment batches (create with step-up, list, verified download, signature)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from paycheck.api.deps import require_permission
from paycheck.api.schemas import ExportCreateRequest, ExportView
from paycheck.auth.rbac import Permission
from paycheck.export import service
from paycheck.interfaces import Principal
from paycheck.policy.context import WorkflowContext, workflow_for_app

router = APIRouter(prefix="/exports", tags=["exports"])

Reader = Annotated[Principal, Depends(require_permission(Permission.EXPORT_READ))]
Creator = Annotated[Principal, Depends(require_permission(Permission.EXPORT_CREATE))]
Downloader = Annotated[Principal, Depends(require_permission(Permission.EXPORT_DOWNLOAD))]


def _workflow(request: Request) -> WorkflowContext:
    return workflow_for_app(request.app)


@router.get("", response_model=list[ExportView])
def exports(request: Request, principal: Reader) -> list[ExportView]:
    return service.list_batches(_workflow(request))


@router.post("", response_model=ExportView, status_code=201)
def create_export(body: ExportCreateRequest, request: Request, principal: Creator) -> ExportView:
    context = _workflow(request)
    batch_id = service.create_batch(context, principal, invoice_ids=list(body.invoice_ids), payment_date=body.payment_date,
                                    password=body.password, totp_code=body.totp_code)
    return service.created_view(context, batch_id)


@router.get("/{export_id}/file", response_class=Response)
def export_file(export_id: str, request: Request, principal: Downloader) -> Response:
    """The CSV as an attachment - only after its SHA-256 and the manifest signature re-verified (T14/C27); ``404``
    (audited ``export.download_refused``) once the retention schedule has deleted it."""
    filename, content = service.download(_workflow(request), principal, export_id)
    return Response(content=content, media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    })


@router.get("/{export_id}/signature")
def export_signature(export_id: str, request: Request, principal: Reader) -> dict[str, Any]:
    """``{manifest, signature_b64, public_key_b64}``: verify Ed25519 over b"PAYCHECK-PAYMENT-BATCH-V1\\x00" +
    canonical_json(manifest)."""
    return service.signature_document(_workflow(request), export_id)
