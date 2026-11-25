"""``/api/suppliers/*`` - the supplier ledger: listing, onboarding, call-back numbers and dual-control bank mandates.

Bank details are always masked here (``SupplierSummary.active_mandate``); mandate history carries no bank details
at all. Activation requires step-up and a different approver from the proposer (DB-8). Call-back numbers are
proposed pending, verified by a different finance approver with step-up and a signed statement, and retired
(security review round 2, N3; :mod:`paycheck.policy.contacts`); every response shows each number's status.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from paycheck.api.deps import require_permission
from paycheck.api.schemas import (
    ContactProposalRequest,
    ContactRetireRequest,
    ContactVerificationRequest,
    MandateActivationRequest,
    MandateProposalRequest,
    Page,
    SupplierCreateRequest,
    SupplierDetail,
    SupplierSummary,
)
from paycheck.auth.rbac import Permission
from paycheck.errors import NotFound
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.policy import contacts, suppliers
from paycheck.policy.context import WorkflowContext, workflow_for_app
from paycheck.policy.invoice_state import valid_public_id
from paycheck.policy.views import list_suppliers, supplier_detail

router = APIRouter(prefix="/suppliers", tags=["suppliers"])

Reader = Annotated[Principal, Depends(require_permission(Permission.SUPPLIER_READ))]
Writer = Annotated[Principal, Depends(require_permission(Permission.SUPPLIER_WRITE))]
Proposer = Annotated[Principal, Depends(require_permission(Permission.MANDATE_PROPOSE))]
Activator = Annotated[Principal, Depends(require_permission(Permission.MANDATE_ACTIVATE))]
ContactVerifier = Annotated[Principal, Depends(require_permission(Permission.SUPPLIER_CONTACT_VERIFY))]


def _workflow(request: Request) -> WorkflowContext:
    return workflow_for_app(request.app)


def _detail(context: WorkflowContext, supplier_id: str) -> SupplierDetail:
    if not valid_public_id(supplier_id):
        raise NotFound()
    with context.database.connection() as conn:
        supplier = repo.get_supplier_by_public_id(conn, supplier_id)
        if supplier is None:
            raise NotFound()
        return supplier_detail(conn, context, supplier)


@router.get("", response_model=Page[SupplierSummary])
def suppliers_page(
    request: Request,
    principal: Reader,
    q: Annotated[str | None, Query(max_length=100)] = None,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> Page[SupplierSummary]:
    context = _workflow(request)
    with context.database.connection() as conn:
        return list_suppliers(conn, context.keyring, q=q, page=page, page_size=page_size)


@router.get("/{supplier_id}", response_model=SupplierDetail)
def supplier(supplier_id: str, request: Request, principal: Reader) -> SupplierDetail:
    return _detail(_workflow(request), supplier_id)


@router.post("", response_model=SupplierDetail, status_code=201)
def create_supplier(body: SupplierCreateRequest, request: Request, principal: Writer) -> SupplierDetail:
    context = _workflow(request)
    created = suppliers.create_supplier(context, principal, body)
    return _detail(context, created.public_id)


@router.post("/{supplier_id}/contacts", response_model=SupplierDetail)
def propose_contact(supplier_id: str, body: ContactProposalRequest, request: Request, principal: Writer) -> SupplierDetail:
    context = _workflow(request)
    contacts.propose_contact(context, principal, supplier_id, body)
    return _detail(context, supplier_id)


@router.post("/{supplier_id}/contacts/{contact_id}/verify", response_model=SupplierDetail)
def verify_contact(supplier_id: str, contact_id: str, body: ContactVerificationRequest, request: Request,
                   principal: ContactVerifier) -> SupplierDetail:
    context = _workflow(request)
    contacts.verify_contact(context, principal, supplier_id, contact_id, source=body.source,
                            source_note=body.source_note, password=body.password, totp_code=body.totp_code)
    return _detail(context, supplier_id)


@router.post("/{supplier_id}/contacts/{contact_id}/retire", response_model=SupplierDetail)
def retire_contact(supplier_id: str, contact_id: str, body: ContactRetireRequest, request: Request,
                   principal: Writer) -> SupplierDetail:
    context = _workflow(request)
    contacts.retire_contact(context, principal, supplier_id, contact_id, reason=body.reason)
    return _detail(context, supplier_id)


@router.post("/{supplier_id}/mandates", response_model=SupplierDetail)
def propose_mandate(supplier_id: str, body: MandateProposalRequest, request: Request, principal: Proposer) -> SupplierDetail:
    context = _workflow(request)
    suppliers.propose_mandate(context, principal, supplier_id, body)
    return _detail(context, supplier_id)


@router.post("/{supplier_id}/mandates/{mandate_id}/activate", response_model=SupplierDetail)
def activate_mandate(supplier_id: str, mandate_id: str, body: MandateActivationRequest, request: Request,
                     principal: Activator) -> SupplierDetail:
    context = _workflow(request)
    suppliers.activate_mandate(context, principal, supplier_id, mandate_id, password=body.password,
                               totp_code=body.totp_code)
    return _detail(context, supplier_id)
