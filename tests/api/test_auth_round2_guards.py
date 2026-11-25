"""Start-up route-guard audit, round 2 (INFO finding): an /api route listed in none of ROUTE_PERMISSIONS,
STAGE_ROUTES and PUBLIC_ROUTES is an error, whatever guard it carries (fail closed)."""

from __future__ import annotations

from typing import Annotated

import pytest
from fastapi import APIRouter, Depends, FastAPI

from paycheck.api.deps import iter_api_routes, require_permission, require_stage, verify_route_guards
from paycheck.auth.rbac import PUBLIC_ROUTES, ROUTE_PERMISSIONS, STAGE_ROUTES, Permission, normalise_route
from paycheck.auth.sessions import SessionContext
from paycheck.errors import ConfigurationError

pytestmark = [pytest.mark.db, pytest.mark.security]
Enrolling = Annotated[SessionContext, Depends(require_stage("mfa_enrolment"))]


def _app_with(router: APIRouter) -> FastAPI:
    app = FastAPI()
    app.include_router(router)
    return app


def test_an_unlisted_route_with_a_pre_mfa_guard_is_refused():
    """The PoC: a hypothetical money route guarded only by require_stage("mfa_enrolment") passed the audit."""
    router = APIRouter()

    @router.post("/api/invoices/{invoice_id}/approve-quick")
    def quick(invoice_id: str, context: Enrolling) -> dict[str, bool]:
        return {"ok": True}

    with pytest.raises(ConfigurationError) as info:
        verify_route_guards(_app_with(router))
    assert "/api/invoices/{invoice_id}/approve-quick is not listed in paycheck.auth.rbac" in (info.value.detail or "")


def test_an_unlisted_route_is_refused_even_with_a_permission_guard():
    router = APIRouter()

    @router.get("/api/brand-new-feature", dependencies=[Depends(require_permission(Permission.INVOICE_READ))])
    def new_feature() -> dict[str, str]:
        return {}

    with pytest.raises(ConfigurationError) as info:
        verify_route_guards(_app_with(router))
    assert "not listed" in (info.value.detail or "")


def test_listed_routes_and_public_routes_pass():
    router = APIRouter()

    @router.get("/api/invoices", dependencies=[Depends(require_permission(Permission.INVOICE_READ))])
    def listed() -> list[str]:
        return []

    @router.get("/api/health")
    def health() -> dict[str, str]:  # public: no guard needed
        return {"status": "ok"}

    verify_route_guards(_app_with(router))


def test_every_route_of_the_real_application_is_listed(app):
    unlisted = sorted(
        (method, normalise_route(path))
        for path, methods, _ in iter_api_routes(app) if path.startswith("/api/")
        for method in methods - {"HEAD"}
        if (method, normalise_route(path)) not in ROUTE_PERMISSIONS | STAGE_ROUTES.keys() | PUBLIC_ROUTES
    )
    assert unlisted == []
    assert ("GET", "/api/auth/notices") in ROUTE_PERMISSIONS  # the round-2 route has its row
