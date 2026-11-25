"""RBAC route x role matrix for the security-core routes, and the start-up route-guard audit."""

from __future__ import annotations

from typing import Annotated

import pytest
from fastapi import APIRouter, Depends, FastAPI, Request

from paycheck.api.deps import check_permission, require_permission, require_stage, verify_route_guards
from paycheck.auth.rbac import Permission
from paycheck.errors import ConfigurationError
from paycheck.interfaces import Principal

pytestmark = [pytest.mark.db, pytest.mark.security]

ROLES = ("clerk", "approver", "auditor", "admin")
INITIAL_PASSWORD = "Quartz-Lantern-Meadow-77"  # gitleaks:allow - fictional test password
WRONG_PASSWORD = "wrong-but-checked"  # gitleaks:allow - fictional test password

# (method, path template, json body or None, roles allowed). "{target}" is another user's public id.
MATRIX = [
    ("GET", "/api/admin/users", None, {"admin"}),
    ("POST", "/api/admin/users", {"username": "matrix.new", "display_name": "Matrix New",
                                  "initial_password": INITIAL_PASSWORD, "roles": ["FINANCE_CLERK"]}, {"admin"}),
    ("PUT", "/api/admin/users/{target}/roles", {"roles": ["FINANCE_CLERK"]}, {"admin"}),
    ("POST", "/api/admin/users/{target}/unlock", None, {"admin"}),
    ("POST", "/api/admin/users/{target}/reset-mfa", None, {"admin"}),
    ("POST", "/api/admin/users/{target}/deactivate", None, {"admin"}),
    ("GET", "/api/audit/events", None, {"auditor"}),
    ("GET", "/api/audit/verify", None, {"auditor"}),
    ("GET", "/api/audit/checkpoints", None, {"auditor"}),
    ("POST", "/api/audit/checkpoints", None, {"auditor"}),
]


@pytest.mark.parametrize("role", ROLES)
def test_route_role_matrix(role, request, login, users, core):
    from paycheck.contracts import Role

    actor = request.getfixturevalue(role)
    client = login(actor)
    for index, (method, template, body, allowed) in enumerate(MATRIX):
        target = users.create(f"target.{role}.{index}", Role.FINANCE_CLERK)
        response = client.request(method, template.format(target=target.public_id), json=body)
        if role in allowed:
            assert response.status_code in {200, 201}, (role, method, template, response.text)
        else:
            assert response.status_code == 403, (role, method, template, response.status_code)
            assert response.json()["error"]["code"] == "FORBIDDEN"
    with core.database.connection() as conn:
        denied = conn.execute("SELECT count(*) AS n FROM audit_event WHERE action = 'access.denied' AND actor_user_id = %s",
                              (actor.user_id,)).fetchone()["n"]
    assert denied == sum(1 for *_, allowed in MATRIX if role not in allowed)  # every refusal is audited


def test_unauthenticated_and_pre_mfa_callers(client, clerk):
    for method, template, body, _ in MATRIX:
        path = template.format(target="00000000-0000-4000-8000-000000000000")
        response = client.request(method, path, json=body)
        assert response.status_code in {401, 403}, (method, path)
    assert client.get("/api/admin/users").json()["error"]["code"] == "UNAUTHENTICATED"
    info = client.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password}).json()
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    for method, template, body, _ in MATRIX:
        response = client.request(method, template.format(target="00000000-0000-4000-8000-000000000000"), json=body)
        assert response.status_code == 403 and response.json()["error"]["code"] == "MFA_REQUIRED"


def test_password_change_is_open_to_every_role(request, login):
    for role in ROLES:
        client = login(request.getfixturevalue(role))
        response = client.post("/api/auth/password", json={"current_password": WRONG_PASSWORD, "new_password": "x"})
        assert response.status_code == 400  # reached the handler (policy rejects the new password), not 403


def _app_with(router: APIRouter) -> FastAPI:
    app = FastAPI()
    app.include_router(router)
    return app


def test_startup_audit_rejects_unguarded_routes():
    router = APIRouter()

    @router.get("/api/invoices")
    def unguarded() -> dict[str, str]:
        return {}

    with pytest.raises(ConfigurationError) as info:
        verify_route_guards(_app_with(router))
    assert "has no access guard" in (info.value.detail or "")


def test_startup_audit_rejects_the_wrong_permission():
    router = APIRouter()

    @router.get("/api/exports/{export_id}/file", dependencies=[Depends(require_permission(Permission.EXPORT_READ))])
    def download() -> dict[str, str]:
        return {}

    with pytest.raises(ConfigurationError) as info:
        verify_route_guards(_app_with(router))
    assert "export.download" in (info.value.detail or "")


def test_startup_audit_accepts_correct_and_new_guarded_routes():
    router = APIRouter()

    @router.get("/api/exports/{export_id}/file", dependencies=[Depends(require_permission(Permission.EXPORT_DOWNLOAD))])
    def download() -> dict[str, str]:
        return {}

    approver_guard = Depends(require_permission(Permission.APPROVAL_STAGE1, Permission.APPROVAL_STAGE2))

    @router.post("/api/invoices/{invoice_id}/approvals", dependencies=[approver_guard])
    def approve() -> None:
        return None

    @router.get("/api/brand-new-feature", dependencies=[Depends(require_permission(Permission.INVOICE_READ))])
    def new_feature() -> dict[str, str]:
        return {}

    verify_route_guards(_app_with(router))


def test_startup_audit_checks_stage_guards():
    router = APIRouter()

    @router.post("/api/auth/mfa/verify", dependencies=[Depends(require_stage("mfa_enrolment"))])
    def wrong_stage() -> None:
        return None

    with pytest.raises(ConfigurationError):
        verify_route_guards(_app_with(router))


def test_the_real_application_passes_its_own_audit(app):
    from paycheck.api.app import SECURITY_CORE_ROUTES
    from paycheck.api.deps import iter_api_routes

    api_routes = {(m, p) for p, methods, _ in iter_api_routes(app) for m in methods if p.startswith("/api/")}
    assert len(api_routes) >= 18  # introspection sees the included routers (not just app-level routes)
    verify_route_guards(app, expected_routes=SECURITY_CORE_ROUTES)


def test_the_audit_refuses_to_pass_vacuously():
    with pytest.raises(ConfigurationError) as info:
        verify_route_guards(FastAPI(), expected_routes=frozenset({("POST", "/api/auth/login")}))
    assert "introspection did not see POST /api/auth/login" in (info.value.detail or "")


def test_router_level_guards_are_recognised():
    router = APIRouter(prefix="/api/suppliers", dependencies=[Depends(require_permission(Permission.SUPPLIER_READ))])

    @router.get("")
    def list_suppliers() -> list[str]:
        return []

    @router.get("/{supplier_id}")
    def get_supplier(supplier_id: str) -> dict[str, str]:
        return {}

    verify_route_guards(_app_with(router))


Signer = Annotated[Principal, Depends(require_permission(Permission.APPROVAL_STAGE1, Permission.APPROVAL_STAGE2))]


def test_in_handler_stage_check_is_enforced_and_audited(app, login, clerk, approver, core):
    router = APIRouter(prefix="/test-only")

    @router.post("/approve/{stage}")
    def approve(stage: int, request: Request, principal: Signer) -> dict[str, int]:
        check_permission(request, principal, Permission.APPROVAL_STAGE2 if stage == 2 else Permission.APPROVAL_STAGE1)
        return {"stage": stage}

    app.include_router(router, prefix="/api")
    clerk_client, approver_client = login(clerk), login(approver)
    assert clerk_client.post("/api/test-only/approve/1").status_code == 200
    refused = clerk_client.post("/api/test-only/approve/2")
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "FORBIDDEN"
    assert approver_client.post("/api/test-only/approve/2").json() == {"stage": 2}
    with core.database.connection() as conn:
        denial = conn.execute(
            "SELECT convert_from(payload, 'UTF8') AS p FROM audit_event WHERE action = 'access.denied'"
        ).fetchone()
    assert '"permission":"approval.stage2"' in denial["p"] and '"route":"/api/test-only/approve/{stage}"' in denial["p"]


def test_password_route_needs_the_account_holder_guard():
    """``POST /api/auth/password`` must be reachable both with account.self and in the forced-change stage."""
    router = APIRouter()

    @router.post("/api/auth/password", dependencies=[Depends(require_permission(Permission.ACCOUNT_SELF))])
    def permission_only() -> None:
        return None

    with pytest.raises(ConfigurationError) as info:
        verify_route_guards(_app_with(router))
    assert "require_stage" in (info.value.detail or "")

    from paycheck.api.deps import require_account_holder

    good = APIRouter()

    @good.post("/api/auth/password", dependencies=[Depends(require_account_holder)])
    def account_holder() -> None:
        return None

    verify_route_guards(_app_with(good))
