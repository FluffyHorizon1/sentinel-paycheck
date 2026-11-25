"""RBAC matrix for the workflow routes: every role is allowed exactly where ROUTE_PERMISSIONS says, else 403.

Allowed callers may still get 404/409/422 (dummy ids, empty bodies) - the point is that the guard let them through;
refused callers always get ``403 FORBIDDEN`` and an ``access.denied`` audit event, whatever the body.
"""

from __future__ import annotations

import uuid

import pytest

from paycheck.auth.rbac import ROUTE_PERMISSIONS, normalise_route, permissions_for
from paycheck.contracts import Role

pytestmark = [pytest.mark.db, pytest.mark.security]

ID = str(uuid.uuid4())
ROUTES: list[tuple[str, str, dict]] = [
    ("GET", "/api/invoices", {}),
    ("POST", "/api/invoices", {"files": {"document": ("x.pdf", b"%PDF-1.7\n", "application/pdf")}}),
    ("GET", f"/api/invoices/{ID}", {}),
    ("GET", f"/api/invoices/{ID}/pages/0", {}),
    ("POST", f"/api/invoices/{ID}/reveal", {"json": {"purpose": "callback"}}),
    ("POST", f"/api/invoices/{ID}/fields/total_amount", {"json": {"value": "100", "reason": "typo", "state_version": 1}}),
    ("POST", f"/api/invoices/{ID}/callback", {"json": {}}),
    ("POST", f"/api/invoices/{ID}/approvals", {"json": {}}),
    ("POST", f"/api/invoices/{ID}/reject", {"json": {"reason": "duplicate", "state_version": 1}}),
    ("POST", f"/api/invoices/{ID}/reanalyse", {"json": {"state_version": 1}}),
    ("GET", f"/api/invoices/{ID}/audit", {}),
    ("GET", "/api/suppliers", {}),
    ("GET", f"/api/suppliers/{ID}", {}),
    ("POST", "/api/suppliers", {"json": {}}),
    ("POST", f"/api/suppliers/{ID}/contacts", {"json": {}}),
    ("POST", f"/api/suppliers/{ID}/contacts/{ID}/verify", {"json": {}}),
    ("POST", f"/api/suppliers/{ID}/contacts/{ID}/retire", {"json": {}}),
    ("POST", f"/api/suppliers/{ID}/mandates", {"json": {}}),
    ("POST", f"/api/suppliers/{ID}/mandates/{ID}/activate", {"json": {}}),
    ("GET", "/api/exports", {}),
    ("POST", "/api/exports", {"json": {}}),
    ("GET", f"/api/exports/{ID}/file", {}),
    ("GET", f"/api/exports/{ID}/signature", {}),
    ("GET", "/api/analytics/summary", {}),
    ("GET", "/api/analytics/clusters", {}),
    ("GET", "/api/analytics/model", {}),
]


def _template(path: str) -> str:
    return normalise_route(path.replace(ID, "{id}").replace("/pages/0", "/pages/{n}").replace("/fields/total_amount",
                                                                                               "/fields/{f}"))


def test_route_table_covers_every_workflow_route():
    covered = {(m, _template(p)) for m, p, _ in ROUTES}
    workflow = {key for key in ROUTE_PERMISSIONS if key[1].startswith(("/api/invoices", "/api/suppliers", "/api/exports",
                                                                      "/api/analytics"))}
    assert covered == workflow


@pytest.mark.parametrize("role", [Role.FINANCE_CLERK, Role.FINANCE_APPROVER, Role.SECURITY_AUDITOR, Role.SYSTEM_ADMIN])
def test_rbac_matrix(role, users, login):
    user = users.create(f"rbac.{role.value.lower().replace('_', '')}", role)
    client = login(user)
    granted = permissions_for({role})
    for method, path, kwargs in ROUTES:
        allowed = bool(ROUTE_PERMISSIONS[(method, _template(path))] & granted)
        response = client.request(method, path, **kwargs)
        if allowed:
            assert response.status_code != 403, (role, method, path, response.text)
        else:
            assert response.status_code == 403, (role, method, path, response.status_code)
            assert response.json()["error"]["code"] == "FORBIDDEN"
