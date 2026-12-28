"""Role-based access control: explicit permission sets, deny by default (ASVS 4.1.1, 4.1.3, 4.1.5).

* A :class:`Permission` names one capability. Each :class:`~paycheck.contracts.Role` is granted an explicit,
  enumerated set (:data:`ROLE_PERMISSIONS`); anything not listed is denied. There are no wildcards, no role
  hierarchy and no "admin can do everything": SYSTEM_ADMIN administers users and can never move money, and
  SECURITY_AUDITOR is read-only apart from signing audit checkpoints (separation of duties, contracts.Role).
* :data:`ROUTE_PERMISSIONS` maps every authenticated route of the API contract (docs/specs/API.md) to the
  permission(s) that guard it. ``paycheck.api.deps.verify_route_guards`` checks at application start-up that
  every ``/api`` route is listed in :data:`ROUTE_PERMISSIONS`, :data:`PUBLIC_ROUTES` or :data:`STAGE_ROUTES`
  (round 2: an unlisted route is an error, whatever guard it carries), carries a guard dependency, and that the
  guard of each route matches these tables exactly - a router that forgets ``require_permission`` (or uses the
  wrong permission, or adds a route without a row here) makes the application refuse to start (fail closed).
* Object-level checks ("may this user see *this* invoice?") and separation-of-duties rules ("the checker is not
  the maker") are enforced by the owning component and by database triggers; RBAC is the first gate only.
"""

from __future__ import annotations

import re
from enum import StrEnum

from paycheck.contracts import Role
from paycheck.errors import Forbidden
from paycheck.interfaces import Principal


class Permission(StrEnum):
    INVOICE_READ = "invoice.read"
    INVOICE_UPLOAD = "invoice.upload"
    INVOICE_REVEAL = "invoice.reveal"
    INVOICE_CORRECT = "invoice.correct"
    INVOICE_REJECT = "invoice.reject"
    INVOICE_REANALYSE = "invoice.reanalyse"
    INVOICE_AUDIT_READ = "invoice.audit.read"
    CALLBACK_RECORD = "callback.record"
    APPROVAL_STAGE1 = "approval.stage1"
    APPROVAL_STAGE2 = "approval.stage2"
    SUPPLIER_READ = "supplier.read"
    SUPPLIER_WRITE = "supplier.write"
    MANDATE_PROPOSE = "mandate.propose"
    MANDATE_ACTIVATE = "mandate.activate"
    SUPPLIER_CONTACT_VERIFY = "supplier.contact.verify"  # sign a call-back number's independent verification (N3)
    EXPORT_CREATE = "export.create"
    EXPORT_READ = "export.read"
    EXPORT_DOWNLOAD = "export.download"
    AUDIT_READ = "audit.read"
    AUDIT_VERIFY = "audit.verify"
    AUDIT_CHECKPOINT = "audit.checkpoint"
    ANALYTICS_READ = "analytics.read"
    ANALYTICS_CLUSTERS = "analytics.clusters"
    MODEL_READ = "model.read"
    ADMIN_USERS = "admin.users"
    ACCOUNT_SELF = "account.self"  # manage one's own account (password change) - every role


P = Permission

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.FINANCE_CLERK: frozenset(
        {
            P.INVOICE_READ, P.INVOICE_UPLOAD, P.INVOICE_REVEAL, P.INVOICE_CORRECT, P.INVOICE_REJECT,
            P.INVOICE_REANALYSE, P.INVOICE_AUDIT_READ, P.CALLBACK_RECORD, P.APPROVAL_STAGE1,
            P.SUPPLIER_READ, P.SUPPLIER_WRITE, P.MANDATE_PROPOSE, P.ANALYTICS_READ, P.ACCOUNT_SELF,
        }
    ),
    Role.FINANCE_APPROVER: frozenset(
        {
            P.INVOICE_READ, P.INVOICE_REVEAL, P.INVOICE_REJECT, P.INVOICE_AUDIT_READ, P.CALLBACK_RECORD,
            P.APPROVAL_STAGE1, P.APPROVAL_STAGE2, P.SUPPLIER_READ, P.SUPPLIER_WRITE, P.MANDATE_PROPOSE,
            P.MANDATE_ACTIVATE, P.SUPPLIER_CONTACT_VERIFY, P.EXPORT_CREATE, P.EXPORT_READ, P.EXPORT_DOWNLOAD,
            P.ANALYTICS_READ, P.ANALYTICS_CLUSTERS, P.MODEL_READ, P.ACCOUNT_SELF,
        }
    ),
    Role.SECURITY_AUDITOR: frozenset(
        {
            P.INVOICE_READ, P.INVOICE_AUDIT_READ, P.SUPPLIER_READ, P.EXPORT_READ, P.AUDIT_READ, P.AUDIT_VERIFY,
            P.AUDIT_CHECKPOINT, P.ANALYTICS_READ, P.ANALYTICS_CLUSTERS, P.MODEL_READ, P.ACCOUNT_SELF,
        }
    ),
    Role.SYSTEM_ADMIN: frozenset({P.ADMIN_USERS, P.ACCOUNT_SELF}),
}

# Authenticated routes of docs/specs/API.md -> guarding permission(s) (any-of). Path parameters are written
# as "{}" so that routers may name them freely ("{id}", "{invoice_id}").
ROUTE_PERMISSIONS: dict[tuple[str, str], frozenset[Permission]] = {
    ("POST", "/api/auth/password"): frozenset({P.ACCOUNT_SELF}),
    ("GET", "/api/auth/notices"): frozenset({P.ACCOUNT_SELF}),  # own-account security notices (auth round 2)
    ("GET", "/api/invoices"): frozenset({P.INVOICE_READ}),
    ("POST", "/api/invoices"): frozenset({P.INVOICE_UPLOAD}),
    ("GET", "/api/invoices/{}"): frozenset({P.INVOICE_READ}),
    ("GET", "/api/invoices/{}/pages/{}"): frozenset({P.INVOICE_READ}),
    ("POST", "/api/invoices/{}/reveal"): frozenset({P.INVOICE_REVEAL}),
    ("POST", "/api/invoices/{}/fields/{}"): frozenset({P.INVOICE_CORRECT}),
    ("POST", "/api/invoices/{}/callback"): frozenset({P.CALLBACK_RECORD}),
    # Stage 1 or stage 2 - the route must additionally check the stage named in the body (ensure_permission).
    ("POST", "/api/invoices/{}/approvals"): frozenset({P.APPROVAL_STAGE1, P.APPROVAL_STAGE2}),
    ("POST", "/api/invoices/{}/reject"): frozenset({P.INVOICE_REJECT}),
    ("POST", "/api/invoices/{}/reanalyse"): frozenset({P.INVOICE_REANALYSE}),
    ("GET", "/api/invoices/{}/audit"): frozenset({P.INVOICE_AUDIT_READ}),
    ("GET", "/api/suppliers"): frozenset({P.SUPPLIER_READ}),
    ("GET", "/api/suppliers/{}"): frozenset({P.SUPPLIER_READ}),
    ("POST", "/api/suppliers"): frozenset({P.SUPPLIER_WRITE}),
    ("POST", "/api/suppliers/{}/contacts"): frozenset({P.SUPPLIER_WRITE}),
    ("POST", "/api/suppliers/{}/contacts/{}/verify"): frozenset({P.SUPPLIER_CONTACT_VERIFY}),
    ("POST", "/api/suppliers/{}/contacts/{}/retire"): frozenset({P.SUPPLIER_WRITE}),
    ("POST", "/api/suppliers/{}/mandates"): frozenset({P.MANDATE_PROPOSE}),
    ("POST", "/api/suppliers/{}/mandates/{}/activate"): frozenset({P.MANDATE_ACTIVATE}),
    ("GET", "/api/exports"): frozenset({P.EXPORT_READ}),
    ("POST", "/api/exports"): frozenset({P.EXPORT_CREATE}),
    ("GET", "/api/exports/{}/file"): frozenset({P.EXPORT_DOWNLOAD}),
    ("GET", "/api/exports/{}/signature"): frozenset({P.EXPORT_READ}),
    ("GET", "/api/audit/events"): frozenset({P.AUDIT_READ}),
    ("GET", "/api/audit/verify"): frozenset({P.AUDIT_VERIFY}),
    ("GET", "/api/audit/checkpoints"): frozenset({P.AUDIT_READ}),
    ("POST", "/api/audit/checkpoints"): frozenset({P.AUDIT_CHECKPOINT}),
    ("GET", "/api/analytics/summary"): frozenset({P.ANALYTICS_READ}),
    ("GET", "/api/analytics/clusters"): frozenset({P.ANALYTICS_CLUSTERS}),
    ("GET", "/api/analytics/model"): frozenset({P.MODEL_READ}),
    ("GET", "/api/admin/users"): frozenset({P.ADMIN_USERS}),
    ("POST", "/api/admin/users"): frozenset({P.ADMIN_USERS}),
    ("PUT", "/api/admin/users/{}/roles"): frozenset({P.ADMIN_USERS}),
    ("POST", "/api/admin/users/{}/deactivate"): frozenset({P.ADMIN_USERS}),
    ("POST", "/api/admin/users/{}/reset-mfa"): frozenset({P.ADMIN_USERS}),
    ("POST", "/api/admin/users/{}/unlock"): frozenset({P.ADMIN_USERS}),
}

# Routes reachable without an mfa_verified session. Everything else under /api needs a guard dependency.
PUBLIC_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/api/health"),
        ("GET", "/api/ready"),  # readiness probe: status only, single-flight (paycheck.api.readiness)
        ("GET", "/api/auth/session"),
        ("POST", "/api/auth/login"),
        ("POST", "/api/auth/logout"),  # any stage, including none: logging out never needs authorisation
    }
)
# Stage-restricted routes. The pre-MFA routes are guarded by require_stage only; the password change is reachable
# both fully authenticated (with ACCOUNT_SELF, see ROUTE_PERMISSIONS) and in the forced-change stage, and is the
# only route besides session/logout that the stage "password_change_required" can reach.
STAGE_ROUTES: dict[tuple[str, str], frozenset[str]] = {
    ("GET", "/api/auth/mfa/enrolment"): frozenset({"mfa_enrolment"}),
    ("POST", "/api/auth/mfa/enrolment/confirm"): frozenset({"mfa_enrolment"}),
    ("POST", "/api/auth/mfa/verify"): frozenset({"password_verified"}),
    ("POST", "/api/auth/password"): frozenset({"mfa_verified", "password_change_required"}),
}

_PARAM = re.compile(r"\{[^}]*\}")


def normalise_route(path: str) -> str:
    """``/api/invoices/{invoice_id}/pages/{n}`` -> ``/api/invoices/{}/pages/{}``."""
    return _PARAM.sub("{}", path)


def permissions_for(roles: frozenset[Role] | set[Role]) -> frozenset[Permission]:
    granted: set[Permission] = set()
    for role in roles:
        granted |= ROLE_PERMISSIONS.get(role, frozenset())
    return frozenset(granted)


def has_permission(principal: Principal, *permissions: Permission) -> bool:
    """``True`` if the principal holds at least one of ``permissions`` (an empty list grants nothing)."""
    granted = permissions_for(principal.roles)
    return any(permission in granted for permission in permissions)


def ensure_permission(principal: Principal, *permissions: Permission) -> None:
    """In-handler check for decisions that depend on the request body (e.g. approval stage 1 vs 2)."""
    if not has_permission(principal, *permissions):
        raise Forbidden(detail=f"missing permission {'|'.join(sorted(permissions))}")


del P
