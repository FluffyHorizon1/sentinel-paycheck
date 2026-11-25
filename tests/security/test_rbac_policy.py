"""RBAC policy: deny by default, separation of duties, and agreement with the API contract (API.md)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from paycheck.auth.rbac import (
    PUBLIC_ROUTES,
    ROLE_PERMISSIONS,
    ROUTE_PERMISSIONS,
    STAGE_ROUTES,
    Permission,
    ensure_permission,
    has_permission,
    normalise_route,
    permissions_for,
)
from paycheck.contracts import TOXIC_ROLE_PAIRS, Role
from paycheck.errors import Forbidden
from paycheck.interfaces import Principal

API_MD = Path(__file__).resolve().parents[2] / "docs" / "specs" / "API.md"
LETTERS = {"C": Role.FINANCE_CLERK, "A": Role.FINANCE_APPROVER, "S": Role.SECURITY_AUDITOR, "X": Role.SYSTEM_ADMIN}


def principal(*roles: Role) -> Principal:
    return Principal(user_id=1, public_id="00000000-0000-4000-8000-000000000001", username="u", display_name="U",
                     roles=frozenset(roles), session_id=1)


def _api_table() -> list[tuple[str, str, str]]:
    rows = []
    for line in API_MD.read_text(encoding="utf-8").splitlines():
        match = re.match(r"\|\s*(GET|POST|PUT|PATCH|DELETE)\s*\|\s*`([^`]+)`\s*\|\s*([^|]+)\|", line)
        if match:
            rows.append((match.group(1), match.group(2), match.group(3).strip()))
    return rows


def test_api_table_was_parsed():
    assert len(_api_table()) >= 40


@pytest.mark.parametrize(("method", "path", "roles"), _api_table())
def test_every_api_route_is_classified_and_matches_the_documented_roles(method, path, roles):
    key = (method, normalise_route(path))
    if roles == "public" or roles == "any stage":
        assert key in PUBLIC_ROUTES
        return
    stage = re.fullmatch(r"stage `([a-z_]+)`", roles)
    if stage:  # pre-MFA session stage, e.g. "stage `mfa_enrolment`"
        assert STAGE_ROUTES[key] == frozenset({stage.group(1)})
        return
    assert key in ROUTE_PERMISSIONS, f"{method} {path} has no permission mapping"
    roles, _, extra = roles.partition(";")
    extra_stages = set(re.findall(r"stage `([a-z_]+)`", extra))
    if extra_stages:  # also reachable in a pre-MFA stage, e.g. the forced password change
        assert STAGE_ROUTES[key] == frozenset({"mfa_verified", *extra_stages})
    roles = roles.strip()
    letters = re.findall(r"\b([CASX])\b", roles)
    expected = set(Role) if roles == "any" else {LETTERS[letter] for letter in letters}
    granted = {role for role in Role if has_permission(principal(role), *ROUTE_PERMISSIONS[key])}
    assert granted == expected, f"{method} {path}: {sorted(granted)} != {sorted(expected)}"


def test_approval_stages_are_split_by_role():
    assert has_permission(principal(Role.FINANCE_CLERK), Permission.APPROVAL_STAGE1)
    assert not has_permission(principal(Role.FINANCE_CLERK), Permission.APPROVAL_STAGE2)
    assert has_permission(principal(Role.FINANCE_APPROVER), Permission.APPROVAL_STAGE2)


def test_deny_by_default():
    assert permissions_for(frozenset()) == frozenset()
    assert not has_permission(principal(), *Permission)
    assert not has_permission(principal(Role.FINANCE_APPROVER))  # an empty requirement grants nothing
    with pytest.raises(Forbidden):
        ensure_permission(principal(Role.SYSTEM_ADMIN), Permission.INVOICE_READ)


def test_admins_never_move_money_and_auditors_are_read_only():
    money = {Permission.APPROVAL_STAGE1, Permission.APPROVAL_STAGE2, Permission.EXPORT_CREATE, Permission.MANDATE_ACTIVATE,
             Permission.INVOICE_UPLOAD, Permission.CALLBACK_RECORD, Permission.INVOICE_REVEAL}
    assert not ROLE_PERMISSIONS[Role.SYSTEM_ADMIN] & money
    assert not ROLE_PERMISSIONS[Role.SECURITY_AUDITOR] & money
    assert ROLE_PERMISSIONS[Role.SYSTEM_ADMIN] == {Permission.ADMIN_USERS, Permission.ACCOUNT_SELF}


def test_toxic_pairs_separate_administration_and_audit_from_finance():
    finance = {Role.FINANCE_CLERK, Role.FINANCE_APPROVER}
    for pair in TOXIC_ROLE_PAIRS:
        assert pair & finance and pair & {Role.SYSTEM_ADMIN, Role.SECURITY_AUDITOR}


def test_route_normalisation():
    assert normalise_route("/api/invoices/{invoice_id}/pages/{n}") == "/api/invoices/{}/pages/{}"
