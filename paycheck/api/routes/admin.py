"""``/api/admin/*`` - user administration for SYSTEM_ADMIN (docs/specs/API.md).

User ids on the wire are ``public_id`` UUIDs; a malformed or unknown id is ``404`` (no existence oracle).
Refused actions (self-administration, toxic role pairs) are audited as ``admin.sod.denied`` in a committed
transaction before the ``403 SEPARATION_OF_DUTIES`` is returned.

Round 2 (docs/handoff/auth-round2.md): ``POST /users/{id}/reset-mfa`` answers
:class:`~paycheck.api.schemas_auth.AdminRecoveryView` - the user view plus a one-time ``recovery_code`` (which
replaced the user's password) and ``recovery_code_expires_at``; the code is computed before the transaction (Argon2
through the memory gate), returned once, and the account holder is notified through ``SecurityCore.notifier`` after
commit. ``locked_until`` in every user view also reflects anonymous sign-in blocks of the account, which
``POST /users/{id}/unlock`` clears together with the in-session block.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Annotated, Any

import psycopg
from fastapi import APIRouter, Depends, Request

from paycheck.api.deps import core_of, require_permission
from paycheck.api.schemas import AdminUserView, RoleChangeRequest, UserCreateRequest
from paycheck.api.schemas_auth import AdminRecoveryView
from paycheck.auth.core import SecurityCore
from paycheck.auth.provisioning import RecoveryIssued, admin_view
from paycheck.auth.rbac import Permission
from paycheck.db.repositories import users as users_repo
from paycheck.db.repositories.users import UserRecord
from paycheck.errors import NotFound, SeparationOfDutiesViolation
from paycheck.interfaces import Principal

router = APIRouter(prefix="/admin", tags=["admin"])
Admin = Annotated[Principal, Depends(require_permission(Permission.ADMIN_USERS))]
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _view(core: SecurityCore, user: UserRecord) -> AdminUserView:
    now = core.clock.now()
    return admin_view(user, now=now, login_blocked_until=core.users.login_blocked_until(user, now=now))


@router.get("/users", response_model=list[AdminUserView])
def list_users(request: Request, principal: Admin) -> list[AdminUserView]:
    core = core_of(request)
    with core.database.connection() as conn:
        users = users_repo.list_all(conn)
    return [_view(core, user) for user in users]


@router.post("/users", response_model=AdminUserView, status_code=201)
def create_user(body: UserCreateRequest, request: Request, principal: Admin) -> AdminUserView:
    core = core_of(request)
    denial: SeparationOfDutiesViolation | None = None
    created: UserRecord | None = None
    with core.database.transaction() as conn:
        try:
            created = core.users.create_user(
                conn,
                actor_user_id=principal.user_id,
                username=body.username,
                display_name=body.display_name,
                password=body.initial_password,
                roles=body.roles,
            )
        except SeparationOfDutiesViolation as exc:
            core.users.record_denial(conn, actor_user_id=principal.user_id, target_public_id=None,
                                     operation="create_user", error=exc)
            denial = exc
    if denial is not None or created is None:
        raise denial or NotFound()
    return _view(core, created)


def _administer(
    request: Request,
    principal: Principal,
    user_id: str,
    operation: str,
    action: Callable[[psycopg.Connection[Any], UserRecord], UserRecord],
) -> AdminUserView:
    if not _UUID.fullmatch(user_id):
        raise NotFound()
    core = core_of(request)
    denial: SeparationOfDutiesViolation | None = None
    updated: UserRecord | None = None
    with core.database.transaction() as conn:
        target = core.users.get_target(conn, user_id, for_update=True)
        try:
            updated = action(conn, target)
        except SeparationOfDutiesViolation as exc:
            core.users.record_denial(conn, actor_user_id=principal.user_id, target_public_id=target.public_id,
                                     operation=operation, error=exc)
            denial = exc
    if denial is not None or updated is None:
        raise denial or NotFound()
    return _view(core, updated)


@router.put("/users/{user_id}/roles", response_model=AdminUserView)
def change_roles(user_id: str, body: RoleChangeRequest, request: Request, principal: Admin) -> AdminUserView:
    users = core_of(request).users
    return _administer(request, principal, user_id, "change_roles",
                       lambda conn, target: users.change_roles(conn, actor_user_id=principal.user_id, target=target,
                                                               roles=body.roles))


@router.post("/users/{user_id}/deactivate", response_model=AdminUserView)
def deactivate(user_id: str, request: Request, principal: Admin) -> AdminUserView:
    users = core_of(request).users
    return _administer(request, principal, user_id, "deactivate",
                       lambda conn, target: users.deactivate(conn, actor_user_id=principal.user_id, target=target))


@router.post("/users/{user_id}/reset-mfa", response_model=AdminRecoveryView)
def reset_mfa(user_id: str, request: Request, principal: Admin) -> AdminRecoveryView:
    """Delete the authenticator and **replace the password with a single-use recovery code** (returned once, for
    out-of-band delivery); sessions and the signing key are revoked, failure budgets cleared."""
    if not _UUID.fullmatch(user_id):
        raise NotFound()
    core = core_of(request)
    prepared = core.users.prepare_recovery_code()  # Argon2 outside the transaction (memory gate)
    denial: SeparationOfDutiesViolation | None = None
    issued: RecoveryIssued | None = None
    with core.database.transaction() as conn:
        target = core.users.get_target(conn, user_id, for_update=True)
        try:
            issued = core.users.reset_mfa(conn, actor_user_id=principal.user_id, target=target, prepared=prepared)
        except SeparationOfDutiesViolation as exc:
            core.users.record_denial(conn, actor_user_id=principal.user_id, target_public_id=target.public_id,
                                     operation="reset_mfa", error=exc)
            denial = exc
    if denial is not None or issued is None:
        raise denial or NotFound()
    core.notifier.deliver(issued.notice)  # after commit: never announce a change that was rolled back
    view = _view(core, issued.user)
    return AdminRecoveryView(**view.model_dump(), recovery_code=issued.code,
                             recovery_code_expires_at=issued.expires_at)


@router.post("/users/{user_id}/unlock", response_model=AdminUserView)
def unlock(user_id: str, request: Request, principal: Admin) -> AdminUserView:
    users = core_of(request).users
    return _administer(request, principal, user_id, "unlock",
                       lambda conn, target: users.unlock(conn, actor_user_id=principal.user_id, target=target))
