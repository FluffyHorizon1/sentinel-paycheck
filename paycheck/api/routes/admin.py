"""``/api/admin/*`` - user administration for SYSTEM_ADMIN (docs/specs/API.md).

User ids on the wire are ``public_id`` UUIDs; a malformed or unknown id is ``404`` (no existence oracle).
Refused actions (self-administration, toxic role pairs) are audited as ``admin.sod.denied`` in a committed
transaction before the ``403 SEPARATION_OF_DUTIES`` is returned.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Annotated, Any

import psycopg
from fastapi import APIRouter, Depends, Request

from paycheck.api.deps import core_of, require_permission
from paycheck.api.schemas import AdminUserView, RoleChangeRequest, UserCreateRequest
from paycheck.auth.provisioning import admin_view
from paycheck.auth.rbac import Permission
from paycheck.db.repositories import users as users_repo
from paycheck.db.repositories.users import UserRecord
from paycheck.errors import NotFound, SeparationOfDutiesViolation
from paycheck.interfaces import Principal

router = APIRouter(prefix="/admin", tags=["admin"])
Admin = Annotated[Principal, Depends(require_permission(Permission.ADMIN_USERS))]
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@router.get("/users", response_model=list[AdminUserView])
def list_users(request: Request, principal: Admin) -> list[AdminUserView]:
    core = core_of(request)
    with core.database.connection() as conn:
        users = users_repo.list_all(conn)
    now = core.clock.now()
    return [admin_view(user, now=now) for user in users]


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
    return admin_view(created, now=core.clock.now())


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
    return admin_view(updated, now=core.clock.now())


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


@router.post("/users/{user_id}/reset-mfa", response_model=AdminUserView)
def reset_mfa(user_id: str, request: Request, principal: Admin) -> AdminUserView:
    users = core_of(request).users
    return _administer(request, principal, user_id, "reset_mfa",
                       lambda conn, target: users.reset_mfa(conn, actor_user_id=principal.user_id, target=target))


@router.post("/users/{user_id}/unlock", response_model=AdminUserView)
def unlock(user_id: str, request: Request, principal: Admin) -> AdminUserView:
    users = core_of(request).users
    return _administer(request, principal, user_id, "unlock",
                       lambda conn, target: users.unlock(conn, actor_user_id=principal.user_id, target=target))
