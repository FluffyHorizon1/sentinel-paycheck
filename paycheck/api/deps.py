"""FastAPI dependencies of the security core - the API other routers build on.

Typical use in a router::

    from typing import Annotated
    from fastapi import APIRouter, Depends, Request
    from paycheck.api.deps import core_of, require_permission
    from paycheck.auth.rbac import Permission
    from paycheck.interfaces import Principal

    router = APIRouter(prefix="/invoices", tags=["invoices"])
    Reader = Annotated[Principal, Depends(require_permission(Permission.INVOICE_READ))]

    @router.get("/{invoice_id}")
    def get_invoice(invoice_id: str, request: Request, principal: Reader) -> InvoiceDetail:
        core = core_of(request)            # SecurityCore: database, audit, signing, step_up, clock, ...
        with core.database.transaction() as conn:
            ...

Guarantees
----------
* ``require_permission(*perms)`` resolves the session cookie, requires stage ``mfa_verified`` (else
  ``401 UNAUTHENTICATED`` / ``403 MFA_REQUIRED``), checks the permission (any-of) against the role sets in
  :mod:`paycheck.auth.rbac`, audits a refusal as ``access.denied`` (ASVS 7.2.2) and returns the
  :class:`~paycheck.interfaces.Principal`. Roles are re-read on every request, so revocation is immediate.
* For unsafe methods the CSRF header is compared, in constant time, with the session's stored hash (the
  middleware has already checked it against the cookie-derived value).
* Guards are marked (``__paycheck_guard__``) so :func:`verify_route_guards` can refuse to start an application
  in which an ``/api`` route lacks a guard or deviates from ``paycheck.auth.rbac.ROUTE_PERMISSIONS``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute

from paycheck.api.middleware import CSRF_EXEMPT, CSRF_HEADER, SAFE_METHODS
from paycheck.api.schemas import SessionInfo, UserInfo
from paycheck.audit.chain import ChainedAuditLog
from paycheck.audit.pii import check_string
from paycheck.auth.clock import Clock
from paycheck.auth.core import SecurityCore
from paycheck.auth.rbac import PUBLIC_ROUTES, ROUTE_PERMISSIONS, STAGE_ROUTES, Permission, has_permission, normalise_route
from paycheck.auth.sessions import IssuedSession, SessionContext, client_fingerprint, csrf_token_for
from paycheck.auth.signing import ApprovalSigningService
from paycheck.auth.stepup import StepUpService
from paycheck.config import Settings
from paycheck.crypto.keys import Keyring
from paycheck.db import Database
from paycheck.db.repositories.users import UserRecord
from paycheck.errors import ConfigurationError, CsrfFailed, Forbidden, MfaRequired, Unauthenticated
from paycheck.interfaces import Principal

GUARD_ATTRIBUTE = "__paycheck_guard__"
_SESSION_STATE = "paycheck_session"


# ----------------------------------------------------------------------------------------- services
def core_of(request: Request) -> SecurityCore:
    core: SecurityCore = request.app.state.security
    return core


def get_settings(request: Request) -> Settings:
    return core_of(request).settings


def get_database(request: Request) -> Database:
    return core_of(request).database


def get_keyring(request: Request) -> Keyring:
    return core_of(request).keyring


def get_audit_log(request: Request) -> ChainedAuditLog:
    return core_of(request).audit


def get_signing_service(request: Request) -> ApprovalSigningService:
    return core_of(request).signing


def get_step_up(request: Request) -> StepUpService:
    return core_of(request).step_up


def get_clock(request: Request) -> Clock:
    return core_of(request).clock


# ----------------------------------------------------------------------------------------- request facts
def client_address(request: Request) -> str:
    """Direct peer address (forwarded headers are not trusted - see paycheck.auth.ratelimit)."""
    return request.client.host if request.client else "unknown"


def user_agent(request: Request) -> str | None:
    return request.headers.get("user-agent")


def session_token(request: Request) -> str | None:
    return request.cookies.get(get_settings(request).cookie_name)


# ----------------------------------------------------------------------------------------- sessions
def optional_session(request: Request) -> SessionContext | None:
    """The request's session context (any stage) or ``None``; resolved once per request."""
    cached = getattr(request.state, _SESSION_STATE, None)
    if cached is not None:
        context: SessionContext | None = cached[0]
        return context
    core = core_of(request)
    token = session_token(request)
    context = None
    if token:
        with core.database.transaction() as conn:
            context = core.sessions.authenticate(
                conn, token, client_hash=client_fingerprint(user_agent(request)), now=core.clock.now()
            )
    if (
        context is not None
        and request.method.upper() not in SAFE_METHODS
        and (request.method.upper(), request.url.path) not in CSRF_EXEMPT
        and not context.csrf_matches(request.headers.get(CSRF_HEADER))
    ):
        raise CsrfFailed(detail="CSRF header does not match the session's stored hash")
    setattr(request.state, _SESSION_STATE, (context,))
    return context


def _mark(dependency: Callable[..., Any], guard: tuple[str, frozenset[str]]) -> None:
    setattr(dependency, GUARD_ATTRIBUTE, guard)


def require_stage(*stages: str) -> Callable[[Request], SessionContext]:
    """Dependency for the pre-MFA routes (``mfa_enrolment`` / ``password_verified``)."""
    allowed = frozenset(stages)
    if not allowed:
        raise ValueError("require_stage needs at least one stage")

    def dependency(request: Request) -> SessionContext:
        context = optional_session(request)
        if context is None:
            raise Unauthenticated()
        if context.stage not in allowed:
            raise Forbidden(detail=f"stage {context.stage} not allowed here")
        return context

    _mark(dependency, ("stage", allowed))
    return dependency


def require_principal(request: Request) -> Principal:
    """Any ``mfa_verified`` user (no permission check) - prefer :func:`require_permission`."""
    context = optional_session(request)
    if context is None:
        raise Unauthenticated()
    if context.stage != "mfa_verified":
        raise MfaRequired()
    return context.principal()


def route_template(request: Request) -> str:
    """The matched route's full path template (``/api/admin/users/{user_id}``), never the concrete URL.

    Included routers are resolved lazily by FastAPI, so the route object in the scope carries its path *without*
    the include prefix; the effective template is looked up in an index built from ``iter_api_route_contexts``
    (rebuilt when a route is not yet indexed, e.g. one added after start-up).
    """
    route = request.scope.get("route")
    if route is None:
        return "unknown"
    index: dict[int, str] | None = getattr(request.app.state, "paycheck_route_templates", None)
    if index is None or id(route) not in index:
        index = {id(original): path for original, path, _, _ in iter_api_route_contexts(request.app)}
        request.app.state.paycheck_route_templates = index
    return index.get(id(route)) or getattr(route, "path", None) or "unknown"


def _record_denial(request: Request, principal: Principal, permissions: frozenset[str]) -> None:
    core = core_of(request)
    template = route_template(request)
    try:
        check_string(template, "route")
    except ValueError:
        template = "unrecognised_route"  # never let an odd template turn a refusal into a 500
    with core.database.transaction() as conn:
        core.audit.append(
            conn,
            action="access.denied",
            actor_user_id=principal.user_id,
            details={"permission": "|".join(sorted(permissions)), "method": request.method.upper(), "route": template},
        )


def require_permission(*permissions: Permission) -> Callable[[Request], Principal]:
    """Dependency factory: an ``mfa_verified`` principal holding at least one of ``permissions``."""
    wanted = frozenset(permissions)
    if not wanted:
        raise ValueError("require_permission needs at least one permission")

    def dependency(request: Request) -> Principal:
        principal = require_principal(request)
        if not has_permission(principal, *wanted):
            _record_denial(request, principal, frozenset(p.value for p in wanted))
            raise Forbidden(detail="missing permission " + "|".join(sorted(p.value for p in wanted)))
        return principal

    dependency.__name__ = "require_" + "_or_".join(sorted(p.value.replace(".", "_") for p in wanted))
    _mark(dependency, ("permission", frozenset(p.value for p in wanted)))
    return dependency


def check_permission(request: Request, principal: Principal, *permissions: Permission) -> None:
    """In-handler variant (decisions that depend on the body, e.g. approval stage); audits refusals."""
    if not has_permission(principal, *permissions):
        _record_denial(request, principal, frozenset(p.value for p in permissions))
        raise Forbidden(detail="missing permission " + "|".join(sorted(p.value for p in permissions)))


def rate_limit_auth(request: Request) -> None:
    """Per-client budget for credential-checking endpoints (login, MFA, password change)."""
    core_of(request).auth_limiter.check(client_address(request))


# ----------------------------------------------------------------------------------------- cookies & views
def set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    """``__Host-`` cookie: Secure, HttpOnly, SameSite=Strict, Path=/, no Domain, session lifetime (ASVS 3.4.x)."""
    response.set_cookie(settings.cookie_name, token, secure=True, httponly=True, samesite="strict", path="/")


def clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(settings.cookie_name, path="/", secure=True, httponly=True, samesite="strict")


def user_info(user: UserRecord) -> UserInfo:
    return UserInfo(id=user.public_id, username=user.username, display_name=user.display_name,
                    roles=sorted(user.roles, key=lambda r: r.value))


def session_info_for(context: SessionContext, token: str) -> SessionInfo:
    return SessionInfo(
        stage=context.stage,  # type: ignore[arg-type]  # one of STAGES by the database CHECK constraint
        user=user_info(context.user),
        csrf_token=csrf_token_for(token),
        idle_expires_at=context.session.idle_expires_at,
        absolute_expires_at=context.session.absolute_expires_at,
    )


def issued_session_info(issued: IssuedSession, user: UserRecord) -> SessionInfo:
    return SessionInfo(
        stage=issued.stage,
        user=user_info(user),
        csrf_token=issued.csrf_token,
        idle_expires_at=issued.idle_expires_at,
        absolute_expires_at=issued.absolute_expires_at,
    )


# ----------------------------------------------------------------------------------------- start-up audit
def _guards(dependant: Dependant) -> Iterator[tuple[str, frozenset[str]]]:
    for sub in dependant.dependencies:
        guard = getattr(sub.call, GUARD_ATTRIBUTE, None)
        if guard is not None:
            yield guard
        yield from _guards(sub)


def iter_api_route_contexts(app: FastAPI) -> Iterator[tuple[object, str, frozenset[str], Dependant]]:
    """Every effective HTTP route as ``(original route, full path, methods, dependant)``, nested routers included.

    FastAPI >= 0.16x keeps included routers as ``_IncludedRouter`` entries in ``app.routes`` (routes are no
    longer flattened), so walking ``app.routes`` for ``APIRoute`` instances would silently miss every included
    route. The public ``fastapi.routing.iter_route_contexts`` resolves the effective path and the combined
    (router + route) dependencies; older FastAPI versions flatten ``include_router`` (fallback branch).
    """
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:  # pragma: no cover - FastAPI versions that flatten included routes
        for route in app.routes:
            if isinstance(route, APIRoute):
                yield route, route.path, frozenset(route.methods or ()), route.dependant
        return
    for context in iter_route_contexts(app.routes):
        path, methods = context.path, context.methods
        dependant = getattr(context, "dependant", None)
        if path is None or methods is None or not isinstance(dependant, Dependant):
            continue  # not an API route (static mounts, the OpenAPI document)
        yield context.original_route, path, frozenset(methods), dependant


def iter_api_routes(app: FastAPI) -> Iterator[tuple[str, frozenset[str], Dependant]]:
    """``(full path, methods, dependant)`` for every effective HTTP route (see :func:`iter_api_route_contexts`)."""
    for _, path, methods, dependant in iter_api_route_contexts(app):
        yield path, methods, dependant


def verify_route_guards(app: FastAPI, *, expected_routes: frozenset[tuple[str, str]] = frozenset()) -> None:
    """Fail closed at start-up if any ``/api`` route is unguarded or guarded differently from the RBAC table.

    ``expected_routes`` are ``(method, path)`` pairs that must be visible to the introspection; if any is missing
    the introspection itself is broken (e.g. by a framework change) and the audit refuses to pass vacuously.
    """
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for path, methods, dependant in iter_api_routes(app):
        if not (path == "/api" or path.startswith("/api/")):
            continue
        guards = set(_guards(dependant))
        for method in sorted(methods - {"HEAD"}):
            key = (method, normalise_route(path))
            seen.add(key)
            if key in PUBLIC_ROUTES:
                continue
            if not guards:
                problems.append(f"{method} {path} has no access guard (use require_permission)")
                continue
            expected_permissions = ROUTE_PERMISSIONS.get(key)
            if expected_permissions is not None:
                wanted = frozenset(p.value for p in expected_permissions)
                if ("permission", wanted) not in guards:
                    problems.append(f"{method} {path} must be guarded by require_permission({'|'.join(sorted(wanted))})")
            expected_stages = STAGE_ROUTES.get(key)
            if expected_stages is not None and ("stage", expected_stages) not in guards:
                problems.append(f"{method} {path} must be guarded by require_stage({'|'.join(sorted(expected_stages))})")
    missing = {(m, normalise_route(p)) for m, p in expected_routes} - seen
    if missing:
        problems.append("route introspection did not see " + ", ".join(f"{m} {p}" for m, p in sorted(missing)))
    if problems:
        raise ConfigurationError(detail="route guard audit failed: " + "; ".join(problems))
