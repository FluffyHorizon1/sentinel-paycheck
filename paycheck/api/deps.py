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
* For unsafe methods the CSRF header is compared, in constant time, with the session's stored MAC (the
  middleware has already checked it against the cookie-derived value).
* While a session is in stage ``password_change_required`` every guarded route answers
  ``403 PASSWORD_CHANGE_REQUIRED``; only session, logout and :func:`require_account_holder` (password change)
  are reachable.
* Guards are marked (``__paycheck_guard__``) so :func:`verify_route_guards` can refuse to start an application
  in which an ``/api`` route lacks a guard, deviates from ``paycheck.auth.rbac.ROUTE_PERMISSIONS`` /
  ``STAGE_ROUTES``, or - round 2 - is listed in none of ``ROUTE_PERMISSIONS``, ``STAGE_ROUTES`` and
  ``PUBLIC_ROUTES`` (fail closed: a new route needs its RBAC row before the application starts).
* For unsafe requests the session has already been resolved, and its CSRF header checked against the stored MAC,
  by :class:`paycheck.api.middleware.SecurityMiddleware` *before the body was read*; :func:`optional_session`
  reuses that result (one lookup per request).
* :func:`client_address` is the client resolved by the middleware behind ``Settings.trusted_proxies``
  (rightmost untrusted ``X-Forwarded-For`` hop); rate limits key on it, audit events record its network only.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any, NoReturn

from fastapi import FastAPI, Request, Response
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute

from paycheck.api.middleware import CSRF_EXEMPT, CSRF_HEADER, SAFE_METHODS, SESSION_STATE_KEY
from paycheck.api.schemas import SessionInfo, UserInfo
from paycheck.audit.chain import ChainedAuditLog
from paycheck.audit.pii import check_string
from paycheck.auth.clock import Clock
from paycheck.auth.core import SecurityCore
from paycheck.auth.devices import DeviceCookie
from paycheck.auth.network import network_label, rate_limit_key
from paycheck.auth.rbac import PUBLIC_ROUTES, ROUTE_PERMISSIONS, STAGE_ROUTES, Permission, has_permission, normalise_route
from paycheck.auth.sessions import (
    FULLY_AUTHENTICATED,
    IssuedSession,
    PasswordChangeRequired,
    SessionContext,
    client_fingerprint,
    csrf_token_for,
)
from paycheck.auth.signing import ApprovalSigningService
from paycheck.auth.stepup import StepUpService
from paycheck.config import Settings
from paycheck.crypto.keys import Keyring
from paycheck.db import Database
from paycheck.db.repositories.users import UserRecord
from paycheck.errors import ConfigurationError, CsrfFailed, Forbidden, MfaRequired, Unauthenticated
from paycheck.interfaces import AuditValue, Principal

GUARD_ATTRIBUTE = "__paycheck_guard__"
FORCED_CHANGE_STAGE = "password_change_required"
Guard = tuple[str, frozenset[str]]
_SESSION_STATE = SESSION_STATE_KEY  # set by the middleware for unsafe requests, by optional_session otherwise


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
    """The client address resolved by ``SecurityMiddleware`` (trusted-proxy aware); the direct peer otherwise."""
    resolved = getattr(request.state, "client_address", None)
    if isinstance(resolved, str) and resolved:
        return resolved
    return request.client.host if request.client else "unknown"


def user_agent(request: Request) -> str | None:
    return request.headers.get("user-agent")


def session_token(request: Request) -> str | None:
    return request.cookies.get(get_settings(request).cookie_name)


def device_cookie(request: Request) -> str | None:
    """The browser's device cookie (``Settings.device_cookie_name``), if any (see paycheck.auth.devices)."""
    return request.cookies.get(get_settings(request).device_cookie_name)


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
        and not core.sessions.csrf_matches(context, request.headers.get(CSRF_HEADER))
    ):
        raise CsrfFailed(detail="CSRF header does not match the session's stored MAC")
    setattr(request.state, _SESSION_STATE, (context,))
    return context


def _mark(dependency: Callable[..., Any], *guards: Guard) -> None:
    setattr(dependency, GUARD_ATTRIBUTE, frozenset(guards))


def _refuse_stage(context: SessionContext) -> NoReturn:
    if context.stage == FORCED_CHANGE_STAGE:
        raise PasswordChangeRequired(detail="password change required before anything else")
    if context.stage != FULLY_AUTHENTICATED:
        raise MfaRequired()
    raise Forbidden(detail=f"stage {context.stage} not allowed here")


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
            if context.stage == FORCED_CHANGE_STAGE:
                _refuse_stage(context)
            raise Forbidden(detail=f"stage {context.stage} not allowed here")
        return context

    _mark(dependency, ("stage", allowed))
    return dependency


def require_principal(request: Request) -> Principal:
    """Any ``mfa_verified`` user (no permission check) - prefer :func:`require_permission`."""
    context = optional_session(request)
    if context is None:
        raise Unauthenticated()
    if context.stage != FULLY_AUTHENTICATED:
        _refuse_stage(context)
    return context.principal()


def require_account_holder(request: Request) -> SessionContext:
    """``POST /api/auth/password``: a fully authenticated user holding ``account.self``, or a session in the
    forced-change stage (whose only way forward is choosing a new password). Stage ``password_verified`` - the
    holder of a temporary password whose account has an authenticator - gets ``403 MFA_REQUIRED`` here, and
    :meth:`~paycheck.auth.authentication.Authenticator.change_password` re-checks that the second factor came first."""
    context = optional_session(request)
    if context is None:
        raise Unauthenticated()
    if context.stage == FORCED_CHANGE_STAGE:
        return context
    if context.stage != FULLY_AUTHENTICATED:
        _refuse_stage(context)
    principal = context.principal()
    if not has_permission(principal, Permission.ACCOUNT_SELF):
        _record_denial(request, principal, frozenset({Permission.ACCOUNT_SELF.value}))
        raise Forbidden(detail="missing permission account.self")
    return context


_mark(
    require_account_holder,
    ("permission", frozenset({Permission.ACCOUNT_SELF.value})),
    ("stage", frozenset({FULLY_AUTHENTICATED, FORCED_CHANGE_STAGE})),
)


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
    details: dict[str, AuditValue] = {
        "permission": "|".join(sorted(permissions)), "method": request.method.upper(), "route": template,
    }
    label = network_label(client_address(request))
    if label is not None:
        details["client_net"] = label
    with core.database.transaction() as conn:
        core.audit.append(conn, action="access.denied", actor_user_id=principal.user_id, details=details)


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
    """Per-client budget for credential-checking endpoints (login, MFA, password change); IPv6 clients share a
    bucket per /64 (see paycheck.auth.network.rate_limit_key)."""
    core_of(request).auth_limiter.check(rate_limit_key(client_address(request)))


# ----------------------------------------------------------------------------------------- cookies & views
def set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    """``__Host-`` cookie: Secure, HttpOnly, SameSite=Strict, Path=/, no Domain, session lifetime (ASVS 3.4.x)."""
    response.set_cookie(settings.cookie_name, token, secure=True, httponly=True, samesite="strict", path="/")


def clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(settings.cookie_name, path="/", secure=True, httponly=True, samesite="strict")


def set_device_cookie(response: Response, settings: Settings, cookie: DeviceCookie | None) -> None:
    """``__Host-`` device cookie: Secure, HttpOnly, SameSite=Strict, Path=/, no Domain, ``Max-Age`` = validity."""
    if cookie is not None:
        response.set_cookie(settings.device_cookie_name, cookie.value, max_age=cookie.max_age_seconds, secure=True,
                            httponly=True, samesite="strict", path="/")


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
def _guards(dependant: Dependant) -> Iterator[Guard]:
    for sub in dependant.dependencies:
        yield from getattr(sub.call, GUARD_ATTRIBUTE, frozenset())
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
            if key not in ROUTE_PERMISSIONS and key not in STAGE_ROUTES:
                # Fail closed (round 2): an unlisted route would pass with *any* guard - even a pre-MFA stage guard
                # on a money route. Every /api route needs its row in paycheck.auth.rbac first.
                problems.append(f"{method} {path} is not listed in paycheck.auth.rbac "
                                "(ROUTE_PERMISSIONS, STAGE_ROUTES or PUBLIC_ROUTES)")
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
