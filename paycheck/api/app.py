"""Application factory.

``create_app(settings=None, *, database=None)`` builds the FastAPI application:

* ``app.state.security`` - the :class:`~paycheck.auth.core.SecurityCore`; convenience aliases
  ``app.state.settings``, ``.database``, ``.keyring``, ``.audit`` (``AuditLog``), ``.signing``
  (``SigningService``), ``.step_up`` (``StepUpVerifier``) and ``.clock``;
* :class:`~paycheck.api.middleware.SecurityMiddleware` (request id, body limits, Origin/CSRF, headers, last-resort
  500 handler) and the uniform exception handlers of :mod:`paycheck.api.errors`;
* every router listed in :data:`paycheck.api.routes.ROUTERS`, mounted under ``/api``;
* ``GET /api/health`` - liveness only, never touches the database;
* ``GET /api/ready`` - readiness: database and audit-chain head (:mod:`paycheck.api.readiness`); ``503`` when not
  ready, naming the failed check and nothing else;
* the React build from ``frontend/dist`` (when present) at ``/`` with an SPA fallback route that never matches
  ``/api`` paths - API routes always win and unknown ``/api`` paths stay JSON ``404``;
* OpenAPI (``/api/openapi.json``) and Swagger UI (``/api/docs``) only when ``settings.env != "prod"``
  (ASVS 14.3.2).

The factory finishes with :func:`paycheck.api.deps.verify_route_guards`: an unguarded ``/api`` route, one whose
permission differs from ``paycheck.auth.rbac.ROUTE_PERMISSIONS``, or one listed in no RBAC table at all aborts
start-up (fail closed).

Round 2 (docs/handoff/auth-round2.md): the middleware receives the security core so it can authenticate unsafe
requests before their bodies are read; the Argon2 memory budget plus the worst-case upload spool are compared
with the container's cgroup memory limit and the temp directory's size (production refuses to start when they do
not fit, other environments log a warning); the device cookie name must carry the ``__Host-`` prefix.

Run with ``uvicorn --factory paycheck.api.app:create_app`` (behind a TLS-terminating proxy; configure uvicorn
with ``--no-server-header`` and ``--proxy-headers`` only together with a trusted ``--forwarded-allow-ips``).
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.routing import Match, Route
from starlette.types import Scope

from paycheck import __version__
from paycheck.api.deps import verify_route_guards
from paycheck.api.errors import install_exception_handlers
from paycheck.api.middleware import SecurityMiddleware
from paycheck.api.readiness import readiness
from paycheck.api.routes import load_routers
from paycheck.auth.argon2gate import allocator_warnings, memory_budget_problems
from paycheck.auth.clock import Clock
from paycheck.auth.core import SecurityCore
from paycheck.config import Settings, get_settings
from paycheck.db import Database
from paycheck.errors import ConfigurationError

logger = logging.getLogger("paycheck.api")
DEFAULT_FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
DOCS_URL = "/api/docs"
# Routes the security-core routers always mount; the start-up guard audit must see them (anti-vacuity check).
SECURITY_CORE_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {("GET", "/api/health"), ("POST", "/api/auth/login"), ("POST", "/api/auth/mfa/verify"),
     ("POST", "/api/auth/password"), ("GET", "/api/admin/users"), ("PUT", "/api/admin/users/{}/roles"),
     ("GET", "/api/audit/events"), ("POST", "/api/audit/checkpoints")}
)
OPENAPI_URL = "/api/openapi.json"


def create_app(
    settings: Settings | None = None,
    *,
    database: Database | None = None,
    clock: Clock | None = None,
    frontend_dist: Path | None = None,
) -> FastAPI:
    """Build the application. ``database`` is created from ``settings.database_url`` (and closed on shutdown)
    unless supplied; ``clock`` is injectable for tests and simulations."""
    settings = settings or get_settings()
    if settings.env == "prod":
        settings.validate_for_production()
    if not settings.cookie_name.startswith("__Host-"):
        raise ConfigurationError(detail="the session cookie name must carry the __Host- prefix")
    if not settings.device_cookie_name.startswith("__Host-") or settings.device_cookie_name == settings.cookie_name:
        raise ConfigurationError(detail="the device cookie name must carry the __Host- prefix and differ from the session's")
    sizing = memory_budget_problems(settings)
    if sizing and settings.env == "prod":
        raise ConfigurationError(detail="; ".join(sizing))
    for problem in sizing + allocator_warnings(settings):
        logger.warning("start-up sizing check: %s", problem)
    owns_database = database is None
    db = database or Database(settings.database_url)
    core = SecurityCore.build(settings, db, clock=clock)
    docs_enabled = settings.env != "prod"

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if owns_database:
            db.close()

    app = FastAPI(
        title="PayCheck",
        version=__version__,
        docs_url=DOCS_URL if docs_enabled else None,
        redoc_url=None,
        openapi_url=OPENAPI_URL if docs_enabled else None,
        swagger_ui_oauth2_redirect_url=None,
        lifespan=lifespan,
    )
    app.state.security = core
    app.state.settings = settings
    app.state.database = db
    app.state.keyring = core.keyring
    app.state.audit = core.audit
    app.state.signing = core.signing
    app.state.step_up = core.step_up
    app.state.clock = core.clock

    install_exception_handlers(app)
    app.add_middleware(
        SecurityMiddleware,
        settings=settings,
        docs_paths=frozenset({DOCS_URL}) if docs_enabled else frozenset(),
        trusted_proxies=core.trusted_proxies,
        core=core,  # authenticates unsafe requests before their bodies are read
    )

    @app.get("/api/health", include_in_schema=False)
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/ready", include_in_schema=False)
    def ready() -> JSONResponse:
        checks = readiness(db)
        is_ready = all(state == "ok" for state in checks.values())
        return JSONResponse({"status": "ready" if is_ready else "not_ready", "checks": checks},
                            status_code=200 if is_ready else 503)  # Cache-Control: no-store (middleware)

    for router in load_routers():
        app.include_router(router, prefix="/api")

    _mount_frontend(app, frontend_dist if frontend_dist is not None else DEFAULT_FRONTEND_DIST)
    verify_route_guards(app, expected_routes=SECURITY_CORE_ROUTES)
    return app


class _SpaRoute(Route):
    """Catch-all for the single-page application that *never matches* ``/api`` or ``/api/...``: API paths keep
    routing to API routes (including routes registered after this one) and unknown API paths stay JSON ``404``."""

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        path = str(scope.get("path", ""))
        if path == "/api" or path.startswith("/api/"):
            return Match.NONE, {}
        return super().matches(scope)


def _mount_frontend(app: FastAPI, dist: Path) -> None:
    """Serve the SPA build: real files under ``dist`` by path, every other non-API path -> ``index.html``.

    Path traversal is impossible: the requested path is resolved and must stay inside ``dist``; dot-files and
    dot-directories are never served. Hashed Vite bundles under ``assets/`` are cacheable, everything else
    ``no-cache``. Only mounted when ``dist/index.html`` exists.
    """
    index = dist / "index.html"
    if not index.is_file():
        return
    root = dist.resolve()

    async def spa(request: Request) -> FileResponse:
        full_path = str(request.path_params.get("full_path", ""))
        if full_path and not any(part.startswith(".") for part in Path(full_path).parts):
            candidate = (root / full_path).resolve()
            if candidate.is_file() and candidate.is_relative_to(root):
                immutable = candidate.parent.name == "assets"  # hashed Vite bundles
                cache = "public, max-age=31536000, immutable" if immutable else "no-cache"
                return FileResponse(candidate, headers={"Cache-Control": cache})
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    app.router.routes.append(_SpaRoute("/{full_path:path}", endpoint=spa, methods=["GET"], include_in_schema=False))
