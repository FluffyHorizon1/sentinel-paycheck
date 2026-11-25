"""Router registry.

``ROUTERS`` is the single, explicit list of router modules mounted under ``/api`` by
:func:`paycheck.api.app.create_app`. Each module must expose ``router: fastapi.APIRouter`` (with its own prefix,
e.g. ``APIRouter(prefix="/invoices")``). Adding a component's routes is a one-line change here::

    ROUTERS = (
        "paycheck.api.routes.auth",
        "paycheck.api.routes.admin",
        "paycheck.api.routes.audit",
        "paycheck.api.routes.invoices",   # <- e.g. the workflow engineer's router
    )

Modules are imported lazily when the application is created (not when this package is imported), so a router
module can import ``paycheck.api.schemas`` / ``paycheck.api.deps`` without import cycles. Every route must be
guarded with ``paycheck.api.deps.require_permission`` (or ``require_stage``) - ``create_app`` refuses to start
otherwise (see ``paycheck.api.deps.verify_route_guards``).
"""

from __future__ import annotations

import importlib

from fastapi import APIRouter

from paycheck.errors import ConfigurationError

ROUTERS: tuple[str, ...] = (
    "paycheck.api.routes.auth",
    "paycheck.api.routes.admin",
    "paycheck.api.routes.audit",
    "paycheck.api.routes.invoices",
    "paycheck.api.routes.suppliers",
    "paycheck.api.routes.exports",
    "paycheck.api.routes.analytics",
)


def load_routers(modules: tuple[str, ...] | None = None) -> list[APIRouter]:
    """Import every module of ``modules`` (default: :data:`ROUTERS`, read at call time)."""
    routers: list[APIRouter] = []
    for name in ROUTERS if modules is None else modules:
        if not name.startswith("paycheck."):
            raise ConfigurationError(detail=f"router module {name!r} is outside the paycheck package")
        module = importlib.import_module(name)
        router = getattr(module, "router", None)
        if not isinstance(router, APIRouter):
            raise ConfigurationError(detail=f"router module {name!r} does not define an APIRouter named 'router'")
        routers.append(router)
    return routers
