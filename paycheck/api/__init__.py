"""FastAPI back end of the PayCheck web console.

Kept import-light on purpose: ``paycheck.api.schemas`` is imported by many components, and importing it must
not drag in the application (routers import schemas, the application imports routers). Use::

    from paycheck.api.app import create_app
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fastapi import FastAPI

    from paycheck.auth.clock import Clock
    from paycheck.config import Settings
    from paycheck.db import Database

__all__ = ["create_app"]


def create_app(
    settings: Settings | None = None,
    *,
    database: Database | None = None,
    clock: Clock | None = None,
    frontend_dist: Path | None = None,
) -> FastAPI:
    """Build the FastAPI application.

    The real factory lives in :mod:`paycheck.api.app` and is imported on first call, so
    ``import paycheck.api`` does not load the application. Defining ``create_app`` here
    (rather than only through PEP 562 ``__getattr__``) keeps the name in ``__all__`` a
    real module attribute.
    """
    from paycheck.api.app import create_app as factory

    return factory(settings, database=database, clock=clock, frontend_dist=frontend_dist)
