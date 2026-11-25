"""FastAPI back end of the PayCheck web console.

Kept import-light on purpose: ``paycheck.api.schemas`` is imported by many components, and importing it must
not drag in the application (routers import schemas, the application imports routers). Use::

    from paycheck.api.app import create_app
"""

from __future__ import annotations

from typing import Any

__all__ = ["create_app"]


def __getattr__(name: str) -> Any:  # PEP 562 lazy export
    if name == "create_app":
        from paycheck.api.app import create_app

        return create_app
    raise AttributeError(name)
