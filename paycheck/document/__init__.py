"""Quarantined, sandboxed PDF/OCR invoice parsing (``paycheck.interfaces.AnalyseDocument``).

Public API:

* :func:`analyse_document` - sniff, hash and analyse an upload in a resource-limited worker process; the
  result is validated as untrusted before it is returned.
* :func:`sniff_media_type` - strict magic-byte media-type detection (offset 0 only).

Everything else in this package is either the sandbox machinery (``sandbox``, ``service``, ``protocol``,
``validate``) or code that only ever runs *inside* the sandbox (``worker``, ``triage``, ``textlayer``, ``ocr``,
``render``, ``visual``, ``extract``, ``layout``, ``values``). See ``docs/handoff/document.md``.

The public names are resolved lazily (PEP 562) so that importing a sandbox-side module (the worker imports
``paycheck.document.limits``) does not also load the parent-side spawning machinery into the sandbox.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.document.protocol import PARSER_VERSION, DocumentSandboxFailure, FailureReason
    from paycheck.document.sandbox import analyse_document
    from paycheck.document.sniff import sniff_media_type

__all__ = ["PARSER_VERSION", "DocumentSandboxFailure", "FailureReason", "analyse_document", "sniff_media_type"]

_LOCATIONS = {
    "analyse_document": "paycheck.document.sandbox",
    "sniff_media_type": "paycheck.document.sniff",
    "PARSER_VERSION": "paycheck.document.protocol",
    "DocumentSandboxFailure": "paycheck.document.protocol",
    "FailureReason": "paycheck.document.protocol",
}


def __getattr__(name: str) -> Any:
    module_name = _LOCATIONS.get(name)
    if module_name is None:
        raise AttributeError(f"module 'paycheck.document' has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(module_name), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(__all__)
