"""Uniform, non-leaking error responses (ASVS 7.4.1, 7.4.3, 13.2.x).

Every error leaves the API as ``{"error": {"code", "message", "request_id"}}`` (``ErrorResponse``):

* :class:`~paycheck.errors.PayCheckError` -> its ``http_status`` / ``code`` / ``public_message``. The ``detail``
  (server-side context, never personal data by contract) is logged, not returned.
* ``RequestValidationError`` -> ``422 VALIDATION_ERROR`` whose message names at most five offending *locations*
  and error *types*. FastAPI's default handler echoes the submitted ``input`` (a too-long password would be
  reflected back - and into any log that records responses), so it is replaced; client-chosen key names (extra
  fields) are not echoed either.
* Starlette ``HTTPException`` (unknown route, wrong method, body too large while streaming) -> mapped codes.
* Anything else is caught by :class:`paycheck.api.middleware.SecurityMiddleware`, which logs the stack trace
  server-side and returns ``500 INTERNAL_ERROR`` with the request id only.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from paycheck.auth.ratelimit import RateLimitExceeded
from paycheck.errors import PayCheckError, Unauthenticated

logger = logging.getLogger("paycheck.api")

_HTTP_CODES: dict[int, tuple[str, str]] = {
    400: ("VALIDATION_ERROR", "The request was not valid."),
    401: ("UNAUTHENTICATED", "Authentication is required."),
    403: ("FORBIDDEN", "You do not have permission to perform this action."),
    404: ("NOT_FOUND", "The requested resource was not found."),
    405: ("METHOD_NOT_ALLOWED", "The method is not allowed for this resource."),
    409: ("STATE_CONFLICT", "The request conflicts with the current state."),
    413: ("PAYLOAD_TOO_LARGE", "The request body is too large."),
    415: ("UNSUPPORTED_MEDIA_TYPE", "The content type is not supported."),
    422: ("VALIDATION_ERROR", "The request was not valid."),
    423: ("ACCOUNT_LOCKED", "The account is temporarily locked. Try again later."),
    429: ("RATE_LIMITED", "Too many requests. Slow down and try again shortly."),
}
_SAFE_TOKEN = re.compile(r"[a-z_][a-z0-9_]{0,40}")
_MAX_REPORTED = 5


def request_id_of(request: Request) -> str:
    return str(getattr(request.state, "request_id", "-"))


def error_payload(code: str, message: str, request_id: str) -> dict[str, dict[str, str]]:
    return {"error": {"code": code, "message": message, "request_id": request_id}}


def error_response(
    status: int, code: str, message: str, request_id: str, headers: Mapping[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(error_payload(code, message, request_id), status_code=status, headers=dict(headers or {}))


def summarise_validation_errors(errors: Sequence[Mapping[str, Any]]) -> str:
    """Locations and error types only - never ``input``, ``ctx`` or client-chosen key names."""
    parts: list[str] = []
    for error in errors[:_MAX_REPORTED]:
        kind = str(error.get("type", "invalid"))
        kind = kind if _SAFE_TOKEN.fullmatch(kind) else "invalid"
        loc = list(error.get("loc", ()))
        if kind == "extra_forbidden":
            loc = loc[:1]  # the extra key itself is attacker-chosen text: do not reflect it
        shown = ".".join(str(p) for p in loc if isinstance(p, int) or _SAFE_TOKEN.fullmatch(str(p)))
        parts.append(f"{shown or 'request'} ({kind})")
    more = len(errors) - _MAX_REPORTED
    suffix = f"; and {more} more" if more > 0 else ""
    return "The request was not valid: " + "; ".join(parts) + suffix + "."


async def handle_paycheck_error(request: Request, exc: Exception) -> JSONResponse:
    error = exc if isinstance(exc, PayCheckError) else PayCheckError()
    request_id = request_id_of(request)
    level = logging.ERROR if error.http_status >= 500 else logging.INFO
    logger.log(level, "request failed code=%s status=%d detail=%s request_id=%s",
               error.code, error.http_status, error.detail or "-", request_id)
    headers: dict[str, str] = {}
    if isinstance(error, RateLimitExceeded):
        headers["Retry-After"] = str(error.retry_after_seconds)
    response = error_response(error.http_status, error.code, error.public_message, request_id, headers)
    if type(error) is Unauthenticated:
        # The presented session is unusable: tell the browser to drop the stale cookie.
        settings = request.app.state.settings
        response.delete_cookie(settings.cookie_name, path="/", secure=True, httponly=True, samesite="strict")
    return response


async def handle_validation_error(request: Request, exc: Exception) -> JSONResponse:
    errors = list(exc.errors()) if isinstance(exc, RequestValidationError) else []
    request_id = request_id_of(request)
    logger.info("request validation failed errors=%d request_id=%s", len(errors), request_id)
    return error_response(422, "VALIDATION_ERROR", summarise_validation_errors(errors), request_id)


async def handle_http_exception(request: Request, exc: Exception) -> JSONResponse:
    status_code = exc.status_code if isinstance(exc, StarletteHTTPException) else 500
    raw_headers = (exc.headers or {}) if isinstance(exc, StarletteHTTPException) else {}
    code, message = _HTTP_CODES.get(status_code, ("INTERNAL_ERROR", "An internal error occurred."))
    status = status_code if status_code in _HTTP_CODES else 500
    headers = {k: v for k, v in raw_headers.items() if k.lower() == "allow"}
    return error_response(status, code, message, request_id_of(request), headers)


def install_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(PayCheckError, handle_paycheck_error)
    app.add_exception_handler(RequestValidationError, handle_validation_error)
    app.add_exception_handler(StarletteHTTPException, handle_http_exception)
