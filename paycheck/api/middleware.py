"""Transport-level security controls, applied to every HTTP request before routing (pure ASGI middleware).

Order of checks
---------------
1. **Request id**: a fresh server-generated id (``secrets.token_hex(8)``) is stored in ``scope["state"]`` and
   returned as ``X-Request-ID``. Client-supplied ids are ignored (log-injection / correlation spoofing).
2. **Body size** (ASVS 12.1.1, 13.1.x): a declared ``Content-Length`` above the limit is refused with ``413``
   before the application runs; streamed/chunked bodies are counted as they are read and the read fails with
   ``413`` as soon as the limit is crossed. Limits: ``multipart/form-data`` (invoice upload)
   ``max_upload_bytes + max_eml_bytes + 1 MiB``; every other content type 1 MiB (JSON bodies are tiny; a large
   JSON document is only useful to an attacker).
3. **Cross-site request checks for unsafe methods** (everything except GET/HEAD/OPTIONS; ASVS 4.2.2, 13.2.3):
   ``Sec-Fetch-Site: cross-site`` is refused; ``Origin`` must be present and in ``Settings.allowed_origins``
   (modern browsers send ``Origin`` on every POST/PUT/PATCH/DELETE, so absence means a non-browser client or an
   old browser - refused, fail closed). These checks also apply to ``POST /api/auth/login`` (login CSRF).
4. **CSRF token** for unsafe methods except ``POST /api/auth/login``: ``X-CSRF-Token`` must equal the token
   derived from the session cookie (constant-time; :func:`paycheck.auth.sessions.csrf_matches_session_token`).
   The session dependency additionally compares it against the stored per-session hash.
5. **Security headers on every response** - success, error, 404, 413 and 500 alike (ASVS 14.4.x): strict CSP,
   HSTS (2 years, includeSubDomains), ``nosniff``, ``Referrer-Policy: no-referrer``, COOP/CORP ``same-origin``,
   ``Permissions-Policy`` denying camera/microphone/geolocation/payment/usb, ``X-Frame-Options: DENY`` (legacy
   complement to ``frame-ancestors``) and ``Cache-Control: no-store`` on ``/api`` (ASVS 8.2.1).
6. **Last-resort error handler** (ASVS 7.4.1/7.4.3): an exception escaping the application is logged with its
   stack trace server-side and answered with ``500 INTERNAL_ERROR`` + request id - and, unlike Starlette's
   outermost ``ServerErrorMiddleware``, the answer still carries the security headers.

Access log lines record method, path (query string omitted - it may carry search terms), status, duration and
request id; non-printable characters in the path are escaped (ASVS 7.3.1, log injection).
"""

from __future__ import annotations

import json
import logging
import secrets
import time
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import cookie_parser

from paycheck.auth.sessions import csrf_matches_session_token
from paycheck.config import Settings

logger = logging.getLogger("paycheck.api")
access_logger = logging.getLogger("paycheck.access")

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_HEADER = "x-csrf-token"
CSRF_EXEMPT: frozenset[tuple[str, str]] = frozenset({("POST", "/api/auth/login")})
MIB = 1024 * 1024
NON_MULTIPART_BODY_LIMIT = MIB

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)
# Swagger UI (non-production only) loads its bundle from a CDN and initialises with an inline script.
DOCS_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)
STATIC_HEADERS: tuple[tuple[str, str], ...] = (
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("X-Frame-Options", "DENY"),
)


def _printable(text: str, limit: int = 300) -> str:
    """Escape anything that could forge log lines (CR/LF, control or non-ASCII characters)."""
    out = text[:limit].encode("ascii", "backslashreplace").decode("ascii")
    return "".join(ch if 0x20 <= ord(ch) < 0x7F else f"\\x{ord(ch):02x}" for ch in out)


class SecurityMiddleware:
    def __init__(self, app: ASGIApp, *, settings: Settings, docs_paths: frozenset[str] = frozenset()) -> None:
        self.app = app
        self.cookie_name = settings.cookie_name
        self.allowed_origins = frozenset(origin.lower().rstrip("/") for origin in settings.allowed_origins)
        self.multipart_limit = settings.max_upload_bytes + settings.max_eml_bytes + MIB
        self.default_limit = min(NON_MULTIPART_BODY_LIMIT, self.multipart_limit)
        self.docs_paths = docs_paths

    def body_limit(self, headers: Headers) -> int:
        content_type = headers.get("content-type", "").lower()
        return self.multipart_limit if content_type.startswith("multipart/form-data") else self.default_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = secrets.token_hex(8)
        scope.setdefault("state", {})["request_id"] = request_id
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        started = time.perf_counter()
        state = {"started": False, "status": 500}

        async def send_secured(message: Message) -> None:
            if message["type"] == "http.response.start":
                state["started"] = True
                state["status"] = int(message["status"])
                self.apply_security_headers(MutableHeaders(scope=message), path, request_id)
            await send(message)

        try:
            headers = Headers(scope=scope)
            limit = self.body_limit(headers)
            rejection = self.precheck(method, path, headers, limit)
            if rejection is not None:
                status, code, text = rejection
                logger.warning("request rejected before routing code=%s method=%s path=%s request_id=%s",
                               code, method, _printable(path), request_id)
                await send_error(send_secured, status, code, text, request_id)
                return
            await self.app(scope, limited_receive(receive, limit), send_secured)
        except Exception:
            logger.exception("unhandled error method=%s path=%s request_id=%s", method, _printable(path), request_id)
            if not state["started"]:
                await send_error(send_secured, 500, "INTERNAL_ERROR", "An internal error occurred.", request_id)
        finally:
            access_logger.info("%s %s %d %.1fms request_id=%s", method, _printable(path), state["status"],
                               (time.perf_counter() - started) * 1000.0, request_id)

    def precheck(self, method: str, path: str, headers: Headers, limit: int) -> tuple[int, str, str] | None:
        declared = headers.get("content-length")
        if declared is not None:
            if not declared.isdigit():
                return 400, "VALIDATION_ERROR", "The Content-Length header is invalid."
            if int(declared) > limit:
                return 413, "PAYLOAD_TOO_LARGE", "The request body is too large."
        if method in SAFE_METHODS:
            return None
        if headers.get("sec-fetch-site", "").lower() == "cross-site":
            return 403, "CSRF_FAILED", "Cross-site requests are not accepted."
        origin = headers.get("origin")
        if origin is None or origin.lower().rstrip("/") not in self.allowed_origins:
            return 403, "CSRF_FAILED", "The request origin is not allowed."
        if (method, path) not in CSRF_EXEMPT:
            session_token = cookie_parser(headers.get("cookie", "")).get(self.cookie_name)
            if not csrf_matches_session_token(headers.get(CSRF_HEADER), session_token):
                return 403, "CSRF_FAILED", "The request failed cross-site request forgery validation."
        return None

    def apply_security_headers(self, headers: MutableHeaders, path: str, request_id: str) -> None:
        headers["Content-Security-Policy"] = (
            DOCS_CONTENT_SECURITY_POLICY if path in self.docs_paths else CONTENT_SECURITY_POLICY
        )
        for name, value in STATIC_HEADERS:
            headers[name] = value
        headers["X-Request-ID"] = request_id
        if path == "/api" or path.startswith("/api/"):
            headers["Cache-Control"] = "no-store"
            headers["Pragma"] = "no-cache"


def limited_receive(receive: Receive, limit: int) -> Receive:
    """Count streamed body bytes; crossing ``limit`` aborts the read with ``413`` (FastAPI re-raises
    ``HTTPException`` from body parsing unchanged, and the handler renders the uniform error body)."""
    received = 0

    async def wrapped() -> Message:
        nonlocal received
        message = await receive()
        if message.get("type") == "http.request":
            received += len(message.get("body", b""))
            if received > limit:
                raise HTTPException(status_code=413)
        return message

    return wrapped


async def send_error(send: Send, status: int, code: str, message: str, request_id: str) -> None:
    body = json.dumps({"error": {"code": code, "message": message, "request_id": request_id}}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii"))],
        }
    )
    await send({"type": "http.response.body", "body": body})
