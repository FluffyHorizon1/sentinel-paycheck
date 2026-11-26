"""Transport-level security controls, applied to every HTTP request before routing (pure ASGI middleware).

Order of checks
---------------
1. **Request id and client address**: ``X-Request-ID`` from the direct peer is adopted only when that peer is a
   trusted proxy (``Settings.trusted_proxies``) *and* the value matches ``^[A-Za-z0-9-]{8,64}$``; otherwise a fresh
   id (``secrets.token_hex(8)``) is generated - so clients can neither inject log syntax nor impersonate another
   request's id. The client address is resolved once with the rightmost-untrusted-hop rule
   (:class:`paycheck.auth.network.TrustedProxies`). Both are stored in ``scope["state"]`` (``request_id``,
   ``client_address``) and the id is returned as ``X-Request-ID``.
2. **Body size and type** (ASVS 12.1.1, 13.1.x): a declared ``Content-Length`` above the limit is refused with
   ``413`` before the application runs; streamed/chunked bodies are counted as they are read and the read fails
   with ``413`` as soon as the limit is crossed. Limits: ``multipart/form-data`` on the one route that takes it -
   the invoice upload, :data:`UPLOAD_ROUTE` - ``max_upload_bytes + max_eml_bytes + 1 MiB``; everything else 1 MiB
   (JSON bodies are tiny; a large JSON document is only useful to an attacker). ``multipart/form-data`` on any
   other unsafe request is refused with ``415 UNSUPPORTED_MEDIA_TYPE`` before a body byte is read (round 3,
   B3-7): no other route parses it, and FastAPI would otherwise spool it to disk for whoever sent it.
3. **Cross-site request checks for unsafe methods** (everything except GET/HEAD/OPTIONS; ASVS 4.2.2, 13.2.3):
   ``Sec-Fetch-Site: cross-site`` is refused; ``Origin`` must be present and in ``Settings.allowed_origins``
   (modern browsers send ``Origin`` on every POST/PUT/PATCH/DELETE, so absence means a non-browser client or an
   old browser - refused, fail closed). These checks also apply to ``POST /api/auth/login`` (login CSRF).
4. **CSRF token, stateless** for unsafe methods except ``POST /api/auth/login``: ``X-CSRF-Token`` must equal the
   token derived from the session cookie (constant-time; :func:`paycheck.auth.sessions.csrf_matches_session_token`)
   - a cheap first filter that needs no database.
5. **Authentication before the body** (review round 2, B6) for unsafe ``/api`` requests except login and logout:
   the session is resolved from the cookie (a thread-pool database lookup) and the CSRF header compared, in
   constant time, with the session's *stored* MAC - all before a single body byte is read. No live session ->
   ``401 UNAUTHENTICATED`` (stale cookie cleared); MAC mismatch -> ``403 CSRF_FAILED``. The upload
   (``multipart/form-data`` on :data:`UPLOAD_ROUTE`) is **authorised here as well** (round 3, B3-7): stage
   ``mfa_verified`` (else ``403 MFA_REQUIRED`` / ``PASSWORD_CHANGE_REQUIRED``) and the route's permission from
   :data:`paycheck.auth.rbac.ROUTE_PERMISSIONS` (``invoice.upload``; else ``403 FORBIDDEN``, audited as
   ``access.denied`` exactly like the route's own guard). Round 1 checked only the cookie-derived token here, so a
   self-made cookie and its derived token passed, and FastAPI parsed and spooled a whole 13 MiB multipart body
   before the route's dependency answered 401; round 2 still let any signed-in user - an auditor, say - do the
   same and hold the upload slots while the route answered 403 at the end. The resolved session is handed to
   :func:`paycheck.api.deps.optional_session` (``scope["state"]["paycheck_session"]``), so the request costs one
   lookup, as before.
6. **Upload slots**, taken only by a request that passed step 5 - a user who may upload, on the upload route: at
   most ``Settings.upload_max_concurrent`` multipart bodies in flight per process (each spools up to the multipart
   limit to the temp directory) -> ``503 SERVICE_BUSY``, and :data:`UPLOADS_PER_USER` (one) per user ->
   ``429 RATE_LIMITED``, both with ``Retry-After``, before the body is read.
7. **Total body deadline**: a body must arrive within ``Settings.request_body_timeout_seconds`` of the request
   head, however it trickles (``408 REQUEST_TIMEOUT``). The edge streams uploads to the API instead of buffering
   them (deploy/nginx/nginx.conf), so this - not nginx's per-read ``client_body_timeout`` - is the overall bound
   on a slow upload; JSON bodies are buffered (and so absorbed) by the proxy.
8. **Security headers on every response** - success, error, 404, 413 and 500 alike (ASVS 14.4.x): strict CSP
   with Trusted Types enforced (``require-trusted-types-for 'script'; trusted-types 'none'``; not on the
   non-production Swagger UI page; a route's own CSP is kept and ours added as a second policy), HSTS (2 years,
   includeSubDomains), ``nosniff``, ``Referrer-Policy: no-referrer``, COOP/CORP ``same-origin``,
   ``Permissions-Policy`` denying camera/microphone/geolocation/payment/usb, ``X-Frame-Options: DENY`` (legacy
   complement to ``frame-ancestors``) and ``Cache-Control: no-store`` on ``/api`` (ASVS 8.2.1).
9. **Last-resort error handler** (ASVS 7.4.1/7.4.3): an exception escaping the application is logged with its
   stack trace server-side and answered with ``500 INTERNAL_ERROR`` + request id - and, unlike Starlette's
   outermost ``ServerErrorMiddleware``, the answer still carries the security headers.

The application runs inside one :meth:`paycheck.auth.argon2gate.Argon2Gate.request_scope` per request (round 3,
B3-1): the Argon2 reservation a successful step-up keeps for the signature that follows it lives there and is
returned when the response starts - not when the client has finished reading it.

Access log lines record method, path (query string omitted - it may carry search terms), status, duration,
request id and the client's *network* (``/24`` or ``/48``, never the full address - see
:func:`paycheck.auth.network.network_label`); non-printable characters in the path are escaped (ASVS 7.3.1).
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import anyio
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import cookie_parser
from starlette.responses import Response as StarletteResponse

from paycheck.auth.network import TrustedProxies, network_label, parse_address
from paycheck.auth.rbac import ROUTE_PERMISSIONS, has_permission
from paycheck.auth.sessions import FULLY_AUTHENTICATED, SessionContext, client_fingerprint, csrf_matches_session_token
from paycheck.config import Settings
from paycheck.errors import Forbidden
from paycheck.interfaces import AuditValue, Principal

if TYPE_CHECKING:  # imported lazily: the security core imports the API schemas
    from paycheck.auth.argon2gate import RequestScope
    from paycheck.auth.core import SecurityCore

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
# Unsafe routes that must work without a live session: login (no session yet) and logout (any stage, even none).
EARLY_AUTH_EXEMPT: frozenset[tuple[str, str]] = frozenset({("POST", "/api/auth/login"), ("POST", "/api/auth/logout")})
SESSION_STATE_KEY = "paycheck_session"  # scope["state"] key read by paycheck.api.deps.optional_session
# The only route that takes multipart/form-data. Its permission is read from paycheck.auth.rbac.ROUTE_PERMISSIONS.
UPLOAD_ROUTE: tuple[str, str] = ("POST", "/api/invoices")
UPLOADS_PER_USER = 1  # one upload in flight per user (deploy/nginx/nginx.conf says the same)
UPLOAD_RETRY_AFTER_SECONDS = 5
MIB = 1024 * 1024
NON_MULTIPART_BODY_LIMIT = MIB
REQUEST_ID_SHAPE = re.compile(r"[A-Za-z0-9-]{8,64}")

# Trusted Types (ASVS 5.3.3 / 14.4.3): every DOM XSS injection sink (innerHTML, script URLs, eval-like calls) refuses
# plain strings, and 'none' allows no policy that could turn a string into a trusted value - a DOM XSS sink in the
# console fails closed. The console was tested under this policy with zero violations.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'; "
    "require-trusted-types-for 'script'; trusted-types 'none'"
)
# Swagger UI (non-production only) loads its bundle from a CDN and initialises with an inline script; it writes
# HTML through DOM sinks, so it keeps a separate policy without Trusted Types.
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


@dataclass(frozen=True)
class Rejection:
    status: int
    code: str
    message: str
    headers: tuple[tuple[bytes, bytes], ...] = ()


class UploadSlots:
    """Multipart bodies in flight: per process and per user (bounded temp-file use; see the module docstring)."""

    def __init__(self, *, total: int, per_user: int) -> None:
        if total < 1 or per_user < 1:
            raise ValueError("upload slot limits must be positive")
        self.total = total
        self.per_user = per_user
        self._lock = threading.Lock()
        self._in_flight = 0
        self._by_user: dict[int, int] = {}

    def acquire(self, user_id: int) -> str | None:
        """``None`` when a slot was taken, else the reason it was not (``"user"`` / ``"process"``)."""
        with self._lock:
            if self._by_user.get(user_id, 0) >= self.per_user:
                return "user"
            if self._in_flight >= self.total:
                return "process"
            self._in_flight += 1
            self._by_user[user_id] = self._by_user.get(user_id, 0) + 1
            return None

    def release(self, user_id: int) -> None:
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            remaining = self._by_user.get(user_id, 0) - 1
            if remaining > 0:
                self._by_user[user_id] = remaining
            else:
                self._by_user.pop(user_id, None)

    @property
    def in_flight(self) -> int:
        with self._lock:
            return self._in_flight


class SecurityMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        settings: Settings,
        docs_paths: frozenset[str] = frozenset(),
        trusted_proxies: TrustedProxies | None = None,
        core: SecurityCore | None = None,
    ) -> None:
        self.app = app
        self.cookie_name = settings.cookie_name
        self.allowed_origins = frozenset(origin.lower().rstrip("/") for origin in settings.allowed_origins)
        self.multipart_limit = settings.max_upload_bytes + settings.max_eml_bytes + MIB
        self.default_limit = min(NON_MULTIPART_BODY_LIMIT, self.multipart_limit)
        self.docs_paths = docs_paths
        # create_app passes the instance parsed eagerly by SecurityCore.build (middleware is instantiated lazily).
        self.proxies = trusted_proxies if trusted_proxies is not None else TrustedProxies(settings.trusted_proxies)
        # Without a core nothing can be authenticated before the body: such an instance refuses every unsafe /api
        # request that needs a session (fail closed). create_app always passes the application's core.
        self.core = core
        self.body_timeout_seconds = float(settings.request_body_timeout_seconds)
        self.uploads = UploadSlots(total=settings.upload_max_concurrent, per_user=UPLOADS_PER_USER)

    def identify(self, scope: Scope, headers: Headers) -> tuple[str, str]:
        """``(request_id, client_address)`` for a request (see module docstring, step 1)."""
        client = scope.get("client")
        peer = str(client[0]) if client else None
        incoming = headers.get("x-request-id")
        trusted_peer = self.proxies.is_trusted(parse_address(peer))
        request_id = (
            incoming if trusted_peer and incoming and REQUEST_ID_SHAPE.fullmatch(incoming) else secrets.token_hex(8)
        )
        return request_id, self.proxies.client_address(peer, headers.getlist("x-forwarded-for"))

    @staticmethod
    def is_multipart(headers: Headers) -> bool:
        return headers.get("content-type", "").lower().startswith("multipart/form-data")

    def body_limit(self, method: str, path: str, headers: Headers) -> int:
        """The multipart limit only ever applies on the upload route (whose body is read after authentication and
        authorisation); every other request keeps the small limit whatever ``Content-Type`` it declares."""
        if (method, path) == UPLOAD_ROUTE and self.is_multipart(headers):
            return self.multipart_limit
        return self.default_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        request_id, client_address = self.identify(scope, headers)
        request_state = scope.setdefault("state", {})
        request_state["request_id"] = request_id
        request_state["client_address"] = client_address
        client_net = network_label(client_address) or "-"
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        started = time.perf_counter()
        deadline = time.monotonic() + self.body_timeout_seconds  # the whole body must arrive by then (step 7)
        state = {"started": False, "status": 500, "body_timeout": False, "replaced": False}

        argon2_scope: list[RequestScope] = []

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                state["started"] = True
                state["status"] = int(message["status"])
                self.apply_security_headers(MutableHeaders(scope=message), path, request_id)
                for held in argon2_scope:
                    held.release()  # the endpoint is done: a slow reader of the response holds no Argon2 memory
            await send(message)

        async def send_secured(message: Message) -> None:
            if state["replaced"]:
                return  # our own 408 replaced the application's answer
            if message["type"] == "http.response.start" and state["body_timeout"]:
                state["replaced"] = True
                await send_error(send_with_headers, 408, "REQUEST_TIMEOUT", "The request body was not received in time.",
                                 request_id)
                return
            await send_with_headers(message)

        def on_body_timeout() -> None:
            state["body_timeout"] = True

        upload_user: int | None = None
        try:
            limit = self.body_limit(method, path, headers)
            rejection = self.precheck(method, path, headers, limit)
            if rejection is None and self.needs_session_first(method, path):
                rejection, upload_user = await self.authenticate_first(scope, method, path, headers, client_address)
            if rejection is not None:
                logger.warning("request rejected before routing code=%s method=%s path=%s client_net=%s request_id=%s",
                               rejection.code, method, _printable(path), client_net, request_id)
                await send_error(send_with_headers, rejection.status, rejection.code, rejection.message, request_id,
                                 extra_headers=rejection.headers)
                return
            limited = limited_receive(receive, limit, deadline=deadline, on_timeout=on_body_timeout)
            if self.core is None:
                await self.app(scope, limited, send_secured)
            else:
                with self.core.argon2_gate.request_scope() as held:
                    argon2_scope.append(held)
                    await self.app(scope, limited, send_secured)
        except Exception:
            logger.exception("unhandled error method=%s path=%s request_id=%s", method, _printable(path), request_id)
            if not state["started"]:
                if state["body_timeout"]:
                    await send_error(send_with_headers, 408, "REQUEST_TIMEOUT",
                                     "The request body was not received in time.", request_id)
                else:
                    await send_error(send_with_headers, 500, "INTERNAL_ERROR", "An internal error occurred.", request_id)
        finally:
            if upload_user is not None:
                self.uploads.release(upload_user)
            # A plain name, not an inline expression: Semgrep (1.187) cannot evaluate the sensitive-value-logged rule
            # on a parenthesised argument of a log call and reports the whole file as a parse error.
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            access_logger.info("%s %s %d %.1fms client_net=%s request_id=%s", method, _printable(path), state["status"],
                               elapsed_ms, client_net, request_id)

    def precheck(self, method: str, path: str, headers: Headers, limit: int) -> Rejection | None:
        declared = headers.get("content-length")
        if declared is not None:
            if not declared.isdigit():
                return Rejection(400, "VALIDATION_ERROR", "The Content-Length header is invalid.")
            if int(declared) > limit:
                return Rejection(413, "PAYLOAD_TOO_LARGE", "The request body is too large.")
        if method in SAFE_METHODS:
            return None
        if headers.get("sec-fetch-site", "").lower() == "cross-site":
            return Rejection(403, "CSRF_FAILED", "Cross-site requests are not accepted.")
        origin = headers.get("origin")
        if origin is None or origin.lower().rstrip("/") not in self.allowed_origins:
            return Rejection(403, "CSRF_FAILED", "The request origin is not allowed.")
        if (method, path) not in CSRF_EXEMPT:
            session_token = cookie_parser(headers.get("cookie", "")).get(self.cookie_name)
            if not csrf_matches_session_token(headers.get(CSRF_HEADER), session_token):
                return Rejection(403, "CSRF_FAILED", "The request failed cross-site request forgery validation.")
        if self.is_multipart(headers) and (method, path) != UPLOAD_ROUTE:
            # Nothing else parses multipart; refused before the body, whoever sends it (login and logout included).
            return Rejection(415, "UNSUPPORTED_MEDIA_TYPE", "The content type is not supported.")
        return None

    @staticmethod
    def needs_session_first(method: str, path: str) -> bool:
        return (method not in SAFE_METHODS and (path == "/api" or path.startswith("/api/"))
                and (method, path) not in EARLY_AUTH_EXEMPT)

    async def authenticate_first(self, scope: Scope, method: str, path: str, headers: Headers,
                                 client_address: str) -> tuple[Rejection | None, int | None]:
        """Resolve the session and check CSRF against its stored MAC before the body is read (step 5); authorise an
        upload and take its slot (steps 5-6). Returns ``(rejection, user id holding a slot)``."""
        token = cookie_parser(headers.get("cookie", "")).get(self.cookie_name)
        core = self.core
        context = None
        if core is not None and token:
            context = await anyio.to_thread.run_sync(self._resolve_session, core, token, headers.get("user-agent"))
        scope.setdefault("state", {})[SESSION_STATE_KEY] = (context,)
        if core is None or context is None:
            return Rejection(401, "UNAUTHENTICATED", "Authentication is required.",
                             self._clear_cookie_header() if token else ()), None
        if not core.sessions.csrf_matches(context, headers.get(CSRF_HEADER)):
            return Rejection(403, "CSRF_FAILED", "The request failed cross-site request forgery validation."), None
        if not self.is_multipart(headers):
            return None, None
        # A multipart body: precheck() has already refused it everywhere but on the upload route.
        if context.stage != FULLY_AUTHENTICATED:
            if context.stage == "password_change_required":
                return Rejection(403, "PASSWORD_CHANGE_REQUIRED", "You must change your password before continuing."), None
            return Rejection(403, "MFA_REQUIRED", "Multi-factor authentication must be completed first."), None
        principal = context.principal()
        wanted = ROUTE_PERMISSIONS[UPLOAD_ROUTE]
        if not has_permission(principal, *wanted):
            # The route's own guard would say the same after the body; say it before (and audit it the same way).
            await anyio.to_thread.run_sync(self._record_upload_denial, core, principal, wanted, client_address)
            return Rejection(403, Forbidden.code, Forbidden.public_message), None
        refused = self.uploads.acquire(principal.user_id)
        if refused == "user":
            return Rejection(429, "RATE_LIMITED", "Another upload of yours is still in progress. Try again shortly.",
                             ((b"retry-after", str(UPLOAD_RETRY_AFTER_SECONDS).encode("ascii")),)), None
        if refused == "process":
            return Rejection(503, "SERVICE_BUSY", "The service is busy. Please try again in a moment.",
                             ((b"retry-after", str(UPLOAD_RETRY_AFTER_SECONDS).encode("ascii")),)), None
        return None, principal.user_id

    @staticmethod
    def _record_upload_denial(core: SecurityCore, principal: Principal, wanted: frozenset[Any],
                              client_address: str) -> None:
        """``access.denied`` with the details :func:`paycheck.api.deps._record_denial` writes for this route."""
        details: dict[str, AuditValue] = {
            "permission": "|".join(sorted(permission.value for permission in wanted)),
            "method": UPLOAD_ROUTE[0], "route": UPLOAD_ROUTE[1],
        }
        label = network_label(client_address)
        if label is not None:
            details["client_net"] = label
        with core.database.transaction() as conn:
            core.audit.append(conn, action="access.denied", actor_user_id=principal.user_id, details=details)

    @staticmethod
    def _resolve_session(core: SecurityCore, token: str, user_agent: str | None) -> SessionContext | None:
        with core.database.transaction() as conn:
            return core.sessions.authenticate(conn, token, client_hash=client_fingerprint(user_agent),
                                              now=core.clock.now())

    def _clear_cookie_header(self) -> tuple[tuple[bytes, bytes], ...]:
        """The ``Set-Cookie`` that expires a dead session cookie (the same attributes as the API's own 401s)."""
        response = StarletteResponse()
        response.delete_cookie(self.cookie_name, path="/", secure=True, httponly=True, samesite="strict")
        return tuple((name, value) for name, value in response.raw_headers if name == b"set-cookie")

    def apply_security_headers(self, headers: MutableHeaders, path: str, request_id: str) -> None:
        if path in self.docs_paths:
            headers["Content-Security-Policy"] = DOCS_CONTENT_SECURITY_POLICY
        elif "content-security-policy" in headers:
            # A route's own policy (e.g. ``default-src 'none'`` on invoice page images) is kept and ours is added as
            # a second policy: browsers enforce every policy, so the result is never weaker than either.
            headers.append("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        else:
            headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        for name, value in STATIC_HEADERS:
            headers[name] = value
        headers["X-Request-ID"] = request_id
        if path == "/api" or path.startswith("/api/"):
            headers["Cache-Control"] = "no-store"
            headers["Pragma"] = "no-cache"


def limited_receive(
    receive: Receive, limit: int, *, deadline: float | None = None, on_timeout: Callable[[], None] | None = None
) -> Receive:
    """Count streamed body bytes; crossing ``limit`` aborts the read with ``413`` (FastAPI re-raises
    ``HTTPException`` from body parsing unchanged, and the handler renders the uniform error body). Until the body
    is complete, every read must finish before ``deadline`` (``time.monotonic()``); a late body aborts with
    ``408`` (``on_timeout`` lets the middleware answer it as such)."""
    received = 0
    complete = False

    async def wrapped() -> Message:
        nonlocal received, complete
        if complete or deadline is None:
            message = await receive()
        else:
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                with anyio.fail_after(remaining):
                    message = await receive()
            except TimeoutError:
                if on_timeout is not None:
                    on_timeout()
                raise HTTPException(status_code=408) from None
        if message.get("type") == "http.request":
            received += len(message.get("body", b""))
            if received > limit:
                raise HTTPException(status_code=413)
            if not message.get("more_body", False):
                complete = True
        else:
            complete = True  # http.disconnect: nothing more will arrive
        return message

    return wrapped


async def send_error(
    send: Send, status: int, code: str, message: str, request_id: str,
    extra_headers: tuple[tuple[bytes, bytes], ...] = (),
) -> None:
    body = json.dumps({"error": {"code": code, "message": message, "request_id": request_id}}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii")),
                        *extra_headers],
        }
    )
    await send({"type": "http.response.body", "body": body})
