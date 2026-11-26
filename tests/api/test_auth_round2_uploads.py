"""Review round 2, B6: unsafe requests are authenticated - session and CSRF against the *stored* MAC - before any
body byte is read; multipart bodies also need a fully authenticated session and an upload slot; every body has a
total deadline. Port of /tmp/review_b test_B_unauthenticated_multipart_is_parsed_before_auth, asserting it fails.

Review round 3, B3-7 (port of /tmp/review_b/r3 test_upload_slots.py, asserting it fails): the upload is also
*authorised* before the body - only a holder of ``invoice.upload``, on ``POST /api/invoices``, gets a slot and has
a body parsed; multipart anywhere else is 415; one upload in flight per user."""

from __future__ import annotations

import secrets
import time

import anyio
import httpx
import pytest
import starlette.formparsers as formparsers

from paycheck.api.middleware import UPLOAD_ROUTE, UPLOADS_PER_USER, SecurityMiddleware, UploadSlots
from paycheck.auth.sessions import client_fingerprint, csrf_token_for
from paycheck.contracts import Role
from tests.api.conftest import login_client, new_client

pytestmark = [pytest.mark.db, pytest.mark.security]

BIG = b"%PDF-1.7\n" + b"A" * (8 * 1024 * 1024)


@pytest.fixture
def parse_spy(monkeypatch):
    """Counts multipart parses and the bytes they spooled."""
    seen = {"calls": 0, "bytes": 0}
    original = formparsers.MultiPartParser.parse

    async def spy(self):
        seen["calls"] += 1
        form = await original(self)
        for _, value in form.multi_items():
            if hasattr(value, "size"):
                seen["bytes"] += value.size or 0
        return form

    monkeypatch.setattr(formparsers.MultiPartParser, "parse", spy)
    return seen


def _upload(client, **headers):
    return client.post("/api/invoices", headers=headers, files={"document": ("x.pdf", BIG, "application/pdf")})


def test_a_self_made_cookie_is_refused_before_the_body_is_read(app, parse_spy):
    client = new_client(app)
    fake = secrets.token_urlsafe(32)  # well-formed, but no such session
    client.cookies.set(app.state.settings.cookie_name, fake)
    response = _upload(client, **{"X-CSRF-Token": csrf_token_for(fake)})
    assert response.status_code == 401 and response.json()["error"]["code"] == "UNAUTHENTICATED"
    assert parse_spy == {"calls": 0, "bytes": 0}
    assert app.state.settings.cookie_name in response.headers.get("set-cookie", "")  # the stale cookie is cleared


def test_no_cookie_at_all_is_refused_before_the_body_is_read(app, parse_spy):
    response = _upload(new_client(app), **{"X-CSRF-Token": "x" * 43})
    assert response.status_code == 403 and response.json()["error"]["code"] == "CSRF_FAILED"
    assert parse_spy["calls"] == 0


def test_the_csrf_header_must_match_the_stored_mac_before_the_body(app, login, clerk, owner_conn, parse_spy):
    client = login(clerk)
    owner_conn.execute("UPDATE user_session SET csrf_token_hash = %s WHERE user_id = %s AND revoked_at IS NULL",
                       (secrets.token_bytes(32), clerk.user_id))  # stored MAC no longer matches the derived token
    response = _upload(client)
    assert response.status_code == 403 and response.json()["error"]["code"] == "CSRF_FAILED"
    assert parse_spy["calls"] == 0


def test_a_session_that_has_not_completed_mfa_cannot_send_a_body_to_parse(client, clerk, parse_spy):
    info = client.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password}).json()
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    response = _upload(client)
    assert response.status_code == 403 and response.json()["error"]["code"] == "MFA_REQUIRED"
    assert parse_spy["calls"] == 0


def test_the_forced_change_stage_cannot_upload_either(users, make_client, parse_spy):
    user = users.create("forced.uploader", Role.FINANCE_CLERK, enrol_mfa=False, must_change_password=True)
    client = make_client()
    info = client.post("/api/auth/login", json={"username": user.username, "password": user.password}).json()
    assert info["stage"] == "password_change_required"
    client.headers["X-CSRF-Token"] = info["csrf_token"]
    response = _upload(client)
    assert response.status_code == 403 and response.json()["error"]["code"] == "PASSWORD_CHANGE_REQUIRED"
    assert parse_spy["calls"] == 0


def test_a_fully_authenticated_uploader_still_reaches_the_route(login, clerk, parse_spy):
    response = login(clerk).post("/api/invoices", files={"document": ("x.txt", b"not a pdf at all", "text/plain")})
    assert parse_spy["calls"] == 1 and response.status_code in {201, 415, 422}


def test_json_routes_are_authenticated_first_too(app, parse_spy):
    client = new_client(app)
    fake = secrets.token_urlsafe(32)
    client.cookies.set(app.state.settings.cookie_name, fake)
    refused = client.post("/api/suppliers", headers={"X-CSRF-Token": csrf_token_for(fake)}, json={"legal_name": "x"})
    assert refused.status_code == 401
    login_still_open = client.post("/api/auth/login", json={"username": "nobody.here", "password": "x" * 12})
    assert login_still_open.status_code == 401 and login_still_open.json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_token_for(fake)}).status_code == 204


def test_unauthenticated_routes_never_get_the_upload_body_limit(client):
    two_mib = b"x" * (2 * 1024 * 1024)
    for path in ("/api/auth/login", "/api/auth/logout"):
        response = client.post(path, content=two_mib, headers={"content-type": "multipart/form-data; boundary=x"})
        assert response.status_code == 413 and response.json()["error"]["code"] == "PAYLOAD_TOO_LARGE", path


# ------------------------------------------------------------------------------------- upload slots (ASGI level)
def _scope(method, path, headers):
    return {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "path": path,
            "raw_path": path.encode(), "query_string": b"", "scheme": "https", "server": ("testserver", 443),
            "client": ("testclient", 50000), "root_path": "",
            "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}


async def _call(middleware, scope, chunks, *, stall=False):
    sent = []
    queue = list(chunks)

    async def receive():
        if queue:
            body = queue.pop(0)
            return {"type": "http.request", "body": body, "more_body": bool(queue) or stall}
        await anyio.sleep(30)  # a client that stopped sending
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    await middleware(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    headers = {k.decode(): v.decode() for k, v in start["headers"]}
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], headers, body


def _session_headers(client, core, **extra):
    token = client.cookies.get(core.settings.cookie_name)
    return {"cookie": f"{core.settings.cookie_name}={token}", "x-csrf-token": client.headers["X-CSRF-Token"],
            "origin": "https://testserver", "user-agent": "testclient", **extra}


def test_one_user_cannot_hold_every_upload_slot(core, login, clerk):
    client = login(clerk)
    release = anyio.Event()
    entered = []

    async def slow_app(scope, receive, send):
        entered.append(1)
        await release.wait()
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    middleware = SecurityMiddleware(slow_app, settings=core.settings, core=core)
    headers = _session_headers(client, core, **{"content-type": "multipart/form-data; boundary=x", "content-length": "4"})
    results = []

    async def main():
        async def one():
            results.append(await _call(middleware, _scope("POST", "/api/invoices", headers), [b"data"]))

        async with anyio.create_task_group() as group:
            for _ in range(UPLOADS_PER_USER):
                group.start_soon(one)
            while len(entered) < UPLOADS_PER_USER:
                await anyio.sleep(0.01)
            status, response_headers, _ = await _call(middleware, _scope("POST", "/api/invoices", headers), [b"data"])
            results.append((status, response_headers, b""))
            release.set()

    anyio.run(main)
    statuses = sorted(status for status, _, _ in results)
    assert statuses == [204] * UPLOADS_PER_USER + [429]
    refused = next(h for s, h, _ in results if s == 429)
    assert refused["retry-after"] and refused["x-content-type-options"] == "nosniff"
    assert middleware.uploads.in_flight == 0  # every slot came back


def test_upload_slots_bound_the_process():
    slots = UploadSlots(total=2, per_user=2)
    assert slots.acquire(1) is None and slots.acquire(2) is None
    assert slots.acquire(3) == "process"
    slots.release(1)
    assert slots.acquire(3) is None and slots.acquire(3) == "process"
    assert slots.acquire(2) == "process"


def test_a_trickling_body_gets_408_whatever_the_application_does(core):
    async def reading_app(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"too late"})

    middleware = SecurityMiddleware(reading_app, settings=core.settings, core=core)
    middleware.body_timeout_seconds = 0.3
    headers = {"origin": "https://testserver", "content-type": "application/json", "content-length": "100"}

    async def main():
        return await _call(middleware, _scope("POST", "/api/auth/login", headers), [b"{"], stall=True)

    status, response_headers, body = anyio.run(main)
    assert status == 408 and b"REQUEST_TIMEOUT" in body and b"too late" not in body
    assert response_headers["cache-control"] == "no-store" and "content-security-policy" in response_headers


def test_the_real_application_answers_a_late_body_with_408(make_app):
    app = make_app(request_body_timeout_seconds=1)
    headers = {"origin": "https://testserver", "content-type": "application/json", "content-length": "100"}

    async def main():
        return await _call(app, _scope("POST", "/api/auth/login", headers), [b'{"username":'], stall=True)

    status, response_headers, body = anyio.run(main)
    assert status == 408 and b"REQUEST_TIMEOUT" in body  # not FastAPI's mapping of the exception (500)
    assert response_headers["x-frame-options"] == "DENY"


def test_without_a_core_the_middleware_fails_closed(settings):
    async def never(scope, receive, send):  # pragma: no cover - must not be reached
        raise AssertionError("the application must not run")

    middleware = SecurityMiddleware(never, settings=settings)
    token = secrets.token_urlsafe(32)
    headers = {"origin": "https://testserver", "cookie": f"{settings.cookie_name}={token}",
               "x-csrf-token": csrf_token_for(token), "user-agent": "ua", "content-type": "application/json"}
    status, _, _ = anyio.run(lambda: _call(middleware, _scope("POST", "/api/suppliers", headers), [b"{}"]))
    assert status == 401
    assert client_fingerprint("ua")  # (the fingerprint helper the middleware shares with the dependencies)


# ------------------------------------------------------------------------------------ round 3, B3-7 (PoC port)
BOUNDARY = "----reviewB"
MULTIPART = f"multipart/form-data; boundary={BOUNDARY}"


def _audit(core, action):
    with core.database.connection() as conn:
        return [r["p"] for r in conn.execute(
            "SELECT convert_from(payload, 'UTF8') AS p FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


def test_users_who_may_not_upload_cannot_hold_the_upload_slots(app, core, users, clock, parse_spy):
    """PoC test_B6_slots_exhausted_by_users_without_upload_permission: two SECURITY_AUDITORs (no ``invoice.upload``)
    each trickled two multipart bodies, held all four process slots for as long as they liked - 4 MiB were parsed
    and spooled for them before the route said 403 - and the clerk's genuine upload got 503. Now each of them is
    refused before a body byte is read, takes no slot, and the clerk uploads."""
    auditors = [users.create(f"auditor.{n}", Role.SECURITY_AUDITOR) for n in ("one", "two")]
    clerk = users.create("clerk.zoe", Role.FINANCE_CLERK)
    sessions = [login_client(app, user, clock) for user in (*auditors, clerk)]
    sent = {"chunks": 0}
    results: dict[str, tuple[int, str | None, float]] = {}

    async def slow_body(seconds: float):
        yield (f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="document"; filename="x.pdf"\r\n'
               "Content-Type: application/pdf\r\n\r\n%PDF-1.7\n").encode()
        for _ in range(int(seconds / 0.25)):
            await anyio.sleep(0.25)
            sent["chunks"] += 1
            yield b"A" * 65536
        yield f"\r\n--{BOUNDARY}--\r\n".encode()

    def headers(session, **extra):
        return {"Origin": "https://testserver", "User-Agent": "testclient",
                "X-CSRF-Token": session.headers["X-CSRF-Token"], **extra}

    async def main() -> None:
        transport = httpx.ASGITransport(app=app)

        async def slow(tag: str, session) -> None:
            async with httpx.AsyncClient(transport=transport, base_url="https://testserver",
                                         cookies=dict(session.cookies.items())) as client:
                started = time.monotonic()
                response = await client.post("/api/invoices", content=slow_body(3.0),
                                             headers=headers(session, **{"Content-Type": MULTIPART}))
                results[tag] = (response.status_code, response.json()["error"]["code"], time.monotonic() - started)

        async with anyio.create_task_group() as group:
            for index, session in enumerate((sessions[0], sessions[0], sessions[1], sessions[1])):
                group.start_soon(slow, f"auditor-{index}", session)
            await anyio.sleep(0.5)  # the four trickling bodies are "in flight" (were: holding every slot)
            async with httpx.AsyncClient(transport=transport, base_url="https://testserver",
                                         cookies=dict(sessions[2].cookies.items())) as client:
                response = await client.post(
                    "/api/invoices", files={"document": ("inv.pdf", b"%PDF-1.7\n%%EOF\n", "application/pdf")},
                    headers=headers(sessions[2]))
                results["clerk"] = (response.status_code, response.json().get("error", {}).get("code"), 0.0)

    anyio.run(main)
    for index in range(4):
        status, code, seconds = results[f"auditor-{index}"]
        assert (status, code) == (403, "FORBIDDEN") and seconds < 2.0  # at once - not after their 3 s body
    assert results["clerk"][0] not in {429, 503} and results["clerk"][1] not in {"SERVICE_BUSY", "RATE_LIMITED"}
    assert parse_spy["calls"] == 1  # the clerk's body, and nobody else's, was parsed
    denials = [event for event in _audit(core, "access.denied") if '"route":"/api/invoices"' in event]
    assert len(denials) == 4 and all('"permission":"invoice.upload"' in e and '"method":"POST"' in e for e in denials)


def test_an_unauthorised_upload_takes_no_slot_and_never_reaches_the_application(core, login, auditor, clerk):
    async def never(scope, receive, send):  # pragma: no cover - must not be reached
        raise AssertionError("the application must not run")

    middleware = SecurityMiddleware(never, settings=core.settings, core=core)
    upload = {"content-type": MULTIPART, "content-length": "4"}

    async def main():
        refused = await _call(middleware, _scope("POST", "/api/invoices", _session_headers(login(auditor), core, **upload)),
                              [b"data"], stall=True)  # ... although its body never arrives
        elsewhere = await _call(middleware, _scope("POST", "/api/suppliers", _session_headers(login(clerk), core, **upload)),
                                [b"data"], stall=True)
        return refused, elsewhere

    (status, headers, body), (other_status, _, other_body) = anyio.run(main)
    assert status == 403 and b'"code": "FORBIDDEN"' in body and headers["x-content-type-options"] == "nosniff"
    assert other_status == 415 and b"UNSUPPORTED_MEDIA_TYPE" in other_body
    assert middleware.uploads.in_flight == 0 and UPLOAD_ROUTE == ("POST", "/api/invoices")


def test_multipart_is_refused_everywhere_but_on_the_upload_route(app, login, clerk, approver, client, parse_spy):
    """Only the invoice upload parses multipart. Anywhere else FastAPI would still parse (and spool) such a body
    for whoever sent it before answering 422 - so it is refused first, authenticated or not."""
    files = {"document": ("x.pdf", b"%PDF-1.7\n" + b"A" * 300_000, "application/pdf")}
    signed_in = login(clerk)
    for path in ("/api/suppliers", "/api/exports", "/api/invoices/", "/api/auth/password", "/api/auth/logout",
                 "/api/invoices/0b9f6a52-7f1c-4d0e-9a53-2f4f0a6f7c11/approvals", "/not-an-api-path"):
        response = signed_in.post(path, files=files)
        assert response.status_code == 415 and response.json()["error"]["code"] == "UNSUPPORTED_MEDIA_TYPE", path
        assert response.headers["x-content-type-options"] == "nosniff"
    for path in ("/api/auth/login", "/api/auth/logout", "/api/suppliers"):  # nobody signed in: the same answer
        assert client.post(path, files=files).status_code in {403, 415}, path
    assert client.post("/api/auth/login", files=files).status_code == 415
    assert login(approver).put("/api/invoices", files=files).status_code == 415  # the route is POST, nothing else
    assert parse_spy == {"calls": 0, "bytes": 0}
    assert signed_in.get("/api/auth/session").json()["stage"] == "mfa_verified"  # a 415 costs the session nothing


def test_the_multipart_size_limit_exists_on_the_upload_route_only(login, clerk):
    two_mib = b"x" * (2 * 1024 * 1024)
    client = login(clerk)
    elsewhere = client.post("/api/suppliers", content=two_mib, headers={"content-type": MULTIPART})
    assert elsewhere.status_code == 413  # the 1 MiB limit applies whatever Content-Type is declared
    upload = client.post("/api/invoices", content=two_mib, headers={"content-type": MULTIPART})
    assert upload.status_code not in {413, 415}  # within the upload limit: read and handed to the route
