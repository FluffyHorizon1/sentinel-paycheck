"""Review round 2, B6: unsafe requests are authenticated - session and CSRF against the *stored* MAC - before any
body byte is read; multipart bodies also need a fully authenticated session and an upload slot; every body has a
total deadline. Port of /tmp/review_b test_B_unauthenticated_multipart_is_parsed_before_auth, asserting it fails."""

from __future__ import annotations

import secrets

import anyio
import pytest
import starlette.formparsers as formparsers

from paycheck.api.middleware import UPLOADS_PER_USER, SecurityMiddleware, UploadSlots
from paycheck.auth.sessions import client_fingerprint, csrf_token_for
from paycheck.contracts import Role
from tests.api.conftest import new_client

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
