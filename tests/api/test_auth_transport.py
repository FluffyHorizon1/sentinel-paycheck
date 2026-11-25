"""Transport-level controls: CSRF, Origin / Fetch Metadata, cookie flags, security headers, body limits,
non-echoing validation errors, the last-resort 500 handler, docs exposure and SPA serving."""

from __future__ import annotations

import base64
from http.cookies import SimpleCookie

import pytest
from fastapi import FastAPI

from paycheck.api.app import create_app
from paycheck.api.middleware import CONTENT_SECURITY_POLICY

pytestmark = [pytest.mark.db, pytest.mark.security]

# Spelled out (not imported) so that a weakened policy fails here instead of being compared with itself.
EXPECTED_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'; "
    "require-trusted-types-for 'script'; trusted-types 'none'"
)
REQUIRED_HEADERS = {
    "content-security-policy": EXPECTED_CSP,
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "x-frame-options": "DENY",
}
MARKER = "S3CRET-MARKER-never-echo-me"


def assert_security_headers(response, *, api: bool = True):
    for name, value in REQUIRED_HEADERS.items():
        assert response.headers.get(name) == value, (name, response.status_code)
    assert len(response.headers["x-request-id"]) == 16
    if api:
        assert response.headers["cache-control"] == "no-store"


def test_csrf_header_missing_or_invalid_is_403(login, clerk, make_client):
    client = login(clerk)
    good = client.headers.pop("X-CSRF-Token")
    missing = client.post("/api/auth/logout")
    assert missing.status_code == 403 and missing.json()["error"]["code"] == "CSRF_FAILED"
    invalid = client.post("/api/auth/logout", headers={"X-CSRF-Token": "x" * 43})
    assert invalid.status_code == 403 and invalid.json()["error"]["code"] == "CSRF_FAILED"
    someone_else = login(clerk, make_client()).headers["X-CSRF-Token"]
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": someone_else}).status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": good}).status_code == 204


@pytest.mark.parametrize(
    "headers",
    [{"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "http://testserver"},
     {"Origin": "https://testserver", "Sec-Fetch-Site": "cross-site"}],
)
def test_cross_site_requests_are_refused_even_with_a_valid_csrf_token(login, clerk, headers):
    client = login(clerk)
    response = client.post("/api/auth/logout", headers=headers)
    assert response.status_code == 403 and response.json()["error"]["code"] == "CSRF_FAILED"
    assert_security_headers(response)


def test_login_is_exempt_from_csrf_but_not_from_origin(client, clerk):
    payload = {"username": clerk.username, "password": clerk.password}
    del client.headers["Origin"]
    assert client.post("/api/auth/login", json=payload).status_code == 403  # no Origin at all
    assert client.post("/api/auth/login", json=payload, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/auth/login", json=payload, headers={"Origin": "https://testserver"}).status_code == 200


def test_session_cookie_flags(client, clerk, core):
    response = client.post("/api/auth/login", json={"username": clerk.username, "password": clerk.password})
    raw = response.headers["set-cookie"]
    cookie = SimpleCookie()
    cookie.load(raw)
    morsel = cookie[core.settings.cookie_name]
    assert core.settings.cookie_name.startswith("__Host-")
    assert morsel["secure"] and morsel["httponly"] and morsel["path"] == "/"
    assert morsel["samesite"].lower() == "strict"
    assert not morsel["domain"] and not morsel["max-age"] and not morsel["expires"]  # host-only session cookie
    assert len(morsel.value) == 43 and len(base64.urlsafe_b64decode(morsel.value + "=")) == 32


def test_security_headers_on_success_and_error_responses(app: FastAPI, client, login, clerk):
    @app.get("/api/test-only/boom", include_in_schema=False)
    def boom() -> None:
        raise RuntimeError("unexpected failure with internals: /etc/secret")

    responses = {
        200: client.get("/api/health"),
        401: client.post("/api/auth/login", json={"username": "nobody", "password": "x"}),
        403: client.post("/api/auth/logout"),
        404: client.get("/api/does-not-exist"),
        405: client.delete("/api/health", headers={"X-CSRF-Token": "x"}),
        413: client.post("/api/auth/login", content=b"{" + b" " * (1024 * 1024 + 1) + b"}",
                         headers={"content-type": "application/json"}),
        422: client.post("/api/auth/login", json={}),
        500: client.get("/api/test-only/boom"),
    }
    for status, response in responses.items():
        if status == 405:  # unsafe method without a valid CSRF token is stopped by the middleware first
            assert response.status_code in {403, 405}
        else:
            assert response.status_code == status, (status, response.text)
        assert_security_headers(response)
        assert set(response.json()) == {"status"} if status == 200 else set(response.json()["error"]) == {
            "code", "message", "request_id"}
    internal = responses[500].json()["error"]
    assert internal["code"] == "INTERNAL_ERROR" and "/etc/secret" not in responses[500].text
    assert internal["request_id"] == responses[500].headers["x-request-id"]


def _csp_directives(policy: str) -> dict[str, str]:
    parts = [part.strip().split(" ", 1) for part in policy.split(";") if part.strip()]
    directives = {name: rest[0] if rest else "" for name, *rest in parts}
    assert len(directives) == len(parts), policy  # a repeated directive would be ignored by browsers
    return directives


def test_content_security_policy_enforces_trusted_types(client):
    response = client.get("/api/health")
    assert response.headers["content-security-policy"] == CONTENT_SECURITY_POLICY == EXPECTED_CSP
    directives = _csp_directives(response.headers["content-security-policy"])
    # Every DOM XSS sink refuses strings, and no policy may be created that would turn a string into a trusted value.
    assert directives["require-trusted-types-for"] == "'script'"
    assert directives["trusted-types"] == "'none'"
    # The rest of the policy is unchanged by Trusted Types.
    assert directives["script-src"] == "'self'" and directives["object-src"] == "'none'"
    assert directives["frame-ancestors"] == "'none'" and directives["base-uri"] == "'none'"
    # Only the non-production Swagger UI page (which writes HTML through DOM sinks) has its own, relaxed policy.
    docs = client.get("/api/docs")
    assert docs.status_code == 200 and "trusted-types" not in docs.headers["content-security-policy"]


def test_a_route_policy_is_kept_and_ours_is_added(app: FastAPI, client):
    from fastapi import Response

    @app.get("/api/test-only/own-policy", include_in_schema=False)
    def own_policy() -> Response:
        return Response(b"\x89PNG", media_type="image/png", headers={"Content-Security-Policy": "default-src 'none'"})

    policies = client.get("/api/test-only/own-policy").headers.get_list("content-security-policy")
    assert sorted(policies) == sorted(["default-src 'none'", EXPECTED_CSP])  # both enforced: never weaker


def test_validation_errors_never_echo_submitted_values(client):
    cases = [
        {"username": "someone", "password": MARKER + "x" * 1100},           # too long
        {"username": "someone", "password": MARKER, "extra": MARKER},       # extra field
        {"username": "someone", "password": MARKER, MARKER: "k"},           # attacker-chosen key name
        {"username": ["not", "a", "string", MARKER], "password": MARKER},   # wrong type
    ]
    for body in cases:
        response = client.post("/api/auth/login", json=body)
        assert response.status_code == 422, body
        assert response.json()["error"]["code"] == "VALIDATION_ERROR"
        assert MARKER not in response.text
    malformed = client.post("/api/auth/login", content=b'{"username":"someone","password":"' + MARKER.encode(),
                            headers={"content-type": "application/json"})
    assert malformed.status_code == 422 and MARKER not in malformed.text


def test_oversized_bodies_are_rejected_declared_or_streamed(client):
    declared = client.post("/api/auth/login", content=b"x", headers={"content-length": str(2 * 1024 * 1024),
                                                                    "content-type": "application/json"})
    assert declared.status_code == 413

    def chunks():
        for _ in range(40):
            yield b"x" * 65536  # 2.5 MiB without a Content-Length (chunked)

    streamed = client.post("/api/auth/login", content=chunks(), headers={"content-type": "application/json"})
    assert streamed.status_code == 413 and streamed.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert_security_headers(streamed)
    invalid = client.post("/api/auth/login", content=b"{}", headers={"content-length": "abc"})
    assert invalid.status_code in {400, 422}


def test_upload_limit_covers_document_and_email(app):
    from paycheck.api.middleware import SecurityMiddleware

    middleware = SecurityMiddleware(lambda *a: None, settings=app.state.settings)
    settings = app.state.settings
    assert middleware.multipart_limit == settings.max_upload_bytes + settings.max_eml_bytes + 1024 * 1024
    assert middleware.default_limit == 1024 * 1024


def test_request_ids_are_unique(client):
    ids = {client.get("/api/health").headers["x-request-id"] for _ in range(20)}
    assert len(ids) == 20


def test_openapi_and_docs_only_outside_production(client, settings, db, clock):
    assert client.get("/api/openapi.json").status_code == 200
    prod = settings.model_copy(update={
        "env": "prod",
        "root_keys": {"k1": b"\x07" * 32},
        "model_public_key": b"\x01" * 32,
        "password_hash": settings.password_hash.model_copy(update={"memory_cost_kib": 19456}),
        "dns_mode": "live",
    })
    from fastapi.testclient import TestClient

    prod_client = TestClient(create_app(prod, database=db, clock=clock), base_url="https://testserver")
    assert prod_client.get("/api/openapi.json").status_code == 404
    assert prod_client.get("/api/docs").status_code == 404


def test_spa_is_served_without_shadowing_the_api(tmp_path, settings, db, clock):
    from fastapi.testclient import TestClient

    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>PayCheck</title>")
    (dist / "assets" / "app-1a2b.js").write_text("console.log('ok')")
    (dist / ".env").write_text("SECRET=1")
    (tmp_path / "outside.txt").write_text("outside the build")
    client = TestClient(create_app(settings, database=db, clock=clock, frontend_dist=dist), base_url="https://testserver")
    root = client.get("/")
    assert root.status_code == 200 and "PayCheck" in root.text and root.headers["cache-control"] == "no-cache"
    assert_security_headers(root, api=False)
    assert "PayCheck" in client.get("/invoices/123/review").text  # client-side route
    asset = client.get("/assets/app-1a2b.js")
    assert "console.log" in asset.text and "immutable" in asset.headers["cache-control"]
    assert "SECRET" not in client.get("/.env").text
    assert "outside the build" not in client.get("/..%2Foutside.txt").text
    api_404 = client.get("/api/nothing-here")
    assert api_404.status_code == 404 and api_404.json()["error"]["code"] == "NOT_FOUND"
    assert client.get("/api/health").json() == {"status": "ok"}
    post_404 = client.post("/api/nothing-here", headers={"Origin": "https://testserver"})
    assert post_404.status_code in {403, 404}  # never the SPA (CSRF refuses first without a session token)

    # Routes registered after the SPA fallback still win: the fallback never matches /api paths.
    @client.app.get("/api/test-only/late-route", include_in_schema=False)
    def late_route() -> dict[str, str]:
        return {"late": "yes"}

    assert client.get("/api/test-only/late-route").json() == {"late": "yes"}
