"""``GET /api/invoices/{id}/pages/{n}`` over HTTP with the real sandbox (threats T21/T18; controls C32, C30, C44).

The default view serves the redacted preview that the sandbox rendered and ingestion stored - exactly those bytes,
never the original; a document without one is ``404``. The unredacted image needs the same user's audited reveal of
that invoice within the configured window. The API process never imports an image decoder (checked in a fresh
interpreter); the pixel checks below decode in the *test* process only.
"""

from __future__ import annotations

import dataclasses
import io
import json
import os
import stat
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from PIL import Image, ImageDraw

from paycheck.contracts import SensitiveRegion
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.document.redact import REDACTED_FIELDS, normalise_box, pixel_rect
from paycheck.ingest.storage import PageStore
from paycheck.policy.context import WorkflowContext
from tests.api.conftest import login_client
from tests.workflow.workflow_kit import ACME, SHARED_ANALYSER, gb_iban, invoice_pdf, monthly_history, seed_supplier

pytestmark = [pytest.mark.db, pytest.mark.security]

ROOT = Path(__file__).resolve().parents[2]
CONFIDENTIAL = {name.value for name in REDACTED_FIELDS}
PARSER_STACK = {"PIL", "pypdfium2", "pdfminer", "pdfplumber", "pypdf", "pytesseract"}  # requirements/parser.in only


@pytest.fixture(autouse=True)
def _workflow(app):
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)


@pytest.fixture
def ledger(db, owner_conn, keyring, clock):
    return seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))


def _upload(client, document):
    response = client.post("/api/invoices", files={"document": ("invoice.pdf", document, "application/pdf")})
    assert response.status_code == 201, response.text
    return response.json()["invoice"]


def _stored(app, db, invoice_id, page=0):
    """``(document sha256, original bytes, stored redacted bytes or None)`` straight from the page store."""
    with db.connection() as conn:
        row = fetch_one(conn, "SELECT encode(f.sha256, 'hex') AS sha FROM invoice i JOIN stored_file f "
                              "ON f.file_id = i.file_id WHERE i.public_id = %s", (invoice_id,))
    store = PageStore(app.state.workflow.settings.pages_dir)
    redacted = store.directory / row["sha"] / f"{page}.redacted.png"
    return row["sha"], store.load(row["sha"], page), redacted.read_bytes() if redacted.exists() else None


def _image(png):
    with Image.open(io.BytesIO(png)) as opened:
        return opened.convert("RGB")


def _pixels(image, rect):
    left, top, right, bottom = rect
    return {image.getpixel((x, y)) for x in range(left, right + 1) for y in range(top, bottom + 1)}


def _actions(db, invoice_id):
    with db.connection() as conn:
        rows = fetch_all(conn, "SELECT action, convert_from(payload, 'UTF8') AS payload FROM audit_event "
                               "WHERE object_id = %s ORDER BY seq", (invoice_id,))
    return [r["action"] for r in rows], [r["payload"] for r in rows]


class _Analyser:
    """The real (cached) sandbox analysis with its redacted previews replaced - to exercise the fail-closed paths."""

    def __init__(self, redacted):
        self.redacted = redacted

    def __call__(self, data, *, settings):
        result = SHARED_ANALYSER(data, settings=settings)
        return dataclasses.replace(result, redacted_page_images=self.redacted(result))


def test_default_view_serves_the_sandbox_rendered_redacted_bytes(app, db, login, clerk, auditor, ledger):
    client = login(clerk)
    iban = gb_iban(ACME["sort_code"], ACME["account_number"])
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-4101", seed=41, iban=iban))
    response = client.get(f"/api/invoices/{invoice['id']}/pages/0")
    assert response.status_code == 200 and response.headers["x-paycheck-view"] == "redacted"
    assert response.headers["content-type"] == "image/png" and response.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in response.headers.get_list("content-security-policy")  # the route's own policy is kept
    sha, original_png, stored_png = _stored(app, db, invoice["id"])
    assert response.content == stored_png and stored_png != original_png  # exactly the stored sandbox rendering
    folder = app.state.workflow.settings.pages_dir / sha
    assert stat.S_IMODE(os.stat(folder / "0.redacted.png").st_mode) == 0o600
    assert login(auditor).get(f"/api/invoices/{invoice['id']}/pages/0").content == stored_png
    assert client.get(f"/api/invoices/{invoice['id']}/pages/0", params={"view": "raw"}).status_code == 422

    # End to end, the served pixels are black over every confidential field and recorded sensitive region (padded),
    # and nothing else changed: amount, invoice number and dates stay readable.
    original, redacted = _image(original_png), _image(response.content)
    assert redacted.size == original.size
    width, height = original.size
    located = [f for f in invoice["fields"] if f["page"] == 0 and f["bbox"] is not None]
    confidential = [f for f in located if f["name"] in CONFIDENTIAL]
    assert {"sort_code", "account_number", "iban", "account_name", "phone"} <= {f["name"] for f in confidential}
    with db.connection() as conn:
        row = fetch_one(conn, "SELECT d.evidence -> 'sensitive_regions' AS regions FROM invoice i "
                              "JOIN document_analysis d ON d.file_id = i.file_id WHERE i.public_id = %s", (invoice["id"],))
    regions = [SensitiveRegion.model_validate(r) for r in (row["regions"] or [])]
    assert any(r.kind == "bank_block" for r in regions)  # persisted with the analysis (boxes and kinds, no values)
    boxes = [f["bbox"] for f in confidential] + [list(r.bbox) for r in regions if r.page == 0]
    expected = original.copy()
    for box in boxes:
        rect = pixel_rect(normalise_box(box), width, height)
        assert _pixels(redacted, rect) == {(0, 0, 0)}, box
        ImageDraw.Draw(expected).rectangle(rect, fill=(0, 0, 0))
    assert redacted.tobytes() == expected.tobytes()
    for field in located:
        if field["name"] in ("invoice_number", "total_amount"):
            x0, y0, x1, y1 = normalise_box(field["bbox"])
            inner = (int(x0 * width) + 1, int(y0 * height) + 1, int(x1 * width) - 1, int(y1 * height) - 1)
            assert len(_pixels(redacted, inner)) > 1, field["name"]


def test_a_document_without_a_stored_redacted_preview_is_404_never_the_original(app, db, clock, login, clerk, ledger):
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=_Analyser(lambda result: ()))
    client = login(clerk)
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-4106", seed=46))
    _, original_png, stored_png = _stored(app, db, invoice["id"])
    assert stored_png is None  # e.g. a document analysed before the sandbox rendered redacted previews
    missing = client.get(f"/api/invoices/{invoice['id']}/pages/0")
    assert missing.status_code == 404 and missing.json()["error"]["code"] == "NOT_FOUND"
    assert "unavailable" in missing.json()["error"]["message"] and original_png not in missing.content
    # The audited reveal path is unaffected: it serves the original only inside the window.
    assert client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "payment_verification"}).status_code == 200
    shown = client.get(f"/api/invoices/{invoice['id']}/pages/0", params={"view": "revealed"})
    assert shown.status_code == 200 and shown.content == original_png


def test_redacted_previews_that_do_not_match_the_pages_fail_the_analysis(app, db, login, clerk, ledger):
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=_Analyser(
        lambda result: tuple(result.redacted_page_images) * 2))  # two redacted previews for a one-page document
    client = login(clerk)
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-4107", seed=47))
    assert invoice["state"] == "ANALYSIS_FAILED"
    with db.connection() as conn:
        failed = fetch_one(conn, "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' ->> 'reason' AS reason "
                                 "FROM audit_event WHERE action = 'invoice.analysis_failed' AND object_id = %s",
                           (invoice["id"],))
    assert failed["reason"] == "bad_preview"
    assert client.get(f"/api/invoices/{invoice['id']}/pages/0").status_code == 404


def test_unredacted_preview_needs_a_recent_audited_reveal_by_the_same_user(app, db, clock, login, clerk, approver,
                                                                          auditor, ledger):
    client = login(clerk)
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-4102", seed=42))
    other = _upload(client, invoice_pdf(invoice_number="ASH-4103", seed=43, total_pence=99_000))
    _, original_png, _ = _stored(app, db, invoice["id"])
    path = f"/api/invoices/{invoice['id']}/pages/0"

    refused = client.get(path, params={"view": "revealed"})
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "FORBIDDEN"
    assert "bank_details.page_reveal_refused" in _actions(db, invoice["id"])[0]

    assert client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "payment_verification"}).status_code == 200
    shown = client.get(path, params={"view": "revealed"})
    assert shown.status_code == 200 and shown.headers["x-paycheck-view"] == "revealed"
    assert shown.content == original_png and shown.headers["cache-control"] == "no-store"
    actions, payloads = _actions(db, invoice["id"])
    assert actions[-1] == "bank_details.page_revealed" and '"page":0' in payloads[-1] and '"reveal_seq":' in payloads[-1]
    assert client.get(path).headers["x-paycheck-view"] == "redacted"  # the default stays redacted during the window

    # The reveal is bound to this user and this invoice ...
    assert login(approver).get(path, params={"view": "revealed"}).status_code == 403
    assert client.get(f"/api/invoices/{other['id']}/pages/0", params={"view": "revealed"}).status_code == 403
    # ... needs the reveal permission itself (security auditors only ever see the redacted image) ...
    denied = login(auditor).get(path, params={"view": "revealed"})
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "FORBIDDEN"
    # ... and expires with the console's re-mask countdown.
    ttl = app.state.workflow.settings.reveal_ttl_seconds
    clock.advance(timedelta(seconds=ttl - 1))
    assert client.get(path, params={"view": "revealed"}).status_code == 200
    clock.advance(timedelta(seconds=2))
    assert client.get(path, params={"view": "revealed"}).status_code == 403
    actions, _ = _actions(db, invoice["id"])
    assert actions.count("bank_details.page_revealed") == 2 and actions.count("bank_details.page_reveal_refused") == 3


def test_reveal_limits_and_window_come_from_settings(make_app, client_for, db, clock, clerk, ledger):
    small = make_app(reveal_limit=2, reveal_window_minutes=1, reveal_ttl_seconds=30)
    small.state.workflow = WorkflowContext.from_core(small.state.security, document_analyser=SHARED_ANALYSER)
    client = login_client(small, clerk, clock, client_for(small))
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-4105", seed=45))
    path = f"/api/invoices/{invoice['id']}/pages/0"
    revealed = client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "payment_verification"})
    assert revealed.status_code == 200 and revealed.json()["expires_in_seconds"] == 30
    clock.advance(timedelta(seconds=29))
    assert client.get(path, params={"view": "revealed"}).status_code == 200
    clock.advance(timedelta(seconds=2))
    refused = client.get(path, params={"view": "revealed"})
    assert refused.status_code == 403 and "30 seconds" in refused.json()["error"]["message"]
    assert client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "callback"}).status_code == 200
    limited = client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "callback"})
    assert limited.status_code == 429 and 0 < int(limited.headers["retry-after"]) <= 60
    clock.advance(timedelta(seconds=61))
    assert client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "callback"}).status_code == 200


# A fresh interpreter: import the API, sign in and fetch a page preview, then report which parser-stack modules were
# loaded (none may be - C44). It runs against the database and data directory of the calling test.
_NO_DECODER = r"""
import json, sys
params = json.loads(sys.argv[1])
sys.path.insert(0, params["root"])
import paycheck.api.app as api_app
stack = set(params["stack"])
loaded = lambda: sorted(m for m in sys.modules if m.split(".")[0] in stack)
after_import = loaded()
from datetime import datetime
from paycheck.auth.clock import ManualClock
from paycheck.config import settings_for_tests
from paycheck.contracts import Role
from paycheck.db import Database
from tests.api.conftest import API_TEST_SETTINGS, UserFactory, login_client
settings = settings_for_tests(**params["settings"]).model_copy(update=API_TEST_SETTINGS)
database = Database(params["dsn"], min_size=1, max_size=2)
try:
    clock = ManualClock(datetime.fromisoformat(params["now"]))
    app = api_app.create_app(settings, database=database, clock=clock)
    user = UserFactory(app.state.security).create("clerk.nodecoder", Role.FINANCE_CLERK)
    response = login_client(app, user, clock).get("/api/invoices/" + params["invoice"] + "/pages/0")
    print(json.dumps({"after_import": after_import, "after_request": loaded(), "status": response.status_code,
                      "view": response.headers.get("x-paycheck-view"), "bytes": len(response.content)}))
finally:
    database.close()
"""


def test_the_api_process_never_imports_an_image_decoder(app, database, settings, db, clock, login, clerk, ledger):
    invoice = _upload(login(clerk), invoice_pdf(invoice_number="ASH-4108", seed=48))
    params = {"root": str(ROOT), "dsn": database.app_dsn, "invoice": invoice["id"], "stack": sorted(PARSER_STACK),
              "now": (clock.now() + timedelta(minutes=5)).isoformat(),
              "settings": {"data_dir": str(settings.data_dir), "model_dir": str(settings.model_dir),
                           "database_url": database.app_dsn}}
    done = subprocess.run([sys.executable, "-I", "-c", _NO_DECODER, json.dumps(params)], cwd=ROOT, capture_output=True,
                          text=True, timeout=180, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    report = json.loads(done.stdout.strip().splitlines()[-1])
    assert report["status"] == 200 and report["view"] == "redacted" and report["bytes"] > 0
    assert report["after_import"] == [] and report["after_request"] == []  # 'PIL' never enters sys.modules
