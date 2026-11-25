"""``GET /api/invoices/{id}/pages/{n}`` over HTTP with the real sandbox: confidential regions (field boxes and the
analysis' recorded sensitive regions) are blacked out in the served bytes, malformed region evidence fails closed, and
the unredacted image needs the same user's audited reveal of that invoice within the configured reveal window
(threats T21/T18, controls C32/C30)."""

from __future__ import annotations

import dataclasses
import io
import os
import stat
from datetime import timedelta

import pytest
from PIL import Image, ImageDraw

from paycheck.contracts import FieldName, SensitiveRegion
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.ingest.redaction import REDACTED_FIELDS, normalise_box, pixel_rect
from paycheck.ingest.storage import PageStore
from paycheck.policy.context import WorkflowContext
from tests.api.conftest import login_client
from tests.workflow.workflow_kit import ACME, SHARED_ANALYSER, gb_iban, invoice_pdf, monthly_history, seed_supplier

pytestmark = [pytest.mark.db, pytest.mark.security]

CONFIDENTIAL = {name.value for name in REDACTED_FIELDS}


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


def _original(app, db, invoice_id, page=0):
    with db.connection() as conn:
        row = fetch_one(conn, "SELECT encode(f.sha256, 'hex') AS sha FROM invoice i JOIN stored_file f "
                              "ON f.file_id = i.file_id WHERE i.public_id = %s", (invoice_id,))
    return row["sha"], PageStore(app.state.workflow.settings.pages_dir).load(row["sha"], page)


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


def test_default_preview_has_confidential_regions_blacked_out_in_the_bytes(app, db, login, clerk, auditor, ledger):
    client = login(clerk)
    iban = gb_iban(ACME["sort_code"], ACME["account_number"])
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-4101", seed=41, iban=iban))
    response = client.get(f"/api/invoices/{invoice['id']}/pages/0")
    assert response.status_code == 200 and response.headers["x-paycheck-view"] == "redacted"
    assert response.headers["content-type"] == "image/png" and response.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in response.headers.get_list("content-security-policy")  # the route's own policy is kept
    sha, original_png = _original(app, db, invoice["id"])
    original, redacted = _image(original_png), _image(response.content)
    assert redacted.size == original.size
    width, height = original.size

    located = [f for f in invoice["fields"] if f["page"] == 0 and f["bbox"] is not None]
    confidential = [f for f in located if f["name"] in CONFIDENTIAL]
    assert {"sort_code", "account_number", "iban", "account_name", "phone"} <= {f["name"] for f in confidential}
    expected = original.copy()
    for field in confidential:
        rect = pixel_rect(normalise_box(field["bbox"]), width, height)
        assert _pixels(redacted, rect) == {(0, 0, 0)}, field["name"]  # really black, padding included
        assert len(_pixels(original, rect)) > 1, field["name"]  # and there was printed text underneath
        ImageDraw.Draw(expected).rectangle(rect, fill=(0, 0, 0))
    # Nothing but those regions changed: the amount, invoice number and dates stay readable.
    assert redacted.tobytes() == expected.tobytes()
    for field in located:
        if field["name"] in ("invoice_number", "total_amount"):
            x0, y0, x1, y1 = normalise_box(field["bbox"])
            inner = (int(x0 * width) + 1, int(y0 * height) + 1, int(x1 * width) - 1, int(y1 * height) - 1)
            assert len(_pixels(redacted, inner)) > 1, field["name"]

    cached = [p for p in os.listdir(app.state.workflow.settings.pages_dir / sha) if p.startswith("0.redacted-")]
    assert len(cached) == 1
    assert stat.S_IMODE(os.stat(app.state.workflow.settings.pages_dir / sha / cached[0]).st_mode) == 0o600
    assert client.get(f"/api/invoices/{invoice['id']}/pages/0").content == response.content  # served from cache
    assert login(auditor).get(f"/api/invoices/{invoice['id']}/pages/0").content == response.content
    assert client.get(f"/api/invoices/{invoice['id']}/pages/0", params={"view": "raw"}).status_code == 422


def test_unredacted_preview_needs_a_recent_audited_reveal_by_the_same_user(app, db, clock, login, clerk, approver,
                                                                          auditor, ledger):
    client = login(clerk)
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-4102", seed=42))
    other = _upload(client, invoice_pdf(invoice_number="ASH-4103", seed=43, total_pence=99_000))
    _, original_png = _original(app, db, invoice["id"])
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


class _RegionAnalyser:
    """The real (cached) sandbox analysis plus recorded sensitive regions, as the document sandbox now reports them."""

    def __init__(self, regions):
        self.regions = regions

    def __call__(self, data, *, settings):
        result = SHARED_ANALYSER(data, settings=settings)
        return dataclasses.replace(result, extraction=result.extraction.model_copy(update={"sensitive_regions": self.regions}))


def test_recorded_sensitive_regions_are_redacted_too_and_malformed_evidence_fails_closed(app, db, owner_conn, login,
                                                                                        clerk, ledger, settings):
    document = invoice_pdf(invoice_number="ASH-4104", seed=44)
    extraction = SHARED_ANALYSER(document, settings=app.state.workflow.settings).extraction
    number_box = extraction.fields[FieldName.INVOICE_NUMBER].bbox  # not a confidential field by itself
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=_RegionAnalyser(
        (SensitiveRegion(page=0, bbox=number_box, kind="bank_block"),
         SensitiveRegion(page=3, bbox=(0.0, 0.0, 1.0, 1.0), kind="iban"))))  # another page: ignored on page 0
    client = login(clerk)
    invoice = _upload(client, document)
    with db.connection() as conn:
        recorded = fetch_one(conn, "SELECT d.evidence -> 'sensitive_regions' AS r FROM document_analysis d "
                                   "JOIN invoice i ON i.file_id = d.file_id WHERE i.public_id = %s", (invoice["id"],))["r"]
    assert [r["kind"] for r in recorded] == ["bank_block", "iban"]  # persisted with the analysis, no values

    redacted = _image(client.get(f"/api/invoices/{invoice['id']}/pages/0").content)
    width, height = redacted.size
    assert _pixels(redacted, pixel_rect(normalise_box(number_box), width, height)) == {(0, 0, 0)}  # the union
    sort_code = next(f for f in invoice["fields"] if f["name"] == "sort_code")
    assert _pixels(redacted, pixel_rect(normalise_box(sort_code["bbox"]), width, height)) == {(0, 0, 0)}
    assert redacted.getextrema() != ((0, 0), (0, 0), (0, 0))  # the page-3 region did not black out page 0

    # Corrupted evidence (an entry without a readable page) fails closed: the whole page is blacked out.
    owner_conn.execute("UPDATE document_analysis SET evidence = jsonb_set(evidence, '{sensitive_regions}', "
                       "'[{\"page\": \"zero\", \"bbox\": [0.1, 0.1, 0.2, 0.2], \"kind\": \"iban\"}]')")
    blacked = _image(client.get(f"/api/invoices/{invoice['id']}/pages/0").content)
    assert blacked.getextrema() == ((0, 0), (0, 0), (0, 0))
    # No regions recorded (a document analysed before they existed): exactly the field boxes, as before.
    owner_conn.execute("UPDATE document_analysis SET evidence = evidence - 'sensitive_regions'")
    fields_only = _image(client.get(f"/api/invoices/{invoice['id']}/pages/0").content)
    assert len(_pixels(fields_only, pixel_rect(normalise_box(number_box), width, height))) > 1  # readable again
    assert _pixels(fields_only, pixel_rect(normalise_box(sort_code["bbox"]), width, height)) == {(0, 0, 0)}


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
