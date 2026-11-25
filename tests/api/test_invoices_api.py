"""``/api/invoices`` over HTTP: upload validation, listing/search, IDOR, page previews, reveal audit and rate limit,
stale ``state_version``, per-invoice audit trail."""

from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import timedelta

import pytest

from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.policy.context import WorkflowContext
from tests.workflow.workflow_kit import ACME, NEW_BANK, SHARED_ANALYSER, invoice_pdf, monthly_history, seed_supplier

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _workflow(app):
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)


@pytest.fixture
def ledger(db, owner_conn, keyring, clock):
    return seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))


def _upload(client, document, email=None):
    files = {"document": ("anything.exe", document, "application/x-msdownload")}  # client name and MIME are ignored
    if email is not None:
        files["email"] = ("mail.eml", email, "message/rfc822")
    response = client.post("/api/invoices", files=files)
    assert response.status_code == 201, response.text
    return response.json()["invoice"]


@pytest.mark.security
def test_upload_rejects_unsupported_and_oversized_files(login, clerk, make_app, client_for, ledger):
    client = login(clerk)
    response = client.post("/api/invoices", files={"document": ("inv.pdf", b"<html>not a pdf</html>", "application/pdf")})
    assert response.status_code == 415 and response.json()["error"]["code"] == "UNSUPPORTED_MEDIA_TYPE"
    response = client.post("/api/invoices", files={"document": ("inv.pdf", invoice_pdf(), "application/pdf"),
                                                   "email": ("m.eml", invoice_pdf(), "message/rfc822")})
    assert response.status_code == 415
    small = make_app(max_upload_bytes=512)
    small.state.workflow = WorkflowContext.from_core(small.state.security, document_analyser=SHARED_ANALYSER)
    from tests.api.conftest import login_client

    small_client = login_client(small, clerk, small.state.clock, client_for(small))
    response = small_client.post("/api/invoices", files={"document": ("inv.pdf", invoice_pdf(), "application/pdf")})
    assert response.status_code == 413 and response.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_listing_filters_sorting_pagination_and_escaped_search(login, clerk, auditor, ledger, clock):
    client = login(clerk)
    ready = _upload(client, invoice_pdf(invoice_number="ASH-100_1", total_pence=101_000, seed=11))
    clock.advance(minutes=3)
    held = _upload(client, invoice_pdf(invoice_number="ASH-2002", total_pence=102_000, seed=12,
                                       sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"]))
    reader = login(auditor)
    page = reader.get("/api/invoices").json()
    assert page["total"] == 2 and [i["id"] for i in page["items"]] == [held["id"], ready["id"]]  # risk desc
    assert reader.get("/api/invoices", params={"sort": "submitted"}).json()["items"][0]["id"] == held["id"]
    assert [i["id"] for i in reader.get("/api/invoices", params={"held": "true"}).json()["items"]] == [held["id"]]
    assert [i["id"] for i in reader.get("/api/invoices", params={"state": "READY"}).json()["items"]] == [ready["id"]]
    assert [i["id"] for i in reader.get("/api/invoices", params={"q": "100_1"}).json()["items"]] == [ready["id"]]
    assert reader.get("/api/invoices", params={"q": "_"}).json()["total"] == 1  # "_" is literal, not a wildcard
    assert reader.get("/api/invoices", params={"q": "%"}).json()["total"] == 0
    assert reader.get("/api/invoices", params={"q": "ashcombe"}).json()["total"] == 2  # supplier name search
    second = reader.get("/api/invoices", params={"page": 2, "page_size": 1}).json()
    assert second["total"] == 2 and [i["id"] for i in second["items"]] == [ready["id"]]
    assert reader.get("/api/invoices", params={"page_size": 101}).status_code == 422
    summary = page["items"][0]
    assert summary["bank_details_changed"] and summary["hold_required"] and "BANK_DETAILS_CHANGED" in summary["top_reasons"]


@pytest.mark.security
def test_unknown_malformed_and_foreign_identifiers_are_not_found(login, clerk, ledger, db):
    client = login(clerk)
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-3003", seed=13))
    with db.connection() as conn:
        file_id = fetch_one(conn, "SELECT public_id::text AS id FROM stored_file")["id"]
    for path in (f"/api/invoices/{uuid.uuid4()}", "/api/invoices/not-a-uuid", f"/api/invoices/{file_id}",
                 f"/api/invoices/{file_id}/pages/0", f"/api/invoices/{invoice['id']}/pages/1",
                 f"/api/invoices/{invoice['id']}/pages/-1", f"/api/invoices/{uuid.uuid4()}/audit"):
        response = client.get(path)
        assert response.status_code == 404, (path, response.status_code)
        assert response.json()["error"]["code"] == "NOT_FOUND"
    response = client.post(f"/api/invoices/{invoice['id']}/fields/not_a_field",
                           json={"value": "1", "reason": "abc", "state_version": invoice["state_version"]})
    assert response.status_code == 404


def test_page_preview_is_a_png_of_this_invoice_only(login, clerk, ledger):
    client = login(clerk)
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-3004", seed=14))
    response = client.get(f"/api/invoices/{invoice['id']}/pages/0")
    assert response.status_code == 200
    assert response.headers["content-type"] == "image/png" and response.content.startswith(b"\x89PNG\r\n\x1a\n")
    assert response.headers["x-content-type-options"] == "nosniff" and response.headers["cache-control"] == "no-store"


@pytest.mark.security
def test_reveal_is_masked_by_default_audited_with_purpose_and_rate_limited(app, login, clerk, ledger):
    client = login(clerk)
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-3005", seed=15))
    detail = client.get(f"/api/invoices/{invoice['id']}").json()
    assert detail["mandate_diff"]["ledger"]["account_number"] == "****6819" and detail["mandate_diff"]["ledger"]["masked"]
    assert all(c["phone_masked"].count("*") > 0 for c in detail["callback_contacts"])
    revealed = client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "callback"})
    assert revealed.status_code == 200, revealed.text
    body = revealed.json()
    assert body["ledger"]["account_number"] == ACME["account_number"] and not body["ledger"]["masked"]
    assert body["incoming"]["sort_code"] == "60-16-13"
    assert [c["phone"] for c in body["callback_contacts"]] == [ACME["phone"]]
    other = client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "payment_verification"}).json()
    assert other["callback_contacts"] == []  # numbers on file only when the purpose is a call-back
    events = client.get(f"/api/invoices/{invoice['id']}/audit").json()
    purposes = [e["details"]["purpose"] for e in events if e["action"] == "bank_details.revealed"]
    assert purposes == ["callback", "payment_verification"]

    app.state.workflow = replace(app.state.workflow, reveal_limit=3)
    assert client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "callback"}).status_code == 200
    limited = client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "callback"})
    assert limited.status_code == 429 and int(limited.headers["retry-after"]) > 0
    assert limited.json()["error"]["code"] == "RATE_LIMITED"
    assert client.post(f"/api/invoices/{invoice['id']}/reveal", json={"purpose": "fun"}).status_code == 422


def test_stale_state_version_is_a_conflict_and_rejection_is_audited(login, clerk, ledger, db):
    client = login(clerk)
    invoice = _upload(client, invoice_pdf(invoice_number="ASH-3006", seed=16))
    stale = client.post(f"/api/invoices/{invoice['id']}/reject",
                        json={"reason": "Duplicate of an earlier invoice", "state_version": invoice["state_version"] - 1})
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "STATE_CONFLICT"
    done = client.post(f"/api/invoices/{invoice['id']}/reject",
                       json={"reason": "Duplicate of an earlier invoice", "state_version": invoice["state_version"]})
    assert done.status_code == 200 and done.json()["state"] == "REJECTED" and done.json()["allowed_actions"] == ["reveal"]
    with db.connection() as conn:
        stored = fetch_one(conn, "SELECT reason_ct FROM invoice_rejection")
        audit = fetch_all(conn, "SELECT convert_from(payload, 'UTF8') AS p FROM audit_event")
    assert b"Duplicate" not in bytes(stored["reason_ct"])  # encrypted at rest
    assert not any("Duplicate" in r["p"] for r in audit)  # free text never enters the audit chain


@pytest.mark.security
def test_callback_is_a_signed_attestation_with_step_up(login, clerk, clerk2, ledger, clock, db):
    """Security review round 2 (N1): POST /callback needs password + a fresh TOTP like a sign-off, and the view shows
    each call-back's re-verified signature."""
    held = _upload(login(clerk), invoice_pdf(invoice_number="ASH-3010", seed=20, sort_code=NEW_BANK["sort_code"],
                                             account_number=NEW_BANK["account_number"]))
    caller = login(clerk2)
    body = {"contact_id": held["callback_contacts"][0]["id"], "outcome": "NO_ANSWER", "spoke_to": "Reception",
            "checklist": {"used_number_on_file": True, "ignored_invoice_contact_details": True,
                          "confirmed_sort_code": False, "confirmed_account_number": False,
                          "confirmed_account_name": False, "confirmed_amount": False},
            "state_version": held["state_version"]}
    assert caller.post(f"/api/invoices/{held['id']}/callback", json=body).status_code == 422  # no step-up, no call-back
    wrong = caller.post(f"/api/invoices/{held['id']}/callback",
                        json={**body, "password": "not-the-password", "totp_code": clerk2.next_totp(clock)})
    assert wrong.status_code == 401 and wrong.json()["error"]["code"] == "INVALID_CREDENTIALS"
    code = clerk2.next_totp(clock)
    done = caller.post(f"/api/invoices/{held['id']}/callback", json={**body, "password": clerk2.password, "totp_code": code})
    assert done.status_code == 200, done.text
    recorded = done.json()["callbacks"]
    assert [(c["outcome"], c["signature_valid"]) for c in recorded] == [("NO_ANSWER", True)]
    assert recorded[0]["key_fingerprint"].count(":") == 3
    replay = caller.post(f"/api/invoices/{held['id']}/callback",  # the same TOTP time-step is never accepted twice
                         json={**body, "state_version": done.json()["state_version"], "password": clerk2.password,
                               "totp_code": code})
    assert replay.status_code == 401
    with db.connection() as conn:
        assert fetch_one(conn, "SELECT count(*) AS n FROM callback_verification")["n"] == 1


def test_detail_shows_risk_reasons_fields_and_actions(login, clerk, approver, ledger, clock):
    clerk_client = login(clerk)
    invoice = _upload(clerk_client, invoice_pdf(invoice_number="ASH-3007", seed=17, sort_code=NEW_BANK["sort_code"],
                                                account_number=NEW_BANK["account_number"]))
    assert invoice["state"] == "HELD" and invoice["mandate_diff"]["changed"]
    codes = [r["code"] for r in invoice["risk"]["reasons"]]
    assert "BANK_DETAILS_CHANGED" in codes and "BANK_DETAILS_CHANGED" in invoice["required_acknowledgements"]
    assert invoice["allowed_actions"] == ["reveal", "correct_fields", "reject"]  # the uploader cannot call back (F4)
    assert (invoice["callbacks_required"], invoice["callbacks_confirmed"]) == (2, 0)
    fields = {f["name"]: f for f in invoice["fields"]}
    assert fields["account_number"]["value"] == "****7788" and fields["total_amount"]["value"] == "131250"
    assert fields["sort_code"]["visual_check"] in ("verified", "not-applicable")
    approver_view = login(approver).get(f"/api/invoices/{invoice['id']}").json()
    assert "correct_fields" not in approver_view["allowed_actions"]  # approvers do not correct fields
    assert "record_callback" in approver_view["allowed_actions"]
    clock.advance(timedelta(minutes=1))
