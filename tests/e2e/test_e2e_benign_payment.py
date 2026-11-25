"""E2E: benign invoice -> READY -> maker -> checker -> signed payment batch -> CSV and signature verified."""

from __future__ import annotations

import base64
import csv
import hashlib
import io

import pytest

from paycheck.canonical import canonical_json
from paycheck.crypto.signing import verify
from tests.workflow.workflow_kit import ACME, invoice_pdf, monthly_history, seed_supplier

pytestmark = pytest.mark.db


def test_benign_invoice_is_paid_through_dual_control_and_a_signed_batch(app, login, clerk, approver, clock, db,
                                                                         owner_conn, keyring):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    clerk_client, approver_client = login(clerk), login(approver)

    upload = clerk_client.post("/api/invoices", files={"document": ("inv.pdf", invoice_pdf(), "application/pdf")})
    assert upload.status_code == 201, upload.text
    detail = upload.json()["invoice"]
    invoice_id = detail["id"]
    assert detail["state"] == "READY", detail["risk"]
    assert detail["supplier"]["legal_name"] == ACME["legal_name"]
    assert detail["amount_pence"] == 131_250
    assert detail["risk"]["scorer"] == "rules-only"
    assert not detail["mandate_diff"]["changed"]
    sort_code = next(f for f in detail["fields"] if f["name"] == "sort_code")
    assert sort_code["value"] == "**-**-13"  # masked by default
    assert "approve_stage1" in detail["allowed_actions"]

    stage1 = clerk_client.post(f"/api/invoices/{invoice_id}/approvals", json={
        "stage": 1, "decision": "APPROVE", "password": clerk.password, "totp_code": clerk.next_totp(clock),
        "state_version": detail["state_version"]})
    assert stage1.status_code == 200, stage1.text
    assert stage1.json()["state"] == "STAGE1_APPROVED"

    detail = approver_client.get(f"/api/invoices/{invoice_id}").json()
    assert "approve_stage2" in detail["allowed_actions"]
    stage2 = approver_client.post(f"/api/invoices/{invoice_id}/approvals", json={
        "stage": 2, "decision": "APPROVE", "password": approver.password, "totp_code": approver.next_totp(clock),
        "acknowledged_reasons": detail["required_acknowledgements"], "state_version": detail["state_version"]})
    assert stage2.status_code == 200, stage2.text
    authorised = stage2.json()
    assert authorised["state"] == "AUTHORISED"
    assert [a["signature_valid"] for a in authorised["approvals"]] == [True, True]

    batch = approver_client.post("/api/exports", json={"invoice_ids": [], "payment_date": "2026-11-05",
                                                        "password": approver.password,
                                                        "totp_code": approver.next_totp(clock)})
    assert batch.status_code == 201, batch.text
    view = batch.json()
    assert view["item_count"] == 1 and view["total_pence"] == 131_250 and view["signature_valid"]

    file_response = approver_client.get(f"/api/exports/{view['id']}/file")
    assert file_response.status_code == 200
    assert file_response.headers["content-type"].startswith("text/csv")
    assert file_response.headers["content-disposition"].startswith("attachment")
    assert file_response.headers["x-content-type-options"] == "nosniff"
    content = file_response.content
    assert hashlib.sha256(content).hexdigest() == view["file_sha256"]
    rows = list(csv.reader(io.StringIO(content.decode("utf-8"))))
    assert rows[0] == ["payee_name", "sort_code", "account_number", "amount", "reference"]
    assert rows[1] == [ACME["account_name"], ACME["sort_code"], ACME["account_number"], "1312.50", "ASH-1043"]

    signature = approver_client.get(f"/api/exports/{view['id']}/signature").json()
    manifest_bytes = canonical_json(signature["manifest"])
    assert verify(base64.b64decode(signature["public_key_b64"]), b"PAYCHECK-PAYMENT-BATCH-V1", manifest_bytes,
                  base64.b64decode(signature["signature_b64"]))
    assert signature["manifest"]["file_sha256"] == view["file_sha256"]
    assert signature["manifest"]["items"][0]["invoice"] == invoice_id
    assert approver_client.get(f"/api/invoices/{invoice_id}").json()["state"] == "BATCHED"

    actions = [e["action"] for e in approver_client.get(f"/api/invoices/{invoice_id}/audit").json()]
    for expected in ("invoice.uploaded", "invoice.analysed", "approval.signed", "invoice.state.changed"):
        assert expected in actions
