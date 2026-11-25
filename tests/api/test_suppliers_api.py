"""``/api/suppliers``: onboarding validation, masked views, mule-account refusal and dual-control activation."""

from __future__ import annotations

import pytest

from paycheck.policy.context import WorkflowContext
from tests.workflow.workflow_kit import ACME, SHARED_ANALYSER, seed_supplier

pytestmark = pytest.mark.db

NEW_SUPPLIER = {
    "legal_name": "Kittiwake Catering Ltd", "trading_name": "Kittiwake", "companies_house_number": "12345678",
    "vat_number": "GB 123 4567 82", "domains": ["Kittiwake-Catering.co.uk"],
    "callback_label": "Accounts", "callback_phone": "0113 496 0123",
}


@pytest.fixture(autouse=True)
def _workflow(app):
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)


def test_create_supplier_and_masked_views(login, clerk, auditor):
    client = login(clerk)
    created = client.post("/api/suppliers", json=NEW_SUPPLIER)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["domains"] == ["kittiwake-catering.co.uk"] and body["vat_number"] == "GB123456782"
    assert body["contacts"][0]["phone_masked"] == "+44*******123" and body["active_mandate"] is None
    listing = login(auditor).get("/api/suppliers", params={"q": "kittiwake"}).json()
    assert listing["total"] == 1 and listing["items"][0]["id"] == body["id"]
    assert login(auditor).get("/api/suppliers", params={"q": "%"}).json()["total"] == 0
    assert client.post("/api/suppliers", json=NEW_SUPPLIER).status_code == 409  # domain / VAT already registered


@pytest.mark.security
@pytest.mark.parametrize("change", [{"domains": ["gmail.com"]}, {"vat_number": "GB123456789"},
                                    {"callback_phone": "123-456-7890"}, {"domains": ["ashcombe-0ffice.co.uk"]}])
def test_create_supplier_refuses_unsafe_identities(change, login, clerk, db, owner_conn, keyring):
    seed_supplier(db, owner_conn, keyring)  # ashcombe-office.co.uk is a verified domain
    payload = {**NEW_SUPPLIER, **change}
    if "domains" not in change:
        payload["domains"] = ["kittiwake-events.co.uk"]
    response = login(clerk).post("/api/suppliers", json=payload)
    assert response.status_code == 400, response.text


@pytest.mark.security
def test_mandate_dual_control_with_step_up(login, clerk, approver, approver2, clock, db):
    clerk_client, approver_client = login(clerk), login(approver)
    supplier = clerk_client.post("/api/suppliers", json=NEW_SUPPLIER).json()
    proposal = {"sort_code": "20-98-76", "account_number": "55667788", "account_name": "KITTIWAKE CATERING LTD",
                "evidence": "Confirmed on letterhead and by phone to the number on file"}
    proposed = approver_client.post(f"/api/suppliers/{supplier['id']}/mandates", json=proposal)
    assert proposed.status_code == 200, proposed.text
    entry = proposed.json()["mandate_history"][0]
    assert entry["status"] == "PROPOSED" and entry["source"] == "ONBOARDING" and entry["proposed_by_id"] == approver.public_id
    assert "sort_code" not in entry and "account_number" not in entry  # history never carries bank details
    assert approver_client.post(f"/api/suppliers/{supplier['id']}/mandates", json=proposal).status_code == 409

    own = approver_client.post(f"/api/suppliers/{supplier['id']}/mandates/{entry['id']}/activate",
                               json={"password": approver.password, "totp_code": approver.next_totp(clock)})
    assert own.status_code == 403 and own.json()["error"]["code"] == "SEPARATION_OF_DUTIES"
    assert login(clerk).post(f"/api/suppliers/{supplier['id']}/mandates/{entry['id']}/activate",
                             json={"password": clerk.password, "totp_code": clerk.next_totp(clock)}).status_code == 403
    second = login(approver2)
    wrong = second.post(f"/api/suppliers/{supplier['id']}/mandates/{entry['id']}/activate",
                        json={"password": "not-the-password-at-all", "totp_code": approver2.next_totp(clock)})
    assert wrong.status_code == 401
    activated = second.post(f"/api/suppliers/{supplier['id']}/mandates/{entry['id']}/activate",
                            json={"password": approver2.password, "totp_code": approver2.next_totp(clock)})
    assert activated.status_code == 200, activated.text
    detail = activated.json()
    assert detail["active_mandate"]["account_number"] == "****7788" and detail["active_mandate"]["masked"]
    assert detail["mandate_history"][0]["status"] == "ACTIVE"


@pytest.mark.security
def test_bank_details_of_another_supplier_are_refused(login, clerk, db, owner_conn, keyring):
    client = login(clerk)
    seed_supplier(db, owner_conn, keyring)
    supplier = client.post("/api/suppliers", json=NEW_SUPPLIER).json()
    mule = client.post(f"/api/suppliers/{supplier['id']}/mandates", json={
        "sort_code": ACME["sort_code"], "account_number": ACME["account_number"], "account_name": "KITTIWAKE",
        "evidence": "Supplier says this is their account"})
    assert mule.status_code == 400 and "another supplier" in mule.json()["error"]["message"]
    inconsistent = client.post(f"/api/suppliers/{supplier['id']}/mandates", json={
        "sort_code": "20-98-76", "account_number": "55667788", "iban": "GB29NWBK60161331926819",
        "account_name": "KITTIWAKE", "evidence": "IBAN printed on letterhead"})
    assert inconsistent.status_code == 400
