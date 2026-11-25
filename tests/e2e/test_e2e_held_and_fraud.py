"""E2E over HTTP: a held bank change verified by call-back (new mandate activated by the checker), and a fraudulent
bank change denied on the call-back (invoice and proposal rejected, security event raised)."""

from __future__ import annotations

import pytest

from tests.workflow.workflow_kit import ACME, FRAUD_BANK, NEW_BANK, invoice_pdf, monthly_history, plain_email, seed_supplier

pytestmark = pytest.mark.db

CHECKS = {"used_number_on_file": True, "ignored_invoice_contact_details": True, "confirmed_sort_code": True,
          "confirmed_account_number": True, "confirmed_account_name": True, "confirmed_amount": True}


@pytest.fixture
def ledger(db, owner_conn, keyring, clock):
    return seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))


def _upload(client, document, email=None):
    files = {"document": ("i.pdf", document, "application/pdf")}
    if email:
        files["email"] = ("m.eml", email, "message/rfc822")
    response = client.post("/api/invoices", files=files)
    assert response.status_code == 201, response.text
    return response.json()["invoice"]


def test_bank_change_held_callback_confirmed_dual_signed_and_mandate_activated(login, clerk, clerk2, approver, approver2,
                                                                                clock, ledger, auditor):
    clerk_client = login(clerk)
    email = plain_email(from_address=f"accounts@{ACME['domain']}", body="Please note our new bank details.",
                        sent=clock.now())
    held = _upload(clerk_client, invoice_pdf(sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"],
                                             invoice_number="ASH-1101", total_pence=125_500), email)
    assert held["state"] == "HELD" and held["hold_required"] and held["mandate_diff"]["changed"]
    assert (held["callbacks_required"], held["callbacks_confirmed"]) == (2, 0)  # a new payee: two call-backs (F4)
    assert held["email"]["present"] and held["email"]["from_domain"] == ACME["domain"]
    contact = held["callback_contacts"][0]

    verifier = login(clerk2)
    no_answer = verifier.post(f"/api/invoices/{held['id']}/callback", json={
        "contact_id": contact["id"], "outcome": "NO_ANSWER", "spoke_to": "Voicemail", "checklist": {**CHECKS,
        "confirmed_sort_code": False}, "state_version": held["state_version"], "password": clerk2.password,
        "totp_code": clerk2.next_totp(clock)}).json()
    assert no_answer["state"] == "HELD" and no_answer["state_version"] == held["state_version"] + 1
    unsigned = verifier.post(f"/api/invoices/{held['id']}/callback", json={  # step-up is mandatory (N1)
        "contact_id": contact["id"], "outcome": "CONFIRMED", "spoke_to": "Jo Example", "checklist": CHECKS,
        "state_version": no_answer["state_version"]})
    assert unsigned.status_code == 422
    first = verifier.post(f"/api/invoices/{held['id']}/callback", json={
        "contact_id": contact["id"], "outcome": "CONFIRMED", "spoke_to": "Jo Example", "checklist": CHECKS,
        "notes": "Confirmed the change of bank", "state_version": no_answer["state_version"],
        "password": clerk2.password, "totp_code": clerk2.next_totp(clock)})
    assert first.status_code == 200, first.text
    first = first.json()
    assert first["state"] == "HELD" and (first["callbacks_required"], first["callbacks_confirmed"]) == (2, 1)
    own = clerk_client.post(f"/api/invoices/{held['id']}/callback", json={  # the uploader cannot confirm
        "contact_id": contact["id"], "outcome": "CONFIRMED", "spoke_to": "Jo Example", "checklist": CHECKS,
        "state_version": first["state_version"], "password": clerk.password, "totp_code": clerk.next_totp(clock)})
    assert own.status_code == 403 and own.json()["error"]["code"] == "SEPARATION_OF_DUTIES"
    verified = login(approver2).post(f"/api/invoices/{held['id']}/callback", json={
        "contact_id": contact["id"], "outcome": "CONFIRMED", "spoke_to": "Sam Example", "checklist": CHECKS,
        "state_version": first["state_version"], "password": approver2.password,
        "totp_code": approver2.next_totp(clock)})
    assert verified.status_code == 200, verified.text
    verified = verified.json()
    assert verified["state"] == "VERIFIED" and verified["callbacks_confirmed"] == 2
    assert [c["outcome"] for c in verified["callbacks"]] == ["NO_ANSWER", "CONFIRMED", "CONFIRMED"]
    assert all(c["signature_valid"] and c["key_fingerprint"].count(":") == 3 for c in verified["callbacks"])

    stage1 = clerk_client.post(f"/api/invoices/{held['id']}/approvals", json={
        "stage": 1, "decision": "APPROVE", "password": clerk.password, "totp_code": clerk.next_totp(clock),
        "state_version": verified["state_version"]}).json()
    approver_client = login(approver)
    missing_ack = approver_client.post(f"/api/invoices/{held['id']}/approvals", json={
        "stage": 2, "decision": "APPROVE", "password": approver.password, "totp_code": approver.next_totp(clock),
        "acknowledged_reasons": [], "state_version": stage1["state_version"]})
    assert missing_ack.status_code == 400 and missing_ack.json()["error"]["code"] == "VALIDATION_ERROR"
    authorised = approver_client.post(f"/api/invoices/{held['id']}/approvals", json={
        "stage": 2, "decision": "APPROVE", "password": approver.password, "totp_code": approver.next_totp(clock),
        "acknowledged_reasons": stage1["required_acknowledgements"], "comment": "Callback evidence checked",
        "state_version": stage1["state_version"]})
    assert authorised.status_code == 200, authorised.text
    assert authorised.json()["state"] == "AUTHORISED"

    supplier = login(auditor).get(f"/api/suppliers/{ledger.public_id}").json()
    statuses = {m["version"]: (m["status"], m["source"]) for m in supplier["mandate_history"]}
    assert statuses == {1: ("SUPERSEDED", "HISTORICAL_IMPORT"), 2: ("ACTIVE", "INVOICE")}
    assert supplier["active_mandate"]["account_number"] == "****7788"
    actions = [e["action"] for e in login(auditor).get(f"/api/invoices/{held['id']}/audit").json()]
    assert actions.count("callback.recorded") == 3 and actions.count("approval.signed") == 2
    assert actions.count("callback.denied") == 1  # the uploader's attempt is on the record


@pytest.mark.security
def test_fraudulent_change_denied_on_callback(login, clerk, approver, clock, ledger, db):
    clerk_client = login(clerk)
    held = _upload(clerk_client, invoice_pdf(sort_code=FRAUD_BANK["sort_code"], account_number=FRAUD_BANK["account_number"],
                                             account_name=FRAUD_BANK["account_name"], invoice_number="ASH-1102",
                                             phone="0161 496 0999", total_pence=980_000))
    assert held["state"] == "HELD"
    assert all(c["id"] != "printed" for c in held["callback_contacts"])
    denied = clerk_client.post(f"/api/invoices/{held['id']}/callback", json={
        "contact_id": held["callback_contacts"][0]["id"], "outcome": "DENIED", "spoke_to": "Jo Example",
        "checklist": {**CHECKS, "confirmed_sort_code": False, "confirmed_account_number": False},
        "state_version": held["state_version"], "password": clerk.password, "totp_code": clerk.next_totp(clock)})
    assert denied.status_code == 200, denied.text
    assert denied.json()["state"] == "REJECTED" and denied.json()["allowed_actions"] == ["reveal"]
    signed = login(approver).post(f"/api/invoices/{held['id']}/approvals", json={
        "stage": 1, "decision": "APPROVE", "password": approver.password, "totp_code": approver.next_totp(clock),
        "state_version": denied.json()["state_version"]})
    assert signed.status_code == 409
    events = [e["action"] for e in clerk_client.get(f"/api/invoices/{held['id']}/audit").json()]
    assert "security.callback_denied" in events and "invoice.rejected" in events
