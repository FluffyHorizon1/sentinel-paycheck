"""``/api/exports``: signed batches over HTTP - CSV injection, tampering refusal, file integrity on download."""

from __future__ import annotations

import csv
import io
from datetime import timedelta

import pytest

from paycheck.contracts import Role
from paycheck.db.repositories import fetch_all
from paycheck.policy.context import WorkflowContext
from tests.workflow.workflow_kit import SHARED_ANALYSER, invoice_pdf, monthly_history, seed_supplier

pytestmark = [pytest.mark.db, pytest.mark.security]


@pytest.fixture(autouse=True)
def _workflow(app):
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)


CHECKS = {"used_number_on_file": True, "ignored_invoice_contact_details": True, "confirmed_sort_code": True,
          "confirmed_account_number": True, "confirmed_account_name": True, "confirmed_amount": True}


def _authorise(clerk_client, approver_client, clerk, approver, clock, document, callers=()):
    """Upload, the independent call-backs a hold needs (``callers``: ``(client, user)`` of two other users - each
    call-back is a signed attestation with step-up), stage 1, stage 2."""
    invoice = clerk_client.post("/api/invoices", files={"document": ("i.pdf", document, "application/pdf")}).json()["invoice"]
    for caller, user in callers:
        assert invoice["state"] == "HELD", invoice["risk"]["reasons"]
        response = caller.post(f"/api/invoices/{invoice['id']}/callback", json={
            "contact_id": invoice["callback_contacts"][0]["id"], "outcome": "CONFIRMED", "spoke_to": "Accounts",
            "checklist": CHECKS, "state_version": invoice["state_version"], "password": user.password,
            "totp_code": user.next_totp(clock)})
        assert response.status_code == 200, response.text
        invoice = response.json()
        assert invoice["callbacks"][-1]["signature_valid"], invoice["callbacks"]
    assert invoice["state"] == ("VERIFIED" if callers else "READY"), invoice["risk"]["reasons"]
    stage1 = clerk_client.post(f"/api/invoices/{invoice['id']}/approvals", json={
        "stage": 1, "decision": "APPROVE", "password": clerk.password, "totp_code": clerk.next_totp(clock),
        "state_version": invoice["state_version"]}).json()
    stage2 = approver_client.post(f"/api/invoices/{invoice['id']}/approvals", json={
        "stage": 2, "decision": "APPROVE", "password": approver.password, "totp_code": approver.next_totp(clock),
        "acknowledged_reasons": stage1["required_acknowledgements"], "state_version": stage1["state_version"]})
    assert stage2.status_code == 200, stage2.text
    return invoice["id"]


def _export(client, user, clock, ids=()):
    return client.post("/api/exports", json={"invoice_ids": list(ids), "password": user.password,
                                             "payment_date": (clock.now().date() + timedelta(days=2)).isoformat(),
                                             "totp_code": user.next_totp(clock)})


def test_hostile_payee_name_is_neutralised_in_the_csv(login, clerk, clerk2, approver, approver2, users, clock):
    clerk_client, approver_client = login(clerk), login(approver)
    supplier = clerk_client.post("/api/suppliers", json={
        "legal_name": "Gannet Logistics Ltd", "vat_number": "GB123456782", "domains": ["gannet-logistics.co.uk"],
        "callback_label": "Accounts", "callback_phone": "0113 496 0456", "callback_source": "SIGNED_CONTRACT",
        "callback_source_note": "Signed framework agreement, signature page"}).json()
    # N3 / R3-1: the clerk's number is usable only once two other approvers verified it independently - approver2 (the
    # checker, who is never a confirmer anyway) and approver3; a verifier may not confirm through the number.
    for verifier in (approver2, users.create("approver.cai", Role.FINANCE_APPROVER)):
        verified = login(verifier).post(
            f"/api/suppliers/{supplier['id']}/contacts/{supplier['contacts'][0]['id']}/verify",
            json={"source": "OFFICIAL_WEBSITE", "source_note": "Contact page of gannet-logistics.co.uk",
                  "password": verifier.password, "totp_code": verifier.next_totp(clock)})
        assert verified.status_code == 200, verified.text
    proposal = clerk_client.post(f"/api/suppliers/{supplier['id']}/mandates", json={
        "sort_code": "40-11-22", "account_number": "12345678", "account_name": '=HYPERLINK("https://evil.example/x","pay")',
        "evidence": "Bank letter received and checked by phone"}).json()
    mandate_id = proposal["mandate_history"][0]["id"]
    activated = approver_client.post(f"/api/suppliers/{supplier['id']}/mandates/{mandate_id}/activate",
                                     json={"password": approver.password, "totp_code": approver.next_totp(clock)})
    assert activated.status_code == 200, activated.text
    clock.advance(minutes=5)  # history is strictly before the invoice: the mandate must already be in force
    # A supplier-page mandate is unproven until paid once (P-2): its first invoice needs two independent call-backs.
    _authorise(clerk_client, login(approver2), clerk, approver2, clock,
               invoice_pdf(supplier_name="Gannet Logistics Ltd", vat_number="GB123456782", company_number=None,
                           phone="0113 496 0456", sort_code=None, account_number=None, account_name=None,
                           invoice_number="=1+1", total_pence=55_500),
               callers=((login(clerk2), clerk2), (approver_client, approver)))
    batch = _export(approver_client, approver, clock)
    assert batch.status_code == 201, batch.text
    content = approver_client.get(f"/api/exports/{batch.json()['id']}/file").content.decode("utf-8")
    row = list(csv.reader(io.StringIO(content)))[1]
    assert row[0].startswith("'=HYPERLINK") and row[1:4] == ["401122", "12345678", "555.00"]
    assert not row[4].startswith(("=", "+", "-", "@"))


def test_tampered_terms_refuse_the_batch_and_are_audited(login, clerk, approver, clock, db, owner_conn, keyring):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    clerk_client, approver_client = login(clerk), login(approver)
    invoice_id = _authorise(clerk_client, approver_client, clerk, approver, clock, invoice_pdf(seed=31, total_pence=77_700))
    owner_conn.execute("ALTER TABLE invoice DISABLE TRIGGER invoice_guard")
    try:
        owner_conn.execute("UPDATE invoice SET amount_pence = 7770000 WHERE public_id = %s::uuid", (invoice_id,))
    finally:
        owner_conn.execute("ALTER TABLE invoice ENABLE TRIGGER invoice_guard")
    detail = approver_client.get(f"/api/invoices/{invoice_id}").json()
    assert [a["signature_valid"] for a in detail["approvals"]] == [False, False]
    refused = _export(approver_client, approver, clock)
    assert refused.status_code == 500 and refused.json()["error"]["code"] == "INTEGRITY_FAILURE"
    events = [e for e in login(clerk).get(f"/api/invoices/{invoice_id}/audit").json()
              if e["action"] == "security.signature_invalid"]
    assert events and "statement_mismatch" in events[0]["details"]["problems"]
    assert approver_client.get("/api/exports").json() == []


def test_download_reverifies_the_file_and_double_export_conflicts(login, clerk, approver, clock, db, owner_conn,
                                                                  keyring, settings):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    clerk_client, approver_client = login(clerk), login(approver)
    _authorise(clerk_client, approver_client, clerk, approver, clock, invoice_pdf(seed=32, total_pence=88_800))
    created = _export(approver_client, approver, clock)
    assert created.status_code == 201
    view = created.json()
    assert _export(approver_client, approver, clock).status_code == 409  # nothing left to pay
    listed = approver_client.get("/api/exports").json()
    assert [b["id"] for b in listed] == [view["id"]] and listed[0]["signature_valid"]
    with db.connection() as conn:
        stored = fetch_all(conn, "SELECT storage_name FROM payment_batch")[0]["storage_name"]
    path = settings.exports_dir / stored
    sealed = path.read_bytes()
    assert stored != view["file_sha256"] and b"888.00" not in sealed and b"ASHCOMBE" not in sealed  # encrypted at rest
    assert b"888.00" in approver_client.get(f"/api/exports/{view['id']}/file").content  # decrypted on download
    path.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    tampered = approver_client.get(f"/api/exports/{view['id']}/file")
    assert tampered.status_code == 500 and tampered.json()["error"]["code"] == "INTEGRITY_FAILURE"
    with db.connection() as conn:
        actions = [r["action"] for r in fetch_all(conn, "SELECT action FROM audit_event WHERE object_type = 'payment_batch'")]
    assert actions == ["export.created", "export.downloaded", "security.signature_invalid"]
