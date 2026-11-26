"""``/api/suppliers``: onboarding validation, masked views, mule-account refusal and dual-control activation."""

from __future__ import annotations

import pytest

from paycheck.policy.context import WorkflowContext
from tests.workflow.workflow_kit import ACME, SHARED_ANALYSER, seed_supplier

pytestmark = pytest.mark.db

NEW_SUPPLIER = {
    "legal_name": "Kittiwake Catering Ltd", "trading_name": "Kittiwake", "companies_house_number": "12345678",
    "vat_number": "GB 123 4567 82", "domains": ["Kittiwake-Catering.co.uk"],
    "callback_label": "Accounts", "callback_phone": "0113 496 0123", "callback_source": "SIGNED_CONTRACT",
    "callback_source_note": "Signed supply contract, page 4",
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


# ------------------------------------------------------------------------------------- call-back numbers (round 2, N3)
CONTACT_KEYS = {"id", "label", "phone_masked", "status", "source", "proposed_by", "proposed_at", "verified_by",
                "verified_at", "signature_valid", "verifiers", "verifications_required"}


def _audit(db, action):
    with db.connection() as conn:
        return [row["d"] for row in conn.execute(
            "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' AS d FROM audit_event WHERE action = %s "
            "ORDER BY seq", (action,))]


@pytest.mark.security
def test_call_back_numbers_are_proposed_pending_and_verified_independently(login, clerk, approver, approver2, clock, db):
    clerk_client, approver_client = login(clerk), login(approver)
    supplier = clerk_client.post("/api/suppliers", json=NEW_SUPPLIER).json()
    first = supplier["contacts"][0]
    assert set(first) == CONTACT_KEYS
    assert first["status"] == "PENDING_VERIFICATION" and first["source"] == "SIGNED_CONTRACT"
    assert first["proposed_by"]["id"] == clerk.public_id and first["verified_by"] is None
    assert first["verified_at"] is None and first["signature_valid"] is False
    assert first["verifiers"] == [] and first["verifications_required"] == 2  # round 3: two independent verifiers
    base = f"/api/suppliers/{supplier['id']}/contacts"
    verify = {"source": "OFFICIAL_WEBSITE", "source_note": "Contact page of kittiwake-catering.co.uk"}

    # A clerk cannot verify at all; the proposer cannot verify their own number (403, audited, TOTP not consumed).
    assert clerk_client.post(f"{base}/{first['id']}/verify", json={
        **verify, "password": clerk.password, "totp_code": clerk.next_totp(clock)}).status_code == 403
    proposed = approver_client.post(base, json={"label": "Finance director", "phone": "0113 496 0124",
                                                "source": "PUBLIC_DIRECTORY", "source_note": "Business directory"})
    assert proposed.status_code == 200, proposed.text
    mine = next(c for c in proposed.json()["contacts"] if c["label"] == "Finance director")
    assert mine["status"] == "PENDING_VERIFICATION" and mine["proposed_by"]["id"] == approver.public_id
    code = approver.next_totp(clock)
    own = approver_client.post(f"{base}/{mine['id']}/verify", json={**verify, "password": approver.password,
                                                                    "totp_code": code})
    assert own.status_code == 403 and own.json()["error"]["code"] == "SEPARATION_OF_DUTIES"
    assert _audit(db, "supplier.contact.verification_denied") == [{"contact_id": mine["id"], "reason": "proposer"}]

    # The approver verifies the clerk's number with step-up (the refused attempt did not burn the code): one of two.
    half = approver_client.post(f"{base}/{first['id']}/verify", json={**verify, "password": approver.password,
                                                                      "totp_code": code})
    assert half.status_code == 200, half.text
    view = next(c for c in half.json()["contacts"] if c["id"] == first["id"])
    assert view["status"] == "PENDING_VERIFICATION" and view["signature_valid"] is False
    assert [v["id"] for v in view["verifiers"]] == [approver.public_id] and view["verified_by"] is None
    again = approver_client.post(f"{base}/{first['id']}/verify", json={
        **verify, "password": approver.password, "totp_code": approver.next_totp(clock)})
    assert again.status_code == 403 and again.json()["error"]["code"] == "SEPARATION_OF_DUTIES"
    assert _audit(db, "supplier.contact.verification_denied")[-1] == {"contact_id": first["id"],
                                                                      "reason": "repeat_verifier"}
    second = login(approver2).post(f"{base}/{first['id']}/verify", json={
        "source": "PUBLIC_DIRECTORY", "source_note": "Companies House filing", "password": approver2.password,
        "totp_code": approver2.next_totp(clock)})
    assert second.status_code == 200, second.text
    view = next(c for c in second.json()["contacts"] if c["id"] == first["id"])
    assert view["status"] == "VERIFIED" and view["signature_valid"] is True
    assert view["verified_by"]["id"] == approver2.public_id and view["verified_at"] is not None
    assert [v["id"] for v in view["verifiers"]] == [approver.public_id, approver2.public_id]
    assert approver_client.post(f"{base}/{first['id']}/verify", json={
        **verify, "password": approver.password, "totp_code": approver.next_totp(clock)}).status_code == 409
    event = _audit(db, "supplier.contact.verified")[-1]
    assert event["contact_id"] == first["id"] and event["source"] == "PUBLIC_DIRECTORY"
    assert len(event["statement_sha256"]) == 64 and (event["verifications"], event["complete"]) == (2, True)

    # Duplicates and numbers of another supplier are refused; HISTORICAL_IMPORT is never accepted in a request.
    assert approver_client.post(base, json={"label": "Again", "phone": "+44 113 496 0123", "source": "OTHER",
                                            "source_note": "x"}).status_code == 409
    assert approver_client.post(base, json={"label": "Import", "phone": "0113 496 0199",
                                            "source": "HISTORICAL_IMPORT", "source_note": "x"}).status_code == 422
    other = clerk_client.post("/api/suppliers", json={**NEW_SUPPLIER, "legal_name": "Puffin Cafes Ltd",
                                                     "companies_house_number": "87654321", "vat_number": None,
                                                     "domains": ["puffin-cafes.co.uk"], "callback_phone": "0113 496 0125"})
    assert other.status_code == 201, other.text
    shared = approver_client.post(base, json={"label": "Shared", "phone": "0113 496 0125", "source": "OTHER",
                                              "source_note": "Printed on a flyer"})
    assert shared.status_code == 400 and "another supplier" in shared.json()["error"]["message"]

    # Retirement is final; a retired number can no longer be verified.
    retired = clerk_client.post(f"{base}/{mine['id']}/retire", json={"reason": "Number no longer in use"})
    assert retired.status_code == 200, retired.text
    assert next(c for c in retired.json()["contacts"] if c["id"] == mine["id"])["status"] == "RETIRED"
    assert clerk_client.post(f"{base}/{mine['id']}/retire", json={"reason": "again"}).status_code == 409
    assert login(approver2).post(f"{base}/{mine['id']}/verify", json={
        **verify, "password": approver2.password, "totp_code": approver2.next_totp(clock)}).status_code == 409
    assert _audit(db, "supplier.contact.retired")[-1] == {"contact_id": mine["id"], "last_verified": False,
                                                         "previous_status": "PENDING_VERIFICATION"}
    with db.connection() as conn:  # free text never reaches the audit chain
        payloads = " ".join(r["p"] for r in conn.execute("SELECT convert_from(payload, 'UTF8') AS p FROM audit_event"))
    assert "Business directory" not in payloads and "no longer in use" not in payloads
