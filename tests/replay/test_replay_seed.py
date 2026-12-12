"""``seed_ledger``: the owner-only historical import (DB-9) and its refusals.

The ledger documents here are tiny and synthetic. They are not ``data/fixtures/ledger_seed.json`` and not the
1,000-invoice corpus. The connection is the production one (:func:`paycheck.ledger.owner.owner_connection`).
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import StateConflict, ValidationFailed
from paycheck.ledger import repository as repo
from paycheck.ledger.owner import owner_connection
from paycheck.policy.activation import activation_problems
from paycheck.policy.context import WorkflowContext
from paycheck.replay import seed as seed_mod
from paycheck.replay.seed import load_seed, seed_ledger, write_private_json
from tests.workflow.workflow_kit import gb_iban


def _users() -> list[dict[str, object]]:
    return [
        {"username": "clerk.nora", "display_name": "Nora Clerk", "roles": ["FINANCE_CLERK"]},
        {"username": "clerk.owen", "display_name": "Owen Clerk", "roles": ["FINANCE_CLERK"]},
        {"username": "approver.ruth", "display_name": "Ruth Approver", "roles": ["FINANCE_APPROVER"]},
        {"username": "auditor.ida", "display_name": "Ida Auditor", "roles": ["SECURITY_AUDITOR"]},
    ]


def _suppliers() -> list[dict[str, object]]:
    """Three fictional suppliers: an onboarded one with a superseded mandate, one dated only by its history,
    and a sole trader whose sender address and domain are not usable."""
    return [
        {
            "key": "S1", "legal_name": "Ashcombe Office Supplies Ltd", "trading_name": "Ashcombe Office",
            "companies_house_number": "08123456", "vat_number": "GB980780684", "is_sole_trader": False,
            "domains": ["ASHCOMBE-OFFICE.example", "localhost", "not a domain"],
            "contacts": [{"label": "Accounts office", "name": "Jo Example", "phone": "+441632960101"}],
            "mandates": [
                {"version": 2, "sort_code": "20-98-76", "account_number": "55667788",
                 "iban": gb_iban("209876", "55667788"), "account_name": "ASHCOMBE OFFICE SUPPLIES LTD",
                 "activated_at": "2024-06-01T09:00:00+00:00"},
                {"version": 1, "sort_code": "60-16-13", "account_number": "31926819",
                 "account_name": "ASHCOMBE OFFICE SUPPLIES LTD", "activated_at": "2024-02-01T09:00:00+00:00",
                 "superseded_at": "2024-06-01T09:00:00+00:00"},
            ],
            "profile": {"onboarded_on": "2024-01-15", "sender": "accounts@ashcombe-office.example"},
            "history": [{"invoice_number": "ASH-1001", "invoice_date": "2024-07-02", "amount_pence": 118000,
                         "submitted_at": "2024-07-02T10:12:00+00:00", "document_producer": "Xero"}],
        },
        {
            "key": "S2", "legal_name": "Brockley Print Ltd", "companies_house_number": "09999999",
            "vat_number": "GB123456782", "is_sole_trader": False, "domains": ["brockley-print.example"],
            "contacts": [{"label": "Studio", "phone": "+441134960148"}],
            "mandates": [{"version": 1, "sort_code": "30-12-34", "account_number": "44445555",
                          "account_name": "BROCKLEY PRINT LTD", "activated_at": "2024-08-01T09:00:00+00:00"}],
            "profile": {"sender": "not-an-email"},
            "history": [
                {"invoice_number": "BR-1", "invoice_date": "2024-03-15", "amount_pence": 42000,
                 "submitted_at": "2024-03-15T10:00:00+00:00", "document_producer": "Word"},
                {"invoice_number": "BR-2", "invoice_date": "2024-09-02", "amount_pence": 43000,
                 "submitted_at": "2024-09-02T10:00:00+00:00"},
            ],
        },
        {
            "key": "S3", "legal_name": "Marisol Ortega", "trading_name": "Ortega Design", "vat_number": None,
            "companies_house_number": None, "is_sole_trader": True, "domains": ["ortega-design.example"],
            "contacts": [{"label": "Studio line", "name": "Marisol Ortega", "phone": "+441632960202"}],
            "mandates": [{"version": 1, "sort_code": "11-22-33", "account_number": "99887766",
                          "account_name": "MARISOL ORTEGA", "activated_at": "2025-01-06T09:00:00+00:00"}],
            "profile": {"onboarded_on": "2025-01-06", "sender": "desk@localhost"},
            "history": [],
        },
    ]


def _document(path: Path, *, users: list[dict[str, object]] | None = None,
              suppliers: list[dict[str, object]] | None = None) -> Path:
    path.write_text(json.dumps({"version": 1, "users": users if users is not None else _users(),
                                "suppliers": suppliers if suppliers is not None else _suppliers()}), encoding="utf-8")
    return path


def _owner(monkeypatch: pytest.MonkeyPatch, admin_dsn: str):
    monkeypatch.delenv("PAYCHECK_ADMIN_DSN_FILE", raising=False)
    monkeypatch.setenv("PAYCHECK_ADMIN_DSN", admin_dsn)
    return owner_connection()


def test_load_seed_rejects_a_document_that_is_not_version_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "seed.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        load_seed(path)
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValidationFailed, match="version 1"):
        load_seed(path)
    path.write_text(json.dumps({"version": 2, "users": [], "suppliers": []}), encoding="utf-8")
    with pytest.raises(ValidationFailed, match="version 1"):
        load_seed(path)
    path.write_text(json.dumps({"version": 1, "users": {}, "suppliers": []}), encoding="utf-8")
    with pytest.raises(ValidationFailed, match="users"):
        load_seed(path)
    monkeypatch.setattr(seed_mod, "MAX_SEED_BYTES", 32)
    path.write_text(json.dumps({"version": 1, "users": [], "suppliers": [], "pad": "x" * 40}), encoding="utf-8")
    with pytest.raises(ValidationFailed, match="too large"):
        load_seed(path)


def test_write_private_json_creates_a_0600_file_and_refuses_to_overwrite_or_follow_a_symlink(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "users.json"
    write_private_json(path, {"users": []})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text(encoding="utf-8")) == {"users": []}
    with pytest.raises(FileExistsError):
        write_private_json(path, {"users": [1]})
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(OSError):
        write_private_json(link, {"users": []})


@pytest.mark.db
def test_seed_ledger_imports_history_as_the_owner(core, database, db, monkeypatch, tmp_path) -> None:
    ledger = _document(tmp_path / "ledger.json")
    users_file = tmp_path / "seed-users.json"
    with _owner(monkeypatch, database.admin_dsn) as owner:
        report = seed_ledger(core, owner, ledger_path=ledger, users_out=users_file)
    assert report.as_dict() == {
        "users": 4, "suppliers": 3, "domains": 3, "sender_addresses": 1, "contacts": 3, "mandates": 4,
        "history_invoices": 3, "users_file": str(users_file),
    }
    assert stat.S_IMODE(users_file.stat().st_mode) == 0o600
    written = json.loads(users_file.read_text(encoding="utf-8"))
    assert written["warning"].startswith("DEVELOPMENT")
    assert {row["username"] for row in written["users"]} == {u["username"] for u in _users()}
    secrets = [row["password"] for row in written["users"]] + [row["totp_secret"] for row in written["users"]]
    assert all(secrets)

    with db.connection() as conn:
        domains = {row["domain"] for row in fetch_all(conn, "SELECT domain FROM supplier_domain")}
        senders = {row["address"] for row in fetch_all(conn, "SELECT address FROM supplier_sender_address")}
        invoices = fetch_all(conn, "SELECT state, source, payee_mandate_id IS NOT NULL AS has_payee FROM invoice "
                                    "WHERE source = 'HISTORICAL_IMPORT'")
        mandates = fetch_all(conn, "SELECT status, source FROM bank_mandate")
        sole = fetch_one(conn, "SELECT is_sole_trader FROM supplier WHERE legal_name = %s", ("Marisol Ortega",))
        created = fetch_one(conn, "SELECT created_at FROM supplier WHERE legal_name = %s", ("Brockley Print Ltd",))
        audits = fetch_all(conn, "SELECT action, convert_from(payload, 'UTF8')::jsonb -> 'details' AS details "
                                  "FROM audit_event WHERE action IN ('ledger.seeded', 'ledger.historical_import') "
                                  "ORDER BY action")
        payloads = " ".join(row["details"] if isinstance(row["details"], str) else json.dumps(row["details"])
                            for row in fetch_all(conn, "SELECT convert_from(payload, 'UTF8') AS details FROM audit_event"))
    assert domains == {"ashcombe-office.example", "brockley-print.example", "ortega-design.example"}
    assert senders == {"accounts@ashcombe-office.example"}
    assert len(invoices) == 3 and {row["state"] for row in invoices} == {"BATCHED"}
    assert {row["source"] for row in invoices} == {"HISTORICAL_IMPORT"}
    assert sum(1 for row in invoices if row["has_payee"]) == 2
    assert sum(1 for row in invoices if not row["has_payee"]) == 1
    assert sorted(row["status"] for row in mandates) == ["ACTIVE", "ACTIVE", "ACTIVE", "SUPERSEDED"]
    assert {row["source"] for row in mandates} == {"HISTORICAL_IMPORT"}
    assert sole["is_sole_trader"] is True
    assert created["created_at"].isoformat().startswith("2024-03-14")  # day before the earliest history row
    by_action = {row["action"]: row["details"] for row in audits}
    assert by_action["ledger.seeded"]["suppliers"] == 3 and by_action["ledger.seeded"]["users"] == 4
    assert by_action["ledger.historical_import"]["role"] == "owner"
    assert by_action["ledger.historical_import"]["invoices"] == 3
    assert all(secret not in payloads for secret in secrets)

    workflow = WorkflowContext.from_core(core, load_model=False)
    with db.connection() as conn:
        active = [repo.get_mandate(conn, int(row["mandate_id"]))
                  for row in fetch_all(conn, "SELECT mandate_id FROM bank_mandate WHERE status = 'ACTIVE'")]
        assert active and all(activation_problems(conn, workflow, mandate) == [] for mandate in active if mandate)


@pytest.mark.db
def test_seed_ledger_can_omit_the_users_file(core, database, db, monkeypatch, tmp_path) -> None:
    ledger = _document(tmp_path / "ledger.json", users=[])
    with _owner(monkeypatch, database.admin_dsn) as owner:
        report = seed_ledger(core, owner, ledger_path=ledger, users_out=None)
    assert report.users == 0 and report.users_file is None and report.suppliers == 3
    with db.connection() as conn:
        assert fetch_one(conn, "SELECT count(*) AS n FROM app_user")["n"] == 0


@pytest.mark.db
def test_seed_ledger_rejects_a_second_import_an_existing_users_file_and_bad_timestamps(
        core, database, db, monkeypatch, tmp_path) -> None:
    ledger = _document(tmp_path / "ledger.json", users=[], suppliers=[{
        "key": "S", "legal_name": "Pebble Lane Catering Ltd", "is_sole_trader": False, "domains": [],
        "mandates": [{"version": 1, "sort_code": "20-00-00", "account_number": "12345678",
                      "account_name": "PEBBLE LANE CATERING LTD", "activated_at": "2024-02-01T09:00:00"}],
        "history": [],
    }])
    with _owner(monkeypatch, database.admin_dsn) as owner, pytest.raises(ValidationFailed, match="UTC offset"):
        seed_ledger(core, owner, ledger_path=ledger, users_out=None)
    undated = _document(tmp_path / "undated.json", users=[], suppliers=[{
        "key": "S", "legal_name": "Undated Supplies Ltd", "is_sole_trader": False, "domains": [], "history": [],
    }])
    with _owner(monkeypatch, database.admin_dsn) as owner, pytest.raises(ValueError):
        seed_ledger(core, owner, ledger_path=undated, users_out=None)
    with db.connection() as conn:
        assert fetch_one(conn, "SELECT count(*) AS n FROM supplier")["n"] == 0

    existing = tmp_path / "already.json"
    existing.write_text("{}\n", encoding="utf-8")
    good = _document(tmp_path / "good.json", users=_users()[:1], suppliers=_suppliers()[:1])
    with _owner(monkeypatch, database.admin_dsn) as owner, pytest.raises(StateConflict, match="users file"):
        seed_ledger(core, owner, ledger_path=good, users_out=existing)
    with _owner(monkeypatch, database.admin_dsn) as owner:
        seed_ledger(core, owner, ledger_path=good, users_out=tmp_path / "fresh.json")
    with _owner(monkeypatch, database.admin_dsn) as owner, pytest.raises(StateConflict, match="already has suppliers"):
        seed_ledger(core, owner, ledger_path=good, users_out=tmp_path / "again.json")
