"""``paycheck seed`` - load the synthetic supplier ledger (``data/fixtures/ledger_seed.json``, docs/specs/FIXTURES.md).

Two connections, two roles, because the database refuses historical imports from the web application (DB-9):

* **application role** (``settings.database_url``): development users, suppliers, verified domains and sender
  addresses - exactly what the console would create;
* **owner role** (``PAYCHECK_ADMIN_DSN`` + ``SET ROLE paycheck_owner``): the call-back numbers on file, the historical
  ACTIVE/SUPERSEDED mandates and the paid invoice history (``HISTORICAL_IMPORT``, state BATCHED) that give the
  behavioural features a baseline before the first corpus invoice arrives. Every imported activation is **signed**
  with the key ring's ``ledger-import-signing`` key (:func:`paycheck.policy.activation.sign_import_activation`,
  finding F1): an ACTIVE mandate without a verifying activation is never trusted or paid. So is every imported
  call-back number (source ``HISTORICAL_IMPORT``, :func:`paycheck.policy.contact_statement.import_contact`;
  security review round 2, N3): a number without a verifying attestation can never be dialled for a call-back.

Development users get generated passwords (``secrets.token_urlsafe``) and TOTP secrets, MFA confirmed and an
approval signing key, and ``must_change_password=False`` (they are simulated staff, not accounts handed over by an
administrator). Their credentials are written once to a new ``0600`` file (``O_EXCL | O_NOFOLLOW``; never
overwritten, never printed) - the replay tool reads it to act as those users. **Development only**: the file holds
live credentials for the seeded database.

Seeding refuses a ledger that already has suppliers (idempotency by refusal, not by guessing).
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg

from paycheck.auth.core import SecurityCore
from paycheck.auth.totp import new_secret
from paycheck.banking import BankDetails, normalise_vat_number
from paycheck.contracts import Role
from paycheck.crypto.aead import FieldContext, encrypt_field
from paycheck.db.repositories import fetch_one
from paycheck.db.repositories import mfa as mfa_repo
from paycheck.errors import StateConflict, ValidationFailed
from paycheck.ledger import repository as repo
from paycheck.ledger.matching import normalise_company_number
from paycheck.ledger.repository import new_public_id
from paycheck.policy.activation import sign_import_activation
from paycheck.policy.contact_statement import import_contact
from paycheck.provenance.domains import normalise_domain

MAX_SEED_BYTES = 16 * 1024 * 1024


IMPORT_EVIDENCE = "paycheck-seed"  # activation evidence of every mandate imported by this command


@dataclass(frozen=True)
class SeedReport:
    users: int
    suppliers: int
    domains: int
    sender_addresses: int
    contacts: int
    mandates: int
    history_invoices: int
    users_file: str | None

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def write_private_json(path: Path, payload: Any) -> None:
    """Create ``path`` with mode 0600; refuse to overwrite or follow a symlink."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def load_seed(path: Path) -> dict[str, Any]:
    if path.stat().st_size > MAX_SEED_BYTES:
        raise ValidationFailed("The ledger seed file is too large.")
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("version") != 1:
        raise ValidationFailed("Unsupported ledger seed format (expected version 1).")
    if not isinstance(document.get("suppliers"), list) or not isinstance(document.get("users"), list):
        raise ValidationFailed("The ledger seed needs 'users' and 'suppliers' lists.")
    return document


def _aware(text: str) -> datetime:
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise ValidationFailed("Seed timestamps must carry a UTC offset.")
    return moment


def _created_at(entry: dict[str, Any]) -> datetime:
    """When the supplier joined the ledger: onboarding date, else just before its first mandate/invoice."""
    onboarded = (entry.get("profile") or {}).get("onboarded_on")
    if onboarded:
        return _aware(f"{onboarded}T00:00:00+00:00")
    moments = [_aware(m["activated_at"]) for m in entry.get("mandates", []) if m.get("activated_at")]
    moments += [_aware(h["submitted_at"]) for h in entry.get("history", [])]
    return min(moments) - timedelta(days=1)


def _seed_users(core: SecurityCore, users: list[dict[str, Any]]) -> list[dict[str, Any]]:
    credentials = []
    with core.database.transaction() as conn:
        for spec in users:
            roles = [Role(r) for r in spec["roles"]]
            password = secrets.token_urlsafe(18)
            secret = new_secret()
            record = core.users.create_user(conn, actor_user_id=None, username=spec["username"],
                                            display_name=spec["display_name"], password=password, roles=roles,
                                            via="seed", must_change_password=False)
            ciphertext = encrypt_field(core.keyring, secret, FieldContext("mfa_totp", "secret_ct", record.public_id))
            mfa_repo.insert_unconfirmed(conn, record.user_id, ciphertext, now=core.clock.now())
            mfa_repo.confirm_with_step(conn, record.user_id, 1, now=core.clock.now())
            wrapped = core.signing.prepare_new_key(user_public_id=record.public_id, password=password)
            core.signing.store_new_key(conn, record.user_id, wrapped)
            credentials.append({"username": record.username, "display_name": record.display_name,
                                "public_id": record.public_id, "roles": sorted(r.value for r in roles),
                                "password": password, "totp_secret": secret})
    return credentials


def seed_ledger(core: SecurityCore, owner_conn: psycopg.Connection[Any], *, ledger_path: Path,
                users_out: Path | None) -> SeedReport:
    document = load_seed(ledger_path)
    with core.database.connection() as conn:
        existing = fetch_one(conn, "SELECT count(*) AS n FROM supplier")
    if existing and int(existing["n"]) > 0:
        raise StateConflict("The ledger already has suppliers; seed a fresh database.")
    if users_out is not None and users_out.exists():
        raise StateConflict("The users file already exists; choose a new path.")

    credentials = _seed_users(core, document["users"]) if users_out is not None else []
    if users_out is not None:
        write_private_json(users_out, {"warning": "DEVELOPMENT CREDENTIALS - delete after use", "users": credentials})

    counts = {"domains": 0, "addresses": 0, "contacts": 0, "mandates": 0, "history": 0}
    supplier_ids: dict[str, int] = {}
    with core.database.transaction() as conn:
        for entry in document["suppliers"]:
            created = _created_at(entry)
            vat = normalise_vat_number(entry.get("vat_number"))
            supplier = repo.insert_supplier(
                conn, legal_name=entry["legal_name"], trading_name=entry.get("trading_name"),
                companies_house_number=normalise_company_number(entry.get("companies_house_number")),
                vat_number=vat, is_sole_trader=bool(entry.get("is_sole_trader")), created_by=None, created_at=created)
            supplier_ids[entry["key"]] = supplier.supplier_id
            for raw in entry.get("domains", []):
                domain = normalise_domain(raw)
                if domain is not None:
                    repo.add_domain(conn, supplier_id=supplier.supplier_id, domain=domain, verified_by=None,
                                    verified_at=created)
                    counts["domains"] += 1
            sender = str((entry.get("profile") or {}).get("sender") or "").strip().lower()
            if "@" in sender and normalise_domain(sender.rpartition("@")[2]) is not None:
                repo.add_sender_address(conn, supplier_id=supplier.supplier_id, address=sender, verified_by=None,
                                        verified_at=created)
                counts["addresses"] += 1
        core.audit.append(conn, action="ledger.seeded", actor_user_id=None,
                          details={"suppliers": len(supplier_ids), "domains": counts["domains"],
                                   "senders": counts["addresses"],
                                   "contacts": sum(len(e.get("contacts", [])) for e in document["suppliers"]),
                                   "users": len(credentials)})

    with owner_conn.transaction():
        for entry in document["suppliers"]:
            supplier_id = supplier_ids[entry["key"]]
            for contact in entry.get("contacts", []):
                # N3: an imported number is attested with the import key (owner role only, migration 0014).
                import_contact(owner_conn, core.keyring, supplier_id=supplier_id, label=contact["label"][:200],
                               phone=contact["phone"], contact_name=contact.get("name"), imported_at=_created_at(entry))
                counts["contacts"] += 1
            for mandate in sorted(entry.get("mandates", []), key=lambda m: int(m["version"])):
                activated = _aware(mandate["activated_at"])
                superseded = _aware(mandate["superseded_at"]) if mandate.get("superseded_at") else None
                details = BankDetails.from_raw(sort_code=mandate.get("sort_code"),
                                               account_number=mandate.get("account_number"), iban=mandate.get("iban"),
                                               account_name=mandate.get("account_name"))
                imported = repo.insert_mandate(owner_conn, core.keyring, supplier_id=supplier_id, details=details,
                                               status="SUPERSEDED" if superseded else "ACTIVE", source="HISTORICAL_IMPORT",
                                               proposed_by=None, proposed_at=activated, activated_at=activated,
                                               superseded_at=superseded)
                # F1: every imported activation is signed with the key ring's ledger-import key (owner role only).
                sign_import_activation(owner_conn, core.keyring, imported, evidence={"import": IMPORT_EVIDENCE})
                counts["mandates"] += 1
            for row in entry.get("history", []):
                submitted = _aware(row["submitted_at"])
                payee = repo.mandate_active_at(owner_conn, supplier_id, submitted)
                owner_conn.execute(
                    "INSERT INTO invoice (public_id, source, supplier_id, invoice_number, invoice_date, amount_pence, "
                    "payee_mandate_id, document_producer, state, submitted_at, created_at) "
                    "VALUES (%s::uuid, 'HISTORICAL_IMPORT', %s, %s, %s, %s, %s, %s, 'BATCHED', %s, %s)",
                    (new_public_id(), supplier_id, row.get("invoice_number"), row.get("invoice_date"),
                     int(row["amount_pence"]), payee.mandate_id if payee else None, row.get("document_producer"),
                     submitted, submitted),
                )
                counts["history"] += 1
        core.audit.append(owner_conn, action="ledger.historical_import", actor_user_id=None,
                          details={"mandates": counts["mandates"], "invoices": counts["history"],
                                   "contacts": counts["contacts"], "role": "owner"})
    return SeedReport(users=len(credentials), suppliers=len(supplier_ids), domains=counts["domains"],
                      sender_addresses=counts["addresses"], contacts=counts["contacts"], mandates=counts["mandates"],
                      history_invoices=counts["history"], users_file=str(users_out) if users_out else None)
