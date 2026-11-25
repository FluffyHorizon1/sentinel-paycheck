"""Supplier ledger repository: suppliers, verified domains/sender addresses, callback contacts and bank mandates.

All SQL for these tables lives here (parameterised statements only, T34/C45). Personal and banking data is
encrypted field by field with AES-256-GCM whose associated data binds each ciphertext to its row and column
(``FieldContext(table, column, <row public_id>)``, T11/C21): the ``public_id`` UUID is generated here, *before* the
row is written, precisely so that it can be part of the AAD. Equality search over encrypted values uses keyed
blind indexes (``bank_account_index`` / ``phone_index``, HMAC-SHA-256 - T20/C31), never unkeyed hashes.

Mandate life cycle (``bank_mandate.status``) and where each rule is enforced:

* PROPOSED -> ACTIVE only through dual control (DB-8 ``mandate_guard``; Python checks in
  :mod:`paycheck.policy.mandates` and :mod:`paycheck.policy.approvals` first, with precise errors);
* ACTIVE -> SUPERSEDED when a newer mandate is activated (one ACTIVE mandate per supplier: unique partial
  index ``bank_mandate_one_active``); SUPERSEDED/REJECTED are final (DB-8);
* bank details are immutable once written (``mandate_guard``; the application role has no UPDATE grant on the
  ciphertext columns at all).

Functions never open, commit or roll back transactions: the caller owns the business transaction.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg
from psycopg import sql

from paycheck.banking import BankDetails
from paycheck.crypto.aead import FieldContext, decrypt_field, encrypt_field
from paycheck.crypto.blind_index import bank_account_index, phone_index
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import execute, fetch_all, fetch_one
from paycheck.errors import IntegrityFailure, StateConflict, ValidationFailed
from paycheck.phone import normalise_phone

MANDATE_STATUSES = frozenset({"PROPOSED", "ACTIVE", "SUPERSEDED", "REJECTED"})
MANDATE_SOURCES = frozenset({"ONBOARDING", "INVOICE", "HISTORICAL_IMPORT", "MANUAL"})


def new_public_id() -> str:
    """A fresh random UUID (``uuid4`` draws from ``os.urandom``) - also the AAD owner of the row's ciphertexts."""
    return str(uuid.uuid4())


# =============================================================================================== suppliers
@dataclass(frozen=True)
class SupplierRow:
    supplier_id: int
    public_id: str
    legal_name: str
    trading_name: str | None
    companies_house_number: str | None
    vat_number: str | None
    is_sole_trader: bool
    status: str
    created_at: datetime
    created_by: int | None = None  # never a call-back confirmer for this supplier (round 2, N3)


_SUPPLIER_COLUMNS = sql.SQL(
    "s.supplier_id, s.public_id::text AS public_id, s.legal_name, s.trading_name, s.companies_house_number, "
    "s.vat_number, s.is_sole_trader, s.status, s.created_at, s.created_by"
)
_SUPPLIER_BY_ID = sql.SQL("SELECT {c} FROM supplier s WHERE s.supplier_id = %s").format(c=_SUPPLIER_COLUMNS)
_SUPPLIER_BY_ID_LOCK = sql.SQL("SELECT {c} FROM supplier s WHERE s.supplier_id = %s FOR UPDATE").format(c=_SUPPLIER_COLUMNS)
_SUPPLIER_BY_PUBLIC_ID = sql.SQL("SELECT {c} FROM supplier s WHERE s.public_id = %s::uuid").format(c=_SUPPLIER_COLUMNS)
_SUPPLIERS_WITH_IDENTIFIER = sql.SQL(
    "SELECT {c} FROM supplier s WHERE s.status <> 'ARCHIVED' AND "
    "((%(vat)s::text IS NOT NULL AND s.vat_number = %(vat)s) OR "
    " (%(chn)s::text IS NOT NULL AND s.companies_house_number = %(chn)s)) ORDER BY s.supplier_id"
).format(c=_SUPPLIER_COLUMNS)
_ALL_SUPPLIERS = sql.SQL(
    "SELECT {c} FROM supplier s WHERE (%(as_of)s::timestamptz IS NULL OR s.created_at < %(as_of)s) ORDER BY s.supplier_id"
).format(c=_SUPPLIER_COLUMNS)


def _supplier(row: dict[str, Any] | None) -> SupplierRow | None:
    if row is None:
        return None
    return SupplierRow(
        supplier_id=int(row["supplier_id"]),
        public_id=str(row["public_id"]),
        legal_name=row["legal_name"],
        trading_name=row["trading_name"],
        companies_house_number=row["companies_house_number"],
        vat_number=row["vat_number"],
        is_sole_trader=bool(row["is_sole_trader"]),
        status=row["status"],
        created_at=row["created_at"],
        created_by=row.get("created_by"),
    )


def insert_supplier(
    conn: psycopg.Connection[Any],
    *,
    legal_name: str,
    trading_name: str | None,
    companies_house_number: str | None,
    vat_number: str | None,
    is_sole_trader: bool,
    created_by: int | None,
    created_at: datetime,
) -> SupplierRow:
    row = fetch_one(
        conn,
        "INSERT INTO supplier (public_id, legal_name, trading_name, companies_house_number, vat_number, is_sole_trader, "
        "created_at, created_by) VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s) "
        "RETURNING supplier_id, public_id::text AS public_id, legal_name, trading_name, companies_house_number, "
        "vat_number, is_sole_trader, status, created_at, created_by",
        (new_public_id(), legal_name, trading_name, companies_house_number, vat_number, is_sole_trader, created_at,
         created_by),
    )
    supplier = _supplier(row)
    if supplier is None:  # pragma: no cover - INSERT ... RETURNING always yields a row
        raise IntegrityFailure(detail="supplier insert returned no row")
    return supplier


def get_supplier(conn: psycopg.Connection[Any], supplier_id: int, *, for_update: bool = False) -> SupplierRow | None:
    return _supplier(fetch_one(conn, _SUPPLIER_BY_ID_LOCK if for_update else _SUPPLIER_BY_ID, (supplier_id,)))


def get_supplier_by_public_id(conn: psycopg.Connection[Any], public_id: str) -> SupplierRow | None:
    return _supplier(fetch_one(conn, _SUPPLIER_BY_PUBLIC_ID, (public_id,)))


def suppliers_with_identifier(conn: psycopg.Connection[Any], *, vat_number: str | None,
                              companies_house_number: str | None) -> list[SupplierRow]:
    """Suppliers already registered with this VAT or company number (ledger hygiene: unambiguous matching)."""
    rows = fetch_all(conn, _SUPPLIERS_WITH_IDENTIFIER, {"vat": vat_number, "chn": companies_house_number})
    return [s for s in (_supplier(r) for r in rows) if s is not None]


def all_suppliers(conn: psycopg.Connection[Any], *, as_of: datetime | None = None) -> list[SupplierRow]:
    rows = fetch_all(conn, _ALL_SUPPLIERS, {"as_of": as_of})
    return [s for s in (_supplier(r) for r in rows) if s is not None]


# =============================================================================================== domains
def add_domain(conn: psycopg.Connection[Any], *, supplier_id: int, domain: str, verified_by: int | None,
               verified_at: datetime) -> None:
    """Register a verified domain. A domain belongs to exactly one supplier (primary key)."""
    try:
        with conn.transaction():
            execute(conn, "INSERT INTO supplier_domain (domain, supplier_id, verified_at, verified_by) VALUES (%s, %s, %s, %s)",
                    (domain, supplier_id, verified_at, verified_by))
    except psycopg.errors.UniqueViolation as exc:
        raise StateConflict("This domain is already registered to a supplier.") from exc


def domains_for(conn: psycopg.Connection[Any], supplier_id: int, *, as_of: datetime | None = None) -> list[str]:
    rows = fetch_all(
        conn,
        "SELECT domain FROM supplier_domain WHERE supplier_id = %(s)s "
        "AND (%(as_of)s::timestamptz IS NULL OR verified_at < %(as_of)s) ORDER BY domain",
        {"s": supplier_id, "as_of": as_of},
    )
    return [str(r["domain"]) for r in rows]


def all_domains(conn: psycopg.Connection[Any], *, as_of: datetime | None = None) -> dict[str, int]:
    rows = fetch_all(
        conn,
        "SELECT domain, supplier_id FROM supplier_domain "
        "WHERE (%(as_of)s::timestamptz IS NULL OR verified_at < %(as_of)s) ORDER BY domain",
        {"as_of": as_of},
    )
    return {str(r["domain"]): int(r["supplier_id"]) for r in rows}


def add_sender_address(conn: psycopg.Connection[Any], *, supplier_id: int, address: str, verified_by: int | None,
                       verified_at: datetime) -> None:
    try:
        with conn.transaction():
            execute(conn, "INSERT INTO supplier_sender_address (address, supplier_id, verified_at, verified_by) "
                          "VALUES (%s, %s, %s, %s)", (address, supplier_id, verified_at, verified_by))
    except psycopg.errors.UniqueViolation as exc:
        raise StateConflict("This sender address is already registered to a supplier.") from exc


def all_sender_addresses(conn: psycopg.Connection[Any], *, as_of: datetime | None = None) -> dict[str, int]:
    rows = fetch_all(
        conn,
        "SELECT address, supplier_id FROM supplier_sender_address "
        "WHERE (%(as_of)s::timestamptz IS NULL OR verified_at < %(as_of)s) ORDER BY address",
        {"as_of": as_of},
    )
    return {str(r["address"]): int(r["supplier_id"]) for r in rows}


# =============================================================================================== contacts
# Call-back number life cycle (security review round 2, N3; round 3, R3-1; migrations 0014, 0016): proposed
# PENDING_VERIFICATION (its proposer, time, stated source and encrypted note, and how many independent verifiers it
# needs), VERIFIED once the last of those signed verifications exists (paycheck.policy.contact_statement - distinct
# approvers other than the proposer, or the owner-run ledger import), RETIRED once retired (final).
# Only a VERIFIED number whose attestation verifies may be dialled; ``supplier_contact_guard`` keeps the rest
# immutable.
CONTACT_SOURCES = frozenset({"SIGNED_CONTRACT", "OFFICIAL_WEBSITE", "PUBLIC_DIRECTORY", "PRIOR_VERIFIED_CORRESPONDENCE",
                             "OTHER"})
IMPORT_SOURCE = "HISTORICAL_IMPORT"


@dataclass(frozen=True)
class ContactRow:
    contact_id: int
    public_id: str
    supplier_id: int
    label: str
    phone_ct: bytes
    phone_bidx: bytes
    is_callback_number: bool
    verified_at: datetime | None
    retired_at: datetime | None
    source: str = "OTHER"
    source_note_ct: bytes | None = None
    proposed_by: int | None = None
    proposed_at: datetime | None = None
    verified_by: int | None = None
    retired_by: int | None = None
    verifications_required: int = 2  # distinct approver verifications the proposal needs (fixed at proposal)

    @property
    def status(self) -> str:
        """``RETIRED``, ``VERIFIED`` or ``PENDING_VERIFICATION`` (whether the attestation *verifies* is a separate,
        cryptographic question: :func:`paycheck.policy.contact_statement.contact_problems`)."""
        if self.retired_at is not None:
            return "RETIRED"
        return "VERIFIED" if self.verified_at is not None else "PENDING_VERIFICATION"


_CONTACT_COLUMNS = sql.SQL(
    "c.contact_id, c.public_id::text AS public_id, c.supplier_id, c.label, c.phone_ct, c.phone_bidx, "
    "c.is_callback_number, c.verified_at, c.retired_at, c.source, c.source_note_ct, c.proposed_by, c.proposed_at, "
    "c.verified_by, c.retired_by, c.verifications_required"
)
_CONTACTS_FOR = sql.SQL(
    "SELECT {c} FROM supplier_contact c WHERE c.supplier_id = %(s)s AND (NOT %(cb)s OR c.is_callback_number) "
    "AND c.verified_at IS NOT NULL "
    "AND (CASE WHEN %(as_of)s::timestamptz IS NULL THEN c.retired_at IS NULL "
    "          ELSE c.verified_at < %(as_of)s AND (c.retired_at IS NULL OR c.retired_at >= %(as_of)s) END) "
    "ORDER BY c.contact_id"
).format(c=_CONTACT_COLUMNS)
_ALL_CONTACTS = sql.SQL(
    "SELECT {c} FROM supplier_contact c WHERE c.supplier_id = %(s)s AND (NOT %(cb)s OR c.is_callback_number) "
    "ORDER BY c.contact_id"
).format(c=_CONTACT_COLUMNS)
_CONTACTS_WITH_PHONE = sql.SQL(
    "SELECT {c} FROM supplier_contact c WHERE c.phone_bidx = %s AND c.retired_at IS NULL ORDER BY c.contact_id"
).format(c=_CONTACT_COLUMNS)
_CONTACT_BY_PUBLIC_ID = sql.SQL("SELECT {c} FROM supplier_contact c WHERE c.public_id = %s::uuid").format(c=_CONTACT_COLUMNS)
_CONTACT_BY_PUBLIC_ID_LOCK = sql.SQL(
    "SELECT {c} FROM supplier_contact c WHERE c.public_id = %s::uuid FOR UPDATE").format(c=_CONTACT_COLUMNS)
_CONTACT_BY_ID = sql.SQL("SELECT {c} FROM supplier_contact c WHERE c.contact_id = %s").format(c=_CONTACT_COLUMNS)


def _contact(row: dict[str, Any] | None) -> ContactRow | None:
    if row is None:
        return None
    return ContactRow(
        contact_id=int(row["contact_id"]),
        public_id=str(row["public_id"]),
        supplier_id=int(row["supplier_id"]),
        label=row["label"],
        phone_ct=bytes(row["phone_ct"]),
        phone_bidx=bytes(row["phone_bidx"]),
        is_callback_number=bool(row["is_callback_number"]),
        verified_at=row["verified_at"],
        retired_at=row["retired_at"],
        source=str(row["source"]),
        source_note_ct=bytes(row["source_note_ct"]) if row["source_note_ct"] is not None else None,
        proposed_by=row["proposed_by"],
        proposed_at=row["proposed_at"],
        verified_by=row["verified_by"],
        retired_by=row["retired_by"],
        verifications_required=int(row["verifications_required"]),
    )


def insert_contact(
    conn: psycopg.Connection[Any],
    keyring: Keyring,
    *,
    supplier_id: int,
    label: str,
    phone: str,
    contact_name: str | None,
    source: str,
    source_note: str | None,
    proposed_by: int | None,
    proposed_at: datetime,
    is_callback_number: bool = True,
    verifications_required: int = 2,
) -> ContactRow:
    """Insert a call-back number PENDING_VERIFICATION. The number is stored only as ciphertext + blind index (never
    plaintext); the proposer's note of where it was found is encrypted too (AAD bound to the row). Source
    ``HISTORICAL_IMPORT`` (no proposer, no note) is accepted from the owner role only (migration 0014)."""
    e164 = normalise_phone(phone)
    bidx = phone_index(keyring, phone)
    if e164 is None or bidx is None:
        raise ValidationFailed("The phone number is not a valid UK or international number.")
    if source not in CONTACT_SOURCES and source != IMPORT_SOURCE:
        raise ValidationFailed("Unknown source for a call-back number.")
    public_id = new_public_id()
    phone_ct = encrypt_field(keyring, e164, FieldContext("supplier_contact", "phone_ct", public_id))
    name_ct = (encrypt_field(keyring, contact_name, FieldContext("supplier_contact", "contact_name_ct", public_id))
               if contact_name else None)
    note_ct = (encrypt_field(keyring, source_note, FieldContext("supplier_contact", "source_note_ct", public_id))
               if source_note else None)
    row = fetch_one(
        conn,
        sql.SQL(
            "INSERT INTO supplier_contact AS c (public_id, supplier_id, label, contact_name_ct, phone_ct, phone_bidx, "
            "is_callback_number, source, source_note_ct, proposed_by, proposed_at, verifications_required) "
            "VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING {c}"
        ).format(c=_CONTACT_COLUMNS),
        (public_id, supplier_id, label, name_ct, phone_ct, bidx, is_callback_number, source, note_ct, proposed_by,
         proposed_at, verifications_required),
    )
    contact = _contact(row)
    if contact is None:  # pragma: no cover
        raise IntegrityFailure(detail="contact insert returned no row")
    return contact


def mark_contact_verified(conn: psycopg.Connection[Any], contact_id: int, *, verified_by: int | None,
                          verified_at: datetime) -> bool:
    """PENDING_VERIFICATION -> VERIFIED, after its verification record was inserted (``supplier_contact_guard``
    accepts the change only with a matching record)."""
    return execute(conn, "UPDATE supplier_contact SET verified_at = %s, verified_by = %s "
                         "WHERE contact_id = %s AND verified_at IS NULL AND retired_at IS NULL",
                   (verified_at, verified_by, contact_id)) == 1


def retire_contact(conn: psycopg.Connection[Any], keyring: Keyring, contact: ContactRow, *, retired_by: int,
                   at: datetime, reason: str) -> bool:
    """-> RETIRED (final). The reason is encrypted (AAD bound to the row) and never audited."""
    reason_ct = encrypt_field(keyring, reason, FieldContext("supplier_contact", "retire_reason_ct", contact.public_id))
    return execute(conn, "UPDATE supplier_contact SET retired_at = %s, retired_by = %s, retire_reason_ct = %s "
                         "WHERE contact_id = %s AND retired_at IS NULL",
                   (at, retired_by, reason_ct, contact.contact_id)) == 1


def contacts_for(conn: psycopg.Connection[Any], supplier_id: int, *, callback_only: bool = False,
                 as_of: datetime | None = None) -> list[ContactRow]:
    """VERIFIED numbers not retired (with ``as_of``: verified strictly before it and not retired before it). Whether
    each one's attestation verifies is the caller's check (:mod:`paycheck.policy.contact_statement`)."""
    rows = fetch_all(conn, _CONTACTS_FOR, {"s": supplier_id, "cb": callback_only, "as_of": as_of})
    return [c for c in (_contact(r) for r in rows) if c is not None]


def all_contacts(conn: psycopg.Connection[Any], supplier_id: int, *, callback_only: bool = True) -> list[ContactRow]:
    """Every number of the supplier, whatever its status, oldest first (the views show each with its status)."""
    rows = fetch_all(conn, _ALL_CONTACTS, {"s": supplier_id, "cb": callback_only})
    return [c for c in (_contact(r) for r in rows) if c is not None]


def contact_verifiers(conn: psycopg.Connection[Any], contact_ids: Iterable[int]) -> dict[int, list[int]]:
    """Every user who recorded a verification of each number, oldest first (imports have none)."""
    ids = sorted(set(contact_ids))
    found: dict[int, list[int]] = {i: [] for i in ids}
    if ids:
        for row in fetch_all(conn, "SELECT contact_id, verifier_id FROM contact_verification WHERE contact_id = ANY(%s) "
                                   "AND verifier_id IS NOT NULL ORDER BY verified_at, verification_id", (ids,)):
            found[int(row["contact_id"])].append(int(row["verifier_id"]))
    return found


def callback_numbers_changed(conn: psycopg.Connection[Any], supplier_id: int, *, since: datetime,
                             until: datetime) -> bool:
    """Was any call-back number of the supplier proposed, verified (by any one verifier) or retired in
    ``[since, until]``? - the e-mail compromise sequence "call our new number" of round 3 (R3-1)."""
    row = fetch_one(
        conn,
        "SELECT EXISTS (SELECT 1 FROM supplier_contact c WHERE c.supplier_id = %(s)s AND c.is_callback_number AND "
        "  (c.proposed_at BETWEEN %(a)s AND %(b)s OR c.verified_at BETWEEN %(a)s AND %(b)s "
        "   OR c.retired_at BETWEEN %(a)s AND %(b)s)) "
        "OR EXISTS (SELECT 1 FROM contact_verification v JOIN supplier_contact c ON c.contact_id = v.contact_id "
        "  WHERE c.supplier_id = %(s)s AND c.is_callback_number AND v.verified_at BETWEEN %(a)s AND %(b)s) AS changed",
        {"s": supplier_id, "a": since, "b": until},
    )
    return bool(row and row["changed"])


def contacts_with_phone(conn: psycopg.Connection[Any], phone_bidx: bytes) -> list[ContactRow]:
    """Unretired numbers of any supplier with this blind index (duplicate and cross-supplier checks)."""
    rows = fetch_all(conn, _CONTACTS_WITH_PHONE, (phone_bidx,))
    return [c for c in (_contact(r) for r in rows) if c is not None]


def contact_by_public_id(conn: psycopg.Connection[Any], public_id: str, *, for_update: bool = False) -> ContactRow | None:
    return _contact(fetch_one(conn, _CONTACT_BY_PUBLIC_ID_LOCK if for_update else _CONTACT_BY_PUBLIC_ID, (public_id,)))


def contact_by_id(conn: psycopg.Connection[Any], contact_id: int) -> ContactRow | None:
    return _contact(fetch_one(conn, _CONTACT_BY_ID, (contact_id,)))


def decrypt_phone(keyring: Keyring, contact: ContactRow) -> str:
    """The E.164 number - in memory only (callback reveal, phone-mismatch feature)."""
    return decrypt_field(keyring, contact.phone_ct, FieldContext("supplier_contact", "phone_ct", contact.public_id))


# =============================================================================================== mandates
@dataclass(frozen=True)
class MandateRow:
    mandate_id: int
    public_id: str
    supplier_id: int
    version: int
    sort_code_ct: bytes | None
    account_number_ct: bytes | None
    iban_ct: bytes | None
    account_name_ct: bytes | None
    account_bidx: bytes
    status: str
    source: str
    proposed_at: datetime
    proposed_by: int | None
    activated_at: datetime | None
    activated_by: int | None
    superseded_at: datetime | None

    @property
    def account_bidx_hex(self) -> str:
        return self.account_bidx.hex()


_MANDATE_COLUMNS = sql.SQL(
    "m.mandate_id, m.public_id::text AS public_id, m.supplier_id, m.version, m.sort_code_ct, m.account_number_ct, "
    "m.iban_ct, m.account_name_ct, m.account_bidx, m.status, m.source, m.proposed_at, m.proposed_by, m.activated_at, "
    "m.activated_by, m.superseded_at"
)
_MANDATE_BY_ID = sql.SQL("SELECT {c} FROM bank_mandate m WHERE m.mandate_id = %s").format(c=_MANDATE_COLUMNS)
_MANDATE_BY_ID_LOCK = sql.SQL("SELECT {c} FROM bank_mandate m WHERE m.mandate_id = %s FOR UPDATE").format(c=_MANDATE_COLUMNS)
_MANDATE_BY_PUBLIC_ID = sql.SQL(
    "SELECT {c} FROM bank_mandate m WHERE m.supplier_id = %s AND m.public_id = %s::uuid"
).format(c=_MANDATE_COLUMNS)
_MANDATE_BY_PUBLIC_ID_LOCK = sql.SQL(
    "SELECT {c} FROM bank_mandate m WHERE m.supplier_id = %s AND m.public_id = %s::uuid FOR UPDATE"
).format(c=_MANDATE_COLUMNS)
_ACTIVE_MANDATE = sql.SQL("SELECT {c} FROM bank_mandate m WHERE m.supplier_id = %s AND m.status = 'ACTIVE'").format(
    c=_MANDATE_COLUMNS
)
_MANDATE_ACTIVE_AT = sql.SQL(
    "SELECT {c} FROM bank_mandate m WHERE m.supplier_id = %(s)s AND m.status IN ('ACTIVE', 'SUPERSEDED') "
    "AND m.activated_at < %(t)s AND (m.superseded_at IS NULL OR m.superseded_at >= %(t)s) "
    "ORDER BY m.activated_at DESC, m.version DESC LIMIT 1"
).format(c=_MANDATE_COLUMNS)
_MANDATES_FOR = sql.SQL("SELECT {c} FROM bank_mandate m WHERE m.supplier_id = %s ORDER BY m.version DESC").format(
    c=_MANDATE_COLUMNS
)
_PROPOSED_WITH_ACCOUNT = sql.SQL(
    "SELECT {c} FROM bank_mandate m WHERE m.supplier_id = %s AND m.account_bidx = %s AND m.status = 'PROPOSED' "
    "ORDER BY m.version DESC LIMIT 1"
).format(c=_MANDATE_COLUMNS)
_MANDATES_BY_IDS = sql.SQL("SELECT {c} FROM bank_mandate m WHERE m.mandate_id = ANY(%s)").format(c=_MANDATE_COLUMNS)


def _bytes_or_none(value: Any) -> bytes | None:
    return None if value is None else bytes(value)


def _mandate(row: dict[str, Any] | None) -> MandateRow | None:
    if row is None:
        return None
    return MandateRow(
        mandate_id=int(row["mandate_id"]),
        public_id=str(row["public_id"]),
        supplier_id=int(row["supplier_id"]),
        version=int(row["version"]),
        sort_code_ct=_bytes_or_none(row["sort_code_ct"]),
        account_number_ct=_bytes_or_none(row["account_number_ct"]),
        iban_ct=_bytes_or_none(row["iban_ct"]),
        account_name_ct=_bytes_or_none(row["account_name_ct"]),
        account_bidx=bytes(row["account_bidx"]),
        status=row["status"],
        source=row["source"],
        proposed_at=row["proposed_at"],
        proposed_by=row["proposed_by"],
        activated_at=row["activated_at"],
        activated_by=row["activated_by"],
        superseded_at=row["superseded_at"],
    )


def _mandate_ctx(public_id: str, column: str) -> FieldContext:
    return FieldContext("bank_mandate", column, public_id)


def insert_mandate(
    conn: psycopg.Connection[Any],
    keyring: Keyring,
    *,
    supplier_id: int,
    details: BankDetails,
    status: str,
    source: str,
    proposed_by: int | None,
    proposed_at: datetime,
    activated_at: datetime | None = None,
    activated_by: int | None = None,
    superseded_at: datetime | None = None,
    evidence: str | None = None,
) -> MandateRow:
    """Insert a mandate at the next version for the supplier.

    ``details`` must carry a canonical account identity (sort code + account, or IBAN): the blind index is the
    mandate's identity for mule detection and for comparing an invoice's payee with the ledger. The version is
    allocated under ``FOR UPDATE`` on the supplier row; ``UNIQUE (supplier_id, version)`` backs it up.
    """
    if status not in MANDATE_STATUSES or source not in MANDATE_SOURCES:
        raise ValueError("unknown mandate status or source")
    bidx = bank_account_index(keyring, details)
    if bidx is None:
        raise ValidationFailed("The bank details do not identify an account (sort code and account number, or IBAN).")
    fetch_one(conn, "SELECT supplier_id FROM supplier WHERE supplier_id = %s FOR UPDATE", (supplier_id,))
    version_row = fetch_one(conn, "SELECT COALESCE(max(version), 0) + 1 AS v FROM bank_mandate WHERE supplier_id = %s",
                            (supplier_id,))
    version = int(version_row["v"]) if version_row else 1
    public_id = new_public_id()

    def seal(value: str | None, column: str) -> bytes | None:
        return encrypt_field(keyring, value, _mandate_ctx(public_id, column)) if value else None

    row = fetch_one(
        conn,
        "INSERT INTO bank_mandate (public_id, supplier_id, version, sort_code_ct, account_number_ct, iban_ct, "
        "account_name_ct, account_bidx, status, source, proposed_at, proposed_by, activated_at, activated_by, "
        "superseded_at, evidence_ct) VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "RETURNING mandate_id",
        (public_id, supplier_id, version, seal(details.sort_code, "sort_code_ct"),
         seal(details.account_number, "account_number_ct"), seal(details.iban, "iban_ct"),
         seal(details.account_name, "account_name_ct"), bidx, status, source, proposed_at, proposed_by, activated_at,
         activated_by, superseded_at, seal(evidence, "evidence_ct")),
    )
    if row is None:  # pragma: no cover
        raise IntegrityFailure(detail="mandate insert returned no row")
    mandate = get_mandate(conn, int(row["mandate_id"]))
    if mandate is None:  # pragma: no cover
        raise IntegrityFailure(detail="inserted mandate not readable")
    return mandate


def get_mandate(conn: psycopg.Connection[Any], mandate_id: int, *, for_update: bool = False) -> MandateRow | None:
    return _mandate(fetch_one(conn, _MANDATE_BY_ID_LOCK if for_update else _MANDATE_BY_ID, (mandate_id,)))


def get_mandate_by_public_id(conn: psycopg.Connection[Any], supplier_id: int, public_id: str, *,
                             for_update: bool = False) -> MandateRow | None:
    query = _MANDATE_BY_PUBLIC_ID_LOCK if for_update else _MANDATE_BY_PUBLIC_ID
    return _mandate(fetch_one(conn, query, (supplier_id, public_id)))


def active_mandate(conn: psycopg.Connection[Any], supplier_id: int) -> MandateRow | None:
    return _mandate(fetch_one(conn, _ACTIVE_MANDATE, (supplier_id,)))


def mandate_active_at(conn: psycopg.Connection[Any], supplier_id: int, as_of: datetime) -> MandateRow | None:
    """The mandate in force at ``as_of`` (activated strictly before it, not superseded before it)."""
    return _mandate(fetch_one(conn, _MANDATE_ACTIVE_AT, {"s": supplier_id, "t": as_of}))


def mandates_for(conn: psycopg.Connection[Any], supplier_id: int) -> list[MandateRow]:
    rows = fetch_all(conn, _MANDATES_FOR, (supplier_id,))
    return [m for m in (_mandate(r) for r in rows) if m is not None]


def proposed_mandate_with_account(conn: psycopg.Connection[Any], supplier_id: int, account_bidx: bytes) -> MandateRow | None:
    """A pending (PROPOSED) mandate of the supplier for the same destination account, if any."""
    return _mandate(fetch_one(conn, _PROPOSED_WITH_ACCOUNT, (supplier_id, account_bidx)))


def account_used_by_other_supplier(conn: psycopg.Connection[Any], account_bidx: bytes, supplier_id: int | None, *,
                                   as_of: datetime | None = None) -> bool:
    """Mule-account signal (R7): the account appears in another supplier's mandate of *any* status (including
    REJECTED fraud proposals), proposed strictly before ``as_of`` when given."""
    row = fetch_one(
        conn,
        "SELECT EXISTS (SELECT 1 FROM bank_mandate m WHERE m.account_bidx = %(b)s "
        "AND (%(s)s::bigint IS NULL OR m.supplier_id <> %(s)s) "
        "AND (%(as_of)s::timestamptz IS NULL OR m.proposed_at < %(as_of)s)) AS used",
        {"b": account_bidx, "s": supplier_id, "as_of": as_of},
    )
    return bool(row and row["used"])


PAID_PROOF_CANDIDATES = 100  # batch items examined per mandate; beyond that the mandate is treated as unproven


def mandate_paid_before(conn: psycopg.Connection[Any], keyring: Keyring, mandate_id: int, *,
                        excluding_invoice_id: int | None) -> bool:
    """Has money provably been paid to this mandate? ``False`` makes an ACTIVE payee *unproven* (policy P-2,
    ``UNPROVEN_MANDATE``: the payment is held for two independent call-backs).

    Only evidence the application's database role cannot fabricate counts (security review round 2, variant A):

    * a BATCHED **historical import** paying the mandate - such invoices are written only by the owner role
      (``historical_import_guard``, DB-9: ``paycheck_app`` can neither insert one nor change an invoice's ``source``);
    * an item of a **payment batch whose manifest signature verifies** under the export key of the key ring
      (:func:`paycheck.export.manifest.verify_manifest`) and whose canonical manifest is that batch's and lists this
      item - its invoice, this mandate's public id, its ``payee_mac`` and amount.

    An uploaded invoice in state BATCHED, or a ``payment_batch_item`` / ``payment_batch`` row as such, proves nothing:
    the application role can write a batch with a garbage signature. ``excluding_invoice_id`` (the invoice being
    assessed) never proves its own mandate. At most :data:`PAID_PROOF_CANDIDATES` items are examined (in batch order);
    a mandate whose proof lies beyond them is treated as unproven - the fail-safe direction (more call-backs, never
    fewer). The SQL ``payee_changing`` (migration 0013) mirrors only what SQL can check."""
    from paycheck.export.manifest import MANIFEST_TYPE, MANIFEST_VERSION, parse_manifest, verify_manifest  # cycle

    row = fetch_one(conn, "SELECT EXISTS (SELECT 1 FROM invoice i WHERE i.payee_mandate_id = %s "
                          "AND i.source = 'HISTORICAL_IMPORT' AND i.state = 'BATCHED') AS paid", (mandate_id,))
    if row and row["paid"]:
        return True
    candidates = fetch_all(
        conn,
        "SELECT b.public_id::text AS batch, b.manifest, b.signature, b.signing_key_id, i.public_id::text AS invoice, "
        "m.public_id::text AS mandate, encode(m.account_bidx, 'hex') AS payee_mac, item.amount_pence "
        "FROM payment_batch_item item JOIN payment_batch b ON b.batch_id = item.batch_id "
        "JOIN invoice i ON i.invoice_id = item.invoice_id JOIN bank_mandate m ON m.mandate_id = item.mandate_id "
        "WHERE item.mandate_id = %(m)s AND (%(x)s::bigint IS NULL OR item.invoice_id <> %(x)s) "
        "ORDER BY b.batch_id, item.invoice_id LIMIT %(n)s",
        {"m": mandate_id, "x": excluding_invoice_id, "n": PAID_PROOF_CANDIDATES},
    )
    for candidate in candidates:
        manifest = bytes(candidate["manifest"])
        if not verify_manifest(keyring, str(candidate["signing_key_id"]), manifest, bytes(candidate["signature"])):
            continue
        body = parse_manifest(manifest)
        if (body is None or body.get("v") != MANIFEST_VERSION or body.get("type") != MANIFEST_TYPE
                or body.get("batch_id") != candidate["batch"] or not isinstance(body.get("items"), list)):
            continue
        listed = {"invoice": candidate["invoice"], "mandate": candidate["mandate"],
                  "payee_mac": candidate["payee_mac"], "amount_pence": int(candidate["amount_pence"])}
        if any(isinstance(item, dict) and all(item.get(key) == value for key, value in listed.items())
               for item in body["items"]):
            return True
    return False


def decrypt_mandate(keyring: Keyring, mandate: MandateRow) -> BankDetails:
    """Plaintext bank details of a mandate - in memory only. A REJECTED mandate may have had its plaintext purged
    by the retention job, in which case an empty :class:`BankDetails` is returned (the blind index remains)."""

    def open_(blob: bytes | None, column: str) -> str | None:
        return decrypt_field(keyring, blob, _mandate_ctx(mandate.public_id, column)) if blob is not None else None

    return BankDetails(
        sort_code=open_(mandate.sort_code_ct, "sort_code_ct"),
        account_number=open_(mandate.account_number_ct, "account_number_ct"),
        iban=open_(mandate.iban_ct, "iban_ct"),
        account_name=open_(mandate.account_name_ct, "account_name_ct"),
    )


def decrypt_mandate_evidence(conn: psycopg.Connection[Any], keyring: Keyring, mandate: MandateRow) -> str | None:
    row = fetch_one(conn, "SELECT evidence_ct FROM bank_mandate WHERE mandate_id = %s", (mandate.mandate_id,))
    blob = row["evidence_ct"] if row else None
    return None if blob is None else decrypt_field(keyring, bytes(blob), _mandate_ctx(mandate.public_id, "evidence_ct"))


def supersede_mandate(conn: psycopg.Connection[Any], mandate_id: int, *, at: datetime) -> bool:
    return execute(conn, "UPDATE bank_mandate SET status = 'SUPERSEDED', superseded_at = %s "
                         "WHERE mandate_id = %s AND status = 'ACTIVE'", (at, mandate_id)) == 1


def activate_mandate(conn: psycopg.Connection[Any], mandate_id: int, *, activated_by: int, at: datetime) -> bool:
    """PROPOSED -> ACTIVE. The DB-8 trigger re-checks dual control (proposer != activator, FINANCE_APPROVER, or the
    authorised + callback-verified invoice for invoice-sourced mandates)."""
    return execute(conn, "UPDATE bank_mandate SET status = 'ACTIVE', activated_at = %s, activated_by = %s "
                         "WHERE mandate_id = %s AND status = 'PROPOSED'", (at, activated_by, mandate_id)) == 1


def reject_mandate(conn: psycopg.Connection[Any], mandate_id: int) -> bool:
    return execute(conn, "UPDATE bank_mandate SET status = 'REJECTED' WHERE mandate_id = %s AND status = 'PROPOSED'",
                   (mandate_id,)) == 1


def reject_never_paid_mandate(conn: psycopg.Connection[Any], mandate_id: int) -> bool:
    """PROPOSED or ACTIVE -> REJECTED after a DENIED call-back (round 2, N5). The caller has established that an
    ACTIVE mandate was never paid; ``mandate_rejection_guard`` (0014) refuses it for one with any payment and without
    a signed DENIED call-back. Nothing is re-activated in its place."""
    return execute(conn, "UPDATE bank_mandate SET status = 'REJECTED' WHERE mandate_id = %s "
                         "AND status IN ('PROPOSED', 'ACTIVE')", (mandate_id,)) == 1


def mandates_by_ids(conn: psycopg.Connection[Any], mandate_ids: Iterable[int]) -> dict[int, MandateRow]:
    ids = sorted(set(mandate_ids))
    if not ids:
        return {}
    rows = fetch_all(conn, _MANDATES_BY_IDS, (ids,))
    return {m.mandate_id: m for m in (_mandate(r) for r in rows) if m is not None}
