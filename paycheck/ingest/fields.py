"""Extracted invoice fields at rest: encrypted where they are bank or personal data (UK GDPR Art. 32).

``extracted_field`` holds one row per (invoice, field). Fields in :data:`paycheck.contracts.ENCRYPTED_FIELDS`
(sort code, account number, IBAN, account name, phone, e-mail) are stored only as AES-256-GCM ciphertext whose AAD
is ``FieldContext("extracted_field", "value_ct", "<invoice public id>.<field name>")``: a ciphertext moved to
another invoice *or to another field of the same invoice* fails authentication (threat T11/C21). Other fields
(invoice number, dates, amount, VAT and company numbers, supplier name, currency) are plain text.

Operator corrections are written with ``source = 'operator'`` and confidence 1.0, keeping the provenance of every
value visible in the review screen; the previous value is preserved encrypted in ``field_correction``.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import date
from typing import Any

import psycopg

from paycheck.banking import (
    gb_vat_checksum_valid,
    normalise_account_number,
    normalise_iban,
    normalise_sort_code,
    normalise_vat_number,
)
from paycheck.contracts import ENCRYPTED_FIELDS, ExtractedField, FieldName
from paycheck.crypto.aead import FieldContext, decrypt_field, encrypt_field
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import execute, fetch_all
from paycheck.errors import ValidationFailed
from paycheck.ledger.matching import normalise_company_number
from paycheck.phone import normalise_phone

MAX_TEXT = 512
_EMAIL = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_AMOUNT = re.compile(r"^[0-9]{1,15}$")


def field_context(invoice_public_id: str, name: FieldName) -> FieldContext:
    return FieldContext("extracted_field", "value_ct", f"{invoice_public_id}.{name.value}")


@dataclass(frozen=True)
class StoredField:
    name: FieldName
    value: str | None  # decrypted (callers mask it before it leaves the server unless revealed)
    confidence: float
    source: str
    validation: str
    page: int | None
    bbox: tuple[float, float, float, float] | None
    visual_check: str


def write_field(
    conn: psycopg.Connection[Any],
    keyring: Keyring,
    *,
    invoice_id: int,
    invoice_public_id: str,
    name: FieldName,
    value: str,
    confidence: float,
    source: str,
    validation: str,
    page: int | None,
    bbox: tuple[float, float, float, float] | None,
    visual_check: str = "not-applicable",
) -> None:
    """Insert or replace one field row (encrypting it when required)."""
    if name in ENCRYPTED_FIELDS:
        value_ct: bytes | None = encrypt_field(keyring, value, field_context(invoice_public_id, name))
        value_text: str | None = None
    else:
        value_ct, value_text = None, value[:MAX_TEXT]
    execute(
        conn,
        "INSERT INTO extracted_field (invoice_id, field_name, value_ct, value_text, confidence, source, validation, page, "
        "bbox, visual_check) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (invoice_id, field_name) DO UPDATE SET value_ct = EXCLUDED.value_ct, "
        "value_text = EXCLUDED.value_text, confidence = EXCLUDED.confidence, source = EXCLUDED.source, "
        "validation = EXCLUDED.validation, page = EXCLUDED.page, bbox = EXCLUDED.bbox, "
        "visual_check = EXCLUDED.visual_check",
        (invoice_id, name.value, value_ct, value_text, float(confidence), source, validation, page,
         list(bbox) if bbox is not None else None, visual_check),
    )


def replace_fields(conn: psycopg.Connection[Any], keyring: Keyring, *, invoice_id: int, invoice_public_id: str,
                   fields: dict[FieldName, ExtractedField]) -> None:
    """Replace every field of an invoice with the sandbox's extraction (fresh analysis or re-analysis)."""
    execute(conn, "DELETE FROM extracted_field WHERE invoice_id = %s", (invoice_id,))
    for name, extracted in sorted(fields.items(), key=lambda item: item[0].value):
        write_field(conn, keyring, invoice_id=invoice_id, invoice_public_id=invoice_public_id, name=name,
                    value=extracted.value, confidence=extracted.confidence, source=extracted.source,
                    validation=extracted.validation, page=extracted.page, bbox=extracted.bbox,
                    visual_check=extracted.visual_check)


def load_fields(conn: psycopg.Connection[Any], keyring: Keyring, *, invoice_id: int,
                invoice_public_id: str) -> dict[FieldName, StoredField]:
    rows = fetch_all(
        conn,
        "SELECT field_name, value_ct, value_text, confidence, source, validation, page, bbox, visual_check "
        "FROM extracted_field WHERE invoice_id = %s ORDER BY field_name",
        (invoice_id,),
    )
    known = {name.value: name for name in FieldName}
    out: dict[FieldName, StoredField] = {}
    for row in rows:
        name = known.get(row["field_name"])
        if name is None:
            continue
        if row["value_ct"] is not None:
            value: str | None = decrypt_field(keyring, bytes(row["value_ct"]), field_context(invoice_public_id, name))
        else:
            value = row["value_text"]
        bbox = row["bbox"]
        out[name] = StoredField(
            name=name,
            value=value,
            confidence=float(row["confidence"]),
            source=row["source"],
            validation=row["validation"],
            page=row["page"],
            bbox=tuple(float(v) for v in bbox) if bbox is not None and len(bbox) == 4 else None,  # type: ignore[arg-type]
            visual_check=row["visual_check"],
        )
    return out


# ------------------------------------------------------------------------------------------ operator values
def _clean_text(raw: str, limit: int) -> str:
    text = unicodedata.normalize("NFKC", raw)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cc", "Cf"))
    return " ".join(text.split())[:limit]


def normalise_correction(name: FieldName, raw: str) -> tuple[str, str]:
    """Server-side validation of an operator-entered value -> ``(normalised value, validation outcome)``.

    The console sends values in the extractor's normalised forms, but the server re-validates everything and
    never trusts the client: an unparseable sort code is a ``400``, not a silently empty payee.
    """
    text = _clean_text(raw, 200)
    if not text:
        raise ValidationFailed("Enter the corrected value.")
    if name is FieldName.SORT_CODE:
        value = normalise_sort_code(text)
        if value is None:
            raise ValidationFailed("Enter a 6-digit sort code.")
        return value, "valid"
    if name is FieldName.ACCOUNT_NUMBER:
        value = normalise_account_number(text)
        if value is None:
            raise ValidationFailed("Enter a 6 to 8 digit UK account number.")
        return value, "valid"
    if name is FieldName.IBAN:
        value = normalise_iban(text)
        if value is None:
            raise ValidationFailed("Enter a valid IBAN (the check digits do not match).")
        return value, "valid"
    if name is FieldName.TOTAL_AMOUNT:
        if not _AMOUNT.fullmatch(text) or not 0 < int(text) < 100_000_000_000:
            raise ValidationFailed("Enter the amount in integer pence.")
        return str(int(text)), "valid"
    if name in (FieldName.INVOICE_DATE, FieldName.DUE_DATE):
        try:
            parsed = date.fromisoformat(text)
        except ValueError as exc:
            raise ValidationFailed("Enter a date as YYYY-MM-DD.") from exc
        if not date(2000, 1, 1) <= parsed <= date(2099, 12, 31):
            raise ValidationFailed("The date is out of range.")
        return parsed.isoformat(), "valid"
    if name is FieldName.CURRENCY:
        value = text.upper()
        if not _CURRENCY.fullmatch(value):
            raise ValidationFailed("Enter a 3-letter currency code.")
        return value, "valid"
    if name is FieldName.VAT_NUMBER:
        value = normalise_vat_number(text)
        if value is None:
            raise ValidationFailed("Enter a UK VAT registration number.")
        return value, "valid" if gb_vat_checksum_valid(value) else "invalid"
    if name is FieldName.PHONE:
        value = normalise_phone(text)
        if value is None:
            raise ValidationFailed("Enter a valid phone number.")
        return value, "valid"
    if name is FieldName.EMAIL:
        if not _EMAIL.fullmatch(text):
            raise ValidationFailed("Enter a valid e-mail address.")
        return text, "valid"
    if name is FieldName.COMPANY_NUMBER:
        value = normalise_company_number(text)
        if value is None:
            raise ValidationFailed("Enter an 8-character Companies House number.")
        return value, "valid"
    if name is FieldName.INVOICE_NUMBER:
        if len(text) > 64:
            raise ValidationFailed("The invoice number must be 64 characters or fewer.")
        return text, "unchecked"
    if name is FieldName.ACCOUNT_NAME:
        return text[:140], "unchecked"
    return text, "unchecked"  # supplier_name
