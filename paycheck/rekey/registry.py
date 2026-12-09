"""Every place a ``PCE1`` field ciphertext lives, and how to rebuild its associated data (issue #45).

A ciphertext is bound to ``FieldContext(table, column, owner_id)`` (:mod:`paycheck.crypto.aead`). Re-encrypting one
means rebuilding exactly the owner id the writer used, so each entry mirrors the writer named in its ``writer``
field. ``tests/security/test_rekey_registry.py`` fails when a migration adds a ``*_ct`` column that is not listed
here, and the integration test proves that every entry decrypts what the application wrote.

Each :class:`EncryptedColumn` yields a ``SELECT`` returning the row key (``rk_*``), the ciphertext (``ct``) and the
values the owner id is made of. Statements are composed with :mod:`psycopg.sql` from the constants in this module,
never from input.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from psycopg import sql

from paycheck.crypto.aead import FieldContext

Row = Mapping[str, Any]
_NONE = sql.SQL("")


def key_id_sql(*column: str) -> sql.Composed:
    """SQL for the key id named in a ``PCE1`` header (``NULL`` for a value that is not ``PCE1``)."""
    return sql.SQL(
        "(CASE WHEN octet_length({c}) >= 5 AND substring({c} FROM 1 FOR 4) = decode('50434531', 'hex') "
        "THEN encode(substring({c} FROM 6 FOR get_byte({c}, 4)), 'escape') END)"
    ).format(c=sql.Identifier(*column))


def correction_micros(corrected_at: datetime) -> int:
    """The microsecond stamp in a correction's value context: the exact expression the writer uses."""
    return int(corrected_at.timestamp() * 1_000_000)


@dataclass(frozen=True)
class EncryptedColumn:
    table: str
    column: str
    key_columns: tuple[str, ...]  # the row's primary key (the UPDATE target)
    owner: Callable[[Row], str]  # owner id of the FieldContext, from the selected row
    joins: sql.SQL = field(default_factory=lambda: _NONE)  # extra FROM items (constants); the table is aliased ``t``
    extra: sql.SQL = field(default_factory=lambda: _NONE)  # extra select items (constants, each led by a comma)
    writer: str = ""  # the code that writes the column (documentation and review aid)

    @property
    def label(self) -> str:
        return f"{self.table}.{self.column}"

    def context(self, row: Row) -> FieldContext:
        return FieldContext(self.table, self.column, self.owner(row))

    def _keys(self, template: str) -> sql.Composed:
        return sql.SQL(", ").join(sql.SQL(template).format(sql.Identifier("t", k), sql.Identifier(f"rk_{k}"))
                                  for k in self.key_columns)

    def select_sql(self, *, key_id_filter: bool, limit: bool) -> sql.Composed:
        query = sql.SQL("SELECT {keys}, {ct} AS ct{extra} FROM {table} t {joins} WHERE {ct} IS NOT NULL").format(
            keys=self._keys("{} AS {}"), ct=sql.Identifier("t", self.column), extra=self.extra,
            table=sql.Identifier(self.table), joins=self.joins)
        if key_id_filter:
            query = sql.SQL("{} AND {} = %s").format(query, key_id_sql("t", self.column))
        order = sql.SQL(", ").join(sql.Identifier("t", k) for k in self.key_columns)
        query = sql.SQL("{} ORDER BY {}").format(query, order)
        if limit:
            query = sql.SQL("{} LIMIT %s").format(query)
        return query

    def count_sql(self) -> sql.Composed:
        return sql.SQL("SELECT {kid} AS key_id, count(*) AS n FROM {table} t WHERE {ct} IS NOT NULL "
                       "GROUP BY 1 ORDER BY 1").format(kid=key_id_sql("t", self.column),
                                                      table=sql.Identifier(self.table),
                                                      ct=sql.Identifier("t", self.column))

    def update_sql(self) -> sql.Composed:
        where = sql.SQL(" AND ").join(sql.SQL("{} = %s").format(sql.Identifier(k)) for k in self.key_columns)
        return sql.SQL("UPDATE {table} SET {col} = %s WHERE {where} AND {col} = %s").format(
            table=sql.Identifier(self.table), col=sql.Identifier(self.column), where=where)

    def row_key(self, row: Row) -> tuple[Any, ...]:
        return tuple(row[f"rk_{k}"] for k in self.key_columns)


def _public_id(row: Row) -> str:
    return str(row["owner_public_id"])


def _by_public_id(table: str, column: str, key: str, writer: str) -> EncryptedColumn:
    return EncryptedColumn(table, column, (key,), _public_id, extra=sql.SQL(", t.public_id::text AS owner_public_id"),
                           writer=writer)


def _correction_value_owner(row: Row) -> str:
    return f"{row['invoice_public_id']}.{row['field_name']}.{correction_micros(row['corrected_at'])}"


def _correction_value(column: str) -> EncryptedColumn:
    return EncryptedColumn(
        "field_correction", column, ("correction_id",), _correction_value_owner,
        joins=sql.SQL("JOIN invoice i ON i.invoice_id = t.invoice_id"),
        extra=sql.SQL(", i.public_id::text AS invoice_public_id, t.field_name, t.corrected_at"),
        writer="paycheck.policy.corrections._correction_context",
    )


def _extracted_owner(row: Row) -> str:
    return f"{row['invoice_public_id']}.{row['rk_field_name']}"


def _verification_owner(row: Row) -> str:
    return f"{row['contact_public_id']}/{row['verifier_public_id']}"


_MANDATE = "paycheck.ledger.repository._mandate_ctx"
_CONTACT = "paycheck.ledger.repository.insert_contact / retire_contact"
_CALLBACK = "paycheck.policy.callbacks.record_callback"

COLUMNS: tuple[EncryptedColumn, ...] = (
    EncryptedColumn("mfa_totp", "secret_ct", ("user_id",), _public_id,
                    joins=sql.SQL("JOIN app_user u ON u.user_id = t.user_id"),
                    extra=sql.SQL(", u.public_id::text AS owner_public_id"),
                    writer="paycheck.auth.totp.TotpService._context"),
    EncryptedColumn("extracted_field", "value_ct", ("invoice_id", "field_name"), _extracted_owner,
                    joins=sql.SQL("JOIN invoice i ON i.invoice_id = t.invoice_id"),
                    extra=sql.SQL(", i.public_id::text AS invoice_public_id"), writer="paycheck.ingest.fields.field_context"),
    _correction_value("old_value_ct"),
    _correction_value("new_value_ct"),
    _by_public_id("field_correction", "reason_ct", "correction_id", "paycheck.policy.corrections.reason_context"),
    _by_public_id("approval", "comment_ct", "approval_id", "paycheck.policy.approvals.comment_context"),
    _by_public_id("invoice_rejection", "reason_ct", "rejection_id", "paycheck.policy.approvals (rejection reason)"),
    _by_public_id("callback_verification", "spoke_to_ct", "callback_id", _CALLBACK),
    _by_public_id("callback_verification", "notes_ct", "callback_id", _CALLBACK),
    _by_public_id("supplier_contact", "contact_name_ct", "contact_id", _CONTACT),
    _by_public_id("supplier_contact", "phone_ct", "contact_id", _CONTACT),
    _by_public_id("supplier_contact", "source_note_ct", "contact_id", _CONTACT),
    _by_public_id("supplier_contact", "retire_reason_ct", "contact_id", _CONTACT),
    EncryptedColumn("contact_verification", "source_note_ct", ("verification_id",), _verification_owner,
                    joins=sql.SQL("JOIN supplier_contact c ON c.contact_id = t.contact_id "
                                  "JOIN app_user u ON u.user_id = t.verifier_id"),
                    extra=sql.SQL(", c.public_id::text AS contact_public_id, u.public_id::text AS verifier_public_id"),
                    writer="paycheck.policy.contacts.verification_note_context"),
    _by_public_id("bank_mandate", "sort_code_ct", "mandate_id", _MANDATE),
    _by_public_id("bank_mandate", "account_number_ct", "mandate_id", _MANDATE),
    _by_public_id("bank_mandate", "iban_ct", "mandate_id", _MANDATE),
    _by_public_id("bank_mandate", "account_name_ct", "mandate_id", _MANDATE),
    _by_public_id("bank_mandate", "evidence_ct", "mandate_id", _MANDATE),
)
