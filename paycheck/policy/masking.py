"""Masked-by-default presentation of bank and personal data (threat T21, control C32).

Every API response shows bank details masked (``**-**-56``, ``****5678``, ``GB** **** ... 5678``, account name
``A******* O*****`` - finding F8: the payee's name is a bank detail too) and phone numbers/e-mail addresses partially
hidden. Full values leave the server only through the audited, rate-limited
``POST /invoices/{id}/reveal``. The masks follow :meth:`paycheck.banking.BankDetails.masked` so that every
component masks identically.

The mandate diff is computed character by character on the *displayed* strings (masked or revealed), so a diff
never reveals more than the values it is shown next to; ``equal`` compares the underlying normalised values,
which is the point of the view (did the bank details change?).
"""

from __future__ import annotations

import difflib
from datetime import datetime

from paycheck.api.schemas import BankDetailsView, DiffSegment, MandateDiffView, MandateFieldDiff
from paycheck.banking import BankDetails, format_iban, format_sort_code
from paycheck.contracts import FieldName
from paycheck.phone import mask_phone

BANK_VIEW_FIELDS: tuple[str, ...] = ("sort_code", "account_number", "iban", "account_name")


def mask_account_name(name: str) -> str:
    """First letter of each word (``ASHCOMBE OFFICE`` -> ``A******* O*****``): its shape, not its content."""
    return " ".join(word[:1] + "*" * (len(word) - 1) for word in name.split())


def mask_email(address: str) -> str:
    local, _, domain = address.partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


def display_field(name: FieldName, value: str | None, *, revealed: bool) -> str | None:
    """How an extracted field value is shown (masked unless ``revealed``)."""
    if value is None:
        return None
    if name is FieldName.SORT_CODE:
        if revealed:
            return format_sort_code(value) if len(value) == 6 and value.isdigit() else value
        return f"**-**-{value[-2:]}"
    if name is FieldName.ACCOUNT_NUMBER:
        return value if revealed else "*" * max(0, len(value) - 4) + value[-4:]
    if name is FieldName.IBAN:
        if revealed:
            return value
        return format_iban(value[:2] + "*" * max(0, len(value) - 6) + value[-4:])
    if name is FieldName.PHONE:
        return value if revealed else mask_phone(value)
    if name is FieldName.EMAIL:
        return value if revealed else mask_email(value)
    if name is FieldName.ACCOUNT_NAME:
        return value if revealed else mask_account_name(value)
    return value


def bank_view(details: BankDetails | None, *, revealed: bool) -> BankDetailsView | None:
    if details is None or (details.is_empty() and not details.account_name):
        return None
    if not revealed:
        masked = details.masked()
        name = masked["account_name"]
        return BankDetailsView(sort_code=masked["sort_code"], account_number=masked["account_number"],
                               iban=masked["iban"], account_name=mask_account_name(name) if name else None, masked=True)
    return BankDetailsView(
        sort_code=format_sort_code(details.sort_code) if details.sort_code else None,
        account_number=details.account_number,
        iban=format_iban(details.iban) if details.iban else None,
        account_name=details.account_name,
        masked=False,
    )


def diff_segments(ledger: str, incoming: str) -> list[DiffSegment]:
    matcher = difflib.SequenceMatcher(None, ledger, incoming, autojunk=False)
    return [DiffSegment(op=op, ledger=ledger[i1:i2], incoming=incoming[j1:j2])
            for op, i1, i2, j1, j2 in matcher.get_opcodes()]


def _raw(details: BankDetails | None, name: str) -> str | None:
    if details is None:
        return None
    value: str | None = getattr(details, name)
    if value is None:
        return None
    return " ".join(value.split()).casefold() if name == "account_name" else value


def mandate_diff(ledger: BankDetails | None, incoming: BankDetails | None, *, revealed: bool,
                 ledger_since: datetime | None) -> MandateDiffView:
    ledger_view = bank_view(ledger, revealed=revealed)
    incoming_view = bank_view(incoming, revealed=revealed)
    fields: list[MandateFieldDiff] = []
    for name in BANK_VIEW_FIELDS:
        shown_ledger = getattr(ledger_view, name) if ledger_view else None
        shown_incoming = getattr(incoming_view, name) if incoming_view else None
        raw_ledger, raw_incoming = _raw(ledger, name), _raw(incoming, name)
        fields.append(MandateFieldDiff(
            field=name,  # type: ignore[arg-type]
            ledger=shown_ledger,
            incoming=shown_incoming,
            equal=raw_ledger is not None and raw_ledger == raw_incoming,
            segments=diff_segments(shown_ledger, shown_incoming) if shown_ledger and shown_incoming else [],
        ))
    has_incoming = incoming is not None and not incoming.is_empty()
    changed = has_incoming and (ledger is None or not incoming.same_account_as(ledger))  # type: ignore[union-attr]
    return MandateDiffView(changed=changed, ledger=ledger_view, incoming=incoming_view, fields=fields,
                           ledger_mandate_since=ledger_since if ledger is not None else None)
