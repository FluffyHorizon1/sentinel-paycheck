"""Leakage-free ledger context for the feature builder and the provenance analyser.

:func:`history_for` builds :class:`~paycheck.contracts.SupplierHistory` exclusively from rows that existed
*strictly before* ``as_of`` (the invoice's ``submitted_at``): prior invoices by ``submitted_at``, mandates by
``activated_at``/``superseded_at``/``proposed_at``, contacts and domains by ``verified_at``. Live scoring and the
corpus replay therefore compute identical features for the same timeline (no train/serve skew, no label leakage
- docs/handoff/ml.md s9). The one documented approximation: "non-rejected" is evaluated on the *current* state,
so a re-assessment after a field correction does not see priors that were rejected after the invoice arrived
(in live scoring and in the time-ordered replay the current state *is* the state at ``as_of``).

Decrypted values (ledger phone numbers, the active mandate) exist only in the returned in-memory model; nothing
here logs or persists them.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

import psycopg

from paycheck.banking import BankDetails
from paycheck.contracts import PriorInvoice, SupplierHistory
from paycheck.crypto.blind_index import bank_account_index
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.interfaces import SupplierDirectory
from paycheck.ledger import repository as repo
from paycheck.phone import normalise_phone

MAX_PRIORS = 100
MANDATE_CHANGE_WINDOW = timedelta(days=180)


def supplier_directory(conn: psycopg.Connection[Any], *, as_of: datetime | None = None) -> SupplierDirectory:
    """What provenance analysis may know about the ledger: verified domains and sender addresses, and the
    case-folded legal/trading names (for display-name impersonation checks). No bank details, no phone numbers.

    A name shared by two suppliers is omitted rather than attributed arbitrarily.
    """
    names: dict[str, int] = {}
    ambiguous: set[str] = set()
    for supplier in repo.all_suppliers(conn, as_of=as_of):
        for name in (supplier.legal_name, supplier.trading_name):
            if not name:
                continue
            key = name.casefold().strip()
            if key in names and names[key] != supplier.supplier_id:
                ambiguous.add(key)
            names.setdefault(key, supplier.supplier_id)
    for key in ambiguous:
        names.pop(key, None)
    return SupplierDirectory(
        domains=repo.all_domains(conn, as_of=as_of),
        names=names,
        addresses=repo.all_sender_addresses(conn, as_of=as_of),
    )


def _prior_invoices(conn: psycopg.Connection[Any], supplier_id: int, as_of: datetime,
                    exclude_invoice_id: int | None) -> tuple[list[PriorInvoice], list[str]]:
    rows = fetch_all(
        conn,
        "SELECT i.invoice_number, i.invoice_date, i.amount_pence, i.submitted_at, i.document_producer, "
        "encode(m.account_bidx, 'hex') AS payee_mac "
        "FROM invoice i LEFT JOIN bank_mandate m ON m.mandate_id = i.payee_mandate_id "
        "WHERE i.supplier_id = %(s)s AND i.submitted_at < %(t)s AND i.state <> 'REJECTED' "
        "AND i.amount_pence IS NOT NULL AND (%(x)s::bigint IS NULL OR i.invoice_id <> %(x)s) "
        "ORDER BY i.submitted_at DESC, i.invoice_id DESC LIMIT %(n)s",
        {"s": supplier_id, "t": as_of, "x": exclude_invoice_id, "n": MAX_PRIORS},
    )
    priors = [
        PriorInvoice(
            invoice_number=row["invoice_number"],
            invoice_date=row["invoice_date"],
            amount_pence=int(row["amount_pence"]),
            submitted_at=row["submitted_at"],
            document_producer=row["document_producer"],
            payee_account_key_mac=row["payee_mac"],
        )
        for row in rows
    ]
    producer_rows = fetch_all(
        conn,
        "SELECT DISTINCT i.document_producer FROM invoice i WHERE i.supplier_id = %(s)s AND i.submitted_at < %(t)s "
        "AND i.state <> 'REJECTED' AND i.document_producer IS NOT NULL "
        "AND (%(x)s::bigint IS NULL OR i.invoice_id <> %(x)s) ORDER BY i.document_producer",
        {"s": supplier_id, "t": as_of, "x": exclude_invoice_id},
    )
    return priors, [str(r["document_producer"]) for r in producer_rows]


def _mandate_changes(conn: psycopg.Connection[Any], supplier_id: int, as_of: datetime) -> int:
    """Replacements of the bank mandate activated in the 180 days before ``as_of``.

    A *change* replaces an earlier mandate, so the supplier's first activated mandate (onboarding) is not
    counted: a newly onboarded supplier has "no recent change", it has a "recent mandate" (the
    ``days_since_mandate_change_log`` feature covers that).
    """
    row = fetch_one(
        conn,
        "SELECT count(*) AS n FROM bank_mandate m WHERE m.supplier_id = %(s)s AND m.activated_at IS NOT NULL "
        "AND m.activated_at < %(t)s AND m.activated_at >= %(since)s "
        "AND EXISTS (SELECT 1 FROM bank_mandate e WHERE e.supplier_id = m.supplier_id AND e.activated_at IS NOT NULL "
        "            AND e.activated_at < m.activated_at)",
        {"s": supplier_id, "t": as_of, "since": as_of - MANDATE_CHANGE_WINDOW},
    )
    return int(row["n"]) if row else 0


def history_for(
    conn: psycopg.Connection[Any],
    keyring: Keyring,
    supplier_id: int | None,
    *,
    as_of: datetime,
    incoming_payee: BankDetails | None,
    exclude_invoice_id: int | None = None,
    mandate_verified: Callable[[repo.MandateRow], bool] | None = None,
    contact_verified: Callable[[repo.ContactRow], bool] | None = None,
) -> SupplierHistory:
    """Everything the feature builder may know about ``supplier_id`` at ``as_of`` (see the module docstring).

    * prior invoices: the last :data:`MAX_PRIORS` non-rejected invoices with an amount, most recent first, each
      with the blind index of its payee account (never plaintext);
    * the ledger's phone numbers: call-back numbers *verified* before ``as_of`` and not retired then - and, when
      ``contact_verified`` is given, only those whose verification attestation verifies (security review round 2, N3:
      a pending or planted number must not make the invoice's phone look "known");
    * active mandate *as of* ``as_of`` (activated before it, not yet superseded), decrypted in memory - unless
      ``mandate_verified`` rejects it (its signed activation does not verify, finding F1): then the supplier is
      treated as having **no** verified mandate (feature ``no_active_mandate``, rule R2 holds);
    * ``payee_seen_with_other_supplier``: the incoming payee's account blind index appears in a mandate of any
      status (REJECTED fraud proposals included) of any *other* supplier, proposed before ``as_of`` - the mule
      signal of rule R7. Undefined (``False``) for an unmatched invoice: "another supplier" needs a supplier,
      and R10 already holds those.
    """
    if as_of.tzinfo is None:
        raise ValueError("as_of must be timezone-aware")
    if supplier_id is None:
        return SupplierHistory()
    supplier = repo.get_supplier(conn, supplier_id)
    if supplier is None:
        return SupplierHistory()
    priors, producers = _prior_invoices(conn, supplier_id, as_of, exclude_invoice_id)
    phones: list[str] = []
    for contact in repo.contacts_for(conn, supplier_id, as_of=as_of):
        if contact_verified is not None and not contact_verified(contact):
            continue
        e164 = normalise_phone(repo.decrypt_phone(keyring, contact))
        if e164 is not None and e164 not in phones:
            phones.append(e164)
    mandate = repo.mandate_active_at(conn, supplier_id, as_of)
    if mandate is not None and mandate_verified is not None and not mandate_verified(mandate):
        mandate = None
    active = repo.decrypt_mandate(keyring, mandate) if mandate is not None else None
    seen_elsewhere = False
    if incoming_payee is not None:
        bidx = bank_account_index(keyring, incoming_payee)
        if bidx is not None:
            seen_elsewhere = repo.account_used_by_other_supplier(conn, bidx, supplier_id, as_of=as_of)
    return SupplierHistory(
        supplier_id=supplier_id,
        known_domains=tuple(repo.domains_for(conn, supplier_id, as_of=as_of)),
        ledger_vat_number=supplier.vat_number,
        ledger_phone_numbers=tuple(phones),
        active_mandate=active,
        active_mandate_since=mandate.activated_at if mandate is not None else None,
        mandate_changes_180d=_mandate_changes(conn, supplier_id, as_of),
        payee_seen_with_other_supplier=seen_elsewhere,
        prior_invoices=tuple(priors),
        known_pdf_producers=tuple(producers),
    )
