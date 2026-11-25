"""Matching an incoming invoice to a supplier on the ledger.

Precedence (first decisive step wins; every step must be *unambiguous*):

1. ``ProvenanceReport.matched_supplier_id`` - the e-mail's From organisational domain (or exact verified sender
   address) is a verified ledger entry. A lookalike / cousin / homoglyph domain never matches here: provenance
   compares organisational domains for *equality* and never fuzzily (threat T02). This module deliberately has no
   domain matching of its own, so a lookalike can never be "close enough" (``acme-suppiies.co.uk``).
2. VAT registration number printed on the invoice (normalised, branch suffix dropped).
3. Companies House number printed on the invoice.
4. A conservative name match: the normalised supplier name must equal a legal or trading name after removing
   legal-form words, or be at least :data:`NAME_SIMILARITY` similar to exactly one candidate with a clear margin.
   The document parser's supplier name is a low-confidence heuristic (docs/handoff/document.md s11), so this
   step only ever *attaches* ledger context (which can only add scrutiny: payee compared with that supplier's
   mandate, call-back on that supplier's numbers); it never makes a sender "known" (feature
   ``sender_domain_known`` still requires step 1).
5. Otherwise ``None`` (rule R10 SUPPLIER_UNMATCHED holds the invoice).

Why identifier matches are safe even though an attacker prints them: a fraudster who copies the genuine
supplier's VAT number *wants* to be taken for that supplier - matching it means the payee is compared with that
supplier's verified mandate and the call-back goes to that supplier's number on file, which is exactly what
defeats the fraud (T03/C06).
"""

from __future__ import annotations

import difflib
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

import psycopg

from paycheck.banking import normalise_vat_number
from paycheck.contracts import ExtractionResult, FieldName, ProvenanceReport
from paycheck.db.repositories import fetch_all, fetch_one

MatchMethod = Literal["provenance", "vat_number", "company_number", "name"]

NAME_SIMILARITY = 0.92  # SequenceMatcher ratio over normalised names
NAME_MARGIN = 0.06  # best candidate must beat the runner-up by this much
# Legal-form words only: descriptive words ("services", "group", "uk") can distinguish related legal entities.
_LEGAL_WORDS = frozenset({"ltd", "limited", "llp", "plc", "lp", "llc", "inc", "co", "company", "the", "cic", "cio"})
_NON_WORD = re.compile(r"[^0-9a-z]+")
_COMPANY_NUMBER = re.compile(r"^[A-Z0-9]{8}$")


@dataclass(frozen=True)
class SupplierMatch:
    supplier_id: int
    method: MatchMethod


def normalise_name(raw: str | None) -> str:
    """Comparison form of an organisation name: NFKC, case-folded, ``&`` -> ``and``, punctuation removed,
    legal-form words dropped (``Ltd``, ``Limited``, ``LLP`` ...)."""
    if not raw:
        return ""
    text = unicodedata.normalize("NFKC", raw).casefold().replace("&", " and ")
    tokens = [t for t in _NON_WORD.split(text) if t and t not in _LEGAL_WORDS]
    return " ".join(tokens)


def normalise_company_number(raw: str | None) -> str | None:
    """``07828907`` / ``SC123456``: 8 upper-case alphanumerics; purely numeric numbers are zero-padded."""
    if raw is None:
        return None
    compact = re.sub(r"[\s.\-]", "", unicodedata.normalize("NFKC", raw)).upper()
    if compact.isascii() and compact.isdigit() and 6 <= len(compact) < 8:
        compact = compact.zfill(8)
    return compact if _COMPANY_NUMBER.fullmatch(compact) else None


def _field(extraction: ExtractionResult, name: FieldName) -> str | None:
    found = extraction.fields.get(name)
    return found.value if found is not None else None


def _unique(rows: list[dict[str, Any]]) -> int | None:
    ids = {int(r["supplier_id"]) for r in rows}
    return ids.pop() if len(ids) == 1 else None


def _name_candidates(conn: psycopg.Connection[Any], as_of: datetime | None) -> list[tuple[int, str]]:
    rows = fetch_all(
        conn,
        "SELECT supplier_id, legal_name, trading_name FROM supplier WHERE status <> 'ARCHIVED' "
        "AND (%(as_of)s::timestamptz IS NULL OR created_at < %(as_of)s)",
        {"as_of": as_of},
    )
    out: list[tuple[int, str]] = []
    for row in rows:
        for name in (row["legal_name"], row["trading_name"]):
            normalised = normalise_name(name)
            if normalised:
                out.append((int(row["supplier_id"]), normalised))
    return out


def match_by_name(candidates: list[tuple[int, str]], raw_name: str | None) -> int | None:
    """Pure helper for step 4 (exposed for tests): exact normalised equality, else a high, unambiguous similarity."""
    wanted = normalise_name(raw_name)
    if len(wanted) < 4:
        return None
    exact = {sid for sid, name in candidates if name == wanted}
    if exact:
        return exact.pop() if len(exact) == 1 else None
    best: dict[int, float] = {}
    for sid, name in candidates:
        ratio = difflib.SequenceMatcher(None, wanted, name, autojunk=False).ratio()
        best[sid] = max(best.get(sid, 0.0), ratio)
    ranked = sorted(best.items(), key=lambda item: item[1], reverse=True)
    if not ranked or ranked[0][1] < NAME_SIMILARITY:
        return None
    if len(ranked) > 1 and ranked[0][1] - ranked[1][1] < NAME_MARGIN:
        return None
    return ranked[0][0]


def match_supplier(
    conn: psycopg.Connection[Any],
    *,
    provenance: ProvenanceReport | None,
    extraction: ExtractionResult | None,
    as_of: datetime | None = None,
) -> SupplierMatch | None:
    """Match an invoice to a supplier (see the module docstring for the precedence and its rationale).

    ``as_of`` restricts the ledger to suppliers that existed before the invoice arrived (replay fidelity).
    """
    if provenance is not None and provenance.matched_supplier_id is not None:
        row = fetch_one(conn, "SELECT supplier_id FROM supplier WHERE supplier_id = %s", (provenance.matched_supplier_id,))
        if row is not None:
            return SupplierMatch(int(row["supplier_id"]), "provenance")
    if extraction is None:
        return None
    vat = normalise_vat_number(_field(extraction, FieldName.VAT_NUMBER))
    if vat is not None:
        found = _unique(fetch_all(
            conn,
            "SELECT supplier_id FROM supplier WHERE vat_number = %(v)s AND status <> 'ARCHIVED' "
            "AND (%(as_of)s::timestamptz IS NULL OR created_at < %(as_of)s)",
            {"v": vat, "as_of": as_of},
        ))
        if found is not None:
            return SupplierMatch(found, "vat_number")
    company = normalise_company_number(_field(extraction, FieldName.COMPANY_NUMBER))
    if company is not None:
        found = _unique(fetch_all(
            conn,
            "SELECT supplier_id FROM supplier WHERE companies_house_number = %(c)s AND status <> 'ARCHIVED' "
            "AND (%(as_of)s::timestamptz IS NULL OR created_at < %(as_of)s)",
            {"c": company, "as_of": as_of},
        ))
        if found is not None:
            return SupplierMatch(found, "company_number")
    by_name = match_by_name(_name_candidates(conn, as_of), _field(extraction, FieldName.SUPPLIER_NAME))
    if by_name is not None:
        return SupplierMatch(by_name, "name")
    return None
