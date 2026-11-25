"""Page previews: redacted by default, unredacted only inside an audited reveal window (threats T21, T18; C32, C30).

``GET /api/invoices/{id}/pages/{n}`` (``view=redacted``, the default) serves the stored sandbox preview with every
confidential region blacked out (:mod:`paycheck.ingest.redaction`). The regions on page ``n`` are the union of

* the ``bbox`` of every :data:`~paycheck.ingest.redaction.REDACTED_FIELDS` row of *any* invoice that references the
  same stored file - deduplicated uploads share one file and one analysis, so this also covers a re-submitted
  duplicate that is still ``RECEIVED`` (its own fields not yet written) or whose analysis failed; and
* the ``sensitive_regions`` recorded in the file's ``document_analysis.evidence`` (every candidate of every
  confidential field, all phone numbers and e-mail addresses, the padded bank-details block). A document analysed
  before regions were recorded has none, and is redacted with the field boxes alone; malformed entries fail closed
  (:func:`~paycheck.ingest.redaction.recorded_regions`).

The rendering is cached next to the original under a key that binds the region set and
:data:`~paycheck.ingest.redaction.REDACTION_VERSION`, so a change of regions or rules never serves a stale image.

``view=revealed`` serves the original only if the route's ``invoice.reveal`` check passed (revoked rights take
effect at once) *and* the same user's ``bank_details.revealed`` event for this invoice is at most
``WorkflowContext.reveal_ttl`` (``Settings.reveal_ttl_seconds``) old - the window after which the console re-masks
the revealed values. Each unredacted view appends ``bank_details.page_revealed`` (page, and the ``seq`` of the
authorising reveal) and the bytes are returned only after that event has committed; a refusal appends
``bank_details.page_reveal_refused`` and is answered ``403``. The window is read from the audit chain itself (index
``audit_event_action_time``), so it holds across API processes and cannot drift from the evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

import psycopg

from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import Forbidden, NotFound
from paycheck.ingest.redaction import REDACTED_FIELDS, Box, canonical_boxes, recorded_regions, redact_png, redaction_key
from paycheck.ingest.service import page_store
from paycheck.interfaces import Principal
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow, get_invoice

PageView = Literal["redacted", "revealed"]


@dataclass(frozen=True)
class PagePreview:
    content: bytes
    view: PageView
    regions: int  # regions blacked out (0 for a revealed view or a page without confidential data)


@dataclass(frozen=True)
class _StoredPage:
    invoice: InvoiceRow
    file_id: int
    document_sha256: str
    recorded: Any  # document_analysis.evidence -> 'sensitive_regions' (None when not recorded)


def _stored_page(conn: psycopg.Connection[Any], invoice_public_id: str, page: int) -> _StoredPage:
    """The invoice and its document's preview for ``page`` - ``404`` for unknown ids, purged files, bad indexes."""
    invoice = get_invoice(conn, invoice_public_id)
    if invoice.file_id is None:
        raise NotFound()
    row = fetch_one(
        conn,
        "SELECT encode(f.sha256, 'hex') AS sha, f.storage_name, d.page_count, d.evidence -> 'sensitive_regions' AS regions "
        "FROM stored_file f JOIN document_analysis d ON d.file_id = f.file_id WHERE f.file_id = %s",
        (invoice.file_id,),
    )
    if row is None or row["storage_name"] is None or not 0 <= page < int(row["page_count"]):
        raise NotFound()
    return _StoredPage(invoice, invoice.file_id, str(row["sha"]), row["regions"])


def field_regions(conn: psycopg.Connection[Any], *, file_id: int, page: int) -> list[Any]:
    """Confidential-field boxes on ``page`` across every invoice of the file (see the module docstring)."""
    rows = fetch_all(
        conn,
        "SELECT DISTINCT ef.bbox FROM extracted_field ef JOIN invoice i ON i.invoice_id = ef.invoice_id "
        "WHERE i.file_id = %s AND ef.page = %s AND ef.field_name = ANY(%s) AND ef.bbox IS NOT NULL",
        (file_id, page, sorted(name.value for name in REDACTED_FIELDS)),
    )
    return [row["bbox"] for row in rows]


def redaction_regions(conn: psycopg.Connection[Any], stored: _StoredPage, page: int) -> tuple[Box, ...]:
    """The union of field boxes and recorded sensitive regions on ``page``, canonical (cache-key ready)."""
    return canonical_boxes([*field_regions(conn, file_id=stored.file_id, page=page),
                            *recorded_regions(stored.recorded, page)])


def authorising_reveal(conn: psycopg.Connection[Any], context: WorkflowContext, *, user_id: int,
                       invoice_public_id: str) -> int | None:
    """``seq`` of this user's latest reveal of the invoice inside the reveal window, else ``None``."""
    now = context.clock.now()
    row = fetch_one(
        conn,
        "SELECT max(seq) AS seq FROM audit_event WHERE action = 'bank_details.revealed' AND actor_user_id = %s "
        "AND object_type = 'invoice' AND object_id = %s AND occurred_at > %s AND occurred_at <= %s",
        (user_id, invoice_public_id, now - context.reveal_ttl, now),
    )
    return int(row["seq"]) if row is not None and row["seq"] is not None else None


def page_preview(context: WorkflowContext, principal: Principal, invoice_public_id: str, page: int, *,
                 view: PageView = "redacted") -> PagePreview:
    """The preview of ``page`` (0-based) of the invoice's document, redacted unless ``view == "revealed"``.

    The caller (route) has already checked ``invoice.read`` and, for ``revealed``, ``invoice.reveal``.
    """
    if view == "revealed":
        return _revealed(context, principal, invoice_public_id, page)
    with context.database.connection() as conn:
        stored = _stored_page(conn, invoice_public_id, page)
        boxes = redaction_regions(conn, stored, page)
    store = page_store(context)
    original = store.load(stored.document_sha256, page)
    if not boxes:
        return PagePreview(original, "redacted", 0)
    key = redaction_key(page, boxes)
    cached = store.load_redacted(stored.document_sha256, page, key)
    if cached is None:
        cached = redact_png(original, boxes)  # IntegrityFailure on any problem: never the unredacted image
        store.save_redacted(stored.document_sha256, page, key, cached)
    return PagePreview(cached, "redacted", len(boxes))


def _revealed(context: WorkflowContext, principal: Principal, invoice_public_id: str, page: int) -> PagePreview:
    with context.database.connection() as conn:
        stored = _stored_page(conn, invoice_public_id, page)
    original = page_store(context).load(stored.document_sha256, page)  # read before the audit: no event without bytes
    public_id = stored.invoice.public_id
    with context.database.transaction() as conn:
        seq = authorising_reveal(conn, context, user_id=principal.user_id, invoice_public_id=public_id)
        if seq is not None:
            context.audit.append(conn, action="bank_details.page_revealed", actor_user_id=principal.user_id,
                                 object_type="invoice", object_id=public_id,
                                 details={"page": page, "reveal_seq": seq})
    if seq is not None:
        return PagePreview(original, "revealed", 0)  # only after the audit event has committed
    with context.database.transaction() as conn:
        context.audit.append(conn, action="bank_details.page_reveal_refused", actor_user_id=principal.user_id,
                             object_type="invoice", object_id=public_id, details={"page": page})
    seconds = int(context.reveal_ttl.total_seconds())
    raise Forbidden(f"Reveal the bank details first: the unredacted page is available for {seconds} seconds after an "
                    "audited reveal.")
