"""Page previews: redacted by default, unredacted only inside an audited reveal window (threats T21, T18; C32, C30).

Both previews of a page are rendered **inside the document sandbox** at analysis time and stored by ingestion next to
each other (:class:`~paycheck.ingest.storage.PageStore`): ``<n>.png`` as rendered, and ``<n>.redacted.png`` with every
confidential region blacked out (the field boxes of the confidential fields plus every recorded sensitive region -
all candidates, phone numbers, e-mail addresses and the bank-details block). This process only stores and returns
their bytes: it never decodes an image, because no hostile-content decoder may run in the process that holds the key
ring (control C44; Pillow is not even installed in the API image).

``GET /api/invoices/{id}/pages/{n}`` (``view=redacted``, the default) serves the stored redacted preview. A document
without one (analysed before the sandbox rendered them) fails closed with ``404`` "preview unavailable" - never the
unredacted page.

``view=revealed`` serves ``<n>.png`` only if the route's ``invoice.reveal`` check passed (revoked rights take effect at
once) *and* the same user's ``bank_details.revealed`` event for this invoice is at most ``WorkflowContext.reveal_ttl``
(``Settings.reveal_ttl_seconds``) old - the window after which the console re-masks the revealed values. Each
unredacted view appends ``bank_details.page_revealed`` (page, and the ``seq`` of the authorising reveal) and the bytes
are returned only after that event has committed; a refusal appends ``bank_details.page_reveal_refused`` and is
answered ``403``. The window is read from the audit chain itself (index ``audit_event_action_time``), so it holds
across API processes and cannot drift from the evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

import psycopg

from paycheck.db.repositories import fetch_one
from paycheck.errors import Forbidden, NotFound
from paycheck.ingest.service import page_store
from paycheck.interfaces import Principal
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import InvoiceRow, get_invoice

PageView = Literal["redacted", "revealed"]


@dataclass(frozen=True)
class PagePreview:
    content: bytes
    view: PageView


@dataclass(frozen=True)
class _StoredPage:
    invoice: InvoiceRow
    document_sha256: str


def _stored_page(conn: psycopg.Connection[Any], invoice_public_id: str, page: int) -> _StoredPage:
    """The invoice and its document's preview for ``page`` - ``404`` for unknown ids, purged files, bad indexes."""
    invoice = get_invoice(conn, invoice_public_id)
    if invoice.file_id is None:
        raise NotFound()
    row = fetch_one(
        conn,
        "SELECT encode(f.sha256, 'hex') AS sha, f.storage_name, d.page_count FROM stored_file f "
        "JOIN document_analysis d ON d.file_id = f.file_id WHERE f.file_id = %s",
        (invoice.file_id,),
    )
    if row is None or row["storage_name"] is None or not 0 <= page < int(row["page_count"]):
        raise NotFound()
    return _StoredPage(invoice, str(row["sha"]))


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
    return PagePreview(page_store(context).load_redacted(stored.document_sha256, page), "redacted")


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
        return PagePreview(original, "revealed")  # only after the audit event has committed
    with context.database.transaction() as conn:
        context.audit.append(conn, action="bank_details.page_reveal_refused", actor_user_id=principal.user_id,
                             object_type="invoice", object_id=public_id, details={"page": page})
    seconds = int(context.reveal_ttl.total_seconds())
    raise Forbidden(f"Reveal the bank details first: the unredacted page is available for {seconds} seconds after an "
                    "audited reveal.")
