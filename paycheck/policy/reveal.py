"""Purpose-bound, audited, rate-limited reveal of bank details (threats T18, T21; controls C30, C32).

``reveal`` decrypts the invoice's incoming bank details and fields, the supplier's ledger mandate and - for the
``callback`` purpose only - the verified numbers on file, and appends ``bank_details.revealed`` with the purpose
in the same transaction (no reveal without its audit record). The event also opens a ``reveal_ttl``
(``Settings.reveal_ttl_seconds``) window in which the same user may fetch this invoice's *unredacted* page previews
(``?view=revealed``, :mod:`paycheck.policy.pages`), each such view audited again.

Rate limit: at most ``Settings.reveal_limit`` reveals per user per rolling ``Settings.reveal_window_minutes``
(``WorkflowContext.reveal_limit`` / ``reveal_window``), counted from the audit chain itself, so the limit holds across
API processes and restarts and cannot drift from the evidence. A per-user transaction-scoped advisory lock makes
"count, then append" atomic for concurrent requests of the same user. A refusal is audited
(``bank_details.reveal_refused``) and answered ``429`` with ``Retry-After``.
"""

from __future__ import annotations

import math

from paycheck.api.schemas import RevealResponse
from paycheck.auth.ratelimit import RateLimitExceeded
from paycheck.contracts import InvoiceState
from paycheck.db.repositories import fetch_one
from paycheck.errors import StateConflict
from paycheck.interfaces import Principal
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from paycheck.policy.views import reveal_view

REVEAL_LOCK_NAMESPACE = 0x50435256  # "PCRV"; second key = user id (two-int advisory lock form)


def reveal(context: WorkflowContext, principal: Principal, invoice_public_id: str, *, purpose: str) -> RevealResponse:
    now = context.clock.now()
    window_start = now - context.reveal_window
    refused: int | None = None
    with context.database.transaction() as conn:
        invoice = get_invoice(conn, invoice_public_id)
        if invoice.state in (InvoiceState.RECEIVED, InvoiceState.ANALYSIS_FAILED):
            raise StateConflict("The invoice has not been analysed, so there is nothing to reveal.")
        conn.execute("SELECT pg_advisory_xact_lock(%s, %s)", (REVEAL_LOCK_NAMESPACE, principal.user_id % 2_147_483_647))
        row = fetch_one(
            conn,
            "SELECT count(*) AS n, min(occurred_at) AS oldest FROM audit_event "
            "WHERE action = 'bank_details.revealed' AND actor_user_id = %s AND occurred_at > %s",
            (principal.user_id, window_start),
        )
        used = int(row["n"]) if row else 0
        if used >= context.reveal_limit:
            oldest = row["oldest"] if row else None
            waited = (now - oldest).total_seconds() if oldest is not None else 0.0
            refused = max(1, math.ceil(context.reveal_window.total_seconds() - waited))
        else:
            response, counts = reveal_view(conn, context, invoice, purpose=purpose)
            context.audit.append(conn, action="bank_details.revealed", actor_user_id=principal.user_id,
                                 object_type="invoice", object_id=invoice.public_id,
                                 details={"purpose": purpose, **counts, "window_count": used + 1})
            return response
    with context.database.transaction() as conn:
        context.audit.append(conn, action="bank_details.reveal_refused", actor_user_id=principal.user_id,
                             object_type="invoice", object_id=invoice_public_id,
                             details={"purpose": purpose, "limit": context.reveal_limit})
    raise RateLimitExceeded(retry_after_seconds=refused)
