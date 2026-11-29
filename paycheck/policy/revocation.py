"""Proactive invalidation when a signer's key is revoked (security review round 2, C; paycheck.auth.hooks).

Rule (1), everywhere and always (:mod:`paycheck.policy.records`, :mod:`paycheck.policy.verification`): until an
invoice is BATCHED, an approval or call-back signed with a key that has been revoked since does not count. This
module adds (2): the moment a key is revoked - deactivation, MFA reset, password reset, a replaced uncertified key -
the revocation's own transaction (the security core calls :func:`on_signing_key_revoked` right after the
``UPDATE ... SET revoked_at``, :mod:`paycheck.auth.hooks`) invalidates what that key signed on invoices that are not
paid yet and moves each of them back to the state its remaining authentic evidence supports
(:func:`paycheck.policy.invalidation.restate`), instead of leaving them to be refused - and alarmed about - at stage 2
or at export:

* every live call-back and approval signed with the revoked key (``callback.invalidated`` / ``approval.invalidated``,
  ``cause: signer_key_revoked``);
* every live approval whose statement commits to one of those call-backs (it could never match again), and the
  stage-2 approval of an invoice whose stage 1 was invalidated (stage 2 stands only on a live stage 1);
* then each affected invoice is restated (AUTHORISED -> REJECTED, STAGE1_APPROVED -> HELD [-> VERIFIED] or READY,
  VERIFIED -> HELD, HELD refreshed), all audited, all in the revoking transaction. An exception aborts the revocation
  (fail closed: the key stays live, :mod:`paycheck.auth.hooks`).

Mandate activations are exempt: an activation that already happened is judged as of its stage 2.

Registration (:func:`register_revocation_listener`) happens where the workflow context is built
(:meth:`paycheck.policy.context.WorkflowContext.from_core`). The hook registry is process-wide while a process may
hold contexts for several databases (the test suite does); one module-level dispatcher is registered once and runs
the context registered for the revoking connection's database - never a context of another database.

The ``paycheck`` CLI revokes keys too (``user reset-password``): every such command builds a context first
(:meth:`paycheck.cli.CliContext.workflow`, no model loaded; residual R26), so its revocations are handled here exactly
like the API's. Only a process that uses the security core without any workflow context for that database (a script,
a test) leaves the invoices as they are, with a warning in the log: rule (1) still applies to them, and stage 2 /
export refuse with an alert.
"""

from __future__ import annotations

import logging
import threading
import weakref
from datetime import datetime
from typing import TYPE_CHECKING, Any, Final

import psycopg
from psycopg.conninfo import conninfo_to_dict

from paycheck.db.repositories import fetch_all
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.invalidation import invalidate_approvals, invalidate_callbacks, restate
from paycheck.policy.invoice_state import lock_invoice_by_id, lock_open_invoices
from paycheck.policy.records import approvals_for, callbacks_for
from paycheck.policy.statement import committed_callbacks

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.policy.context import WorkflowContext

logger = logging.getLogger("paycheck.policy")

CAUSE: Final = "signer_key_revoked"

_lock = threading.Lock()
_contexts: dict[str, weakref.ref[WorkflowContext]] = {}


def _database_name(dsn: str | None) -> str:
    try:
        return str(conninfo_to_dict(dsn or "").get("dbname") or "")
    except psycopg.ProgrammingError:
        return ""


def register_revocation_listener(context: WorkflowContext) -> bool:
    """Make ``context`` the one that handles revocations on its database; ``False`` if the security core offers no
    revocation hook."""
    try:
        from paycheck.auth.hooks import register_signing_key_revocation_listener
    except ImportError:  # pragma: no cover - the security core ships paycheck.auth.hooks
        return False
    with _lock:
        _contexts[_database_name(getattr(context.settings, "database_url", None))] = weakref.ref(context)
    register_signing_key_revocation_listener(on_signing_key_revoked)  # idempotent: one dispatcher per process
    return True


def _context_for(conn: psycopg.Connection[Any]) -> WorkflowContext | None:
    with _lock:
        ref = _contexts.get(conn.info.dbname) or (_contexts.get("") if len(_contexts) == 1 else None)
    return ref() if ref is not None else None


def on_signing_key_revoked(conn: psycopg.Connection[Any], *, user_id: int, signing_key_id: int, reason: str,
                           revoked_at: datetime) -> None:
    """The :mod:`paycheck.auth.hooks` listener (runs inside the revoking transaction)."""
    context = _context_for(conn)
    if context is None:
        logger.warning("signing key %d revoked (%s) without a workflow context for this database; its sign-offs no "
                       "longer count but were not invalidated proactively", signing_key_id, reason)
        return
    invalidate_signer_evidence(conn, context, user_id=user_id, signing_key_id=signing_key_id, revoked_at=revoked_at)


def invalidate_signer_evidence(conn: psycopg.Connection[Any], context: WorkflowContext, *, user_id: int,
                               signing_key_id: int, revoked_at: datetime) -> list[str]:
    """Invalidate what ``signing_key_id`` signed on unpaid invoices and restate each (module docstring); returns the
    public ids of the invoices restated. Writes only through ``conn``; never commits."""
    rows = fetch_all(
        conn,
        "SELECT a.invoice_id FROM approval a WHERE a.signing_key_id = %(k)s AND a.approver_id = %(u)s "
        "AND a.invalidated_at IS NULL "
        "UNION SELECT cv.invoice_id FROM callback_verification cv WHERE cv.signing_key_id = %(k)s "
        "AND cv.performed_by = %(u)s AND cv.invalidated_at IS NULL",
        {"k": signing_key_id, "u": user_id},
    )
    invoices = lock_open_invoices(conn, [int(r["invoice_id"]) for r in rows])  # unpaid uploads, invoice_id order
    events = AuditEvents()
    restated: list[str] = []
    for invoice in invoices:
        signed_callbacks = [c for c in callbacks_for(conn, context, invoice.invoice_id)
                            if c.live and c.signing_key_id == signing_key_id and c.performed_by == user_id]
        voided = {c.statement_digest for c in signed_callbacks if c.statement_digest is not None}
        invalidate_callbacks(conn, events, invoice, [c.callback_id for c in signed_callbacks], cause=CAUSE,
                             actor_user_id=None, at=revoked_at)
        approvals = [a for a in approvals_for(conn, invoice.invoice_id) if a.live]
        targets = {a.approval_id for a in approvals
                   if (a.signing_key_id == signing_key_id and a.approver_id == user_id)
                   or voided & set(committed_callbacks(a.statement) or ())}
        if any(a.stage == 1 and a.approval_id in targets for a in approvals):
            targets |= {a.approval_id for a in approvals if a.stage == 2}
        invalidate_approvals(conn, events, invoice, targets, cause=CAUSE, actor_user_id=None, at=revoked_at)
        restate(conn, context, events, lock_invoice_by_id(conn, invoice.invoice_id), cause=CAUSE, actor_user_id=None)
        restated.append(invoice.public_id)
    events.flush(conn, context.audit)
    return restated
