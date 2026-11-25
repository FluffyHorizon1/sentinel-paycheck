"""Tamper-evident audit log (security core).

Public API
----------
* :class:`ChainedAuditLog` - the :class:`paycheck.interfaces.AuditLog` implementation. One instance per
  application lives on ``app.state.audit``::

      with db.transaction() as conn:
          ...  # the business change
          audit.append(conn, action="invoice.state.changed", actor_user_id=principal.user_id,
                       object_type="invoice", object_id=invoice_public_id,
                       details={"from": "READY", "to": "STAGE1_APPROVED", "state_version": 3})

  ``details`` must pass the PII guard (:mod:`paycheck.audit.pii`): ids, enums, counts, booleans, hashes and
  timestamps only, otherwise ``ValueError`` is raised before anything is written.
* :func:`verify_chain` - full independent verification (``ChainReport.to_view()`` -> ``ChainVerificationView``).
* :mod:`paycheck.audit.queries` - filtered event listings (``list_events``, ``events_for_object``).
* :mod:`paycheck.audit.checkpoints` - checkpoint signing/verification and the witness file.
"""

from paycheck.audit.chain import AUDIT_CHAIN_LOCK_KEY, GENESIS_HASH, ChainedAuditLog, build_payload, event_hash
from paycheck.audit.checkpoints import Checkpoint, checkpoint_signature_problem, list_checkpoints
from paycheck.audit.pii import validate_details
from paycheck.audit.verify import ChainReport, Problem, verify_chain

__all__ = [
    "AUDIT_CHAIN_LOCK_KEY",
    "GENESIS_HASH",
    "ChainReport",
    "ChainedAuditLog",
    "Checkpoint",
    "Problem",
    "build_payload",
    "checkpoint_signature_problem",
    "event_hash",
    "list_checkpoints",
    "validate_details",
    "verify_chain",
]
