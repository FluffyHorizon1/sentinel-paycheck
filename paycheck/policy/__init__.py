"""Approval policy and workflow services (the invoice state machine's application layer).

Every state-changing service is one transaction with the invoice row locked and ``state_version`` checked, audit
events appended last; the database triggers DB-1..DB-10 re-check the same invariants independently.

==============================  ===================================================================
:mod:`.context`                 :class:`WorkflowContext` (services, signed model loaded once)
:mod:`.callbacks`               ``record_callback`` (out-of-band verification, DB-3)
:mod:`.approvals`               ``approve`` (step-up, SoD, signed statement, DB-2/DB-8/DB-10), ``reject``
:mod:`.corrections`             ``correct_field`` (invalidate, re-resolve, re-assess as of submission)
:mod:`.reveal`                  ``reveal`` (purpose-bound, audited, rate-limited)
:mod:`.pages`                   page previews: redacted by default, unredacted only in a reveal window
:mod:`.suppliers`               supplier onboarding, mandate proposal/activation (dual control)
:mod:`.statement`               canonical approval statement
:mod:`.verification`            signature + statement-rebuild re-verification, payment preconditions
:mod:`.actions`                 ``allowed_actions`` / stage-2 separation-of-duties blockers
:mod:`.views`                   read models for the console (masked by default)
==============================  ===================================================================

Re-analysis of a failed invoice lives with ingestion (:func:`paycheck.ingest.service.reanalyse`).
"""

from paycheck.policy.context import WorkflowContext, workflow_for_app

__all__ = ["WorkflowContext", "workflow_for_app"]
