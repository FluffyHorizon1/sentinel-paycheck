"""Service-level fixtures for the workflow tests (real PostgreSQL via the root ``database`` fixture).

``clock`` starts on a weekday in business hours so the temporal features are deterministic; ``workflow`` is a
:class:`~paycheck.policy.context.WorkflowContext` over the security core with the memoising sandbox wrapper
(the real ``analyse_document`` runs once per distinct synthetic PDF per test session).
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from paycheck.auth.clock import ManualClock
from paycheck.auth.core import SecurityCore
from paycheck.contracts import Role
from paycheck.policy.context import WorkflowContext
from tests.workflow.workflow_kit import SHARED_ANALYSER, KitUser, create_user


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock(datetime(2026, 11, 3, 10, 0, tzinfo=UTC))


@pytest.fixture
def core(settings, db, clock) -> SecurityCore:
    return SecurityCore.build(settings, db, clock=clock)


@pytest.fixture
def workflow(core) -> WorkflowContext:
    return WorkflowContext.from_core(core, document_analyser=SHARED_ANALYSER)


@pytest.fixture
def clerk(core) -> KitUser:
    return create_user(core, "clerk.amy", Role.FINANCE_CLERK)


@pytest.fixture
def clerk2(core) -> KitUser:
    return create_user(core, "clerk.carl", Role.FINANCE_CLERK)


@pytest.fixture
def approver(core) -> KitUser:
    return create_user(core, "approver.ben", Role.FINANCE_APPROVER)


@pytest.fixture
def approver2(core) -> KitUser:
    return create_user(core, "approver.bea", Role.FINANCE_APPROVER)
