"""End-to-end fixtures: the security core's API test fixtures (``tests/api/conftest.py``) re-exported for this
directory, a business-hours clock, and an application whose workflow context uses the memoising sandbox wrapper.

Everything else is real: PostgreSQL with all triggers, the sandboxed document parser (once per distinct PDF),
provenance analysis with fixture DNS, the risk engine (rules only - no model is deployed in tests), Ed25519 approval
signing with step-up, and the payment export.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from paycheck.auth.clock import ManualClock
from paycheck.policy.context import WorkflowContext
from tests.api.conftest import (  # noqa: F401 - pytest discovers re-exported fixtures by name
    admin,
    app,
    approver,
    approver2,
    auditor,
    clerk,
    clerk2,
    client,
    core,
    login,
    make_app,
    make_client,
    users,
)
from tests.workflow.workflow_kit import SHARED_ANALYSER


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock(datetime(2026, 11, 3, 10, 0, tzinfo=UTC))


@pytest.fixture(autouse=True)
def _fast_sandbox(request: pytest.FixtureRequest) -> None:
    application = request.getfixturevalue("app")
    application.state.workflow = WorkflowContext.from_core(application.state.security, document_analyser=SHARED_ANALYSER)
