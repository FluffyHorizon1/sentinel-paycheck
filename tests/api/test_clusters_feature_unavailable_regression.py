"""Regression for ``GET /api/analytics/clusters`` when scikit-learn cannot be imported (#92).

The serving image does not ship scikit-learn. The explorer must answer ``503`` with the API error
envelope (``code`` ``FEATURE_UNAVAILABLE``) and must not describe the missing import. With the library
installed the same route answers ``200`` ``ClusterExplorerView``. Authorisation is unchanged either way:
no session is ``401``, a clerk is ``403``, and the summary and model card keep working.

The ``503`` contract does not need PostgreSQL: the permission dependency is overridden and the two reads
that run before the scikit-learn import are stubbed. ``@pytest.mark.db`` is only on the tests that log in
and query a real database.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

import paycheck.analytics as analytics
from paycheck.api.app import create_app
from paycheck.api.routes.analytics import ClusterReader
from paycheck.auth.clock import ManualClock
from paycheck.config import settings_for_tests
from paycheck.contracts import Role
from paycheck.interfaces import Principal
from paycheck.policy.context import WorkflowContext
from tests.api.conftest import new_client
from tests.workflow.workflow_kit import SHARED_ANALYSER

SKLEARN_MODULES = (
    "sklearn",
    "sklearn.cluster",
    "sklearn.decomposition",
    "sklearn.ensemble",
    "sklearn.preprocessing",
)
# The public sentence the route returns. Hard-coded so a switch back to the class default, or a leak of
# the server-side detail ("scikit-learn import failed"), fails here.
FEATURE_UNAVAILABLE_MESSAGE = "Clustering unavailable: optional dependency not installed."
REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
_SKLEARN_INSTALLED = importlib.util.find_spec("sklearn") is not None


@pytest.fixture
def no_sklearn(monkeypatch: pytest.MonkeyPatch) -> None:
    """``import sklearn...`` raises ImportError (a ``None`` entry in ``sys.modules`` blocks it)."""
    for name in SKLEARN_MODULES:
        monkeypatch.setitem(sys.modules, name, None)


@pytest.fixture
def _workflow(app) -> None:
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)


class _StandInDatabase:
    """A connection the explorer can open. The queries themselves are stubbed, so nothing is sent."""

    @contextmanager
    def connection(self, *, timeout: float | None = None) -> Iterator[object]:
        yield object()

    @contextmanager
    def transaction(self) -> Iterator[object]:
        yield object()


def _clusters_permission():
    """The callable ``Depends`` captured for ``GET /api/analytics/clusters``."""
    for item in ClusterReader.__metadata__:
        call = getattr(item, "dependency", None)
        if call is not None:
            return call
    raise AssertionError("GET /api/analytics/clusters has no permission dependency")


def _auditor() -> Principal:
    return Principal(
        user_id=1,
        public_id="11111111-1111-4111-8111-111111111111",
        username="auditor.stub",
        display_name="Stub Auditor",
        roles=frozenset({Role.SECURITY_AUDITOR}),
        session_id=1,
    )


def _assert_error(response, *, status: int, code: str, message: str | None = None) -> None:
    """The body is exactly ``{"error": {"code", "message", "request_id"}}`` (API.md "Errors")."""
    assert response.status_code == status, response.text
    body = response.json()
    assert set(body) == {"error"}
    error = body["error"]
    assert set(error) == {"code", "message", "request_id"}
    assert error["code"] == code
    assert isinstance(error["message"], str) and error["message"]
    if message is not None:
        assert error["message"] == message
    assert error["request_id"] == response.headers["x-request-id"]
    assert REQUEST_ID.fullmatch(error["request_id"])
    assert response.headers["cache-control"] == "no-store"
    assert "retry-after" not in response.headers


def test_clusters_returns_503_feature_unavailable_when_sklearn_cannot_be_imported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sklearn: None
) -> None:
    # The route reads the assessment table before it imports scikit-learn. Empty reads still reach that import.
    monkeypatch.setattr(analytics, "fetch_one", lambda conn, query, params=None: {"a": 0, "n": 0})
    monkeypatch.setattr(analytics, "fetch_all", lambda conn, query, params=None: [])
    app = create_app(
        settings_for_tests(data_dir=tmp_path / "var", model_dir=tmp_path / "models"),
        database=_StandInDatabase(),  # type: ignore[arg-type]
        clock=ManualClock(),
    )
    app.state.workflow = WorkflowContext.from_core(app.state.security, load_model=False)
    app.dependency_overrides[_clusters_permission()] = _auditor
    try:
        with new_client(app) as client:
            blocked = client.get("/api/analytics/clusters")
            _assert_error(blocked, status=503, code="FEATURE_UNAVAILABLE", message=FEATURE_UNAVAILABLE_MESSAGE)
            for fragment in ("sklearn", "scikit-learn", "ImportError", "Traceback", "import failed"):
                assert fragment not in blocked.text
            # Without the override the same route still demands a session, and it does not consult the database to do so.
            app.dependency_overrides.clear()
            anonymous = client.get("/api/analytics/clusters")
            _assert_error(anonymous, status=401, code="UNAUTHENTICATED")
            assert "FEATURE_UNAVAILABLE" not in anonymous.text
    finally:
        app.dependency_overrides.clear()


@pytest.mark.db
def test_missing_sklearn_keeps_authorisation_and_the_other_analytics_routes(
    client, login, clerk, auditor, no_sklearn, _workflow
) -> None:
    viewer = login(auditor)
    blocked = viewer.get("/api/analytics/clusters")
    _assert_error(blocked, status=503, code="FEATURE_UNAVAILABLE", message=FEATURE_UNAVAILABLE_MESSAGE)
    anonymous = client.get("/api/analytics/clusters")
    _assert_error(anonymous, status=401, code="UNAUTHENTICATED")
    forbidden = login(clerk).get("/api/analytics/clusters")
    _assert_error(forbidden, status=403, code="FORBIDDEN")
    assert viewer.get("/api/analytics/summary").status_code == 200
    assert viewer.get("/api/analytics/model").status_code == 200


@pytest.mark.db
@pytest.mark.skipif(not _SKLEARN_INSTALLED, reason="scikit-learn is not installed")
def test_clusters_returns_200_when_sklearn_is_installed(login, auditor, _workflow) -> None:
    response = login(auditor).get("/api/analytics/clusters")
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {"method", "points", "explained_variance"}
    # A fresh ledger has fewer than three analysed invoices: still a successful explorer view, which
    # proves the import ran (the fewer-than-three return sits after ``_sklearn()``).
    assert body["points"] == []
    assert body["explained_variance"] == []
    assert body["method"] == "Not enough analysed invoices for the cluster explorer (need 3)."
    assert response.headers["cache-control"] == "no-store"
    assert "retry-after" not in response.headers
