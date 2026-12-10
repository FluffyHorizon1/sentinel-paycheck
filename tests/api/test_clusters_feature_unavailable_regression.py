"""Regression for ``GET /api/analytics/clusters`` when scikit-learn cannot be imported (#92).

The serving image does not ship scikit-learn. The explorer must answer ``503`` with the API error
envelope (``code`` ``FEATURE_UNAVAILABLE``) and must not describe the missing import. With the library
installed the same route answers ``200`` ``ClusterExplorerView``. Authorisation is unchanged either way:
no session is ``401``, a clerk is ``403``, and the summary and model card keep working.
"""

from __future__ import annotations

import importlib.util
import re
import sys

import pytest

from paycheck.policy.context import WorkflowContext
from tests.workflow.workflow_kit import SHARED_ANALYSER

pytestmark = pytest.mark.db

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


@pytest.fixture(autouse=True)
def _workflow(app) -> None:
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)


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
    client, login, clerk, auditor, no_sklearn
) -> None:
    viewer = login(auditor)
    blocked = viewer.get("/api/analytics/clusters")
    _assert_error(blocked, status=503, code="FEATURE_UNAVAILABLE", message=FEATURE_UNAVAILABLE_MESSAGE)
    for fragment in ("sklearn", "scikit-learn", "ImportError", "Traceback", "import failed"):
        assert fragment not in blocked.text

    # The missing library must not replace the route's authorisation.
    anonymous = client.get("/api/analytics/clusters")
    _assert_error(anonymous, status=401, code="UNAUTHENTICATED")
    assert "FEATURE_UNAVAILABLE" not in anonymous.text
    forbidden = login(clerk).get("/api/analytics/clusters")
    _assert_error(forbidden, status=403, code="FORBIDDEN")
    assert "FEATURE_UNAVAILABLE" not in forbidden.text

    # The other analytics routes do not import scikit-learn.
    assert viewer.get("/api/analytics/summary").status_code == 200
    assert viewer.get("/api/analytics/model").status_code == 200


@pytest.mark.skipif(not _SKLEARN_INSTALLED, reason="scikit-learn is not installed")
def test_clusters_returns_200_when_sklearn_is_installed(login, auditor) -> None:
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
