"""The serving image ships without scikit-learn: the analytics package and the API must load without it, and the
cluster explorer must answer ``503 FEATURE_UNAVAILABLE`` (a clear, non-leaking JSON error) instead of a 500."""

from __future__ import annotations

import subprocess
import sys
import textwrap

import numpy as np
import pytest

from paycheck import analytics
from paycheck.errors import OptionalDependencyUnavailable

SKLEARN_MODULES = ("sklearn", "sklearn.cluster", "sklearn.decomposition", "sklearn.ensemble", "sklearn.preprocessing")


@pytest.fixture
def no_sklearn(monkeypatch):
    """``import sklearn...`` raises ImportError, as in the API image (a ``None`` entry in sys.modules blocks it)."""
    for name in SKLEARN_MODULES:
        monkeypatch.setitem(sys.modules, name, None)


def test_cluster_explorer_without_sklearn_raises_feature_unavailable(no_sklearn):
    with pytest.raises(OptionalDependencyUnavailable) as caught:
        analytics._cluster(["a", "b", "c"], [None, None, None], np.zeros((3, 4)))
    error = caught.value
    assert error.http_status == 503 and error.code == "FEATURE_UNAVAILABLE"
    assert error.public_message == analytics.CLUSTERING_UNAVAILABLE
    assert "scikit-learn import failed" in (error.detail or "")  # server-side log context only
    assert "sklearn" not in error.public_message and "Traceback" not in error.public_message


def test_sklearn_is_still_used_when_installed():
    pytest.importorskip("sklearn")
    kmeans, pca, forest, scaler = analytics._sklearn()
    assert {kmeans.__name__, pca.__name__, forest.__name__, scaler.__name__} == {
        "KMeans", "PCA", "IsolationForest", "StandardScaler"}


def test_app_modules_import_without_sklearn():
    """A fresh interpreter whose import system refuses scikit-learn can still import the analytics package, its
    router and the application factory (nothing pulls sklearn in at import time)."""
    script = textwrap.dedent(
        """
        import sys

        class Block:
            def find_spec(self, name, path=None, target=None):
                if name == "sklearn" or name.startswith("sklearn."):
                    raise ImportError("blocked for the test")
                return None

        sys.meta_path.insert(0, Block())
        import paycheck.analytics
        import paycheck.api.routes.analytics
        import paycheck.api.app
        assert not any(m == "sklearn" or m.startswith("sklearn.") for m in sys.modules), "sklearn was imported"
        print("ok")
        """
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip() == "ok"


@pytest.mark.db
def test_clusters_endpoint_returns_503_without_sklearn_and_the_rest_still_works(app, login, approver, auditor, no_sklearn):
    from paycheck.policy.context import WorkflowContext
    from tests.workflow.workflow_kit import SHARED_ANALYSER

    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)
    response = login(auditor).get("/api/analytics/clusters")
    assert response.status_code == 503
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["code"] == "FEATURE_UNAVAILABLE"
    assert body["error"]["message"] == "Clustering unavailable: optional dependency not installed."
    assert body["error"]["request_id"]
    assert "Traceback" not in response.text and "sklearn" not in response.text
    # The other analytics endpoints are unaffected.
    assert login(auditor).get("/api/analytics/summary").status_code == 200
    assert login(approver).get("/api/analytics/model").status_code == 200
