"""``/api/analytics``: summary counts, the cluster explorer and the model card (rules-only and with a model)."""

from __future__ import annotations

import pytest

from paycheck.policy.context import WorkflowContext
from tests.workflow.workflow_kit import NEW_BANK, SHARED_ANALYSER, StubModel, invoice_pdf, monthly_history, seed_supplier

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _workflow(app):
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER)


def _upload(client, **kwargs):
    response = client.post("/api/invoices", files={"document": ("i.pdf", invoice_pdf(**kwargs), "application/pdf")})
    assert response.status_code == 201
    return response.json()["invoice"]


def test_summary_clusters_and_rules_only_model_card(app, login, clerk, approver, auditor, db, owner_conn, keyring, clock):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    client = login(clerk)
    for k in range(4):
        clock.advance(minutes=7)
        bank = {"sort_code": NEW_BANK["sort_code"], "account_number": NEW_BANK["account_number"]} if k == 3 else {}
        _upload(client, invoice_number=f"ASH-60{k}", total_pence=90_000 + 1_000 * k, seed=600 + k, **bank)
    summary = login(clerk).get("/api/analytics/summary").json()
    assert summary["counts_by_state"]["READY"] == 3 and summary["counts_by_state"]["HELD"] == 1
    assert sum(summary["counts_by_band"].values()) == 4 and summary["invoices_last_30d"] == 4
    assert summary["held_value_pence"] == 93_000 and summary["model_id"] is None and summary["hold_threshold"] == 60

    view = login(auditor).get("/api/analytics/clusters").json()
    assert len(view["points"]) == 4 and len(view["explained_variance"]) == 2 and "PCA(2)" in view["method"]
    assert login(auditor).get("/api/analytics/clusters").json() == view  # cached, deterministic
    card = login(approver).get("/api/analytics/model").json()
    assert card["scorer"] == "rules-only" and card["model_id"] is None and card["training"]["mode"] == "rules-only"
    assert login(clerk).get("/api/analytics/clusters").status_code == 403


def test_model_card_reports_live_feature_importances(app, login, clerk, approver, db, owner_conn, keyring, clock):
    seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))
    app.state.workflow = WorkflowContext.from_core(app.state.security, document_analyser=SHARED_ANALYSER,
                                                   model=StubModel(probability=0.2))
    _upload(login(clerk), invoice_number="ASH-700", seed=700)
    card = login(approver).get("/api/analytics/model").json()
    assert card["model_id"] == "stub-model-1" and card["scorer"] == "python"
    assert card["feature_importances"][0]["feature"] == "bank_details_changed"
    assert "assessments" in card["training"]["feature_importance_basis"]
