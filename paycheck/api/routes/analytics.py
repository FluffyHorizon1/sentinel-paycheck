"""``/api/analytics/*`` - summary counts, the CITY2161 cluster explorer and the deployed model's card."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from paycheck.analytics import analytics_summary, cluster_explorer, model_card
from paycheck.api.deps import require_permission
from paycheck.api.schemas import AnalyticsSummary, ClusterExplorerView, ModelCardView
from paycheck.auth.rbac import Permission
from paycheck.interfaces import Principal
from paycheck.policy.context import workflow_for_app

router = APIRouter(prefix="/analytics", tags=["analytics"])

SummaryReader = Annotated[Principal, Depends(require_permission(Permission.ANALYTICS_READ))]
ClusterReader = Annotated[Principal, Depends(require_permission(Permission.ANALYTICS_CLUSTERS))]
ModelReader = Annotated[Principal, Depends(require_permission(Permission.MODEL_READ))]


@router.get("/summary", response_model=AnalyticsSummary)
def summary(request: Request, principal: SummaryReader) -> AnalyticsSummary:
    context = workflow_for_app(request.app)
    with context.database.connection() as conn:
        return analytics_summary(conn, context)


@router.get("/clusters", response_model=ClusterExplorerView)
def clusters(request: Request, principal: ClusterReader) -> ClusterExplorerView:
    return cluster_explorer(workflow_for_app(request.app))


@router.get("/model", response_model=ModelCardView)
def model(request: Request, principal: ModelReader) -> ModelCardView:
    return model_card(workflow_for_app(request.app))
