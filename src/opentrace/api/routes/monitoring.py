"""API routes for Scheduled Monitoring & Source Rate Budgets."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, status
from pydantic import BaseModel, Field

from opentrace.api.schemas.common import TargetType
from opentrace.core.monitoring import get_monitoring_engine

router = APIRouter(prefix="/monitoring", tags=["Monitoring & Surveillance"])


class RegisterTargetRequest(BaseModel):
    target_query: str = Field(..., min_length=1)
    target_type: TargetType = TargetType.username
    interval_seconds: int = Field(default=86400, ge=300)
    alert_webhook_url: str | None = None


class ConfigureBudgetRequest(BaseModel):
    source_name: str = Field(..., min_length=1)
    max_requests: int = Field(default=60, ge=1, le=10000)
    window_seconds: int = Field(default=3600, ge=60)


@router.post("/targets", status_code=status.HTTP_201_CREATED)
async def register_monitoring_target(req: RegisterTargetRequest) -> dict[str, Any]:
    engine = get_monitoring_engine()
    target = engine.register_target(
        target_query=req.target_query,
        target_type=req.target_type,
        interval_seconds=req.interval_seconds,
        alert_webhook_url=req.alert_webhook_url,
    )
    return target.to_dict()


@router.get("/targets")
async def list_monitoring_targets() -> list[dict[str, Any]]:
    engine = get_monitoring_engine()
    targets = engine.list_targets()
    return [t.to_dict() for t in targets]


@router.get("/budgets")
async def list_source_budgets() -> list[dict[str, Any]]:
    engine = get_monitoring_engine()
    return engine.list_budgets()


@router.post("/budgets")
async def set_source_budget(req: ConfigureBudgetRequest) -> dict[str, Any]:
    engine = get_monitoring_engine()
    budget = engine.set_source_budget(
        source_name=req.source_name,
        max_requests=req.max_requests,
        window_seconds=req.window_seconds,
    )
    return {
        "status": "configured",
        "source_name": budget.source_name,
        "max_requests": budget.max_requests_per_window,
        "window_seconds": budget.window_seconds,
        "remaining_quota": budget.remaining_quota(),
    }
