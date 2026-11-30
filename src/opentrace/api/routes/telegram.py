"""API routes for the Telegram Intelligence module."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response

from opentrace.api.dependencies import get_investigation_user
from opentrace.modules.telegram.models import (
    TELEGRAM_EVALUATION_MATRIX,
    TelegramIntelligenceReport,
    TelegramSearchRequest,
)
from opentrace.modules.telegram.orchestrator import TelegramIntelligenceOrchestrator

router = APIRouter(prefix="/telegram", tags=["telegram"])


@router.get("/sources")
async def get_telegram_sources(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
) -> dict[str, Any]:
    """Return evaluated Telegram repositories, licenses, and operational capabilities."""
    return {
        "module_id": "telegram.intelligence",
        "repositories": TELEGRAM_EVALUATION_MATRIX,
    }


@router.post("/investigate", response_model=TelegramIntelligenceReport)
async def investigate_telegram(
    req: TelegramSearchRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
) -> TelegramIntelligenceReport:
    """Execute a public or explicitly authorized Telegram investigation."""
    orchestrator = TelegramIntelligenceOrchestrator()
    return await orchestrator.investigate(req)


@router.post("/export")
async def export_telegram_report(
    req: TelegramSearchRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    fmt: Literal["json", "csv"] = Query(default="json"),
) -> Response:
    """Run and export a Telegram intelligence report in JSON or CSV format."""
    orchestrator = TelegramIntelligenceOrchestrator()
    report = await orchestrator.investigate(req)
    if fmt == "csv":
        csv_body = orchestrator.export_csv(report)
        return Response(
            content=csv_body,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="telegram_{report.normalized_identifier or "report"}.csv"'
            },
        )
    json_body = orchestrator.export_json(report)
    return Response(
        content=json_body,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="telegram_{report.normalized_identifier or "report"}.json"'
        },
    )
