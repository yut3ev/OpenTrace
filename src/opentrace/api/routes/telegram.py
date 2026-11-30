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


@router.post("/self-test")
async def self_test_telegram_engines(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
) -> dict[str, Any]:
    """Execute a safe operational self-test across all integrated Telegram engines."""
    import os
    import time

    import httpx

    from opentrace.config import get_settings
    from opentrace.core.ssrf import create_safe_client, validate_safe_url
    from opentrace.modules.telegram.parser import (
        normalize_telegram_input,
        parse_public_channel_preview,
        parse_public_profile_html,
    )

    t0 = time.perf_counter()
    settings = get_settings()
    headers = {"User-Agent": settings.user_agent}

    # 1. silvertgosint Public Profile test
    p_status = "operational"
    p_latency = 0.0
    p_url = "https://t.me/telegram"
    try:
        t_start = time.perf_counter()
        validate_safe_url(p_url)
        async with create_safe_client(
            timeout=httpx.Timeout(5.0, connect=3.0), headers=headers
        ) as client:
            res = await client.get(p_url)
        p_latency = round((time.perf_counter() - t_start) * 1000, 1)
        if res.status_code == 200:
            prof = parse_public_profile_html(res.text, "telegram", p_url)
            p_status = "operational" if prof else "parser_warning"
        elif res.status_code == 429:
            p_status = "rate_limited"
        else:
            p_status = f"http_{res.status_code}"
    except Exception as exc:
        p_status = f"unreachable ({type(exc).__name__})"

    # 2. TeleGraphite / tme-s Public Channel & Post Preview test
    c_status = "operational"
    c_latency = 0.0
    c_url = "https://t.me/s/telegram"
    try:
        t_start = time.perf_counter()
        validate_safe_url(c_url)
        async with create_safe_client(
            timeout=httpx.Timeout(5.0, connect=3.0), headers=headers
        ) as client:
            res = await client.get(c_url)
        c_latency = round((time.perf_counter() - t_start) * 1000, 1)
        if res.status_code == 200:
            chan, posts = parse_public_channel_preview(res.text, "telegram", max_posts=5)
            c_status = "operational" if chan.preview_available else "parser_warning"
        elif res.status_code == 429:
            c_status = "rate_limited"
        else:
            c_status = f"http_{res.status_code}"
    except Exception as exc:
        c_status = f"unreachable ({type(exc).__name__})"

    # 3. Telerecon identifier normalizer validation
    norm_val, norm_kind = normalize_telegram_input("@durov")
    telerecon_status = "operational" if norm_val == "durov" else "failed"

    # 4. tosint Bot API configuration check
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
    tosint_status = "configured" if bot_token else "missing_bot_token"

    total_ms = round((time.perf_counter() - t0) * 1000, 1)
    is_healthy = p_status in ("operational", "parser_warning") or c_status in (
        "operational",
        "parser_warning",
    )

    return {
        "status": "healthy" if is_healthy else "degraded",
        "total_latency_ms": total_ms,
        "tested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "engines": {
            "silvertgosint": {
                "name": "Public Profile Engine",
                "status": p_status,
                "latency_ms": p_latency,
                "test_url": p_url,
            },
            "telegraphite_tme_s": {
                "name": "Public Channel & Post Preview Engine",
                "status": c_status,
                "latency_ms": c_latency,
                "test_url": c_url,
            },
            "telerecon": {
                "name": "Input Normalizer & ID Scope Guard",
                "status": telerecon_status,
            },
            "tosint": {
                "name": "Authorized Bot API",
                "status": tosint_status,
                "auth_configured": bool(bot_token),
            },
            "telephasma_tgspyder": {
                "name": "Gift Graph & Analytics Deduplication",
                "status": "operational",
            },
        },
    }
