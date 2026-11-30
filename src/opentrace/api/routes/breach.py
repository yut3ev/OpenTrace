"""API routes for the Breach Intelligence & Exposure Analysis module."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from opentrace.api.dependencies import get_investigation_user, get_storage
from opentrace.modules.breach.models import (
    BreachProvider,
    BreachSearch,
    BreachSearchRequest,
    PasswordKAnonRequest,
)
from opentrace.modules.breach.orchestrator import BreachIntelligenceOrchestrator
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/breach", tags=["breach"])


def _user_id(user: dict[str, Any] | None) -> str | None:
    if not user:
        return None
    uid = user.get("user_id") or user.get("id") or user.get("sub")
    return str(uid) if uid is not None else None


def _assert_search_access(search: BreachSearch, user: dict[str, Any] | None) -> None:
    uid = _user_id(user)
    if user and search.user_id and uid != search.user_id and user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied for this breach search.")


@router.get("/providers", response_model=list[BreachProvider])
async def list_breach_providers(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> list[BreachProvider]:
    """List all Breach Intelligence providers and their dynamic capability/key status."""
    orchestrator = BreachIntelligenceOrchestrator(storage=storage)
    return orchestrator.list_providers()


@router.post("/search", response_model=BreachSearch)
async def run_breach_search(
    req: BreachSearchRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> BreachSearch:
    """Execute a metadata-only Breach Intelligence search across compatible providers."""
    orchestrator = BreachIntelligenceOrchestrator(storage=storage)
    try:
        return await orchestrator.search(req, user_id=_user_id(user))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/searches", response_model=list[BreachSearch])
async def list_breach_searches(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
    limit: int = Query(default=25, ge=1, le=200),
) -> list[BreachSearch]:
    """List recent Breach Intelligence searches for the current operator."""
    orchestrator = BreachIntelligenceOrchestrator(storage=storage)
    uid = None if (user and user.get("role") == "admin") else _user_id(user)
    return await orchestrator.list_searches(user_id=uid, limit=limit)


@router.get("/searches/{search_id}", response_model=BreachSearch)
async def get_breach_search(
    search_id: str,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> BreachSearch:
    """Retrieve a persisted Breach Intelligence search by ID."""
    orchestrator = BreachIntelligenceOrchestrator(storage=storage)
    search = await orchestrator.get_search(search_id)
    if search is None:
        raise HTTPException(status_code=404, detail="Breach search not found.")
    _assert_search_access(search, user)
    return search


@router.get("/searches/{search_id}/export")
async def export_breach_search(
    search_id: str,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
    fmt: Literal["json", "csv", "html"] = Query(default="json"),
) -> Response:
    """Export a persisted Breach Intelligence search in JSON, CSV, or HTML format."""
    orchestrator = BreachIntelligenceOrchestrator(storage=storage)
    search = await orchestrator.get_search(search_id)
    if search is None:
        raise HTTPException(status_code=404, detail="Breach search not found.")
    _assert_search_access(search, user)
    try:
        content, media_type = orchestrator.render_export(search, fmt)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return Response(
        content=content,
        media_type=f"{media_type}; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="breach_{search.search_id}.{fmt}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/password-check")
async def check_password_kanon(
    req: PasswordKAnonRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> dict[str, Any]:
    """Check password exposure via XposedOrNot k-anonymity (SHA3-512 10-char prefix only)."""
    orchestrator = BreachIntelligenceOrchestrator(storage=storage)
    return await orchestrator.check_password_kanon(req.password)
