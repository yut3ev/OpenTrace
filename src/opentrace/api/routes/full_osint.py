"""FastAPI routes for the encrypted, bot-activated Full OSINT feature."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from opentrace.api.dependencies import get_investigation_user
from opentrace.core.full_osint import (
    FullOsintError,
    activate_full_osint,
    deactivate_full_osint,
    get_full_osint_status,
    search_full_osint,
)

router = APIRouter(prefix="/full-osint", tags=["full-osint"])


class FullOsintActivateRequest(BaseModel):
    activation_token: str = Field(..., min_length=16, max_length=2048)


class FullOsintSearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=250)
    databases: list[str] | None = None
    field: str | None = Field(default=None, max_length=64)
    exact: bool = False
    limit: int = Field(default=50, ge=1, le=5000)
    offset: int = Field(default=0, ge=0)
    after_id: int | None = Field(default=None, ge=1)


@router.get("/status")
async def full_osint_status(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Return lock/unlock status, allowed databases, and remaining quota."""
    return await get_full_osint_status()


@router.post("/activate")
async def full_osint_activate(
    payload: FullOsintActivateRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Validate and activate a Bot-issued OT-FULL-... key."""
    try:
        return await activate_full_osint(payload.activation_token)
    except FullOsintError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.delete("/deactivate")
async def full_osint_deactivate(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Lock Full OSINT and wipe the local encrypted activation key."""
    return deactivate_full_osint()


@router.post("/search")
async def full_osint_search(
    payload: FullOsintSearchRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Run an AES-256-GCM encrypted search across allowed isolated databases."""
    try:
        return await search_full_osint(
            query=payload.query,
            databases=payload.databases,
            field=payload.field,
            exact=payload.exact,
            limit=payload.limit,
            offset=payload.offset,
            after_id=payload.after_id,
        )
    except FullOsintError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
