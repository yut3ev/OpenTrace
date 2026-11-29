"""API routes for Unified Profile management, observations, and relationships."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query

from opentrace.api.dependencies import get_investigation_user, get_storage
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/profiles", tags=["profiles"])


@router.get("")
async def list_profiles(
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    investigation_id: str | None = Query(default=None),
    platform: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List unified profiles with optional filtering and pagination."""
    profiles = await storage.list_profiles(
        investigation_id=investigation_id,
        platform=platform,
        limit=limit + offset,
    )
    paginated = profiles[offset : offset + limit]
    return {
        "items": paginated,
        "total": len(profiles),
        "limit": limit,
        "offset": offset,
    }


@router.get("/{profile_id}")
async def get_profile(
    profile_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
) -> dict[str, Any]:
    """Retrieve a unified profile by ID along with its observations and relationships."""
    profile = await storage.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")

    observations = await storage.get_profile_observations(profile_id)
    relationships = await storage.list_profile_relationships(profile_id)
    return {
        **profile,
        "observations": observations,
        "relationships": relationships,
    }


@router.get("/{profile_id}/observations")
async def get_profile_observations(
    profile_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    field_name: str | None = Query(default=None),
    verification_status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List attribute observations for a unified profile with optional filtering."""
    profile = await storage.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")

    obs = await storage.get_profile_observations(profile_id, field_name=field_name)
    if verification_status:
        obs = [
            o
            for o in obs
            if str(o.get("verification_status", "")).lower()
            == verification_status.lower()
        ]
    paginated = obs[offset : offset + limit]
    return {
        "profile_id": profile_id,
        "items": paginated,
        "total": len(obs),
        "limit": limit,
        "offset": offset,
    }


@router.get("/{profile_id}/relationships")
async def list_profile_relationships(
    profile_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
) -> dict[str, Any]:
    """List relationships associated with a unified profile."""
    profile = await storage.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")

    rels = await storage.list_profile_relationships(profile_id)
    return {
        "profile_id": profile_id,
        "items": rels,
        "total": len(rels),
    }


@router.delete("/{profile_id}")
async def delete_profile(
    profile_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
) -> dict[str, str]:
    """Delete a unified profile and its cascaded observations/relationships."""
    deleted = await storage.delete_profile(profile_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Profile not found")
    return {"status": "deleted", "profile_id": profile_id}
