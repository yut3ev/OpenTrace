"""API routes exposing the vendored Sherlock engine catalog, categories, and execution stats."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query

from opentrace.api.dependencies import get_storage
from opentrace.modules.usernames.sherlock_catalog import (
    SHERLOCK_CATEGORIES,
    get_sherlock_catalog,
)
from opentrace.modules.usernames.sherlock_engine import (
    SHERLOCK_ENGINE_ID,
    get_last_sherlock_report,
    get_site_health_state,
)
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/sherlock", tags=["sherlock"])


@router.get("/meta")
async def get_sherlock_meta(include_nsfw: bool = Query(default=False)) -> dict[str, Any]:
    """Return upstream commit, version, license, accounting, and category summary."""
    catalog = get_sherlock_catalog()
    return {
        "engine_id": SHERLOCK_ENGINE_ID,
        "upstream_repo": catalog.upstream_repo,
        "upstream_commit_sha": catalog.upstream_commit_sha,
        "upstream_commit_date": catalog.upstream_commit_date,
        "dataset_version": catalog.dataset_version,
        "imported_at": catalog.imported_at,
        "license": catalog.license,
        "license_notice": catalog.license_notice,
        "sha256": catalog.sha256,
        "total_imported": catalog.total_imported,
        "valid_sites": catalog.valid_count,
        "enabled_default": catalog.enabled_default_count,
        "nsfw_sites": catalog.nsfw_count,
        "categories_order": list(SHERLOCK_CATEGORIES),
        "category_counts": catalog.category_counts(include_nsfw=include_nsfw),
        "category_source": "opentrace_domain_keyword_classifier",
        "category_inferred": True,
    }


@router.get("/sites")
async def list_sherlock_sites(
    category: str | None = Query(default=None),
    include_nsfw: bool = Query(default=False),
    search: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List imported Sherlock site definitions with category filtering and runtime health state."""
    catalog = get_sherlock_catalog()
    q = (search or "").strip().lower()
    filtered = []
    for site in catalog.sites:
        if not include_nsfw and site.nsfw:
            continue
        if category and site.category.lower() != category.strip().lower():
            continue
        if q and q not in site.site_name.lower() and q not in site.homepage.lower():
            continue
        health = get_site_health_state(site.source_id)
        filtered.append(
            site.to_registry_dict(
                last_health_check_at=health.get("last_health_check_time"),
                last_execution_status=health.get("last_execution_status"),
            )
        )

    total = len(filtered)
    items = filtered[offset : offset + limit]
    return {
        "engine_id": SHERLOCK_ENGINE_ID,
        "dataset_version": catalog.dataset_version,
        "upstream_commit_sha": catalog.upstream_commit_sha,
        "total_imported": catalog.total_imported,
        "enabled_default": catalog.enabled_default_count,
        "total_matching": total,
        "limit": limit,
        "offset": offset,
        "sites": items,
    }


@router.get("/report/{investigation_id}")
async def get_sherlock_investigation_report(
    investigation_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> dict[str, Any]:
    """Return Sherlock execution accounting and per-site results for an investigation."""
    rec = await storage.get_investigation(investigation_id)
    if isinstance(rec, dict):
        exec_report = rec.get("sherlock_execution")
        if isinstance(exec_report, dict):
            return dict(exec_report)

    cached = get_last_sherlock_report(investigation_id)
    if cached is not None:
        return cached
    raise HTTPException(
        status_code=404,
        detail=f"No Sherlock execution report found for investigation {investigation_id}.",
    )
