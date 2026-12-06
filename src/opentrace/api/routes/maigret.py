"""API routes exposing the vendored Maigret database catalog, overlap stats, and execution reports."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query

from opentrace.api.dependencies import get_storage
from opentrace.modules.usernames.maigret_catalog import get_maigret_catalog
from opentrace.modules.usernames.maigret_engine_provider import (
    MAIGRET_ENGINE_ID,
    get_last_maigret_report,
    get_maigret_site_health_state,
)
from opentrace.modules.usernames.sherlock_catalog import SHERLOCK_CATEGORIES
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/maigret", tags=["maigret"])


@router.get("/meta")
async def get_maigret_meta(
    include_nsfw: bool = Query(default=False),
    exclude_overlaps: bool = Query(default=True),
    include_engines: bool = Query(default=False),
) -> dict[str, Any]:
    """Return upstream commit, version, license, overlap stats, and category counts."""
    catalog = get_maigret_catalog()
    eligible = catalog.select_eligible_sites(
        include_nsfw=include_nsfw,
        exclude_overlaps=exclude_overlaps,
        include_engines_sites=include_engines,
    )
    return {
        "engine_id": MAIGRET_ENGINE_ID,
        "upstream_repo": catalog.upstream_repo,
        "upstream_commit_sha": catalog.upstream_commit_sha,
        "upstream_commit_date": catalog.upstream_commit_date,
        "dataset_version": catalog.dataset_version,
        "imported_at": catalog.imported_at,
        "license": catalog.license,
        "license_notice": catalog.license_notice,
        "sha256": catalog.sha256,
        "total_imported": catalog.total_imported,
        "valid_enabled": catalog.valid_count,
        "direct_unique_default": catalog.direct_unique_default_count,
        "all_unique_default": catalog.all_unique_default_count,
        "eligible_with_filters": len(eligible),
        "overlap_sherlock": catalog.overlap_sherlock_count,
        "overlap_whatsmyname": catalog.overlap_whatsmyname_count,
        "nsfw_sites": catalog.nsfw_count,
        "categories_order": list(SHERLOCK_CATEGORIES),
        "category_counts": catalog.category_counts(
            include_nsfw=include_nsfw,
            exclude_overlaps=exclude_overlaps,
            include_engines_sites=include_engines,
        ),
    }


@router.get("/sites")
async def list_maigret_sites(
    category: str | None = Query(default=None),
    include_nsfw: bool = Query(default=False),
    exclude_overlaps: bool = Query(default=True),
    include_engines: bool = Query(default=False),
    search: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List vendored Maigret sites with overlap/category filters and runtime health."""
    catalog = get_maigret_catalog()
    q = (search or "").strip().lower()
    eligible = catalog.select_eligible_sites(
        include_nsfw=include_nsfw,
        exclude_overlaps=exclude_overlaps,
        include_engines_sites=include_engines,
        categories=[category] if category else None,
    )
    filtered = []
    for site in eligible:
        if (
            q
            and q not in site.site_name.lower()
            and q not in site.homepage.lower()
            and not any(q in t.lower() for t in site.tags)
        ):
            continue
        health = get_maigret_site_health_state(site.source_id)
        filtered.append(
            site.to_registry_dict(
                last_health_check_at=health.get("last_health_check_time"),
                last_execution_status=health.get("last_execution_status"),
            )
        )

    total = len(filtered)
    items = filtered[offset : offset + limit]
    return {
        "engine_id": MAIGRET_ENGINE_ID,
        "dataset_version": catalog.dataset_version,
        "upstream_commit_sha": catalog.upstream_commit_sha,
        "total_imported": catalog.total_imported,
        "direct_unique_default": catalog.direct_unique_default_count,
        "total_matching": total,
        "limit": limit,
        "offset": offset,
        "sites": items,
    }


@router.get("/report/{investigation_id}")
async def get_maigret_investigation_report(
    investigation_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> dict[str, Any]:
    """Return Maigret execution accounting and per-site results for an investigation."""
    rec = await storage.get_investigation(investigation_id)
    if isinstance(rec, dict):
        exec_report = rec.get("maigret_execution")
        if isinstance(exec_report, dict):
            return dict(exec_report)

    cached = get_last_maigret_report(investigation_id)
    if cached is not None:
        return cached
    raise HTTPException(
        status_code=404,
        detail=f"No Maigret execution report found for investigation {investigation_id}.",
    )
