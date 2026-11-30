"""Platform investigation statistics and source coverage telemetry."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from opentrace.api.dependencies import get_registry, get_storage
from opentrace.modules.manifest import load_manifest
from opentrace.modules.registry import ModuleRegistry
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/stats", tags=["stats"])


class PlatformStatsResponse(BaseModel):
    """Aggregate statistics for investigations and source coverage."""

    total_investigations: int
    total_findings: int
    total_manifest_sources: int
    total_active_modules: int
    sources_by_status: dict[str, int]
    sources_by_category: dict[str, int]
    sources_by_target: dict[str, int]
    adapters_by_target: dict[str, int]
    adapters_by_status: dict[str, int]
    requires_api_key_count: int
    category_coverage: dict[str, dict[str, int]] = {}


@router.get("", response_model=PlatformStatsResponse)
async def get_platform_stats(
    storage: Annotated[StorageBackend, Depends(get_storage)],
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
) -> PlatformStatsResponse:
    """Return high-level statistics across all investigations and source catalog."""
    investigations = await storage.list_investigations(limit=1000)
    total_findings = sum(len(inv.get("findings", [])) for inv in investigations)

    manifest_sources = load_manifest()
    sources_by_status: dict[str, int] = {}
    sources_by_category: dict[str, int] = {}
    sources_by_target: dict[str, int] = {}

    for s in manifest_sources:
        sources_by_status[s.status] = sources_by_status.get(s.status, 0) + 1
        sources_by_category[s.category] = sources_by_category.get(s.category, 0) + 1

    canonical_counts = registry.get_canonical_source_counts()
    for t, c in canonical_counts.items():
        sources_by_target[t] = c

    all_mods = registry.list_all()
    adapters_by_target: dict[str, int] = {}
    adapters_by_status: dict[str, int] = {}
    category_coverage: dict[str, dict[str, int]] = {}
    requires_key_count = 0
    for mod in all_mods:
        eff_status = mod.effective_status()
        adapters_by_status[eff_status] = adapters_by_status.get(eff_status, 0) + 1
        if mod.metadata.requires_api_key:
            requires_key_count += 1
        for t in mod.metadata.supported_targets:
            t_val = t.value
            adapters_by_target[t_val] = adapters_by_target.get(t_val, 0) + 1
            cov = category_coverage.setdefault(
                t_val,
                {
                    "unique_sources": canonical_counts.get(t_val, 0),
                    "executable_modules": 0,
                    "operational": 0,
                    "needs_credentials": 0,
                    "disabled": 0,
                },
            )
            cov["executable_modules"] += 1
            if eff_status == "implemented" and mod.metadata.enabled:
                cov["operational"] += 1
            if mod.metadata.requires_api_key:
                cov["needs_credentials"] += 1
            if not mod.metadata.enabled:
                cov["disabled"] += 1

    return PlatformStatsResponse(
        total_investigations=len(investigations),
        total_findings=total_findings,
        total_manifest_sources=max(len(manifest_sources), sum(canonical_counts.values())),
        total_active_modules=len(all_mods),
        sources_by_status=sources_by_status,
        sources_by_category=sources_by_category,
        sources_by_target=sources_by_target,
        adapters_by_target=adapters_by_target,
        adapters_by_status=adapters_by_status,
        requires_api_key_count=requires_key_count,
        category_coverage=category_coverage,
    )
