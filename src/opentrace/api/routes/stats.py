"""Platform investigation statistics and source coverage telemetry."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from opentrace.api.dependencies import (
    get_app_settings,
    get_investigation_user,
    get_registry,
    get_storage,
)
from opentrace.config import Settings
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
    adapters_by_category: dict[str, int] = Field(default_factory=dict)
    requires_api_key_count: int
    category_coverage: dict[str, dict[str, int]] = {}
    # Extended live telemetry for Overview & Analytics (non-breaking defaults)
    investigations_by_status: dict[str, int] = Field(default_factory=dict)
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    findings_by_category: dict[str, int] = Field(default_factory=dict)
    avg_confidence_pct: float = 0.0
    active_sources_count: int = 0
    degraded_sources_count: int = 0
    disabled_sources_count: int = 0
    missing_credentials_count: int = 0
    daily_investigations_90d: list[dict[str, Any]] = Field(default_factory=list)
    top_sources_hit_rate: list[dict[str, Any]] = Field(default_factory=list)
    recent_activity: list[dict[str, Any]] = Field(default_factory=list)
    supported_target_types: list[str] = Field(default_factory=list)
    storage_mode: str = "sqlite"
    environment: str = "development"


@router.get("", response_model=PlatformStatsResponse)
async def get_platform_stats(
    storage: Annotated[StorageBackend, Depends(get_storage)],
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> PlatformStatsResponse:
    """Return high-level statistics across all investigations and source catalog."""
    user_id = user["id"] if user else None
    investigations = await storage.list_investigations(limit=1000, user_id=user_id)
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
    mod_category_map = {m.metadata.id: m.metadata.category for m in all_mods}

    adapters_by_target: dict[str, int] = {}
    adapters_by_status: dict[str, int] = {}
    adapters_by_category: dict[str, int] = {}
    category_coverage: dict[str, dict[str, int]] = {}
    requires_key_count = 0
    active_count = 0
    disabled_count = 0
    missing_cred_count = 0

    for mod in all_mods:
        is_en = registry.is_enabled(mod.metadata.id)
        is_cfg = mod.is_configured()
        eff_status = mod.effective_status() if is_en else "disabled"
        adapters_by_status[eff_status] = adapters_by_status.get(eff_status, 0) + 1
        cat_name = mod.metadata.category or "general"
        adapters_by_category[cat_name] = adapters_by_category.get(cat_name, 0) + 1
        if mod.metadata.requires_api_key:
            requires_key_count += 1
        if not is_en:
            disabled_count += 1
        elif mod.metadata.requires_api_key and not is_cfg:
            missing_cred_count += 1
        elif eff_status == "implemented":
            active_count += 1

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
            if eff_status == "implemented" and is_en:
                cov["operational"] += 1
            if mod.metadata.requires_api_key:
                cov["needs_credentials"] += 1
            if not is_en:
                cov["disabled"] += 1

    # Aggregate real investigation & finding metrics
    inv_by_status: dict[str, int] = {}
    findings_by_status: dict[str, int] = {}
    findings_by_category: dict[str, int] = {}
    conf_scores: list[int] = []
    source_stats: dict[str, dict[str, int]] = {}

    now_utc = datetime.now(UTC).date()
    day_counts: dict[str, int] = {
        (now_utc - timedelta(days=offset)).isoformat(): 0 for offset in range(89, -1, -1)
    }

    for inv in investigations:
        ist = str(inv.get("status", "unknown"))
        inv_by_status[ist] = inv_by_status.get(ist, 0) + 1
        raw_created = str(inv.get("created_at", ""))[:10]
        if raw_created in day_counts:
            day_counts[raw_created] += 1

        for f in inv.get("findings", []):
            fst = str(f.get("status", "unknown"))
            findings_by_status[fst] = findings_by_status.get(fst, 0) + 1
            mod_id = str(f.get("module_id") or "")
            cat = mod_category_map.get(mod_id) or str(f.get("target_type") or "general")
            if fst in ("found", "info"):
                findings_by_category[cat] = findings_by_category.get(cat, 0) + 1
                conf = str(f.get("confidence", "medium")).lower()
                conf_scores.append(100 if conf == "high" else (70 if conf == "medium" else 40))

            sname = str(f.get("source_name") or mod_id or "Unknown")
            rec = source_stats.setdefault(sname, {"attempts": 0, "hits": 0})
            rec["attempts"] += 1
            if fst in ("found", "info"):
                rec["hits"] += 1

    avg_conf = round(sum(conf_scores) / len(conf_scores), 1) if conf_scores else 0.0
    scored_sources = [
        (
            round(st["hits"] * 100.0 / st["attempts"], 1),
            st["hits"],
            st["attempts"],
            name,
        )
        for name, st in source_stats.items()
        if st["attempts"] > 0
    ]
    scored_sources.sort(reverse=True)
    top_sources: list[dict[str, Any]] = [
        {
            "source_name": name,
            "attempts": attempts,
            "hits": hits,
            "hit_rate_pct": rate,
        }
        for rate, hits, attempts, name in scored_sources[:8]
    ]

    audit_events = await storage.list_audit_events(user_id=user_id, limit=8)
    recent_activity = [
        {
            "id": ev.get("id", ""),
            "action": ev.get("action", ""),
            "actor": (ev.get("details") or {}).get("actor") or ev.get("user_id") or "system",
            "object": (ev.get("details") or {}).get("object")
            or (ev.get("details") or {}).get("email")
            or "",
            "created_at": ev.get("created_at", ""),
        }
        for ev in audit_events
    ]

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
        adapters_by_category=adapters_by_category,
        requires_api_key_count=requires_key_count,
        category_coverage=category_coverage,
        investigations_by_status=inv_by_status,
        findings_by_status=findings_by_status,
        findings_by_category=findings_by_category,
        avg_confidence_pct=avg_conf,
        active_sources_count=active_count,
        degraded_sources_count=0,
        disabled_sources_count=disabled_count,
        missing_credentials_count=missing_cred_count,
        daily_investigations_90d=[{"date": d, "count": c} for d, c in day_counts.items()],
        top_sources_hit_rate=top_sources,
        recent_activity=recent_activity,
        supported_target_types=sorted(adapters_by_target.keys()),
        storage_mode=settings.storage_mode,
        environment=settings.environment,
    )
