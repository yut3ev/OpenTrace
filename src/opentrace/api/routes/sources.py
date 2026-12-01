"""Source catalog and discovery endpoints querying manifest and active registry."""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from opentrace.api.dependencies import get_investigation_user, get_registry
from opentrace.core.direct_search import DirectSearchCatalog
from opentrace.modules.manifest import get_source_manifest_entry, load_manifest
from opentrace.modules.registry import ModuleRegistry
from opentrace.modules.usernames.gosearch_provider import GoSearchProvider

router = APIRouter(prefix="/sources", tags=["sources"])


def _extract_domain(url: str | None) -> str | None:
    if not url:
        return None
    try:
        netloc = urlsplit(url).netloc
        if ":" in netloc:
            netloc = netloc.split(":")[0]
        return netloc or None
    except Exception:
        return None


def _infer_provider_and_engine(source_id: str) -> tuple[str, str]:
    sid = source_id.lower()
    if "wmn" in sid or "whatsmyname" in sid:
        return "WhatsMyName", "wmn"
    if "gitleak" in sid:
        return "GitLeak", "gitleak"
    if "sherlock" in sid:
        return "Sherlock", "sherlock"
    if "maigret" in sid:
        return "Maigret", "maigret"
    if "gosearch" in sid:
        return "GoSearch", "gosearch"
    if sid.startswith("phone."):
        return "OpenTrace Telephony", "native_phone"
    if sid.startswith("name.") or sid.startswith("people."):
        return "OpenTrace Person & Entity", "entity_search"
    if sid.startswith("web."):
        return "OpenTrace Web & DNS", "web_audit"
    if sid.startswith("ip."):
        return "OpenTrace IP & ASN", "ip_intel"
    if sid.startswith("telegram."):
        return "OpenTrace Telegram", "telegram_intel"
    if sid.startswith("breach."):
        return "OpenTrace Breach Intelligence", "breach_intel"
    if "xposedornot" in sid:
        return "XposedOrNot", "xposedornot"
    if sid.startswith("email."):
        return "OpenTrace Email Intelligence", "email_intel"
    return "OpenTrace Core", "native"


class SourceResponse(BaseModel):
    """Manifest source descriptor augmented with runtime registration state."""

    id: str
    name: str
    category: str
    target_type: str
    access_type: str
    source_url: str
    status: str
    capabilities: list[str]
    description: str
    limitations: list[str]
    api_url: str | None = None
    is_active: bool = False
    enabled: bool = True
    requires_api_key: bool = False
    is_configured: bool = True
    health_state: str = "active"
    canonical_domain: str | None = None
    provider: str | None = None
    execution_engine: str | None = None


@router.get("", response_model=list[SourceResponse])
async def list_sources(
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
    status: Annotated[str | None, Query(description="Filter by manifest status")] = None,
    category: Annotated[str | None, Query(description="Filter by category")] = None,
    target_type: Annotated[str | None, Query(description="Filter by target type")] = None,
    search: Annotated[
        str | None, Query(description="Search filter for name, id, description, or domain")
    ] = None,
) -> list[SourceResponse]:
    """List all sources defined in the manifest, including active and planned."""
    manifest_sources = load_manifest()
    registered_map = {m.metadata.id: m for m in registry.list_all()}
    registered_ids = set(registered_map.keys())
    manifest_ids = {s.id for s in manifest_sources}

    results: list[SourceResponse] = []
    for s in manifest_sources:
        target_str = s.target_type
        if s.id.startswith("telegram.") or s.category.lower() == "telegram":
            target_str = "telegram"

        if status and s.status.lower() != status.lower():
            continue
        if category and s.category.lower() != category.lower():
            continue
        if target_type and target_str.lower() != target_type.lower():
            continue

        prov, eng = _infer_provider_and_engine(s.id)
        if s.id in registered_map:
            mod = registered_map[s.id]
            engine_str = ""
            if hasattr(mod, "get_originating_engine") and callable(mod.get_originating_engine):
                try:
                    engine_str = mod.get_originating_engine()
                except Exception:
                    pass
            if not engine_str and hasattr(mod, "originating_engine"):
                engine_str = getattr(mod, "originating_engine", "")
            if not engine_str:
                mod_module = getattr(mod, "__module__", "")
                if "sherlock" in mod_module:
                    engine_str = "sherlock"

            if "sherlock" in engine_str:
                prov, eng = "Sherlock", "sherlock"
            elif "whatsmyname" in engine_str or "wmn" in engine_str:
                prov, eng = "WhatsMyName", "wmn"
            elif "maigret" in engine_str:
                prov, eng = "Maigret", "maigret"
            elif "gosearch" in engine_str:
                prov, eng = "GoSearch", "gosearch"
            elif "blackbird" in engine_str:
                prov, eng = "Blackbird", "blackbird"
            elif "user_scanner" in engine_str:
                prov, eng = "UserScanner", "user_scanner"

        mod_obj = registered_map.get(s.id)
        is_enabled = registry.is_enabled(s.id) if mod_obj else False
        req_key = (
            mod_obj.metadata.requires_api_key if mod_obj else (s.access_type == "requires_api_key")
        )
        is_cfg = mod_obj.is_configured() if mod_obj else (not req_key)
        if mod_obj:
            h_state = (
                "disabled"
                if not is_enabled
                else ("missing_credentials" if (req_key and not is_cfg) else "active")
            )
        else:
            h_state = "planned" if s.status == "planned" else "unavailable"

        results.append(
            SourceResponse(
                id=s.id,
                name=s.name,
                category=s.category,
                target_type=target_str,
                access_type=s.access_type,
                source_url=s.source_url,
                status=s.status,
                capabilities=s.capabilities,
                description=s.description,
                limitations=s.limitations,
                api_url=s.api_url,
                is_active=(s.id in registered_ids) and is_enabled,
                enabled=is_enabled if mod_obj else False,
                requires_api_key=req_key,
                is_configured=is_cfg,
                health_state=h_state,
                canonical_domain=_extract_domain(s.source_url),
                provider=prov,
                execution_engine=eng,
            )
        )

    for mod in registry.list_all():
        meta = mod.metadata
        if meta.id in manifest_ids:
            continue
        target_str = meta.supported_targets[0].value if meta.supported_targets else "username"
        if meta.id.startswith("telegram.") or meta.category.lower() == "telegram":
            target_str = "telegram"

        is_enabled = registry.is_enabled(meta.id)
        is_cfg = mod.is_configured()
        mod_status = (
            "requires_api_key"
            if meta.requires_api_key
            else ("implemented" if is_enabled else "disabled")
        )
        if status:
            s_low = status.lower()
            if s_low in ("active", "operational"):
                if not is_enabled:
                    continue
            elif s_low != mod_status:
                continue

        if category and meta.category.lower() != category.lower():
            continue
        if target_type and target_str.lower() != target_type.lower():
            continue

        engine_str = ""
        if hasattr(mod, "get_originating_engine") and callable(mod.get_originating_engine):
            try:
                engine_str = mod.get_originating_engine()
            except Exception:
                pass
        if not engine_str and hasattr(mod, "originating_engine"):
            engine_str = getattr(mod, "originating_engine", "")
        if not engine_str:
            mod_module = getattr(mod, "__module__", "")
            if "sherlock" in mod_module:
                engine_str = "sherlock"

        if "sherlock" in engine_str:
            prov, eng = "Sherlock", "sherlock"
        elif "whatsmyname" in engine_str or "wmn" in engine_str:
            prov, eng = "WhatsMyName", "wmn"
        elif "maigret" in engine_str:
            prov, eng = "Maigret", "maigret"
        elif "gosearch" in engine_str:
            prov, eng = "GoSearch", "gosearch"
        elif "blackbird" in engine_str:
            prov, eng = "Blackbird", "blackbird"
        elif "user_scanner" in engine_str:
            prov, eng = "UserScanner", "user_scanner"
        else:
            prov, eng = _infer_provider_and_engine(meta.id)

        h_state = (
            "disabled"
            if not is_enabled
            else ("missing_credentials" if (meta.requires_api_key and not is_cfg) else "active")
        )
        domain = getattr(meta, "domain", None) or _extract_domain(meta.source_url)
        results.append(
            SourceResponse(
                id=meta.id,
                name=meta.name,
                category=meta.category,
                target_type=target_str,
                access_type=meta.access_type,
                source_url=meta.source_url or "",
                status=mod_status,
                capabilities=[t.value for t in meta.supported_targets],
                description=meta.description,
                limitations=meta.limitations,
                api_url=None,
                is_active=is_enabled,
                enabled=is_enabled,
                requires_api_key=meta.requires_api_key,
                is_configured=is_cfg,
                health_state=h_state,
                canonical_domain=domain,
                provider=prov,
                execution_engine=eng,
            )
        )

    if search:
        q = search.lower().strip()
        results = [
            r
            for r in results
            if q in r.name.lower()
            or q in r.id.lower()
            or q in r.description.lower()
            or (r.canonical_domain and q in r.canonical_domain.lower())
            or (r.provider and q in r.provider.lower())
        ]

    return results


@router.get("/health/summary")
async def get_sources_health_summary(
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
) -> dict[str, Any]:
    """Retrieve operational health summary for all registered active sources."""
    all_mods = registry.list_all()
    health_results: list[dict[str, Any]] = []
    for mod in all_mods:
        health_results.append(await mod.health_check())

    return {
        "total_active_sources": len(all_mods),
        "healthy_count": sum(1 for h in health_results if h.get("status") == "healthy"),
        "free_count": sum(1 for h in health_results if h.get("is_free", True)),
        "requires_key_count": sum(1 for h in health_results if h.get("requires_api_key", False)),
        "sources": health_results,
    }


class GoSearchToggleRequest(BaseModel):
    enabled: bool


@router.get("/gosearch")
async def get_gosearch_details(
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
) -> dict[str, Any]:
    """Return GoSearch external provider installation, version, coverage, and run telemetry."""
    try:
        mod = registry.get("username.gosearch")
        if isinstance(mod, GoSearchProvider):
            return mod.get_provider_details()
        return GoSearchProvider().get_provider_details()
    except Exception:
        raise HTTPException(
            status_code=500, detail="Failed to retrieve GoSearch provider details."
        ) from None


@router.patch("/gosearch")
async def toggle_gosearch_provider(
    payload: GoSearchToggleRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
) -> dict[str, Any]:
    """Enable or disable GoSearch external provider at runtime."""
    try:
        mod = registry.get("username.gosearch")
        if isinstance(mod, GoSearchProvider):
            mod.set_enabled(payload.enabled)
            return mod.get_provider_details()
        raise HTTPException(status_code=404, detail="GoSearch provider is not registered.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Failed to toggle GoSearch provider.") from None


class SourceToggleRequest(BaseModel):
    enabled: bool


@router.patch("/{source_id}")
async def toggle_source_enabled(
    source_id: str,
    payload: SourceToggleRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)],
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
) -> dict[str, Any]:
    """Enable or disable any registered source adapter at runtime."""
    if not registry.set_enabled(source_id, payload.enabled):
        raise HTTPException(status_code=404, detail=f"Active module '{source_id}' not found.")
    return {
        "id": source_id,
        "enabled": registry.is_enabled(source_id),
    }


@router.get("/{source_id}/health")
async def get_source_health(
    source_id: str,
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
) -> dict[str, Any]:
    """Perform runtime health check for a specific source adapter."""
    mod = registry.get(source_id)
    if not mod:
        raise HTTPException(status_code=404, detail=f"Active module '{source_id}' not found.")
    return await mod.health_check()


class DirectSearchSourceSchema(BaseModel):
    id: str
    source_name: str
    category: str
    official_url: str
    what_it_adds: str
    integration_mode: str
    login_requirement: str
    priority: str
    decision: str
    verification_state: str
    safety_and_implementation_notes: str
    supported_input_types: list[str]
    query_template: str | None = None
    is_direct_search: bool = True
    is_rejected: bool = False


class DirectSearchLinkResponse(BaseModel):
    id: str
    title: str
    category: str
    direct_url: str
    official_url: str
    login_requirement: str
    priority: str
    integration_mode: str
    is_manual: bool = True
    notice: str


@router.get("/direct-search", response_model=list[DirectSearchSourceSchema])
async def list_direct_search_sources(
    target_type: Annotated[str | None, Query(description="Filter by supported target type")] = None,
    category: Annotated[str | None, Query(description="Filter by category")] = None,
    priority: Annotated[str | None, Query(description="Filter by priority (P0, P1, P2)")] = None,
    search: Annotated[str | None, Query(description="Keyword search in title/notes")] = None,
    include_rejected: Annotated[bool, Query(description="Include rejected sources")] = False,
) -> list[DirectSearchSourceSchema]:
    """List curated 100-source Direct Search catalog entries."""
    catalog = DirectSearchCatalog.get_instance()
    items = catalog.list_sources(
        target_type=target_type,
        category=category,
        priority=priority,
        search=search,
        include_rejected=include_rejected,
    )
    return [DirectSearchSourceSchema(**s.to_dict()) for s in items]


@router.get("/direct-search/links", response_model=list[DirectSearchLinkResponse])
async def get_direct_search_links(
    target: Annotated[str, Query(description="Target identifier (email, username, domain, etc.)")],
    target_type: Annotated[str, Query(description="Target type (email, username, domain, etc.)")],
    limit: Annotated[int, Query(description="Maximum links to return", ge=1, le=50)] = 20,
) -> list[DirectSearchLinkResponse]:
    """Generate safe, pre-formatted direct search links for manual lookup on official provider sites."""
    catalog = DirectSearchCatalog.get_instance()
    links = catalog.build_search_links(target=target, target_type=target_type, limit=limit)
    return [DirectSearchLinkResponse(**link) for link in links]


@router.get("/direct-search/summary")
async def get_direct_search_summary() -> dict[str, Any]:
    """Return summary metrics for the curated 100-source expansion package."""
    catalog = DirectSearchCatalog.get_instance()
    return catalog.get_summary()


@router.get("/{source_id}", response_model=SourceResponse)
async def get_source(
    source_id: str,
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
) -> SourceResponse:
    """Retrieve details for a specific source by ID."""
    entry = get_source_manifest_entry(source_id)
    if not entry:
        # Fall back to active registry
        mod = registry.get(source_id)
        if not mod:
            raise HTTPException(status_code=404, detail=f"Source '{source_id}' not found.")
        meta = mod.metadata
        prov, eng = _infer_provider_and_engine(meta.id)
        domain = getattr(meta, "domain", None) or _extract_domain(meta.source_url)
        mod_status = (
            "requires_api_key"
            if meta.requires_api_key
            else ("implemented" if meta.enabled else "disabled")
        )
        return SourceResponse(
            id=meta.id,
            name=meta.name,
            category=getattr(meta, "category", "general"),
            target_type=meta.supported_targets[0].value if meta.supported_targets else "unknown",
            access_type=getattr(meta, "access_type", "public_web"),
            source_url=meta.source_url or "",
            status=mod_status,
            capabilities=["active_module"],
            description=meta.description,
            limitations=meta.limitations,
            is_active=meta.enabled,
            canonical_domain=domain,
            provider=prov,
            execution_engine=eng,
        )

    registered_ids = {m.metadata.id for m in registry.list_all()}
    prov, eng = _infer_provider_and_engine(entry.id)
    return SourceResponse(
        id=entry.id,
        name=entry.name,
        category=entry.category,
        target_type=entry.target_type,
        access_type=entry.access_type,
        source_url=entry.source_url,
        status=entry.status,
        capabilities=entry.capabilities,
        description=entry.description,
        limitations=entry.limitations,
        api_url=entry.api_url,
        is_active=entry.id in registered_ids,
        canonical_domain=_extract_domain(entry.source_url),
        provider=prov,
        execution_engine=eng,
    )
