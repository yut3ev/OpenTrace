"""FastAPI routes for the No-Code Custom OSINT Source Builder."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from opentrace.core.custom_sources import (
    CustomSourceSpec,
    DynamicCustomSourceModule,
    delete_custom_source,
    list_custom_sources,
    run_custom_source_sandbox_test,
    save_custom_source,
)
from opentrace.modules.registry import get_default_registry

router = APIRouter(prefix="/custom-sources", tags=["custom-sources"])


class CustomSourceTestRequest(BaseModel):
    """Request to run a live sandbox test of a custom OSINT source spec before or after saving."""

    spec: CustomSourceSpec
    sample_target: str = Field(..., min_length=1, max_length=200)


@router.get("")
async def get_custom_sources() -> dict[str, Any]:
    """List all persisted custom no-code OSINT sources."""
    specs = list_custom_sources()
    return {
        "count": len(specs),
        "sources": [s.model_dump(mode="json") for s in specs],
    }


@router.post("")
async def upsert_custom_source(spec: CustomSourceSpec) -> dict[str, Any]:
    """Save a custom OSINT source and register it live into the unified ModuleRegistry."""
    saved = save_custom_source(spec)
    reg = get_default_registry()
    reg.upsert(DynamicCustomSourceModule(saved))
    reg.set_enabled(saved.id, saved.enabled)
    return {
        "status": "saved",
        "source": saved.model_dump(mode="json"),
        "registered_in_engine": reg.get(saved.id) is not None,
    }


@router.delete("/{source_id}")
async def remove_custom_source(source_id: str) -> dict[str, Any]:
    """Delete a custom OSINT source from disk and unregister it from the live engine."""
    removed = delete_custom_source(source_id)
    if not removed:
        raise HTTPException(status_code=404, detail=f"Custom source '{source_id}' not found.")
    norm = source_id.strip().lower()
    if not norm.startswith("custom."):
        norm = f"custom.{norm}"
    get_default_registry().unregister(norm)
    return {"status": "deleted", "source_id": norm}


@router.post("/test")
async def sandbox_test_custom_source(payload: CustomSourceTestRequest) -> dict[str, Any]:
    """Run a live SSRF-protected test of a custom OSINT source spec against a sample target."""
    return await run_custom_source_sandbox_test(payload.spec, payload.sample_target)
