"""Module discovery and capability inspection endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from opentrace.api.dependencies import get_registry
from opentrace.modules.registry import ModuleRegistry

router = APIRouter(prefix="/modules", tags=["modules"])


class ModuleInfoResponse(BaseModel):
    """Module capability and status descriptor."""

    id: str
    name: str
    version: str
    supported_targets: list[str]
    enabled: bool
    implementation_status: str
    source: str
    limitations: list[str]
    category: str = "general"
    access_type: str = "public_web"
    requires_api_key: bool = False
    is_configured: bool = True


@router.get("", response_model=list[ModuleInfoResponse])
async def list_modules(
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
) -> list[ModuleInfoResponse]:
    """List all registered OSINT modules and their implementation status."""
    result: list[ModuleInfoResponse] = []
    for mod in registry.list_all():
        meta = mod.metadata
        enabled = registry.is_enabled(meta.id)
        result.append(
            ModuleInfoResponse(
                id=meta.id,
                name=meta.name,
                version=meta.version,
                supported_targets=[t.value for t in meta.supported_targets],
                enabled=enabled,
                implementation_status=mod.effective_status() if enabled else "disabled",
                source=meta.source_name,
                limitations=meta.limitations,
                category=meta.category,
                access_type=meta.access_type,
                requires_api_key=meta.requires_api_key,
                is_configured=mod.is_configured(),
            )
        )
    return result
