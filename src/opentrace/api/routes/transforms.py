"""Maltego-style Single-Node OSINT Transform Catalog & Execution API."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from opentrace.api.schemas.common import TargetType
from opentrace.core.correlation import extract_entities
from opentrace.core.pivot_engine import extract_pivot_candidates, select_high_signal_pivot_modules
from opentrace.modules.registry import get_default_registry

router = APIRouter(prefix="/transforms", tags=["transforms"])


def _normalize_target_type(raw: str) -> TargetType:
    low = raw.strip().lower()
    if low == "domain":
        return TargetType.web
    try:
        return TargetType(low)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Unsupported entity type: {raw}") from exc


class TransformRunRequest(BaseModel):
    """Request to run a single OSINT transform module on one canvas node."""

    entity_type: str = Field(..., min_length=2, max_length=32)
    value: str = Field(..., min_length=1, max_length=254)
    module_id: str = Field(..., min_length=2, max_length=120)


@router.get("/catalog")
async def get_transforms_catalog() -> dict[str, Any]:
    """Return high-signal Maltego-style transforms grouped by entity type (plus custom no-code sources)."""
    reg = get_default_registry()
    catalog: dict[str, list[dict[str, str]]] = {}

    for t_type in (
        TargetType.username,
        TargetType.email,
        TargetType.phone,
        TargetType.web,
        TargetType.ip,
        TargetType.name,
    ):
        mods = list(select_high_signal_pivot_modules(reg, t_type))
        seen_ids = {m.metadata.id for m in mods}
        # Include any active analyst-defined custom.* sources for this target type
        for m in reg.list_for_target(t_type):
            if m.metadata.id.startswith("custom.") and m.metadata.id not in seen_ids:
                mods.append(m)
                seen_ids.add(m.metadata.id)
        # Also include top IP modules if IP had no preferred list
        if t_type == TargetType.ip and not mods:
            mods = reg.list_for_target(TargetType.ip)[:8]

        key = "domain" if t_type == TargetType.web else t_type.value
        catalog[key] = [
            {
                "module_id": m.metadata.id,
                "name": m.metadata.name,
                "category": m.metadata.category,
                "description": m.metadata.description[:140],
            }
            for m in mods
        ]

    return {"catalog": catalog}


@router.post("/run")
async def run_single_node_transform(payload: TransformRunRequest) -> dict[str, Any]:
    """Execute one OSINT transform on a single canvas node and return newly discovered child nodes."""
    t_type = _normalize_target_type(payload.entity_type)
    reg = get_default_registry()
    mod = reg.get(payload.module_id)
    if mod is None:
        raise HTTPException(
            status_code=404, detail=f"Transform module '{payload.module_id}' not found."
        )

    if t_type not in mod.metadata.supported_targets:
        raise HTTPException(
            status_code=400,
            detail=f"Module '{payload.module_id}' does not support entity type '{t_type.value}'.",
        )

    clean_val = payload.value.strip()
    ctx: dict[str, Any] = {
        "investigation_id": "canvas-transform",
        "target_type": t_type.value,
        "observed_at": datetime.now(UTC).isoformat(),
        "enable_username_permutations": True,
    }

    t0 = time.perf_counter()
    try:
        raw_findings = await asyncio.wait_for(mod.run(clean_val, ctx), timeout=15.0)
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="Transform execution timed out (15s).") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Transform failed: {exc}") from exc

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    findings = raw_findings if isinstance(raw_findings, list) else []

    searched: set[tuple[str, str]] = {
        (t_type.value, clean_val if t_type == TargetType.phone else clean_val.lower())
    }
    discovered_nodes: list[dict[str, str]] = []
    seen_nodes: set[tuple[str, str]] = set()

    def _push_node(ntype: str, nval: str, label: str, relation: str) -> None:
        norm_type = "domain" if ntype == "web" else ntype
        key = (norm_type, nval.lower() if norm_type != "phone" else nval)
        if key in seen_nodes or (t_type.value, clean_val.lower()) == (ntype, nval.lower()):
            return
        seen_nodes.add(key)
        discovered_nodes.append(
            {
                "type": norm_type,
                "value": nval,
                "label": label,
                "relation": relation,
            }
        )

    # 1. Extract high-signal pivot candidates (emails, domains, phones, handles)
    for cand in extract_pivot_candidates(findings, searched, source_hop=0, max_candidates=12):
        _push_node(cand.target_type.value, cand.value, cand.value, cand.reason)

    # 2. Extract typed entities (external_id, profile_url, ip, name, etc.)
    for ent in extract_entities(findings):
        if ent.value.lower() == clean_val.lower():
            continue
        _push_node(ent.type, ent.value, ent.display_label or ent.value, f"via {mod.metadata.name}")

    return {
        "module_id": mod.metadata.id,
        "module_name": mod.metadata.name,
        "source_entity": {"type": payload.entity_type, "value": clean_val},
        "elapsed_ms": elapsed_ms,
        "findings_count": len(findings),
        "discovered_nodes": discovered_nodes[:16],
        "findings": findings[:10],
    }
