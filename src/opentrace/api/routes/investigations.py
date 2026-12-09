"""Investigation endpoints including creation, listing, retrieval, deletion, SSE events, and retry."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from opentrace.api.dependencies import (
    get_event_bus,
    get_investigation_user,
    get_orchestrator,
    get_storage,
)
from opentrace.api.schemas.investigation import InvestigationRequest, InvestigationResponse
from opentrace.core.errors import InvestigationNotFoundError
from opentrace.core.events import Event, EventBus
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/investigations", tags=["investigations"])


async def _log_inv_audit(
    storage: StorageBackend, user: dict[str, Any] | None, action: str, target_obj: str
) -> None:
    try:
        await storage.create_audit_event(
            {
                "id": str(uuid.uuid4()),
                "user_id": user["id"] if user else None,
                "action": action,
                "ip_address": None,
                "created_at": datetime.now(UTC).isoformat(),
                "details": {
                    "actor": (user.get("name") or user.get("email")) if user else "system",
                    "object": target_obj,
                },
            }
        )
    except Exception:
        pass


@router.post("/dry-run")
async def dry_run_investigation(
    request: InvestigationRequest,
    orchestrator: Annotated[InvestigationOrchestrator, Depends(get_orchestrator)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Preview eligible sources and estimated runtime without sending external requests."""
    return orchestrator.dry_run(request)


@router.post("/stream", response_model=InvestigationResponse, status_code=202)
async def create_investigation_stream(
    request: InvestigationRequest,
    orchestrator: Annotated[InvestigationOrchestrator, Depends(get_orchestrator)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> InvestigationResponse:
    """Start an investigation asynchronously and return immediately for SSE streaming."""
    user_id = user["id"] if user else None
    resp = await orchestrator.start_investigation_async(request, user_id=user_id)
    target_lbl = (
        request.username
        or request.email
        or request.phone
        or request.name
        or request.web
        or request.ip
        or request.query
        or resp.id
    )
    await _log_inv_audit(storage, user, "investigation.run", str(target_lbl))
    return resp


@router.post("", response_model=InvestigationResponse, status_code=200)
@router.post("/search", response_model=InvestigationResponse, status_code=200)
async def create_investigation(
    request: InvestigationRequest,
    orchestrator: Annotated[InvestigationOrchestrator, Depends(get_orchestrator)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> InvestigationResponse:
    """Run an investigation or unified search across selected compatible modules."""
    user_id = user["id"] if user else None
    resp = await orchestrator.run_investigation(request, user_id=user_id)
    target_lbl = (
        request.username
        or request.email
        or request.phone
        or request.name
        or request.web
        or request.ip
        or request.query
        or resp.id
    )
    await _log_inv_audit(storage, user, "investigation.run", str(target_lbl))
    return resp


@router.get("", response_model=list[InvestigationResponse])
async def list_investigations(
    storage: Annotated[StorageBackend, Depends(get_storage)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> list[dict]:  # type: ignore[type-arg]
    """List recent investigations, scoped to current user if authenticated."""
    user_id = user["id"] if user else None
    return await storage.list_investigations(limit=limit, user_id=user_id)


@router.get("/{investigation_id}", response_model=InvestigationResponse)
async def get_investigation(
    investigation_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    orchestrator: Annotated[InvestigationOrchestrator, Depends(get_orchestrator)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict:  # type: ignore[type-arg]
    """Retrieve an investigation by UUID, isolated by user ownership, with live progress overlay."""
    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)
    return orchestrator.enrich_live_record(record)


@router.delete("/{investigation_id}")
async def delete_investigation(
    investigation_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, bool]:
    """Delete an investigation record with ownership verification."""
    user_id = user["id"] if user else None
    deleted = await storage.delete_investigation(investigation_id, user_id=user_id)
    if not deleted:
        raise InvestigationNotFoundError(investigation_id)
    return {"deleted": True}


@router.post("/{investigation_id}/retry", response_model=InvestigationResponse)
async def retry_investigation(
    investigation_id: str,
    orchestrator: Annotated[InvestigationOrchestrator, Depends(get_orchestrator)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> InvestigationResponse:
    """Retry failed, rate-limited, or unavailable sources for an investigation."""
    user_id = user["id"] if user else None
    return await orchestrator.retry_investigation(investigation_id, user_id=user_id)


@router.get("/{investigation_id}/events")
async def stream_events(
    investigation_id: str,
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> StreamingResponse:
    """Stream real-time investigation events via Server-Sent Events (SSE)."""
    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)

    queue: asyncio.Queue[Event | None] = asyncio.Queue()

    async def event_handler(event: Event) -> None:
        event_inv_id = str(event.data.get("investigation_id", ""))
        if event_inv_id == investigation_id:
            await queue.put(event)
            if event.type.value in ("investigation.completed", "investigation.cancelled"):
                await queue.put(None)  # Signal end of stream

    await event_bus.subscribe(event_handler)

    from collections.abc import AsyncGenerator

    async def event_generator() -> AsyncGenerator[str, None]:
        try:
            # If investigation is already completed or failed, emit current state and exit
            status = str(record.get("status", ""))
            if status in ("completed", "partial", "failed", "cancelled"):
                init_data = json.dumps({"status": status, "investigation_id": investigation_id})
                yield f"event: investigation.completed\ndata: {init_data}\n\n"
                return

            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    if event is None:
                        break
                    payload = json.dumps(
                        {
                            "type": event.type.value,
                            "timestamp": event.timestamp.isoformat(),
                            "data": event.data,
                        },
                        default=str,
                    )
                    yield f"event: {event.type.value}\ndata: {payload}\n\n"
                except TimeoutError:
                    # Heartbeat comment to keep SSE connection alive
                    yield ": ping\n\n"
        finally:
            await event_bus.unsubscribe(event_handler)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/{investigation_id}/cancel")
async def cancel_investigation(
    investigation_id: str,
    orchestrator: Annotated[InvestigationOrchestrator, Depends(get_orchestrator)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Cancel a running or queued investigation."""
    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)
    cancelled = await orchestrator.cancel_investigation(investigation_id)
    return {"investigation_id": investigation_id, "cancelled": cancelled}


@router.get("/{investigation_id}/findings")
async def get_investigation_findings(
    investigation_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    status: str | None = None,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> list[dict[str, Any]]:
    """Retrieve findings for an investigation with optional status filter."""
    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)
    findings = list(record.get("findings", []))
    if status:
        findings = [
            f for f in findings if f.get("status") == status or f.get("source_status") == status
        ]
    return findings


@router.get("/{investigation_id}/sources")
async def get_investigation_sources(
    investigation_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Retrieve source execution breakdown and metrics for an investigation."""
    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)
    summary = record.get("summary", {})
    return {
        "investigation_id": investigation_id,
        "module_statuses": summary.get("module_statuses", {}),
        "metrics": summary.get("metrics", {}),
    }


class GraphEditsPayload(BaseModel):
    """Analyst-curated custom nodes, links, and node label/note overrides."""

    customNodes: list[dict[str, Any]] = Field(default_factory=list)
    customLinks: list[dict[str, Any]] = Field(default_factory=list)
    overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)


@router.get("/{investigation_id}/graph")
async def get_investigation_graph_edits(
    investigation_id: str,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Retrieve persisted analyst graph edits (custom nodes, links, overrides)."""
    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)
    edits = record.get("graph_edits")
    if not isinstance(edits, dict):
        return {"customNodes": [], "customLinks": [], "overrides": {}}
    return {
        "customNodes": edits.get("customNodes") or [],
        "customLinks": edits.get("customLinks") or [],
        "overrides": edits.get("overrides") or {},
    }


@router.put("/{investigation_id}/graph")
async def save_investigation_graph_edits(
    investigation_id: str,
    payload: GraphEditsPayload,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Persist analyst graph edits (custom nodes, links, overrides) to storage."""
    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)
    edits_dict = payload.model_dump()
    record["graph_edits"] = edits_dict
    await storage.save_investigation(record, user_id=user_id)
    return edits_dict


class PivotExpandRequest(BaseModel):
    """Request to run an instant targeted pivot scan on a graph node."""

    value: str = Field(..., min_length=2, max_length=200)
    target_type: str | None = Field(default=None, max_length=32)


def _infer_pivot_target_type(val: str, explicit: str | None) -> str:
    if explicit in ("username", "email", "phone", "web", "ip", "name"):
        return explicit
    s = val.strip()
    if "@" in s:
        return "email"
    if s.startswith("+") or (s.replace("-", "").replace(" ", "").isdigit() and len(s) >= 7):
        return "phone"
    parts = s.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return "ip"
    if "." in s and " " not in s:
        return "web"
    return "username"


@router.post("/{investigation_id}/pivot")
async def pivot_expand_investigation(
    investigation_id: str,
    payload: PivotExpandRequest,
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Run fast targeted OSINT modules on a graph node and merge new findings into the investigation."""
    from opentrace.core.correlation import build_edges, extract_entities
    from opentrace.modules.crypto.wallet_intel import (
        extract_wallet_addresses,
        lookup_wallet_finding,
    )
    from opentrace.modules.registry import get_default_registry

    user_id = user["id"] if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise InvestigationNotFoundError(investigation_id)

    clean_val = payload.value.strip().lstrip("@")
    t_type = _infer_pivot_target_type(clean_val, payload.target_type)
    module_map: dict[str, tuple[str, ...]] = {
        "email": ("email.gravatar", "email.xposedornot", "email.protonmail_pks"),
        "web": ("web.crt_sh_certificates", "web.dns_records", "web.pdf_metadata"),
        "ip": ("ip.rdap_asn", "ip.ripestat_asn", "ip.shodan_internetdb"),
        "phone": ("phone.carrier_prefix", "phone.infoga_dorks"),
        "username": (
            "username.github",
            "username.gitleak",
            "username.gitlab",
            "username.memorylol",
            "username.protonmail_pgp",
        ),
    }

    reg = get_default_registry()
    selected_mods = [reg.get(mid) for mid in module_map.get(t_type, ())]
    selected_mods = [m for m in selected_mods if m is not None]

    async def _exec(mod_obj: Any) -> list[dict[str, Any]]:
        try:
            res = await asyncio.wait_for(
                mod_obj.run(
                    clean_val, {"investigation_id": investigation_id, "pivot_from": clean_val}
                ),
                timeout=8.0,
            )
            out: list[dict[str, Any]] = []
            for item in res or []:
                if isinstance(item, dict):
                    item.setdefault("module_id", mod_obj.metadata.id)
                    item.setdefault("source_name", mod_obj.metadata.source_name)
                    item.setdefault("matched_identifier", clean_val)
                    item.setdefault("target_type", t_type)
                    if "observed_at" in item and isinstance(item["observed_at"], datetime):
                        item["observed_at"] = item["observed_at"].isoformat()
                    out.append(item)
            return out
        except Exception:
            return []

    batches = await asyncio.gather(*(_exec(m) for m in selected_mods))
    new_findings: list[dict[str, Any]] = [
        item for b in batches for item in b if item.get("status") in ("found", "info")
    ]

    for ch, addr in extract_wallet_addresses(clean_val)[:2]:
        wf = await lookup_wallet_finding(
            ch, addr, investigation_id=investigation_id, pivot_from=clean_val
        )
        if wf:
            if isinstance(wf.get("observed_at"), datetime):
                wf["observed_at"] = wf["observed_at"].isoformat()
            new_findings.append(wf)

    existing_findings = list(record.get("findings") or [])
    seen_keys = {
        (str(f.get("module_id") or ""), str(f.get("matched_identifier") or "").lower())
        for f in existing_findings
    }
    added = 0
    for nf in new_findings:
        key = (str(nf.get("module_id") or ""), str(nf.get("matched_identifier") or "").lower())
        if key not in seen_keys:
            seen_keys.add(key)
            existing_findings.append(nf)
            added += 1

    if added > 0:
        record["findings"] = existing_findings
        raw_entities = extract_entities(existing_findings)
        raw_edges = build_edges(raw_entities, existing_findings)
        record["entities"] = [
            {"id": e.id, "type": e.type, "value": e.value, "display_label": e.display_label}
            for e in raw_entities
        ]
        record["edges"] = [
            {
                "id": getattr(ed, "id", f"{ed.source_entity_id}:{ed.relation}:{ed.dest_entity_id}"),
                "source_entity_id": ed.source_entity_id,
                "dest_entity_id": ed.dest_entity_id,
                "relation": ed.relation,
                "label": ed.label,
                "basis": ed.basis,
                "confidence": ed.confidence,
                "evidence_ids": ed.evidence_ids,
            }
            for ed in raw_edges
        ]
        await storage.save_investigation(record, user_id=user_id)

    return {"added_count": added, "target_type": t_type, "investigation": record}
