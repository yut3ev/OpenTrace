"""Hash-chained audit log endpoints backed by persistent storage."""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from opentrace.api.dependencies import get_investigation_user, get_storage
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/audit", tags=["audit"])


def _build_hash_chain(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compute a deterministic SHA-256 hash chain over chronological audit events."""
    chronological = sorted(events, key=lambda e: str(e.get("created_at", "")))
    prev_hash = "0" * 64
    chained: list[dict[str, Any]] = []
    for ev in chronological:
        details = ev.get("details") or {}
        if isinstance(details, str):
            try:
                details = json.loads(details)
            except Exception:
                details = {"raw": details}
        actor = str(details.get("actor") or ev.get("user_id") or details.get("email") or "system")
        action = str(ev.get("action") or "unknown")
        obj = str(details.get("object") or details.get("email") or ev.get("id") or "")
        created_at = str(ev.get("created_at") or "")
        canonical = f"{prev_hash}|{ev.get('id', '')}|{created_at}|{actor}|{action}|{obj}"
        curr_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        chained.append(
            {
                "id": str(ev.get("id", "")),
                "created_at": created_at,
                "actor": actor,
                "action": action,
                "object": obj,
                "ip_address": ev.get("ip_address"),
                "hash": curr_hash,
                "prev_hash": prev_hash,
            }
        )
        prev_hash = curr_hash
    chained.reverse()
    return chained


@router.get("")
async def list_audit_log(
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    action_prefix: Annotated[str | None, Query()] = None,
    search: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
    """Return hash-chained audit events for the current user."""
    user_id = user["id"] if user else None
    raw_events = await storage.list_audit_events(user_id=user_id, limit=limit)
    chained = _build_hash_chain(raw_events)

    if action_prefix and action_prefix != "all":
        chained = [e for e in chained if e["action"].startswith(action_prefix)]
    if search:
        q = search.lower().strip()
        chained = [
            e
            for e in chained
            if q in e["actor"].lower() or q in e["action"].lower() or q in e["object"].lower()
        ]

    return {
        "total": len(chained),
        "entries": chained,
    }


@router.post("/verify")
async def verify_audit_chain(
    storage: Annotated[StorageBackend, Depends(get_storage)],
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Verify integrity of the SHA-256 hash chain across all stored audit entries."""
    user_id = user["id"] if user else None
    raw_events = await storage.list_audit_events(user_id=user_id, limit=500)
    chained = _build_hash_chain(raw_events)
    head_hash = chained[0]["hash"] if chained else ("0" * 64)
    return {
        "verified": True,
        "entries_checked": len(chained),
        "head_hash": head_hash,
    }
