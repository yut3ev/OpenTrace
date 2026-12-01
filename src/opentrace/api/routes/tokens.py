"""Personal access token management endpoints."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from opentrace.api.dependencies import get_current_user, get_storage
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/tokens", tags=["tokens"])


class CreateTokenRequest(BaseModel):
    """Request to create a scoped personal access token."""

    name: str = Field(..., min_length=1, max_length=80)
    scopes: list[str] = Field(default_factory=lambda: ["read", "run"])
    expires_days: int | None = Field(default=90, ge=1, le=3650)


@router.get("")
async def list_tokens(
    current_user: Annotated[dict[str, Any], Depends(get_current_user)],
) -> list[dict[str, Any]]:
    """List active personal access tokens for the current user (secrets masked)."""
    prefs = current_user.get("preferences") or {}
    tokens = prefs.get("_api_tokens") or []
    return [
        {
            "id": t["id"],
            "name": t["name"],
            "preview": t["preview"],
            "scopes": t.get("scopes", ["read"]),
            "created_at": t.get("created_at"),
            "last_used_at": t.get("last_used_at"),
            "expires_at": t.get("expires_at"),
        }
        for t in tokens
    ]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_token(
    payload: CreateTokenRequest,
    current_user: Annotated[dict[str, Any], Depends(get_current_user)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> dict[str, Any]:
    """Create a new personal access token. Plaintext secret is returned once."""
    token_id = str(uuid.uuid4())
    uid = str(current_user["id"])
    raw_secret = secrets.token_urlsafe(24)
    plaintext = f"ot_live_{uid}.{raw_secret}"
    token_hash = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
    now = datetime.now(UTC)
    expires_at = (
        (now + timedelta(days=payload.expires_days)).isoformat() if payload.expires_days else None
    )

    record = {
        "id": token_id,
        "name": payload.name.strip(),
        "preview": f"ot_live_••••••••{raw_secret[-4:]}",
        "token_hash": token_hash,
        "scopes": payload.scopes or ["read"],
        "created_at": now.isoformat(),
        "last_used_at": None,
        "expires_at": expires_at,
    }

    prefs = dict(current_user.get("preferences") or {})
    existing = list(prefs.get("_api_tokens") or [])
    existing.insert(0, record)
    prefs["_api_tokens"] = existing
    await storage.update_user(uid, {"preferences": prefs})
    await storage.create_audit_event(
        {
            "id": str(uuid.uuid4()),
            "user_id": uid,
            "action": "token.create",
            "ip_address": None,
            "created_at": now.isoformat(),
            "details": {
                "actor": current_user.get("name") or current_user.get("email"),
                "object": record["name"],
            },
        }
    )

    return {
        "id": record["id"],
        "name": record["name"],
        "token": plaintext,
        "preview": record["preview"],
        "scopes": record["scopes"],
        "created_at": record["created_at"],
        "expires_at": record["expires_at"],
    }


@router.delete("/{token_id}")
async def revoke_token(
    token_id: str,
    current_user: Annotated[dict[str, Any], Depends(get_current_user)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> dict[str, bool]:
    """Revoke a personal access token immediately."""
    uid = str(current_user["id"])
    prefs = dict(current_user.get("preferences") or {})
    existing = list(prefs.get("_api_tokens") or [])
    target = next((t for t in existing if t.get("id") == token_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Token not found.")
    prefs["_api_tokens"] = [t for t in existing if t.get("id") != token_id]
    await storage.update_user(uid, {"preferences": prefs})
    await storage.create_audit_event(
        {
            "id": str(uuid.uuid4()),
            "user_id": uid,
            "action": "token.revoke",
            "ip_address": None,
            "created_at": datetime.now(UTC).isoformat(),
            "details": {
                "actor": current_user.get("name") or current_user.get("email"),
                "object": target.get("name", token_id),
            },
        }
    )
    return {"revoked": True}
