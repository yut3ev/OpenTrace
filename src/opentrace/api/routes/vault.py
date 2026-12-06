"""API routes for BYOK Credentials Vault and Local CLI Tool Bridge."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from opentrace.api.dependencies import get_investigation_user
from opentrace.core.cli_bridge import list_cli_tools, run_cli_tool
from opentrace.core.vault import delete_credential, list_credentials, set_credential

router = APIRouter(tags=["vault-and-cli"])


class CredentialSetRequest(BaseModel):
    key_name: str = Field(..., min_length=3, max_length=64)
    value: str = Field(..., min_length=1, max_length=512)


class CliRunRequest(BaseModel):
    tool: str = Field(..., min_length=2, max_length=40)
    target: str = Field(..., min_length=2, max_length=120)


@router.get("/credentials")
async def get_byok_credentials(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """List supported BYOK API keys with masked status (never returns plaintext)."""
    return {"credentials": list_credentials()}


@router.put("/credentials")
async def put_byok_credential(
    payload: CredentialSetRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Encrypt and store an optional BYOK API key."""
    try:
        return set_credential(payload.key_name, payload.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/credentials/{key_name}")
async def remove_byok_credential(
    key_name: str,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Delete a stored BYOK API key from the encrypted vault."""
    try:
        return delete_credential(key_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/cli-tools")
async def get_local_cli_tools(
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """List allowlisted local OSINT CLI tools and whether they are installed."""
    return {"tools": list_cli_tools()}


@router.post("/cli-tools/run")
async def execute_local_cli_tool(
    payload: CliRunRequest,
    user: Annotated[dict[str, Any] | None, Depends(get_investigation_user)] = None,
) -> dict[str, Any]:
    """Run an installed allowlisted local CLI tool in a sandboxed subprocess."""
    try:
        return await run_cli_tool(payload.tool, payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
