"""API routes for Cyber Threat Intelligence (CTI)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from opentrace.api.dependencies import get_investigation_user, get_storage
from opentrace.core.cti import MITRE_ATTACK_RECON, ThreatIntelEngine
from opentrace.core.threat_directory import (
    lookup_threat_source,
    search_threat_directory,
)
from opentrace.storage.interface import StorageBackend

router = APIRouter(prefix="/cti", tags=["CTI"])


@router.get("/mitre")
async def get_mitre_recon_techniques() -> dict[str, Any]:
    """Retrieve MITRE ATT&CK Enterprise Reconnaissance Techniques (TA0043)."""
    return {
        "matrix": "MITRE ATT&CK Enterprise",
        "tactic": "Reconnaissance (TA0043)",
        "techniques": MITRE_ATTACK_RECON,
    }


@router.get("/iocs/{investigation_id}")
async def get_investigation_iocs(
    investigation_id: str,
    storage: StorageBackend = Depends(get_storage),
    user: dict[str, Any] | None = Depends(get_investigation_user),
) -> dict[str, Any]:
    """Extract standardized Indicators of Compromise (IOCs) from investigation findings."""
    user_id = user.get("id") if user else None
    record = await storage.get_investigation(investigation_id, user_id=user_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")

    engine = ThreatIntelEngine()
    findings = record.get("findings", [])
    iocs = engine.extract_iocs(findings)
    threat_hits = engine.correlate_threat_feeds(iocs)

    return {
        "investigation_id": investigation_id,
        "ioc_count": len(iocs),
        "iocs": [ioc.to_dict() for ioc in iocs],
        "threat_feed_correlation": {
            "threat_hit_count": len(threat_hits),
            "hits": threat_hits,
        },
    }


@router.get("/threat-directory")
async def get_threat_directory(
    kind: str = Query(default="all", description="Filter by source kind: all, ransomware, breach"),
    q: str = Query(default="", description="Filter by source name or slug"),
    limit: int = Query(default=200, ge=1, le=500),
) -> dict[str, Any]:
    """Return the Threat-Intel Source Directory (56 ransomware groups, 92 breach channels, infostealer families)."""
    return search_threat_directory(kind=kind, q=q, limit=limit)


@router.get("/threat-directory/{slug}")
async def get_threat_directory_source(slug: str) -> dict[str, Any]:
    """Look up a single ransomware group or breach channel in the Threat-Intel Source Directory."""
    source = lookup_threat_source(slug)
    if not source:
        raise HTTPException(status_code=404, detail=f"Threat source '{slug}' not found")
    return source
