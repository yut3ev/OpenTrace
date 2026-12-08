"""ORCID Public API and GDELT Project adapters for public academic and news intelligence."""

from __future__ import annotations

import urllib.parse
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.config import get_settings
from opentrace.core.errors import ValidationError
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule


class OrcidPublicModule(OSINTModule):
    """Searches the official ORCID Public API v3.0 for academic researcher identifiers."""

    _metadata = ModuleMetadata(
        id="people.orcid",
        name="ORCID Public Registry",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="ORCID",
        source_url="https://orcid.org",
        description="Queries ORCID Public API v3.0 for public researcher identifiers and profiles.",
        category="academic",
        access_type="public_api",
        license="CC0",
        limitations=[
            "Matches name strings against public ORCID profiles; homonyms are common.",
            "Candidate matches do not confirm personal identity without corroborating affiliations.",
        ],
        timeout=8.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())
        encoded = urllib.parse.quote(target.strip())
        url = f"https://pub.orcid.org/v3.0/search/?q={encoded}&rows=5"
        headers = {"User-Agent": settings.user_agent, "Accept": "application/json"}

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.name.value,
            "search_type": TargetType.name.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": f"https://orcid.org/orcid-search/search?searchQuery={encoded}",
            "limitations": self.metadata.limitations,
        }

        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0), headers=headers
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                payload = res.json()
                results = payload.get("result", []) or []
                if not results:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No ORCID public records for '{target}'",
                            "evidence": "ORCID Public API returned 0 matching records.",
                            "confidence": Confidence.medium.value,
                            "data": {"num_found": 0},
                            "evidence_hash": compute_evidence_hash(url, 200, "0"),
                        }
                    ]

                orcids = [
                    {
                        "orcid_id": r.get("orcid-identifier", {}).get("path"),
                        "uri": r.get("orcid-identifier", {}).get("uri"),
                    }
                    for r in results[:5]
                    if isinstance(r, dict)
                ]
                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.candidate.value,
                        "title": f"Found {len(orcids)} ORCID candidate record(s) for '{target}'",
                        "evidence": f"ORCID Public API v3.0 returned {payload.get('num-found', len(orcids))} total hits.",
                        "confidence": Confidence.medium.value,
                        "data": {
                            "num_found": payload.get("num-found", len(orcids)),
                            "candidates": orcids,
                            "entity_kind": "academic_author",
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, str(len(orcids))),
                    }
                ]
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.rate_limited.value
                    if res.status_code == 429
                    else SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"ORCID API returned HTTP {res.status_code}",
                    "evidence": f"ORCID endpoint returned HTTP {res.status_code}.",
                    "confidence": Confidence.none.value,
                    "data": {"status_code": res.status_code},
                    "evidence_hash": compute_evidence_hash(url, res.status_code, None),
                }
            ]
        except ValidationError as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.blocked.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "SSRF blocked ORCID request",
                    "evidence": str(exc),
                    "confidence": Confidence.none.value,
                    "data": {"ssrf_blocked": True},
                    "evidence_hash": compute_evidence_hash(url, None, "ssrf"),
                }
            ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "ORCID lookup unavailable",
                    "evidence": f"{type(exc).__name__}: {exc}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]


class GdeltNewsModule(OSINTModule):
    """Queries the open GDELT Doc 2.0 API for public global news mentions."""

    _metadata = ModuleMetadata(
        id="people.gdelt",
        name="GDELT Doc 2.0 News Index",
        version="1.0.0",
        supported_targets=[TargetType.name, TargetType.web],
        source_name="GDELT Project",
        source_url="https://www.gdeltproject.org",
        description="Searches GDELT Doc 2.0 public news article index for entity or domain mentions.",
        category="people",
        access_type="public_api",
        license="Open Data",
        limitations=[
            "Media mentions are candidate references and require editorial verification.",
        ],
        timeout=8.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())
        clean = target.strip()
        encoded = urllib.parse.quote(f'"{clean}"')
        url = f"https://api.gdeltproject.org/api/v2/doc/doc?query={encoded}&mode=artlist&maxrecords=5&format=json"
        headers = {"User-Agent": settings.user_agent, "Accept": "application/json"}

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.name.value,
            "search_type": TargetType.name.value,
            "matched_identifier": clean,
            "observed_at": observed_at,
            "source_url": url,
            "limitations": self.metadata.limitations,
        }

        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0), headers=headers
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                payload = res.json()
                articles = payload.get("articles", []) or []
                if not articles:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No GDELT news articles found for '{clean}'",
                            "evidence": "GDELT Doc 2.0 returned 0 matching articles.",
                            "confidence": Confidence.medium.value,
                            "data": {"article_count": 0},
                            "evidence_hash": compute_evidence_hash(url, 200, "0"),
                        }
                    ]

                items = [
                    {
                        "title": a.get("title"),
                        "url": a.get("url"),
                        "domain": a.get("domain"),
                        "seendate": a.get("seendate"),
                        "sourcecountry": a.get("sourcecountry"),
                    }
                    for a in articles[:5]
                    if isinstance(a, dict)
                ]
                return [
                    {
                        **base,
                        "status": FindingStatus.info.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.candidate.value,
                        "title": f"Found {len(items)} public news reference(s) on GDELT for '{clean}'",
                        "evidence": "GDELT Doc 2.0 returned public news article metadata.",
                        "confidence": Confidence.medium.value,
                        "data": {"article_count": len(items), "articles": items},
                        "evidence_hash": compute_evidence_hash(url, 200, str(len(items))),
                    }
                ]
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"GDELT API returned HTTP {res.status_code}",
                    "evidence": f"GDELT endpoint returned HTTP {res.status_code}.",
                    "confidence": Confidence.none.value,
                    "data": {"status_code": res.status_code},
                    "evidence_hash": compute_evidence_hash(url, res.status_code, None),
                }
            ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "GDELT lookup unavailable",
                    "evidence": f"{type(exc).__name__}: {exc}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]
