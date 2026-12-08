"""XposedOrNot automated OSINT breach exposure metadata module for email investigations.

Respects strict safe-breach intelligence policies:
- Exposes breach metadata, incident names, dates, and affected categories only.
- Never retrieves, exports, or stores raw passwords, hashes, tokens, or stolen dumps.
- Distinguishes 429/timeouts from no_match.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule


class XposedOrNotEmailModule(OSINTModule):
    """Queries official XposedOrNot public API for safe breach exposure metadata."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="email.xposedornot",
            name="XposedOrNot Breach Exposure",
            version="1.0.0",
            supported_targets=[TargetType.email],
            source_name="XposedOrNot",
            source_url="https://xposedornot.com",
            description="Queries XposedOrNot public breach intelligence for safe exposure metadata and incident names.",
            category="Email / Breach / CTI",
            access_type="public_api",
            limitations=[
                "Returns safe breach exposure metadata only.",
                "Never returns passwords, tokens, or raw stolen dumps.",
                "Subject to upstream rate limits.",
            ],
            timeout=8.0,
            license="MIT",
            requires_api_key=False,
            is_free=True,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())

        clean_email = target.strip().lower()
        if "@" not in clean_email or len(clean_email) < 5:
            return []

        encoded_email = quote(clean_email)
        api_url = f"https://api.xposedornot.com/v1/check-email/{encoded_email}"
        public_portal_url = f"https://xposedornot.com/email-report/{encoded_email}"

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.email.value,
            "search_type": TargetType.email.value,
            "matched_identifier": clean_email,
            "observed_at": observed_at,
            "source_url": public_portal_url,
            "limitations": self.metadata.limitations,
        }

        try:
            await validate_safe_url_async(api_url)
            headers = {
                "User-Agent": settings.user_agent,
                "Accept": "application/json",
            }

            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers=headers,
            ) as client:
                res = await client.get(api_url)

            # 404: No exposure reported
            if res.status_code == 404:
                ev_hash = compute_evidence_hash(public_portal_url, 404, "no_exposure")
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.verified.value,
                        "finding_type": "not_found",
                        "title": f"No breach exposures reported on XposedOrNot for '{clean_email}'",
                        "evidence": "XposedOrNot public database reported no verified breach incidents for this address.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": ["Authoritative breach catalog returned no match"],
                        "data": {"breaches_found": 0, "status_code": 404},
                        "evidence_hash": ev_hash,
                    }
                ]

            # 429: Rate limited
            if res.status_code == 429:
                ev_hash = compute_evidence_hash(public_portal_url, 429, "rate_limited")
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.rate_limited.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "rate_limited",
                        "title": f"XposedOrNot rate limit reached for '{clean_email}'",
                        "evidence": "Upstream XposedOrNot API returned HTTP 429 Too Many Requests.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["Provider quota exceeded"],
                        "data": {"status_code": 429},
                        "evidence_hash": ev_hash,
                    }
                ]

            # 5xx: Service unavailable
            if res.status_code >= 500:
                ev_hash = compute_evidence_hash(
                    public_portal_url, res.status_code, "service_unavailable"
                )
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "service_unavailable",
                        "title": f"XposedOrNot temporarily unavailable (HTTP {res.status_code})",
                        "evidence": f"XposedOrNot API returned server error HTTP {res.status_code}.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["Upstream server error"],
                        "data": {"status_code": res.status_code},
                        "evidence_hash": ev_hash,
                    }
                ]

            # 200: Breach records returned
            if res.status_code == 200:
                try:
                    payload = res.json()
                except Exception as exc:
                    return [
                        {
                            **base,
                            "status": FindingStatus.error.value,
                            "source_status": SourceStatus.error.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "finding_type": "parse_error",
                            "title": "Failed to parse XposedOrNot response",
                            "evidence": f"Malformed JSON: {exc}",
                            "confidence": Confidence.none.value,
                            "data": {"error": str(exc)},
                            "evidence_hash": compute_evidence_hash(
                                public_portal_url, 200, "json_error"
                            ),
                        }
                    ]

                raw_breaches = payload.get("breaches", [])
                breach_list: list[str] = []
                if isinstance(raw_breaches, list):
                    for b in raw_breaches:
                        if isinstance(b, list):
                            breach_list.extend(str(x) for x in b if x)
                        elif isinstance(b, str):
                            breach_list.append(b)

                if not breach_list:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.verified.value,
                            "finding_type": "not_found",
                            "title": f"No breach exposures reported on XposedOrNot for '{clean_email}'",
                            "evidence": "XposedOrNot response contained empty breach roster.",
                            "confidence": Confidence.high.value,
                            "data": {"breaches_found": 0},
                            "evidence_hash": compute_evidence_hash(
                                public_portal_url, 200, "0_breaches"
                            ),
                        }
                    ]

                count = len(breach_list)
                sample = ", ".join(breach_list[:5])
                extra = f" and {count - 5} more" if count > 5 else ""

                ev_summary = f"{count} incident(s): {sample}{extra}"
                ev_hash = compute_evidence_hash(public_portal_url, 200, ev_summary)

                remediation = [
                    "Change passwords across services where this email is used.",
                    "Enable Multi-Factor Authentication (MFA) on primary email and associated accounts.",
                    "Review recent account login sessions for unauthorized activity.",
                ]

                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "finding_type": "breach_exposure_metadata",
                        "title": f"XposedOrNot: {count} Breach Incident(s) for '{clean_email}'",
                        "evidence": f"Email address identified in {count} publicly documented breach incident(s). Incidents: {sample}{extra}. Note: Only safe breach metadata is retained; no credentials or stolen dumps are stored.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": [
                            "Confirmed in public breach catalog via XposedOrNot"
                        ],
                        "data": {
                            "breaches_count": count,
                            "breach_incidents": breach_list,
                            "remediation_guidance": remediation,
                            "provider": "XposedOrNot",
                            "is_safe_metadata_only": True,
                        },
                        "evidence_hash": ev_hash,
                    }
                ]

            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "unexpected_status",
                    "title": f"XposedOrNot returned HTTP {res.status_code}",
                    "evidence": f"Unexpected HTTP response code {res.status_code}.",
                    "confidence": Confidence.none.value,
                    "data": {"status_code": res.status_code},
                    "evidence_hash": compute_evidence_hash(
                        public_portal_url, res.status_code, "unexpected"
                    ),
                }
            ]

        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "connection_error",
                    "title": f"Error connecting to XposedOrNot API: {type(exc).__name__}",
                    "evidence": f"Connection failed: {exc}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(
                        public_portal_url, None, "network_error"
                    ),
                }
            ]
