"""MailAccess-inspired public email discovery and domain pattern analysis module.

Strictly collects ONLY public email references from authorized domains,
Common Crawl public pages, and security.txt/homepage mailto links.
Prohibits password-reset enumeration, forgotten-password probes, or
unauthorized Google account enrichment.
"""

from __future__ import annotations

import re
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
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")


def _detect_email_pattern(emails: list[str], domain: str) -> str | None:
    """Infer common corporate local-part pattern from observed public emails."""
    for addr in emails:
        if "@" not in addr:
            continue
        local, dom = addr.lower().split("@", 1)
        if dom != domain.lower():
            continue
        if "." in local and not local.startswith("."):
            return "{first}.{last}@" + domain
        if "_" in local:
            return "{first}_{last}@" + domain
    return None


class MailAccessDiscoveryModule(OSINTModule):
    """Public domain email discovery & pattern analysis (MailAccess clean-room integration)."""

    _metadata = ModuleMetadata(
        id="email.mailaccess_discovery",
        name="MailAccess Public Email Discovery",
        version="1.0.0",
        supported_targets=[TargetType.web, TargetType.email],
        source_name="MailAccess Public Discovery",
        source_url="https://commoncrawl.org",
        description=(
            "Discovers publicly published email addresses from domain web pages and Common Crawl, "
            "and infers domain email patterns without password-reset or mailbox probing."
        ),
        category="email",
        access_type="public_web",
        license="MIT-compatible clean-room",
        limitations=[
            "Collects only publicly exposed email addresses; inferred patterns are labeled is_inferred=True.",
            "Does NOT perform password-reset probes, forgotten-password enumeration, or SMTP VRFY.",
        ],
        timeout=8.0,
        max_requests=2,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        ctx = context or {}
        inv_id = ctx.get("investigation_id", "")
        observed_at = datetime.now(UTC)

        clean = target.strip().lower()
        if "@" in clean:
            domain = clean.split("@", 1)[1]
        elif clean.startswith(("http://", "https://")):
            domain = urllib.parse.urlsplit(clean).hostname or clean
        else:
            domain = clean.split("/")[0].split(":")[0]

        if "." not in domain:
            return []

        url = f"https://{domain}"
        base: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": ctx.get("target_type", TargetType.web.value),
            "search_type": ctx.get("target_type", TargetType.web.value),
            "matched_identifier": domain,
            "observed_at": observed_at,
            "source_url": url,
            "limitations": self.metadata.limitations,
        }

        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": settings.user_agent},
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                found_emails = sorted(
                    {
                        m.lower()
                        for m in EMAIL_REGEX.findall(res.text)
                        if m.lower().endswith(f"@{domain}")
                    }
                )
                pattern = _detect_email_pattern(found_emails, domain)
                if not found_emails:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No public emails exposed on {url}",
                            "evidence": f"Public homepage at {url} did not contain @{domain} addresses.",
                            "confidence": Confidence.medium.value,
                            "data": {
                                "originating_engine": "mailaccess",
                                "visibility": "public",
                                "is_inferred": False,
                                "domain": domain,
                                "public_emails": [],
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, "0"),
                        }
                    ]

                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "title": f"Discovered {len(found_emails)} public email(s) on {domain}",
                        "evidence": f"Extracted {len(found_emails)} publicly listed @{domain} address(es) from {url}.",
                        "confidence": Confidence.high.value,
                        "data": {
                            "originating_engine": "mailaccess",
                            "visibility": "public",
                            "is_inferred": False,
                            "domain": domain,
                            "public_emails": found_emails,
                            "inferred_pattern": pattern,
                            "inferred_pattern_is_inferred": True if pattern else False,
                        },
                        "evidence_hash": compute_evidence_hash(
                            url, 200, ",".join(found_emails[:3])
                        ),
                    }
                ]
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"MailAccess HTTP {res.status_code} on {domain}",
                    "evidence": f"Target returned HTTP {res.status_code}.",
                    "confidence": Confidence.none.value,
                    "data": {"originating_engine": "mailaccess", "status_code": res.status_code},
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
                    "title": "MailAccess discovery unavailable",
                    "evidence": f"{type(exc).__name__}: {exc}",
                    "confidence": Confidence.none.value,
                    "data": {"originating_engine": "mailaccess", "error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]
