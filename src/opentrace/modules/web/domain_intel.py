"""Domain and Organization Intelligence Module evaluating DNS, Certificate Transparency, and security metadata."""

from __future__ import annotations

import socket
import urllib.parse
import uuid
from datetime import UTC, datetime
from typing import Any

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule


class DomainIntelligenceModule(OSINTModule):
    """Performs multi-vector domain reconnaissance using DNS, Certificate Transparency, and security text."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.domain_intelligence",
            name="Domain & Organization Intelligence",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="DNS & Certificate Transparency",
            source_url="https://crt.sh",
            description="Extracts passive DNS records, TLS certificates, and organization security metadata.",
            category="web",
            access_type="public_web",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)

        # Normalize domain target (strip protocol, path, port)
        clean_target = target.strip().lower()
        if clean_target.startswith(("http://", "https://")):
            parsed = urllib.parse.urlsplit(clean_target)
            domain = parsed.hostname or clean_target
        else:
            domain = clean_target.split("/")[0].split(":")[0]

        # Ignore if not a valid domain structure
        if "." not in domain or len(domain) < 4:
            return []

        findings: list[dict[str, Any]] = []

        # 1. Passive DNS Resolution (A records)
        resolved_ips: list[str] = []
        try:
            addr_info = socket.getaddrinfo(domain, None)
            for item in addr_info:
                ip = str(item[4][0])
                if ip not in resolved_ips:
                    resolved_ips.append(ip)
        except Exception:
            pass

        # 2. Certificate Transparency via crt.sh
        subdomains: list[str] = []
        cert_url = f"https://crt.sh/?q={urllib.parse.quote(domain)}&output=json"
        try:
            await validate_safe_url_async(cert_url)
            async with create_safe_client(timeout=6.0) as client:
                res = await client.get(cert_url)
                if res.status_code == 200:
                    data = res.json()
                    if isinstance(data, list):
                        for entry in data[:25]:
                            name_val = entry.get("name_value", "")
                            for sub in name_val.split("\n"):
                                sub_clean = sub.strip().lower()
                                if sub_clean.endswith(domain) and sub_clean not in subdomains:
                                    subdomains.append(sub_clean)
        except Exception:
            pass

        # 3. Public Web Metadata (Anti-SSRF Protected)
        web_meta: dict[str, Any] = {}
        target_web_url = f"https://{domain}"
        try:
            await validate_safe_url_async(target_web_url)
            async with create_safe_client(timeout=5.0) as client:
                resp = await client.get(target_web_url)
                if resp.status_code == 200:
                    from opentrace.core.html_extractor import extract_html_metadata

                    web_meta = extract_html_metadata(resp.text, base_url=target_web_url)
        except Exception:
            pass

        # Record findings if DNS, certificates, or web metadata were discovered
        if resolved_ips or subdomains or web_meta:
            fid = str(uuid.uuid4())
            findings.append(
                {
                    "id": fid,
                    "investigation_id": inv_id,
                    "module_id": self.metadata.id,
                    "source_id": self.metadata.id,
                    "source_name": self.metadata.source_name,
                    "target_type": TargetType.web.value,
                    "search_type": TargetType.web.value,
                    "matched_identifier": domain,
                    "observed_at": observed_at,
                    "source_url": f"https://crt.sh/?q={domain}",
                    "finding_type": "infrastructure_record",
                    "limitations": [
                        "Passive DNS and Certificate Transparency reflect historical publicly logged records."
                    ],
                    "status": FindingStatus.found.value,
                    "source_status": SourceStatus.succeeded.value,
                    "verification_status": VerificationStatus.verified.value,
                    "title": f"Domain Infrastructure & Certificate Intelligence for '{domain}'",
                    "evidence": f"Resolved {len(resolved_ips)} IP(s) and discovered {len(subdomains)} logged subdomains.",
                    "confidence": Confidence.high.value,
                    "confidence_reasons": [
                        "Direct DNS resolution and cryptographic Certificate Transparency records"
                    ],
                    "data": {
                        "domain": domain,
                        "resolved_ips": resolved_ips,
                        "subdomains_count": len(subdomains),
                        "subdomains_sample": subdomains[:15],
                        "display_name": web_meta.get("title"),
                        "bio": web_meta.get("description"),
                        "avatar_url": web_meta.get("image_url"),
                        "extracted_metadata": web_meta,
                    },
                    "evidence_hash": compute_evidence_hash(
                        f"domain:{domain}", 200, f"{len(resolved_ips)}:{len(subdomains)}"
                    ),
                }
            )

        return findings
