"""Public Web Archive (Wayback Machine CDX), Common Crawl, and SEC EDGAR adapters."""

from __future__ import annotations

import json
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
from opentrace.core.ssrf import create_safe_client, validate_safe_url
from opentrace.modules.base import ModuleMetadata, OSINTModule


def _extract_clean_domain(raw: str) -> str:
    clean = raw.strip().lower()
    if clean.startswith(("http://", "https://")):
        return urllib.parse.urlsplit(clean).hostname or clean
    return clean.split("/")[0].split(":")[0]


class WaybackCdxModule(OSINTModule):
    """Queries the Internet Archive Wayback Machine CDX API for historical snapshots."""

    _metadata = ModuleMetadata(
        id="web.wayback_cdx",
        name="Wayback Machine CDX Archive",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="Internet Archive",
        source_url="https://web.archive.org",
        description="Retrieves historical web archive snapshot timestamps from Wayback Machine CDX.",
        category="web",
        access_type="public_api",
        license="Public Archive",
        limitations=[
            "Archive snapshots reflect historical captures, not current site content.",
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
        domain = _extract_clean_domain(target)
        encoded = urllib.parse.quote(domain)
        url = (
            f"https://web.archive.org/cdx/search/cdx?url={encoded}"
            "&output=json&limit=10&fl=timestamp,original,statuscode,mimetype"
        )
        base: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.web.value,
            "search_type": TargetType.web.value,
            "matched_identifier": domain,
            "observed_at": observed_at,
            "source_url": f"https://web.archive.org/web/*/{encoded}",
            "limitations": self.metadata.limitations,
        }
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": settings.user_agent},
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                rows = res.json()
                if not isinstance(rows, list) or len(rows) <= 1:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No Wayback snapshots found for '{domain}'",
                            "evidence": "Wayback CDX API returned 0 snapshot rows.",
                            "confidence": Confidence.medium.value,
                            "data": {"snapshot_count": 0},
                            "evidence_hash": compute_evidence_hash(url, 200, "0"),
                        }
                    ]
                snapshots = [
                    {
                        "timestamp": r[0],
                        "original": r[1],
                        "statuscode": r[2],
                        "mimetype": r[3],
                    }
                    for r in rows[1:11]
                    if isinstance(r, list) and len(r) >= 4
                ]
                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "title": f"Wayback Machine has {len(snapshots)} snapshot sample(s) for '{domain}'",
                        "evidence": f"Retrieved {len(snapshots)} archive records from web.archive.org CDX.",
                        "confidence": Confidence.high.value,
                        "data": {"snapshot_count": len(snapshots), "snapshots": snapshots},
                        "evidence_hash": compute_evidence_hash(url, 200, str(len(snapshots))),
                    }
                ]
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"Wayback CDX returned HTTP {res.status_code}",
                    "evidence": f"HTTP {res.status_code} from Wayback Machine.",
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
                    "title": "Wayback Machine lookup unavailable",
                    "evidence": f"{type(exc).__name__}: {exc}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]


class CommonCrawlIndexModule(OSINTModule):
    """Queries Common Crawl public CDX index for domain crawl presence."""

    _metadata = ModuleMetadata(
        id="web.common_crawl",
        name="Common Crawl Web Index",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="Common Crawl",
        source_url="https://index.commoncrawl.org",
        description="Queries Common Crawl public index for crawled URL metadata.",
        category="web",
        access_type="public_api",
        license="Common Crawl Terms",
        limitations=["Coverage depends on the queried crawl index window."],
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
        domain = _extract_clean_domain(target)
        encoded = urllib.parse.quote(f"{domain}/*")
        url = (
            f"https://index.commoncrawl.org/CC-MAIN-2024-51-index?url={encoded}&output=json&limit=5"
        )

        base: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.web.value,
            "search_type": TargetType.web.value,
            "matched_identifier": domain,
            "observed_at": observed_at,
            "source_url": url,
            "limitations": self.metadata.limitations,
        }
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": settings.user_agent},
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                records = []
                for line in res.text.strip().splitlines()[:5]:
                    if line.strip():
                        try:
                            records.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
                if not records:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No Common Crawl index records for '{domain}'",
                            "evidence": "Common Crawl returned empty index results.",
                            "confidence": Confidence.medium.value,
                            "data": {"record_count": 0},
                            "evidence_hash": compute_evidence_hash(url, 200, "0"),
                        }
                    ]
                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "title": f"Common Crawl indexed {len(records)} URL record(s) for '{domain}'",
                        "evidence": "Matched domain records in Common Crawl index.",
                        "confidence": Confidence.high.value,
                        "data": {"record_count": len(records), "records": records},
                        "evidence_hash": compute_evidence_hash(url, 200, str(len(records))),
                    }
                ]
            if res.status_code == 404:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"No Common Crawl records for '{domain}'",
                        "evidence": "Common Crawl index returned HTTP 404 (not indexed in snapshot).",
                        "confidence": Confidence.medium.value,
                        "data": {"status_code": 404},
                        "evidence_hash": compute_evidence_hash(url, 404, None),
                    }
                ]
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"Common Crawl returned HTTP {res.status_code}",
                    "evidence": f"HTTP {res.status_code} from Common Crawl.",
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
                    "title": "Common Crawl lookup unavailable",
                    "evidence": f"{type(exc).__name__}: {exc}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]


class SecEdgarCompanyModule(OSINTModule):
    """Queries public SEC EDGAR filing index for corporate entity disclosures."""

    _metadata = ModuleMetadata(
        id="web.sec_edgar",
        name="SEC EDGAR Corporate Filings",
        version="1.0.0",
        supported_targets=[TargetType.web, TargetType.name],
        source_name="SEC EDGAR",
        source_url="https://www.sec.gov/edgar/searchedgar/companysearch",
        description="Searches public SEC EDGAR company filing disclosures (organization entities only).",
        category="web",
        access_type="public_api",
        license="US Public Domain",
        limitations=[
            "Covers US SEC-registered corporate disclosures only; never merges corporate records into personal profiles.",
        ],
        timeout=8.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        clean = target.strip()
        encoded = urllib.parse.quote(clean)
        url = f"https://efts.sec.gov/LATEST/search-index?q={encoded}"
        # SEC requires descriptive User-Agent
        headers = {
            "User-Agent": "OpenTraceOSINT/1.0 (contact@opentrace.local)",
            "Accept": "application/json",
        }

        base: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.web.value,
            "search_type": TargetType.web.value,
            "matched_identifier": clean,
            "observed_at": observed_at,
            "source_url": f"https://www.sec.gov/edgar/search/#/q={encoded}",
            "limitations": self.metadata.limitations,
        }
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0), headers=headers
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                payload = res.json()
                hits = payload.get("hits", {}).get("hits", []) or []
                if not hits:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No SEC EDGAR corporate filings for '{clean}'",
                            "evidence": "SEC EDGAR EFTS returned 0 filing hits.",
                            "confidence": Confidence.medium.value,
                            "data": {"hit_count": 0, "entity_kind": "organization"},
                            "evidence_hash": compute_evidence_hash(url, 200, "0"),
                        }
                    ]
                sample = [
                    {
                        "id": h.get("_id"),
                        "display_names": h.get("_source", {}).get("display_names", []),
                        "form": h.get("_source", {}).get("form"),
                        "file_date": h.get("_source", {}).get("file_date"),
                    }
                    for h in hits[:5]
                    if isinstance(h, dict)
                ]
                return [
                    {
                        **base,
                        "status": FindingStatus.info.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.candidate.value,
                        "title": f"SEC EDGAR matched {len(sample)} corporate filing(s) for '{clean}'",
                        "evidence": "Public SEC EDGAR search index returned corporate filing metadata.",
                        "confidence": Confidence.medium.value,
                        "data": {
                            "hit_count": len(sample),
                            "filings": sample,
                            "entity_kind": "organization",
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, str(len(sample))),
                    }
                ]
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"SEC EDGAR returned HTTP {res.status_code}",
                    "evidence": f"HTTP {res.status_code} from SEC EDGAR.",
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
                    "title": "SEC EDGAR lookup unavailable",
                    "evidence": f"{type(exc).__name__}: {exc}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]


class WebRdapDomainModule(OSINTModule):
    """Query ICANN RDAP bootstrap service for domain registration metadata."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.rdap_domain",
            name="Domain RDAP Registration Authority",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="ICANN RDAP Bootstrap",
            source_url="https://rdap.org",
            description="Queries official ICANN Registration Data Access Protocol (RDAP) for authoritative domain registrar metadata.",
            category="domain",
            access_type="public_api",
            license="Open Data",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip().lower()
        if clean.startswith("http://") or clean.startswith("https://"):
            import urllib.parse

            clean = urllib.parse.urlsplit(clean).netloc or clean
        clean = clean.split("/")[0].split(":")[0]

        url = f"https://rdap.org/domain/{clean}"
        try:
            validate_safe_url(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(
                    url, headers={"Accept": "application/rdap+json, application/json"}
                )
            if res.status_code == 200:
                payload = res.json()
                handle = payload.get("handle") or clean
                status_list = payload.get("status", [])
                events = {
                    e.get("eventAction"): e.get("eventDate")
                    for e in payload.get("events", [])
                    if isinstance(e, dict)
                }
                return [
                    {
                        "status": FindingStatus.found.value,
                        "target_type": TargetType.web.value,
                        "target_value": clean,
                        "source_url": url,
                        "title": f"Domain RDAP: {clean}",
                        "evidence": f"Authoritative RDAP records retrieved for domain '{clean}'.",
                        "confidence": Confidence.high.value,
                        "verification_status": VerificationStatus.verified.value,
                        "source_status": SourceStatus.succeeded.value,
                        "data": {
                            "domain": clean,
                            "handle": handle,
                            "status": status_list,
                            "registration_date": events.get("registration"),
                            "expiration_date": events.get("expiration"),
                            "last_changed": events.get("last changed"),
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, str(handle)),
                    }
                ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No RDAP record found for domain '{clean}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.error.value,
                    "data": {"error": str(exc)},
                }
            ]


class WebSecurityHeadersModule(OSINTModule):
    """Audit public domain security headers (HSTS, CSP, X-Frame-Options, Permissions-Policy)."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.security_headers",
            name="Domain Security Headers Audit",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="HTTP Security Standards",
            source_url="https://owasp.org/www-project-secure-headers/",
            description="Inspects public web server response headers for modern defensive security controls.",
            category="domain",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=6.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip().lower()
        if not clean.startswith("http://") and not clean.startswith("https://"):
            url = f"https://{clean}"
        else:
            url = clean
        try:
            validate_safe_url(url)
            async with create_safe_client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = await client.head(url)
            headers = {k.lower(): v for k, v in res.headers.items()}
            hsts = headers.get("strict-transport-security")
            csp = headers.get("content-security-policy")
            xfo = headers.get("x-frame-options")
            xcto = headers.get("x-content-type-options")
            return [
                {
                    "status": FindingStatus.found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_url": url,
                    "title": f"Security Headers Audit for {clean}",
                    "evidence": f"Inspected HTTP response headers from {url}.",
                    "confidence": Confidence.high.value,
                    "verification_status": VerificationStatus.verified.value,
                    "source_status": SourceStatus.succeeded.value,
                    "data": {
                        "has_hsts": bool(hsts),
                        "hsts_value": hsts,
                        "has_csp": bool(csp),
                        "has_x_frame_options": bool(xfo),
                        "has_x_content_type_options": bool(xcto),
                        "server": headers.get("server"),
                    },
                    "evidence_hash": compute_evidence_hash(url, 200, str(hsts)),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "data": {"error": str(exc)},
                }
            ]
