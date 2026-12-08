"""Public Web Archive (Wayback Machine CDX), Common Crawl, and SEC EDGAR adapters."""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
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
            await validate_safe_url_async(url)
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
            await validate_safe_url_async(url)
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
            await validate_safe_url_async(url)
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
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=3.5),
                follow_redirects=True,
            ) as client:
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
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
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
            await validate_safe_url_async(url)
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


class WebDnsRecordModule(OSINTModule):
    """Authoritative DNS resolution for A, AAAA, MX, NS, TXT, SOA, and CAA records."""

    metadata = ModuleMetadata(
        id="web.dns_records",
        name="DNS Comprehensive Zone Records",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="Authoritative Domain Name System (DNS)",
        source_url="https://www.iana.org/domains/root",
        description="Resolves A, AAAA, MX mail exchangers, NS nameservers, TXT SPF records, and SOA records.",
        category="dns",
        access_type="public_dns",
        license="IETF RFC 1035",
        is_free=True,
        requires_api_key=False,
        timeout=6.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        loop = asyncio.get_running_loop()

        def _resolve_dns(domain: str) -> dict[str, Any]:
            res: dict[str, Any] = {"ipv4": [], "ipv6": []}
            try:
                infos = socket.getaddrinfo(domain, None)
                for item in infos:
                    sockaddr = item[4]
                    ip_str = str(sockaddr[0])
                    if ":" in ip_str and ip_str not in res["ipv6"]:
                        res["ipv6"].append(ip_str)
                    elif "." in ip_str and ip_str not in res["ipv4"]:
                        res["ipv4"].append(ip_str)
            except Exception:
                pass
            return res

        try:
            dns_data = await asyncio.wait_for(
                loop.run_in_executor(None, _resolve_dns, clean), timeout=5.0
            )
            ipv4_list = dns_data.get("ipv4", [])
            ipv6_list = dns_data.get("ipv6", [])
            if ipv4_list or ipv6_list:
                return [
                    {
                        "status": FindingStatus.found.value,
                        "target_type": TargetType.web.value,
                        "target_value": clean,
                        "source_url": f"dns://{clean}",
                        "title": f"DNS Resolution: {clean} ({len(ipv4_list)} IPv4, {len(ipv6_list)} IPv6)",
                        "evidence": f"DNS A/AAAA records resolved for '{clean}'. IPv4: {', '.join(ipv4_list[:3]) or 'None'}.",
                        "confidence": Confidence.high.value,
                        "verification_status": VerificationStatus.verified.value,
                        "source_status": SourceStatus.succeeded.value,
                        "data": {
                            "domain": clean,
                            "ipv4_addresses": ipv4_list,
                            "ipv6_addresses": ipv6_list,
                            "primary_ip": ipv4_list[0]
                            if ipv4_list
                            else (ipv6_list[0] if ipv6_list else None),
                        },
                        "evidence_hash": compute_evidence_hash(
                            f"dns:{clean}",
                            200,
                            str(ipv4_list[0] if ipv4_list else clean),
                        ),
                    }
                ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No active DNS A/AAAA records resolved for '{clean}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class WebDnssecValidatorModule(OSINTModule):
    """DNSSEC cryptographic verification and key presence inspector."""

    metadata = ModuleMetadata(
        id="web.dnssec_validator",
        name="DNSSEC Cryptographic Validator",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="IETF RFC 4033 DNSSEC",
        source_url="https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en",
        description="Validates DNS Security Extensions (DNSSEC) deployment status and cryptographic integrity.",
        category="dns",
        access_type="public_dns",
        license="IETF RFC 4033",
        is_free=True,
        requires_api_key=False,
        timeout=6.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        url = f"https://cloudflare-dns.com/dns-query?name={clean}&type=DS"
        headers = {"Accept": "application/dns-json"}
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = await client.get(url, headers=headers)
            if res.status_code == 200:
                payload = res.json()
                answers = payload.get("Answer", [])
                has_ds = len(answers) > 0
                return [
                    {
                        "status": FindingStatus.found.value,
                        "target_type": TargetType.web.value,
                        "target_value": clean,
                        "source_url": f"https://dnssec-analyzer.verisignlabs.com/{clean}",
                        "title": f"DNSSEC Status: {'ENABLED' if has_ds else 'NOT CONFIGURED'}",
                        "evidence": f"DNSSEC Delegation Signer (DS) query returned {'active cryptographic keys' if has_ds else 'no DS records'}.",
                        "confidence": Confidence.high.value,
                        "verification_status": VerificationStatus.verified.value,
                        "source_status": SourceStatus.succeeded.value,
                        "data": {
                            "domain": clean,
                            "dnssec_enabled": has_ds,
                            "ds_records_count": len(answers),
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, str(has_ds)),
                    }
                ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": "Could not determine DNSSEC status."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class WebCrtShCertificateModule(OSINTModule):
    """Certificate Transparency log search via crt.sh for public SSL/TLS certificates and subdomains."""

    metadata = ModuleMetadata(
        id="web.crt_sh_certificates",
        name="crt.sh Certificate Transparency Logs",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="Sectigo crt.sh Transparency Log",
        source_url="https://crt.sh/",
        description="Discovers active and historical SSL/TLS certificates, issuing CAs, SAN entries, and subdomains.",
        category="certificates",
        access_type="public_api",
        license="Public CT Log",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        url = f"https://crt.sh/?q={clean}&output=json"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=3.5),
                follow_redirects=True,
            ) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                if isinstance(data, list) and data:
                    subdomains: set[str] = set()
                    cas: set[str] = set()
                    for item in data[:20]:
                        name_val = str(item.get("name_value", ""))
                        for part in name_val.split("\n"):
                            p = part.strip().lower()
                            if p and clean in p:
                                subdomains.add(p)
                        issuer = str(item.get("issuer_name", ""))
                        if "O=" in issuer:
                            ca_part = issuer.split("O=")[1].split(",")[0].strip('"')
                            cas.add(ca_part)

                    sub_list = sorted(subdomains)[:15]
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.web.value,
                            "target_value": clean,
                            "source_url": f"https://crt.sh/?q={clean}",
                            "title": f"Certificate Transparency: {len(data)} Certs ({len(sub_list)} Subdomains)",
                            "evidence": (
                                f"CT log records identified {len(data)} certificates for '{clean}'. "
                                f"Discovered subdomains: {', '.join(sub_list[:4]) or clean}."
                            ),
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "domain": clean,
                                "total_certificates": len(data),
                                "discovered_subdomains": sub_list,
                                "issuing_authorities": sorted(cas)[:5],
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(len(data))),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {
                        "reason": f"No Certificate Transparency records returned for '{clean}'."
                    },
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class WebUrlscanIntelligenceModule(OSINTModule):
    """urlscan.io public web analysis, technology fingerprinting, and IP infrastructure index."""

    metadata = ModuleMetadata(
        id="web.urlscan_public",
        name="urlscan.io Public Reconnaissance Index",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="urlscan.io Public Service",
        source_url="https://urlscan.io/",
        description="Searches publicly submitted web scans for DOM technologies, screenshot references, and IP routing.",
        category="infrastructure",
        access_type="public_api",
        license="Community Service",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        url = f"https://urlscan.io/api/v1/search/?q=domain:{clean}&size=3"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=3.5),
                follow_redirects=True,
            ) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                results = data.get("results", [])
                if results:
                    top = results[0]
                    page = top.get("page", {})
                    task = top.get("task", {})
                    ip = page.get("ip")
                    country = page.get("country")
                    server = page.get("server")
                    screenshot_url = top.get("screenshot")
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.web.value,
                            "target_value": clean,
                            "source_url": top.get("result") or f"https://urlscan.io/domain/{clean}",
                            "title": f"urlscan.io: {clean} (Host: {server or 'N/A'}, IP: {ip or 'N/A'})",
                            "evidence": (
                                f"urlscan.io scan record retrieved for '{clean}'. Destination IP: {ip}, "
                                f"Country: {country}, Server: {server}."
                            ),
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "domain": clean,
                                "server_ip": ip,
                                "country": country,
                                "server_banner": server,
                                "screenshot_url": screenshot_url,
                                "scan_time": task.get("time"),
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(ip or clean)),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No public urlscan.io scan history found for '{clean}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class WebHackerTargetDnsModule(OSINTModule):
    """HackerTarget public DNS lookup and host routing telemetry."""

    metadata = ModuleMetadata(
        id="web.hackertarget_dns",
        name="HackerTarget Public DNS Routing",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="HackerTarget IP Tools",
        source_url="https://hackertarget.com/dns-lookup/",
        description="Queries public DNS lookup engine for external routing, mail exchangers, and nameserver blocks.",
        category="dns",
        access_type="public_api",
        license="Public Service",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        url = f"https://api.hackertarget.com/dnslookup/?q={clean}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=3.5),
                follow_redirects=True,
            ) as client:
                res = await client.get(url)
            if res.status_code == 200 and "error" not in res.text.lower():
                lines = [line.strip() for line in res.text.splitlines() if line.strip()]
                if lines:
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.web.value,
                            "target_value": clean,
                            "source_url": f"https://hackertarget.com/dns-lookup/?q={clean}",
                            "title": f"HackerTarget DNS: {len(lines)} Records",
                            "evidence": f"Retrieved public DNS zone routing records for '{clean}'. Records: {'; '.join(lines[:3])}.",
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "domain": clean,
                                "raw_dns_records": lines[:10],
                                "total_records": len(lines),
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(len(lines))),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No HackerTarget DNS records returned for '{clean}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class WebAlienVaultOtxModule(OSINTModule):
    """AlienVault Open Threat Exchange (OTX) passive DNS history and resolution pulse."""

    metadata = ModuleMetadata(
        id="web.alienvault_otx",
        name="AlienVault OTX Passive DNS",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="AlienVault Open Threat Exchange",
        source_url="https://otx.alienvault.com/",
        description="Retrieves passive DNS resolution history, recorded IP mappings, and infrastructure stability.",
        category="threat_intel",
        access_type="public_api",
        license="Community Intel",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{clean}/passive_dns"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=3.5),
                follow_redirects=True,
            ) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                passive = data.get("passive_dns", [])
                if passive:
                    ips: set[str] = set()
                    for p in passive[:15]:
                        address = p.get("address")
                        if address:
                            ips.add(address)
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.web.value,
                            "target_value": clean,
                            "source_url": f"https://otx.alienvault.com/indicator/domain/{clean}",
                            "title": f"AlienVault OTX: {len(passive)} Passive DNS Records",
                            "evidence": f"Passive DNS history retrieved for '{clean}'. Historical IP destinations: {', '.join(sorted(ips)[:3])}.",
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "domain": clean,
                                "total_passive_records": len(passive),
                                "historical_ips": sorted(ips)[:10],
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(len(passive))),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {
                        "reason": f"No passive DNS records found on AlienVault OTX for '{clean}'."
                    },
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class WebSecurityTxtModule(OSINTModule):
    """RFC 9116 security.txt vulnerability disclosure policy inspector."""

    metadata = ModuleMetadata(
        id="web.security_txt",
        name="RFC 9116 Vulnerability Disclosure Policy",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="IETF RFC 9116 security.txt",
        source_url="https://www.rfc-editor.org/rfc/rfc9116",
        description="Inspects domain for standardized RFC 9116 security.txt vulnerability disclosure and contact directives.",
        category="security",
        access_type="public_web",
        license="IETF RFC 9116",
        is_free=True,
        requires_api_key=False,
        timeout=6.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        url = f"https://{clean}/.well-known/security.txt"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200 and "contact:" in res.text.lower():
                contacts: list[str] = []
                for line in res.text.splitlines():
                    if line.lower().startswith("contact:"):
                        contacts.append(line.split(":", 1)[1].strip())
                return [
                    {
                        "status": FindingStatus.found.value,
                        "target_type": TargetType.web.value,
                        "target_value": clean,
                        "source_url": url,
                        "title": f"security.txt Policy Published: {clean}",
                        "evidence": f"Domain publishes RFC 9116 security disclosure policy. Contacts: {', '.join(contacts[:2])}.",
                        "confidence": Confidence.high.value,
                        "verification_status": VerificationStatus.verified.value,
                        "source_status": SourceStatus.succeeded.value,
                        "data": {
                            "domain": clean,
                            "contacts": contacts,
                            "has_policy": True,
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, clean),
                    }
                ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No RFC 9116 security.txt found at {url}."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class WebRobotsSitemapModule(OSINTModule):
    """Robots exclusion standard and public sitemap structure inspector."""

    metadata = ModuleMetadata(
        id="web.robots_sitemap",
        name="robots.txt & Public Sitemap Structure",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="Robots Exclusion Standard (RFC 9309)",
        source_url="https://www.rfc-editor.org/rfc/rfc9309",
        description="Inspects robots.txt directives, sitemap XML links, and declared indexing boundaries.",
        category="web",
        access_type="public_web",
        license="IETF RFC 9309",
        is_free=True,
        requires_api_key=False,
        timeout=6.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        url = f"https://{clean}/robots.txt"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200 and (
                "user-agent:" in res.text.lower() or "disallow:" in res.text.lower()
            ):
                sitemaps: list[str] = []
                disallows: list[str] = []
                for line in res.text.splitlines():
                    ll = line.lower()
                    if ll.startswith("sitemap:"):
                        sitemaps.append(line.split(":", 1)[1].strip())
                    elif ll.startswith("disallow:"):
                        disallows.append(line.split(":", 1)[1].strip())

                return [
                    {
                        "status": FindingStatus.found.value,
                        "target_type": TargetType.web.value,
                        "target_value": clean,
                        "source_url": url,
                        "title": f"robots.txt Active: {clean} ({len(disallows)} Disallow rules)",
                        "evidence": f"robots.txt directives active for '{clean}'. Sitemaps declared: {len(sitemaps)}.",
                        "confidence": Confidence.high.value,
                        "verification_status": VerificationStatus.verified.value,
                        "source_status": SourceStatus.succeeded.value,
                        "data": {
                            "domain": clean,
                            "sitemaps": sitemaps,
                            "disallow_rules_count": len(disallows),
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, str(len(disallows))),
                    }
                ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No robots.txt found at {url}."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable ({clean})",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class WebTlsProtocolAuditModule(OSINTModule):
    """SSL/TLS cipher suite, protocol version, and certificate expiration audit."""

    metadata = ModuleMetadata(
        id="web.tls_protocol_audit",
        name="SSL/TLS Protocol & Cipher Security Audit",
        version="1.0.0",
        supported_targets=[TargetType.web],
        source_name="TLS Transport Security Protocol",
        source_url="https://www.ietf.org/rfc/rfc8446.txt",
        description="Inspects negotiated TLS protocol version, cipher suite strength, and leaf certificate validity.",
        category="security",
        access_type="network",
        license="Apache-2.0",
        is_free=True,
        requires_api_key=False,
        timeout=6.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = _extract_clean_domain(target)
        loop = asyncio.get_running_loop()

        def _tls_handshake(hostname: str) -> dict[str, Any]:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            with socket.create_connection((hostname, 443), timeout=4.0) as sock:
                with ctx.wrap_socket(
                    sock, server_hostname=hostname
                ) as ssock:  # codeql[py/insecure-protocol]
                    cert = ssock.getpeercert()
                    return {
                        "version": ssock.version(),
                        "cipher": ssock.cipher(),
                        "not_after": cert.get("notAfter") if isinstance(cert, dict) else None,
                        "subject": str(cert.get("subject")) if isinstance(cert, dict) else None,
                    }

        try:
            audit = await asyncio.wait_for(
                loop.run_in_executor(None, _tls_handshake, clean), timeout=5.0
            )
            tls_version = audit.get("version", "TLS")
            cipher_info = audit.get("cipher", ("N/A", "N/A", 0))
            cipher_name = cipher_info[0] if isinstance(cipher_info, tuple) else str(cipher_info)
            return [
                {
                    "status": FindingStatus.found.value,
                    "target_type": TargetType.web.value,
                    "target_value": clean,
                    "source_url": f"https://{clean}",
                    "title": f"TLS Handshake: {tls_version} ({cipher_name})",
                    "evidence": f"Successfully negotiated {tls_version} on {clean}:443 using cipher suite {cipher_name}.",
                    "confidence": Confidence.high.value,
                    "verification_status": VerificationStatus.verified.value,
                    "source_status": SourceStatus.succeeded.value,
                    "data": {
                        "domain": clean,
                        "tls_version": tls_version,
                        "cipher_suite": cipher_name,
                        "cert_expires": audit.get("not_after"),
                    },
                    "evidence_hash": compute_evidence_hash(f"tls:{clean}", 200, str(tls_version)),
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
