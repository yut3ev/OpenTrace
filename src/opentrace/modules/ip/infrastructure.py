"""Public IP address validation, RDAP, reverse DNS, and infrastructure metadata modules."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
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


class IpValidatorBogonModule(OSINTModule):
    """Validate IPv4/IPv6 addresses and identify RFC 1918/6598/bogon status."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.validator",
            name="IP Address Validator & Bogon Detector",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="IANA / IETF IP Allocations",
            source_url="https://www.iana.org/assignments/ipv4-address-space",
            description="Validates IPv4 and IPv6 format and checks against private, loopback, carrier NAT, and bogon ranges.",
            category="infrastructure",
            access_type="local_analysis",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=2.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        try:
            ip = ipaddress.ip_address(clean)
        except ValueError as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "data": {"error": f"Invalid IP literal: {exc}"},
                    "confidence": Confidence.high,
                    "verification_status": VerificationStatus.unverified,
                    "source_status": SourceStatus.error,
                }
            ]

        is_bogon = (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
        return [
            {
                "status": FindingStatus.found,
                "target_type": TargetType.ip,
                "target_value": str(ip),
                "data": {
                    "ip": str(ip),
                    "version": ip.version,
                    "is_private": ip.is_private,
                    "is_global": ip.is_global,
                    "is_loopback": ip.is_loopback,
                    "is_multicast": ip.is_multicast,
                    "is_reserved": ip.is_reserved,
                    "is_bogon": is_bogon,
                    "compressed": ip.compressed,
                    "exploded": ip.exploded if ip.version == 6 else str(ip),
                },
                "confidence": Confidence.high,
                "verification_status": VerificationStatus.verified,
                "source_status": SourceStatus.succeeded,
                "evidence_hash": compute_evidence_hash(f"iana:ip:{ip}", 200, str(ip)),
            }
        ]


class IpRdapAsnModule(OSINTModule):
    """Query ICANN/RIR RDAP bootstrap service for IP allocation network metadata."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.rdap_asn",
            name="IP RDAP Network Allocation",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="ICANN RDAP Bootstrap",
            source_url="https://rdap.org",
            description="Queries official Regional Internet Registries (ARIN, RIPE, APNIC, LACNIC, AFRINIC) for IP block allocations.",
            category="infrastructure",
            access_type="public_api",
            license="Open Data",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        rdap_url = f"https://rdap.org/ip/{clean}"
        try:
            await validate_safe_url_async(rdap_url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(
                    rdap_url, headers={"Accept": "application/rdap+json, application/json"}
                )
            if res.status_code == 200:
                payload = res.json()
                cidr = payload.get("handle") or payload.get("name")
                country = payload.get("country")
                parent = payload.get("parentHandle")
                status_list = payload.get("status", [])
                entities = [
                    e.get("handle")
                    for e in payload.get("entities", [])
                    if isinstance(e, dict) and e.get("handle")
                ]
                return [
                    {
                        "status": FindingStatus.found,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_url": rdap_url,
                        "data": {
                            "ip": clean,
                            "network_name": payload.get("name"),
                            "handle": cidr,
                            "country": country,
                            "parent_handle": parent,
                            "status": status_list,
                            "associated_entities": entities[:5],
                            "type": payload.get("type"),
                        },
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.verified,
                        "source_status": SourceStatus.succeeded,
                        "evidence_hash": compute_evidence_hash(rdap_url, 200, str(cidr)),
                    }
                ]
            elif res.status_code == 404:
                return [
                    {
                        "status": FindingStatus.not_found,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_url": rdap_url,
                        "source_status": SourceStatus.no_match,
                        "data": {
                            "reason": "No RDAP network block allocation registered for this IP."
                        },
                    }
                ]
            elif res.status_code == 429:
                return [
                    {
                        "status": FindingStatus.unknown,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_status": SourceStatus.rate_limited,
                        "data": {"reason": "RDAP registry rate limit encountered."},
                    }
                ]
            return [
                {
                    "status": FindingStatus.unknown,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable,
                    "data": {"reason": f"RDAP responded with HTTP {res.status_code}"},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]


class IpReverseDnsPtrModule(OSINTModule):
    """Resolve in-addr.arpa / ip6.arpa reverse DNS PTR hostname."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.reverse_dns",
            name="IP Reverse DNS (PTR)",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="DNS In-Addr / IP6 Arpa",
            source_url="https://www.iana.org/domains/arpa",
            description="Performs standard reverse DNS PTR record query to discover hostnames associated with the IP address.",
            category="infrastructure",
            access_type="local_analysis",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=4.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        loop = asyncio.get_event_loop()
        try:
            addrinfo = await loop.run_in_executor(None, socket.gethostbyaddr, clean)
            hostname = addrinfo[0]
            aliases = addrinfo[1]
            return [
                {
                    "status": FindingStatus.found,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "data": {
                        "ip": clean,
                        "primary_hostname": hostname,
                        "aliases": aliases,
                    },
                    "confidence": Confidence.high,
                    "verification_status": VerificationStatus.verified,
                    "source_status": SourceStatus.succeeded,
                    "evidence_hash": compute_evidence_hash(f"dns:ptr:{clean}", 200, hostname),
                }
            ]
        except (socket.herror, socket.gaierror):
            return [
                {
                    "status": FindingStatus.not_found,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match,
                    "data": {"reason": "No reverse DNS PTR record found for this IP address."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]


class IpGeolocationAsnModule(OSINTModule):
    """Retrieve public IP country, city, ASN, and organization routing metadata."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.geolocation",
            name="IP Geolocation & Routing ASN",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="FreeIPAPI Public Geolocation",
            source_url="https://freeipapi.com",
            description="Resolves public country, city, ASN, and ISP routing metadata without tracking personal identifiers.",
            category="infrastructure",
            access_type="public_api",
            license="Open Data",
            is_free=True,
            requires_api_key=False,
            timeout=6.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        api_url = f"https://freeipapi.com/api/json/{clean}"
        try:
            await validate_safe_url_async(api_url)
            async with create_safe_client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                data = res.json()
                country = data.get("countryName") or data.get("countryCode")
                if country:
                    return [
                        {
                            "status": FindingStatus.found,
                            "target_type": TargetType.ip,
                            "target_value": clean,
                            "source_url": api_url,
                            "data": {
                                "ip": clean,
                                "country_name": data.get("countryName"),
                                "country_code": data.get("countryCode"),
                                "region_name": data.get("regionName"),
                                "city_name": data.get("cityName"),
                                "zip_code": data.get("zipCode"),
                                "latitude": data.get("latitude"),
                                "longitude": data.get("longitude"),
                                "asn": data.get("asn"),
                                "asn_organization": data.get("asnOrganization"),
                            },
                            "confidence": Confidence.high,
                            "verification_status": VerificationStatus.verified,
                            "source_status": SourceStatus.succeeded,
                            "evidence_hash": compute_evidence_hash(api_url, 200, str(country)),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match,
                    "data": {
                        "reason": "Public geolocation endpoint returned no geographic location for this IP."
                    },
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]


class IpGreyNoiseCommunityModule(OSINTModule):
    """Check IP against GreyNoise Community feed for internet background noise and mass scanning."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.greynoise_community",
            name="GreyNoise Community Noise Scanner",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="GreyNoise Intelligence",
            source_url="https://viz.greynoise.io",
            description="Checks whether an IP is actively scanning the internet or classified as internet background noise.",
            category="infrastructure",
            access_type="public_api",
            license="GreyNoise Community",
            is_free=True,
            requires_api_key=False,
            timeout=6.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        url = f"https://api.greynoise.io/v3/community/{clean}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = await client.get(url, headers={"Accept": "application/json"})
            if res.status_code == 200:
                payload = res.json()
                classification = payload.get("classification", "unknown")
                return [
                    {
                        "status": FindingStatus.found
                        if payload.get("noise")
                        else FindingStatus.info,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_url": f"https://viz.greynoise.io/ip/{clean}",
                        "data": {
                            "ip": clean,
                            "noise": payload.get("noise", False),
                            "riot": payload.get("riot", False),
                            "classification": classification,
                            "name": payload.get("name"),
                            "last_seen": payload.get("last_seen"),
                            "message": payload.get("message"),
                        },
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.verified,
                        "source_status": SourceStatus.succeeded,
                        "evidence_hash": compute_evidence_hash(url, 200, str(classification)),
                    }
                ]
            elif res.status_code == 404:
                return [
                    {
                        "status": FindingStatus.not_found,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match,
                        "data": {"reason": "IP not observed scanning in GreyNoise sensor network."},
                    }
                ]
            return [
                {
                    "status": FindingStatus.unknown,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable,
                    "data": {"reason": f"GreyNoise responded with HTTP {res.status_code}"},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]


class IpLeakIXInfrastructureModule(OSINTModule):
    """Query LeakIX open services and public infrastructure index for IP."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.leakix",
            name="LeakIX Exposed Services & Host Intel",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="LeakIX Open Platform",
            source_url="https://leakix.net",
            description="Queries LeakIX public index for open ports, public services, and infrastructure disclosures.",
            category="infrastructure",
            access_type="public_api",
            license="Open Data",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        url = f"https://leakix.net/host/{clean}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url, headers={"Accept": "application/json"})
            if res.status_code == 200:
                payload = res.json()
                services = payload.get("Services", [])
                if services:
                    ports = [
                        s.get("port") for s in services if isinstance(s, dict) and s.get("port")
                    ]
                    return [
                        {
                            "status": FindingStatus.found,
                            "target_type": TargetType.ip,
                            "target_value": clean,
                            "source_url": url,
                            "data": {
                                "ip": clean,
                                "open_ports": ports[:15],
                                "service_count": len(services),
                                "country": payload.get("country"),
                                "asn": payload.get("asn"),
                            },
                            "confidence": Confidence.high,
                            "verification_status": VerificationStatus.verified,
                            "source_status": SourceStatus.succeeded,
                            "evidence_hash": compute_evidence_hash(url, 200, str(len(services))),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match,
                    "data": {"reason": "No exposed services indexed in LeakIX for this IP."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]


class IpShodanInternetDbModule(OSINTModule):
    """Query Shodan InternetDB free public endpoint for open ports and vulnerabilities."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.shodan_internetdb",
            name="Shodan InternetDB Infrastructure",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="Shodan InternetDB",
            source_url="https://internetdb.shodan.io",
            description="Queries free public Shodan InternetDB for open network ports, hostnames, and known CVE tags.",
            category="infrastructure",
            access_type="public_api",
            license="Shodan Public",
            is_free=True,
            requires_api_key=False,
            timeout=6.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        url = f"https://internetdb.shodan.io/{clean}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                ports = data.get("ports", [])
                cves = data.get("cves", [])
                hostnames = data.get("hostnames", [])
                return [
                    {
                        "status": FindingStatus.found if ports else FindingStatus.info,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_url": url,
                        "data": {
                            "ip": clean,
                            "open_ports": ports,
                            "cves": cves[:10],
                            "hostnames": hostnames[:5],
                            "tags": data.get("tags", []),
                        },
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.verified,
                        "source_status": SourceStatus.succeeded,
                        "evidence_hash": compute_evidence_hash(url, 200, str(len(ports))),
                    }
                ]
            elif res.status_code == 404:
                return [
                    {
                        "status": FindingStatus.not_found,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match,
                        "data": {"reason": "IP has no open ports indexed in Shodan InternetDB."},
                    }
                ]
            return [
                {
                    "status": FindingStatus.unknown,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable,
                    "data": {"reason": f"Shodan InternetDB returned HTTP {res.status_code}"},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]


class IpTorExitNodeModule(OSINTModule):
    """Detect whether an IP is an active public Tor exit node relay."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.tor_exit_detector",
            name="Tor Project Exit Node Detector",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="The Tor Project",
            source_url="https://check.torproject.org",
            description="Verifies whether an IP is currently operating as a public Tor exit relay.",
            category="infrastructure",
            access_type="public_api",
            license="BSD-3-Clause",
            is_free=True,
            requires_api_key=False,
            timeout=6.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        url = f"https://check.torproject.org/torbulkexitlist?ip={clean}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                is_exit = clean in res.text.splitlines()
                return [
                    {
                        "status": FindingStatus.found if is_exit else FindingStatus.not_found,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_url": "https://check.torproject.org",
                        "data": {
                            "ip": clean,
                            "is_tor_exit_relay": is_exit,
                            "provider": "The Tor Project",
                        },
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.verified,
                        "source_status": SourceStatus.succeeded,
                        "evidence_hash": compute_evidence_hash(url, 200, str(is_exit)),
                    }
                ]
            return [
                {
                    "status": FindingStatus.unknown,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable,
                    "data": {"reason": f"Tor check returned HTTP {res.status_code}"},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable,
                    "title": "Tor Exit Check temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'upstream timeout'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                }
            ]


class IpRipestatAsnModule(OSINTModule):
    """RIPEstat public prefix-overview & ASN announcement lookup (free, no key)."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.ripestat_asn",
            name="RIPEstat Prefix & ASN",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="RIPEstat",
            source_url="https://stat.ripe.net/",
            description="Retrieves BGP prefix announcement, ASN holders, and block metadata via RIPEstat.",
            category="ip",
            access_type="public_api",
            timeout=8.0,
            is_free=True,
            requires_api_key=False,
            limitations=["Public routing telemetry only."],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={clean}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                res = await client.get(url)
            if res.status_code != 200:
                return [
                    {
                        "status": FindingStatus.unknown,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_status": SourceStatus.unavailable,
                        "data": {"reason": f"RIPEstat returned HTTP {res.status_code}"},
                    }
                ]
            raw_payload = res.json()
            raw_data = raw_payload.get("data") if isinstance(raw_payload, dict) else None
            data_obj: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
            asns = data_obj.get("asns") or []
            resource = data_obj.get("resource") or clean
            if not asns:
                return [
                    {
                        "status": FindingStatus.not_found,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_status": SourceStatus.succeeded,
                        "data": {"reason": f"No announced ASN prefix on RIPEstat for {clean}."},
                    }
                ]
            primary = asns[0]
            asn_num = primary.get("asn")
            holder = primary.get("holder") or "Unknown"
            return [
                {
                    "status": FindingStatus.found,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_url": f"https://stat.ripe.net/app/launchpad/{clean}",
                    "title": f"RIPEstat: AS{asn_num} ({holder}) · {resource}",
                    "evidence": f"Announced by AS{asn_num} ({holder}) for prefix {resource}.",
                    "data": {"resource": resource, "asn": asn_num, "holder": holder, "asns": asns},
                    "confidence": Confidence.high,
                    "verification_status": VerificationStatus.verified,
                    "source_status": SourceStatus.succeeded,
                    "evidence_hash": compute_evidence_hash(url, 200, f"AS{asn_num}:{resource}"),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]


class IpBgpviewAsnModule(OSINTModule):
    """BGPView public IP, prefix, RIR, and ASN peering lookup (free, no key)."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="ip.bgpview_asn",
            name="BGPView IP & ASN",
            version="1.0.0",
            supported_targets=[TargetType.ip],
            source_name="BGPView",
            source_url="https://bgpview.io/",
            description="Retrieves BGPView prefix allocations, ASN descriptions, PTR, and RIR metadata.",
            category="ip",
            access_type="public_api",
            timeout=8.0,
            is_free=True,
            requires_api_key=False,
            limitations=["Subject to public rate limits."],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip()
        # Use RIPEstat live BGP network-info API (bgpview.io API domain is offline)
        url = f"https://stat.ripe.net/data/network-info/data.json?resource={clean}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                res = await client.get(url)
            if res.status_code != 200:
                return [
                    {
                        "status": FindingStatus.unknown,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_status": SourceStatus.unavailable,
                        "data": {"reason": f"BGP routing API returned HTTP {res.status_code}"},
                    }
                ]
            raw_payload = res.json()
            raw_data = raw_payload.get("data") if isinstance(raw_payload, dict) else None
            data_obj: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
            asns = data_obj.get("asns") or []
            prefix = data_obj.get("prefix")
            if not asns and not prefix:
                return [
                    {
                        "status": FindingStatus.not_found,
                        "target_type": TargetType.ip,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match,
                        "data": {"reason": f"No BGP routing prefixes found for {clean}."},
                    }
                ]
            asn_num = asns[0] if asns else "Unknown"
            prefix_str = str(prefix or clean)
            return [
                {
                    "status": FindingStatus.found,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_url": f"https://stat.ripe.net/app/launchpad/{clean}",
                    "title": f"BGP Routing: AS{asn_num} · {prefix_str}",
                    "evidence": f"Announced BGP prefix {prefix_str} via AS{asn_num} (RIPEstat Network Info).",
                    "data": {
                        "prefix": prefix_str,
                        "asn": asn_num,
                        "all_asns": asns,
                    },
                    "confidence": Confidence.high,
                    "verification_status": VerificationStatus.verified,
                    "source_status": SourceStatus.succeeded,
                    "evidence_hash": compute_evidence_hash(url, 200, f"AS{asn_num}:{prefix_str}"),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown,
                    "target_type": TargetType.ip,
                    "target_value": clean,
                    "source_status": SourceStatus.unavailable,
                    "title": "BGP Routing lookup unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]
