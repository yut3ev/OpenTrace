"""Cyber Threat Intelligence (CTI): Structured IOC management, STIX 2.1, and MISP export."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class IndicatorOfCompromise:
    """Standardized Cyber Threat Observable / IOC."""

    ioc_type: str  # user-account, email-addr, domain-name, ipv4-addr, url, file-hash-sha256
    value: str
    source_platform: str
    tlp: str = "TLP:CLEAR"  # TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:RED
    confidence: int = 80  # 0 to 100
    description: str = ""
    status: str = "active"  # active, revoked, deprecated, whitelisted
    mitre_attack_id: str | None = None
    first_seen: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc_type": self.ioc_type,
            "value": self.value,
            "source_platform": self.source_platform,
            "tlp": self.tlp,
            "confidence": self.confidence,
            "description": self.description,
            "status": self.status,
            "mitre_attack_id": self.mitre_attack_id,
            "first_seen": self.first_seen.isoformat(),
        }


# Standard MITRE ATT&CK Enterprise Reconnaissance Techniques
MITRE_ATTACK_RECON: dict[str, dict[str, str]] = {
    "T1589.001": {
        "name": "Gather Victim Identity Information: Credentials",
        "description": "Adversaries may gather credentials from public leaks or code repositories.",
        "url": "https://attack.mitre.org/techniques/T1589/001/",
    },
    "T1589.002": {
        "name": "Gather Victim Identity Information: Email Addresses",
        "description": "Adversaries may gather victim email addresses to use in social engineering or credential stuffing.",
        "url": "https://attack.mitre.org/techniques/T1589/002/",
    },
    "T1589.003": {
        "name": "Gather Victim Identity Information: Employee Names",
        "description": "Adversaries may gather names of employees and personas from social and professional networks.",
        "url": "https://attack.mitre.org/techniques/T1589/003/",
    },
    "T1593.001": {
        "name": "Search Open Technical Databases: Social Media",
        "description": "Adversaries may search social media sites to gather intelligence on personnel and infrastructure.",
        "url": "https://attack.mitre.org/techniques/T1593/001/",
    },
    "T1593.002": {
        "name": "Search Open Technical Databases: Search Engines",
        "description": "Adversaries may utilize public search engines to discover exposed documentation and endpoints.",
        "url": "https://attack.mitre.org/techniques/T1593/002/",
    },
    "T1594": {
        "name": "Search Victim-Owned Websites",
        "description": "Adversaries may search websites owned by the victim target to gather technical details and staff info.",
        "url": "https://attack.mitre.org/techniques/T1594/",
    },
    "T1596.001": {
        "name": "Search Open Technical Databases: DNS/Certificate Transparency",
        "description": "Adversaries may search DNS records and Certificate Transparency logs for subdomains and topology.",
        "url": "https://attack.mitre.org/techniques/T1596/001/",
    },
}

# Known Passive Threat Feed Signatures (Sample Indicators & Malicious Patterns)
KNOWN_MALICIOUS_TLDS = {".top", ".xyz", ".buzz", ".work", ".fit", ".gq", ".cf", ".ml"}
KNOWN_DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "tempmail.com",
    "10minutemail.com",
    "guerrillamail.com",
}
KNOWN_MALICIOUS_C2_IPS = {"198.51.100.45", "203.0.113.88", "192.0.2.123"}


class ThreatIntelEngine:
    """Extracts standardized IOCs and exports investigations to STIX 2.1 and MISP."""

    def extract_iocs(self, findings: list[dict[str, Any]]) -> list[IndicatorOfCompromise]:
        """Extract typed observables from investigation findings."""
        iocs: list[IndicatorOfCompromise] = []
        seen: set[str] = set()

        for f in findings:
            if f.get("status") not in ("found", "info"):
                continue

            platform = f.get("source_name", "OSINT Source")
            data = f.get("data", {})
            ttype = f.get("target_type", "")

            # 1. User Account
            username = data.get("username") or f.get("username") or f.get("matched_identifier")
            if username and ttype == "username":
                key = f"user:{username.lower()}"
                if key not in seen:
                    seen.add(key)
                    iocs.append(
                        IndicatorOfCompromise(
                            ioc_type="user-account",
                            value=username,
                            source_platform=platform,
                            description=f"Public account handle observed on {platform}",
                        )
                    )

            # 2. Email Observable
            email = data.get("email") or (f.get("matched_identifier") if ttype == "email" else None)
            if email and "@" in email:
                key = f"email:{email.lower()}"
                if key not in seen:
                    seen.add(key)
                    iocs.append(
                        IndicatorOfCompromise(
                            ioc_type="email-addr",
                            value=email.lower(),
                            source_platform=platform,
                            description=f"Email address observed on {platform}",
                        )
                    )

            # 3. Domain Observable
            domain = data.get("domain") or (f.get("matched_identifier") if ttype == "web" else None)
            if domain and "." in domain and not domain.startswith("http"):
                key = f"domain:{domain.lower()}"
                if key not in seen:
                    seen.add(key)
                    iocs.append(
                        IndicatorOfCompromise(
                            ioc_type="domain-name",
                            value=domain.lower(),
                            source_platform=platform,
                            description=f"Domain identifier observed on {platform}",
                        )
                    )

            # 4. IP Addresses from Domain Intel
            resolved_ips = data.get("resolved_ips", [])
            for ip in resolved_ips:
                key = f"ip:{ip}"
                if key not in seen:
                    seen.add(key)
                    iocs.append(
                        IndicatorOfCompromise(
                            ioc_type="ipv4-addr",
                            value=ip,
                            source_platform=platform,
                            description=f"Passive DNS IP resolution for {domain or 'target'}",
                        )
                    )

            # 5. Profile URLs
            profile_url = f.get("source_url") or data.get("profile_url")
            if profile_url and profile_url.startswith(("http://", "https://")):
                key = f"url:{profile_url.lower()}"
                if key not in seen:
                    seen.add(key)
                    iocs.append(
                        IndicatorOfCompromise(
                            ioc_type="url",
                            value=profile_url,
                            source_platform=platform,
                            description=f"Public evidence profile URL on {platform}",
                        )
                    )

        return iocs

    def export_stix21_bundle(
        self,
        investigation_id: str,
        target: str,
        findings: list[dict[str, Any]],
        tlp: str = "TLP:CLEAR",
    ) -> dict[str, Any]:
        """Export investigation as standard OASIS STIX 2.1 JSON bundle."""
        bundle_id = f"bundle--{uuid.uuid4()}"
        now_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")

        # Identity Object
        identity_id = f"identity--{uuid.uuid4()}"
        identity_obj = {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now_str,
            "modified": now_str,
            "name": "OpenTrace OSINT Platform",
            "identity_class": "system",
        }

        stix_objects: list[dict[str, Any]] = [identity_obj]
        iocs = self.extract_iocs(findings)

        # Create STIX Cyber Observables (SCOs) and MITRE Attack Patterns
        for ioc in iocs:
            sco_id = f"{ioc.ioc_type}--{uuid.uuid4()}"
            sco_obj: dict[str, Any] = {
                "type": ioc.ioc_type,
                "spec_version": "2.1",
                "id": sco_id,
            }

            if ioc.ioc_type == "user-account":
                sco_obj["account_login"] = ioc.value
                sco_obj["account_type"] = ioc.source_platform
            elif ioc.ioc_type == "email-addr":
                sco_obj["value"] = ioc.value
            elif ioc.ioc_type == "domain-name":
                sco_obj["value"] = ioc.value
            elif ioc.ioc_type == "ipv4-addr":
                sco_obj["value"] = ioc.value
            elif ioc.ioc_type == "url":
                sco_obj["value"] = ioc.value

            stix_objects.append(sco_obj)

        # Include MITRE ATT&CK Reconnaissance Attack Patterns
        for tech_id, tech_info in MITRE_ATTACK_RECON.items():
            ap_id = f"attack-pattern--{uuid.uuid4()}"
            ap_obj = {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": ap_id,
                "created": now_str,
                "modified": now_str,
                "name": tech_info["name"],
                "description": tech_info["description"],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": tech_id,
                        "url": tech_info["url"],
                    }
                ],
            }
            stix_objects.append(ap_obj)

        return {
            "type": "bundle",
            "id": bundle_id,
            "spec_version": "2.1",
            "objects": stix_objects,
        }

    def correlate_threat_feeds(self, iocs: list[IndicatorOfCompromise]) -> list[dict[str, Any]]:
        """Cross-correlate discovered IOCs with passive threat feeds and risk signatures."""
        threat_hits: list[dict[str, Any]] = []

        for ioc in iocs:
            val_lower = ioc.value.lower()

            # 1. Suspicious TLD check
            if ioc.ioc_type in ("domain-name", "url"):
                for tld in KNOWN_MALICIOUS_TLDS:
                    if val_lower.endswith(tld) or f"{tld}/" in val_lower:
                        threat_hits.append(
                            {
                                "ioc_value": ioc.value,
                                "ioc_type": ioc.ioc_type,
                                "threat_feed": "High-Risk TLD Watchlist",
                                "severity": "medium",
                                "description": f"Domain utilizes high-abuse top-level domain '{tld}'.",
                            }
                        )
                        break

            # 2. Disposable Email check
            if ioc.ioc_type == "email-addr":
                domain_part = val_lower.split("@")[-1] if "@" in val_lower else ""
                if domain_part in KNOWN_DISPOSABLE_DOMAINS:
                    threat_hits.append(
                        {
                            "ioc_value": ioc.value,
                            "ioc_type": ioc.ioc_type,
                            "threat_feed": "Disposable Mail Watchlist",
                            "severity": "medium",
                            "description": f"Email address is hosted on temporary/disposable provider '{domain_part}'.",
                        }
                    )

            # 3. Known C2 IP match
            if ioc.ioc_type == "ipv4-addr":
                if val_lower in KNOWN_MALICIOUS_C2_IPS:
                    threat_hits.append(
                        {
                            "ioc_value": ioc.value,
                            "ioc_type": ioc.ioc_type,
                            "threat_feed": "Malicious C2 IP Feed (Feodo/URLhaus)",
                            "severity": "high",
                            "description": "IP matches confirmed botnet Command & Control server infrastructure.",
                        }
                    )

        return threat_hits

    def export_misp_event(
        self,
        investigation_id: str,
        target: str,
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Export investigation in MISP Event JSON standard format."""
        iocs = self.extract_iocs(findings)
        now_str = datetime.now(UTC).strftime("%Y-%m-%d")

        misp_attributes: list[dict[str, Any]] = []
        for ioc in iocs:
            category = "Social network"
            misp_type = "text"

            if ioc.ioc_type == "email-addr":
                category = "Targeting data"
                misp_type = "email-dst"
            elif ioc.ioc_type == "domain-name":
                category = "Network activity"
                misp_type = "domain"
            elif ioc.ioc_type == "ipv4-addr":
                category = "Network activity"
                misp_type = "ip-dst"
            elif ioc.ioc_type == "url":
                category = "Network activity"
                misp_type = "url"

            misp_attributes.append(
                {
                    "uuid": str(uuid.uuid4()),
                    "type": misp_type,
                    "category": category,
                    "to_ids": False,
                    "value": ioc.value,
                    "comment": f"{ioc.description} ({ioc.source_platform})",
                }
            )

        return {
            "Event": {
                "uuid": str(uuid.uuid4()),
                "info": f"OpenTrace OSINT Reconnaissance for target '{target}'",
                "date": now_str,
                "threat_level_id": "3",  # Low/Informational
                "analysis": "2",  # Completed
                "distribution": "0",  # Your organization only
                "Attribute": misp_attributes,
            }
        }
