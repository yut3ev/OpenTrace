"""Unit tests for CTI, STIX 2.1, and MISP export engine."""

from __future__ import annotations

from opentrace.api.schemas.common import FindingStatus, TargetType
from opentrace.core.cti import ThreatIntelEngine


def test_extract_iocs_from_findings() -> None:
    """Verify IOC extraction across usernames, emails, domains, and IPs."""
    engine = ThreatIntelEngine()

    findings = [
        {
            "target_type": TargetType.username.value,
            "status": FindingStatus.found.value,
            "source_name": "GitHub",
            "source_url": "https://github.com/malicious_actor",
            "data": {
                "username": "malicious_actor",
                "email": "threat@example.org",
            },
        },
        {
            "target_type": TargetType.web.value,
            "status": FindingStatus.found.value,
            "source_name": "Domain Intel",
            "source_url": "https://crt.sh/?q=evil-c2.net",
            "data": {
                "domain": "evil-c2.net",
                "resolved_ips": ["198.51.100.23"],
            },
        },
    ]

    iocs = engine.extract_iocs(findings)
    types = {ioc.ioc_type for ioc in iocs}

    assert "user-account" in types
    assert "email-addr" in types
    assert "domain-name" in types
    assert "ipv4-addr" in types
    assert "url" in types

    emails = [i for i in iocs if i.ioc_type == "email-addr"]
    assert emails[0].value == "threat@example.org"


def test_export_stix21_bundle() -> None:
    """Verify OASIS STIX 2.1 JSON bundle structure."""
    engine = ThreatIntelEngine()
    findings = [
        {
            "target_type": TargetType.username.value,
            "status": FindingStatus.found.value,
            "source_name": "Twitter",
            "source_url": "https://x.com/agent_0",
            "data": {"username": "agent_0"},
        }
    ]

    bundle = engine.export_stix21_bundle("inv_101", "agent_0", findings)
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert len(bundle["objects"]) >= 2  # Identity + user-account SCO
    types = [obj["type"] for obj in bundle["objects"]]
    assert "identity" in types
    assert "user-account" in types


def test_export_misp_event() -> None:
    """Verify MISP Event JSON generation."""
    engine = ThreatIntelEngine()
    findings = [
        {
            "target_type": TargetType.web.value,
            "status": FindingStatus.found.value,
            "source_name": "DNS",
            "data": {"domain": "phishing-link.org"},
        }
    ]

    misp = engine.export_misp_event("inv_102", "phishing-link.org", findings)
    event = misp["Event"]
    assert event["info"] == "OpenTrace OSINT Reconnaissance for target 'phishing-link.org'"
    assert len(event["Attribute"]) >= 1
    assert event["Attribute"][0]["type"] == "domain"
    assert event["Attribute"][0]["value"] == "phishing-link.org"


def test_mitre_and_threat_feed_correlation() -> None:
    """Verify threat feed correlation and MITRE ATT&CK reconnaissance mapping."""
    from opentrace.core.cti import MITRE_ATTACK_RECON, IndicatorOfCompromise

    engine = ThreatIntelEngine()
    assert "T1589.001" in MITRE_ATTACK_RECON
    assert "T1593.001" in MITRE_ATTACK_RECON

    # Test feed correlation
    iocs = [
        IndicatorOfCompromise(
            ioc_type="domain-name",
            value="malicious-phishing.top",
            source_platform="Web Search",
        ),
        IndicatorOfCompromise(
            ioc_type="email-addr",
            value="spammer@mailinator.com",
            source_platform="Gravatar",
        ),
        IndicatorOfCompromise(
            ioc_type="ipv4-addr",
            value="198.51.100.45",
            source_platform="DNS",
        ),
    ]

    hits = engine.correlate_threat_feeds(iocs)
    assert len(hits) == 3
    feeds = {h["threat_feed"] for h in hits}
    assert "High-Risk TLD Watchlist" in feeds
    assert "Disposable Mail Watchlist" in feeds
    assert "Malicious C2 IP Feed (Feodo/URLhaus)" in feeds
