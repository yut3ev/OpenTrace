"""Comprehensive verification tests for OpenTrace OSINT source coverage expansion and registry integration."""

import pytest

from opentrace.api.schemas.common import TargetType
from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.base import BaseUsernameAdapter
from opentrace.modules.registry import get_default_registry
from opentrace.modules.usernames.gosearch_provider import (
    GoSearchSiteAdapter,
    load_gosearch_site_adapters,
)
from opentrace.modules.usernames.whatsmyname import WhatsMyNameAdapter, load_curated_wmn_rules


def test_registry_overall_source_coverage():
    """Verify registry achieves required target source counts."""
    registry = get_default_registry()
    canonical_counts = registry.get_canonical_source_counts()

    # Mandatory user requirement: Username must reach at least 350 unique usable source checks
    assert canonical_counts.get("username", 0) >= 350, (
        f"Username coverage must be at least 350, got {canonical_counts.get('username')}"
    )

    # Email coverage expanded beyond 13
    assert canonical_counts.get("email", 0) > 13, (
        f"Email coverage must be expanded beyond 13, got {canonical_counts.get('email')}"
    )

    # Phone coverage expanded with compatible public metadata sources
    assert canonical_counts.get("phone", 0) >= 12, (
        f"Phone coverage expected >= 12, got {canonical_counts.get('phone')}"
    )

    # Full Name coverage expanded with public academic and registry sources
    assert canonical_counts.get("name", 0) >= 20, (
        f"Name coverage expected >= 20, got {canonical_counts.get('name')}"
    )

    # Domain / Web coverage
    assert canonical_counts.get("web", 0) >= 18, (
        f"Web coverage expected >= 18, got {canonical_counts.get('web')}"
    )

    # IP coverage includes 8 infrastructure sources
    assert canonical_counts.get("ip", 0) >= 8, (
        f"IP coverage expected >= 8, got {canonical_counts.get('ip')}"
    )


def test_gosearch_site_adapters_loading_and_attributes():
    """Verify GoSearch deterministic site adapters load correctly with engine attribution."""
    adapters = load_gosearch_site_adapters()
    assert len(adapters) >= 280

    sample = adapters[0]
    assert isinstance(sample, BaseUsernameAdapter)
    assert isinstance(sample, GoSearchSiteAdapter)
    assert sample.originating_engine == "gosearch"
    assert sample.platform_definition["engine"] == "gosearch"
    assert sample.platform_definition["license"] == "GPL-3.0"
    assert "{username}" in sample.url_pattern
    assert sample.metadata.supported_targets == [TargetType.username]


def test_whatsmyname_site_adapters_loading():
    """Verify WhatsMyName curated site adapters load correctly with attribution."""
    wmn_adapters = load_curated_wmn_rules()
    assert len(wmn_adapters) >= 600

    sample = wmn_adapters[0]
    assert isinstance(sample, BaseUsernameAdapter)
    assert isinstance(sample, WhatsMyNameAdapter)
    assert sample.originating_engine == "whatsmyname"
    assert sample.platform_definition["engine"] == "whatsmyname"
    assert sample.platform_definition["license"] == "CC-BY-SA-4.0"


def test_canonical_deduplication():
    """Verify that multiple adapters targeting the same domain are deduplicated canonically."""
    registry = get_default_registry()

    # Bandcamp is known to be in multiple engines (native/sherlock, wmn, gosearch)
    bandcamp_mods = [
        m for m in registry.list_for_target(TargetType.username) if "bandcamp" in m.metadata.id
    ]
    assert len(bandcamp_mods) >= 2, "Expected multiple Bandcamp adapters across engines"

    # In canonical list, only one primary adapter should be selected for bandcamp.com
    canonical_username_mods = registry.list_canonical_for_target(TargetType.username)
    canonical_bandcamp = [
        m
        for m in canonical_username_mods
        if registry.get_canonical_source_key(m, "username") == "username:bandcamp.com"
    ]
    assert len(canonical_bandcamp) == 1, (
        f"Expected exactly 1 canonical Bandcamp adapter, got {len(canonical_bandcamp)}"
    )


def test_orchestrator_ip_normalization_and_selection():
    """Verify investigation orchestrator correctly validates, normalizes, and selects IP modules."""
    orchestrator = InvestigationOrchestrator()

    # IPv4 target
    req_ipv4 = InvestigationRequest(ip="8.8.8.8")
    norm_ipv4, warns_ipv4 = orchestrator._normalize_targets(req_ipv4)
    assert not warns_ipv4
    assert norm_ipv4[TargetType.ip] == "8.8.8.8"

    selected_ipv4, _ = orchestrator._select_modules(None, list(norm_ipv4.keys()))
    assert len(selected_ipv4) >= 10
    selected_ids = {m[0].metadata.id for m in selected_ipv4}
    assert "ip.validator" in selected_ids
    assert "ip.rdap_asn" in selected_ids
    assert "ip.ripestat_asn" in selected_ids
    assert "ip.bgpview_asn" in selected_ids
    assert "ip.reverse_dns" in selected_ids
    assert "ip.geolocation" in selected_ids
    assert "ip.greynoise_community" in selected_ids
    assert "ip.leakix" in selected_ids
    assert "ip.shodan_internetdb" in selected_ids
    assert "ip.tor_exit_detector" in selected_ids

    # IPv6 target
    req_ipv6 = InvestigationRequest(ip="2001:4860:4860::8888")
    norm_ipv6, warns_ipv6 = orchestrator._normalize_targets(req_ipv6)
    assert not warns_ipv6
    assert norm_ipv6[TargetType.ip] == "2001:4860:4860::8888"


def test_orchestrator_username_canonical_selection():
    """Verify orchestrator selects deduplicated canonical set for standard username scan."""
    orchestrator = InvestigationOrchestrator()
    req = InvestigationRequest(username="testuser")
    norm, warns = orchestrator._normalize_targets(req)
    assert not warns
    assert norm[TargetType.username] == "testuser"

    selected, _ = orchestrator._select_modules(None, list(norm.keys()), profile="standard")
    # Coverage must exceed 350
    assert len(selected) >= 350


@pytest.mark.asyncio
async def test_ip_validator_bogon_execution():
    """Verify IP validator correctly flags RFC 1918 / loopback IPs as bogon and public IPs as routable."""
    from opentrace.modules.ip.infrastructure import IpValidatorBogonModule

    module = IpValidatorBogonModule()

    # Private IP
    results_private = await module.run("192.168.1.1")
    assert len(results_private) == 1
    assert results_private[0]["data"]["is_bogon"] is True
    assert results_private[0]["data"]["is_private"] is True

    # Public IP
    results_public = await module.run("1.1.1.1")
    assert len(results_public) == 1
    assert results_public[0]["data"]["is_bogon"] is False
    assert results_public[0]["data"]["is_global"] is True


@pytest.mark.asyncio
async def test_nanpa_phone_allocation_execution():
    """Verify NANPA module analyzes North American numbering plan prefixes."""
    from opentrace.modules.phone.extended_phone import PhoneNanpaAllocationModule

    module = PhoneNanpaAllocationModule()
    results = await module.run("+14155552671")
    assert len(results) == 1
    assert results[0]["status"] == "found"
    assert results[0]["data"]["npa"] == "415"
    assert "San Francisco" in results[0]["data"]["region_description"]


@pytest.mark.asyncio
async def test_web_dns_records_execution():
    """Verify DNS comprehensive records module executes without failure."""
    from opentrace.modules.web.archives_and_corporate import WebDnsRecordModule

    module = WebDnsRecordModule()
    # Query localhost or standard domain
    results = await module.run("localhost")
    assert len(results) >= 1
    assert results[0]["status"] in ("found", "not_found")
