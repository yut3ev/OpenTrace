"""Unit tests for XposedOrNot safe breach module and Direct Search Catalog."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import app
from opentrace.api.schemas.common import FindingStatus, SourceStatus
from opentrace.core.direct_search import DirectSearchCatalog
from opentrace.modules.email.xposedornot import XposedOrNotEmailModule


def test_direct_search_catalog_metrics():
    """Verify that the 100-source curated catalog loads and categorizes all rows correctly."""
    catalog = DirectSearchCatalog.get_instance()
    summary = catalog.get_summary()

    assert summary["total_curated_sources"] == 100
    assert summary["p0_sources"] >= 10
    assert summary["p1_sources"] >= 50
    assert summary["rejected_sources"] >= 1  # Holehe
    assert summary["active_direct_search_links"] >= 95


def test_direct_search_url_construction():
    """Verify safe URL encoding for manual direct search links."""
    catalog = DirectSearchCatalog.get_instance()

    # Google Search template
    google = catalog.get_source("direct.google_search")
    assert google is not None
    built_google = google.build_search_url("test user@domain.com")
    assert "https://www.google.com/search?q=test%20user%40domain.com" == built_google

    # Domain specific template (e.g. crt.sh or robtex)
    crt = catalog.get_source("direct.crt_sh")
    assert crt is not None
    built_crt = crt.build_search_url("alice@sub.example.com", target_type="domain")
    assert built_crt == "https://crt.sh/?q=sub.example.com"

    # Holehe is rejected per policy
    holehe = catalog.get_source("direct.holehe")
    assert holehe is not None
    assert holehe.is_rejected is True
    assert holehe.build_search_url("target@example.com") is None


def test_direct_search_api_endpoints():
    """Verify FastAPI routes for direct search catalog and link generation."""
    client = TestClient(app)

    res_sum = client.get("/api/v1/sources/direct-search/summary")
    assert res_sum.status_code == 200
    assert res_sum.json()["total_curated_sources"] == 100

    res_links = client.get(
        "/api/v1/sources/direct-search/links?target=john_doe&target_type=username&limit=10"
    )
    assert res_links.status_code == 200
    links = res_links.json()
    assert len(links) >= 1
    assert all("direct_url" in item for item in links)
    assert all("official_url" in item for item in links)


@pytest.mark.asyncio
async def test_xposedornot_breach_detection_safe_metadata():
    """Verify XposedOrNot parses breach incident metadata safely without exposing credentials."""
    mod = XposedOrNotEmailModule()
    mock_payload = {
        "breaches": [
            ["Adobe", "Dropbox", "LinkedIn"],
            "Canva",
        ]
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_payload

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
        findings = await mod.run("victim@example.com")

    assert len(findings) == 1
    f = findings[0]
    assert f["status"] == FindingStatus.found.value
    assert f["finding_type"] == "breach_exposure_metadata"
    assert f["data"]["breaches_count"] == 4
    assert "Adobe" in f["data"]["breach_incidents"]
    assert "Canva" in f["data"]["breach_incidents"]
    # Verify strict safety guarantees
    assert f["data"]["is_safe_metadata_only"] is True
    assert "password" not in f["data"]
    assert "remediation_guidance" in f["data"]


@pytest.mark.asyncio
async def test_xposedornot_not_found_and_errors():
    """Verify distinct statuses for 404 (not found), 429 (rate limited), and 500 (unavailable)."""
    mod = XposedOrNotEmailModule()

    # 404: Not found
    resp_404 = MagicMock(status_code=404)
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_404):
        f_404 = await mod.run("clean@example.com")
        assert len(f_404) == 1
        assert f_404[0]["status"] == FindingStatus.not_found.value
        assert f_404[0]["source_status"] == SourceStatus.no_match.value

    # 429: Rate limited (must not be reported as not found)
    resp_429 = MagicMock(status_code=429)
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_429):
        f_429 = await mod.run("victim@example.com")
        assert len(f_429) == 1
        assert f_429[0]["status"] == FindingStatus.unknown.value
        assert f_429[0]["source_status"] == SourceStatus.rate_limited.value
        assert f_429[0]["finding_type"] == "rate_limited"

    # 503: Unavailable
    resp_503 = MagicMock(status_code=503)
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_503):
        f_503 = await mod.run("victim@example.com")
        assert len(f_503) == 1
        assert f_503[0]["status"] == FindingStatus.unknown.value
        assert f_503[0]["source_status"] == SourceStatus.unavailable.value
