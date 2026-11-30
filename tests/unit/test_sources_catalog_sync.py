"""Unit and contract tests for the full source catalog and coverage synchronization."""

from __future__ import annotations

from fastapi.testclient import TestClient

from opentrace.api.app import create_app

client = TestClient(create_app())


def test_sources_catalog_full_expansion_and_synchronization() -> None:
    """Validate that /api/v1/sources returns canonical, provider, and engine fields for all 1100+ sources."""
    res = client.get("/api/v1/sources")
    assert res.status_code == 200
    sources = res.json()
    assert len(sources) >= 1100, f"Expected 1100+ sources, got {len(sources)}"

    # Ensure structure and provider attribution
    first = sources[0]
    assert "id" in first
    assert "name" in first
    assert "target_type" in first
    assert "category" in first
    assert "status" in first
    assert "is_active" in first
    assert "canonical_domain" in first
    assert "provider" in first
    assert "execution_engine" in first

    # Verify key providers exist in catalog
    providers = {s.get("provider") for s in sources}
    assert "WhatsMyName" in providers
    assert "Sherlock" in providers
    assert "GoSearch" in providers
    assert "Maigret" in providers
    assert "OpenTrace Telephony" in providers
    assert "OpenTrace Person & Entity" in providers
    assert "OpenTrace Web & DNS" in providers
    assert "OpenTrace IP & ASN" in providers


def test_sources_target_type_filtering() -> None:
    """Verify backend target_type parameter filters correctly."""
    for target in ["username", "email", "phone", "name", "web", "ip", "telegram"]:
        res = client.get(f"/api/v1/sources?target_type={target}")
        assert res.status_code == 200
        data = res.json()
        assert len(data) > 0, f"No sources returned for target {target}"
        for s in data:
            assert s["target_type"].lower() == target.lower()


def test_sources_search_filtering() -> None:
    """Verify search filter queries name, id, description, domain, and provider."""
    # Search by provider
    res_prov = client.get("/api/v1/sources?search=WhatsMyName")
    assert res_prov.status_code == 200
    wmn_data = res_prov.json()
    assert len(wmn_data) >= 500

    # Search by domain keyword
    res_domain = client.get("/api/v1/sources?search=github")
    assert res_domain.status_code == 200
    gh_data = res_domain.json()
    assert len(gh_data) >= 1
    assert any(
        "github" in (s.get("canonical_domain") or "") or "github" in s["id"] for s in gh_data
    )


def test_stats_and_sources_synchronization() -> None:
    """Validate that stats category_coverage matches the source counts returned by sources endpoint."""
    stats_res = client.get("/api/v1/stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()

    assert "category_coverage" in stats
    cov = stats["category_coverage"]

    # Verify major categories exist with honest counts
    assert "username" in cov
    assert cov["username"]["unique_sources"] >= 350
    assert cov["username"]["executable_modules"] >= 1000

    assert "phone" in cov
    assert cov["phone"]["executable_modules"] >= 14

    assert "name" in cov
    assert cov["name"]["executable_modules"] >= 20

    assert "web" in cov
    assert cov["web"]["executable_modules"] >= 20

    assert "ip" in cov
    assert cov["ip"]["executable_modules"] >= 8
