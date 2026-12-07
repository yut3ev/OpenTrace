"""Unit tests for the Threat-Intel Source Directory (56 ransomware + 92 breach + infostealer families)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from opentrace.api.app import create_app
from opentrace.core.threat_directory import (
    INFOSTEALER_FAMILIES,
    get_threat_directory_summary,
    lookup_threat_source,
    search_threat_directory,
)
from opentrace.core.vault import SUPPORTED_BYOK_KEYS


def test_directory_summary_counts() -> None:
    summary = get_threat_directory_summary()
    assert summary["total_sources"] == 148
    assert summary["ransomware_groups"]["count"] == 56
    assert summary["breach_channels"]["count"] == 92
    assert len(INFOSTEALER_FAMILIES) >= 8
    assert summary["infostealer_logs"]["infected_machines"] == 172_400_000


def test_directory_filtering_and_lookup() -> None:
    ransomware_only = search_threat_directory(kind="ransomware", limit=200)
    assert ransomware_only["matched_count"] == 56
    assert all(item["kind"] == "ransomware" for item in ransomware_only["sources"])

    breach_only = search_threat_directory(kind="breach", limit=200)
    assert breach_only["matched_count"] == 92
    assert all(item["kind"] == "breach" for item in breach_only["sources"])

    akira_search = search_threat_directory(kind="all", q="akira")
    assert akira_search["matched_count"] == 1
    assert akira_search["sources"][0]["slug"] == "akira"

    play_item = lookup_threat_source("play")
    assert play_item is not None
    assert play_item["kind"] == "ransomware"
    assert play_item["leaks_indexed"] == 814

    assert lookup_threat_source("nonexistent-threat-group-xyz") is None


def test_darkeye_byok_key_registered() -> None:
    names = {item["name"] for item in SUPPORTED_BYOK_KEYS}
    assert "DARKEYE_API_KEY" in names


def test_cti_threat_directory_api_endpoints() -> None:
    app = create_app()
    client = TestClient(app)

    resp = client.get("/api/v1/cti/threat-directory?kind=ransomware&q=lockbit")
    assert resp.status_code == 200
    body = resp.json()
    assert body["summary"]["total_sources"] == 148
    assert body["matched_count"] >= 3
    slugs = {item["slug"] for item in body["sources"]}
    assert {"lockbit", "lockbit2", "lockbit5"}.issubset(slugs)

    detail = client.get("/api/v1/cti/threat-directory/akira")
    assert detail.status_code == 200
    assert detail.json()["name"] == "akira"
    assert detail.json()["kind"] == "ransomware"

    missing = client.get("/api/v1/cti/threat-directory/does-not-exist-999")
    assert missing.status_code == 404
